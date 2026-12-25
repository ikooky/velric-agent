import { writeJson, readJsonIf } from "../core/artifacts.js";
import { request, type FetchResult } from "../core/http.js";
import { judge } from "../core/verdict.js";
import { mkdir, readFile } from "node:fs/promises";
import { join } from "node:path";

/** Role-differential matrix: N roles (cookies) × permission endpoints ×
 *  permission codes from the frontend bundle. Produces the REAL backend
 *  access matrix and diffs it against the DECLARED frontend model
 *  (permissions_tree.json / gates findings) — mismatches are the
 *  privilege-escalation surface (missing backend enforcement).
 *
 *  Deterministic: fixed probe order, fixed verdict rules, no LLM. */

export interface RoleMatrixInput {
  /** Directory holding gates.json / permissions_tree.json from earlier stages. */
  readonly reconRoot: string;
  readonly outputRoot: string;
  /** role name -> auth header value (Cookie: ... or Authorization: Bearer ...). */
  readonly roles: Record<string, string>;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly maxEndpoints?: number;
  readonly maxCodes?: number;
  /** Privilege levels (Hadrian roles.yaml level): role -> numeric level.
   *  Used with expectations to tell "expected deny" from "violation" — the
   *  matrix then reports DEVIATIONS from the declared model, not every
   *  difference (AuthMatrix expected-matrix semantics). */
  readonly roleLevels?: Record<string, number>;
  /** Expected access: "allow:/admin/*" / "deny:/admin/*" patterns per role.
   *  A cell matching the expectation is coverage (expected); a cell
   *  contradicting it is the finding. */
  readonly expectations?: Record<string, readonly string[]>;
}

export interface MatrixCell {
  readonly role: string;
  readonly endpoint: string;
  readonly status: number;
  /** HTTP status translated into an access verdict. */
  readonly access: "allowed" | "denied" | "ambiguous";
}

export interface RoleMatrixResult {
  readonly probed: number;
  readonly permissionCodes?: string[];
  readonly matrix: MatrixCell[];
  /** endpoint -> roles that reached it; a low-priv role in here while the
   *  frontend model says it should not have the code = escalation surface. */
  readonly accessByEndpoint: { endpoint: string; allowedRoles: string[]; deniedRoles: string[] }[];
  readonly escalations: { endpoint: string; role: string; note: string }[];
  /** Cells contradicting the DECLARED expectation matrix (AuthMatrix
   *  semantics): report deviations, not every difference. */
  readonly violations: { endpoint: string; role: string; note: string }[];
  readonly artifacts: { path: string; bytes: number }[];
}


import { flatCodes, type PermTreeNode } from "./permTree.js";

export const probeRoleMatrix = async (input: RoleMatrixInput): Promise<RoleMatrixResult> => {

  // Endpoint candidates, two sources:
  // 1) gates_report.json contentGate.permissionApiPaths (analyzeGates output)
  // 2) sensitive_paths.txt from probe_paths (admin-ish endpoints)
  const gates = await readJsonIf<{ contentGate?: { permissionApiPaths?: string[] } }>(join(input.reconRoot, "gates_report.json"));
  const permApis = (gates?.contentGate?.permissionApiPaths ?? [])
    .filter((p) => typeof p === "string" && p.length > 0);
  // permissions_tree.json is a PermTreeNode[] (top-level array). Only codes
  // that are themselves paths (some apps key routes by permission path) can
  // serve as probe endpoints; bare permission codes ("system:user:list") are
  // authorization dimensions, not HTTP endpoints, and are reported as context.
  const treeJson = await readJsonIf<PermTreeNode[]>(join(input.reconRoot, "permissions_tree.json"));
  const treeCodes = Array.isArray(treeJson) ? flatCodes(treeJson) : [];
  const treeEndpoints = treeCodes.filter((c) => c.startsWith("/"));

  const endpoints = [...new Set([...permApis, ...treeEndpoints])]
    .filter((p) => p.startsWith("http") || p.startsWith("/"))
    .slice(0, input.maxEndpoints ?? 40);

  // Endpoint base origin: gates paths are often absolute-origin-less; the
  // tree is too. Caller may pin an origin via roles[0] provenance — we take
  // an explicit baseUrl from the tree file when present, else require
  // absolute URLs in input.
  let base: string | null = null;
  const bt = await readJsonIf<{ baseUrl?: string }>(join(input.reconRoot, "site_map.json"));
  if (bt?.baseUrl) base = bt.baseUrl;
  if (base === null && endpoints.length > 0 && endpoints[0]!.startsWith("http")) {
    base = new URL(endpoints[0]!).origin;
  }

  const roleNames = Object.keys(input.roles);
  const matrix: MatrixCell[] = [];
  const opts = { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 8000 };

  for (const ep of endpoints) {
    const url = ep.startsWith("http") ? ep : base ? `${base}${ep.startsWith("/") ? "" : "/"}${ep}` : null;
    if (!url) continue;
    for (const role of roleNames) {
      // Accept the bare credential ("Bearer x", "x=y;…") or the full header line ("Authorization: Bearer ***").
      const header = input.roles[role]!;
      const roleHeader = /^(authorization|cookie)\s*:/i.test(header) || /^bearer\s+\S/i.test(header) ? header : `Cookie: ${header.replace(/^cookie\s*:\s*/i, "")}`;
      const r = await request(url, { ...opts, method: "GET", identity: { kind: "header", value: roleHeader } });
      // One judgment for every command: login redirects, denied-ish 200s, listing
      // shells and WAF pages are decided in core/verdict, not here.
      const v = judge({}, { ...r, url }, { requestedPath: new URL(url).pathname });
      const access: MatrixCell["access"] = v.kind === "hit" ? "allowed" : v.reason === "denied" || v.reason === "login-redirect" ? "denied" : "ambiguous";
      matrix.push({ role, endpoint: url, status: r.status, access });
    }
  }

  // Aggregate per endpoint.
  const accessByEndpoint: RoleMatrixResult["accessByEndpoint"] = [];
  const eps = [...new Set(matrix.map((m) => m.endpoint))];
  for (const ep of eps) {
    const cells = matrix.filter((m) => m.endpoint === ep);
    accessByEndpoint.push({
      endpoint: ep,
      allowedRoles: cells.filter((c) => c.access === "allowed").map((c) => c.role),
      deniedRoles: cells.filter((c) => c.access === "denied").map((c) => c.role),
    });
  }

  // Escalation heuristic: every role that reaches an endpoint another role
  // is denied on, with no declared permission backing it, is flagged. Since
  // the declared model often lacks role bindings, the primary signal is the
  // DIFFERENTIAL itself: low-priv role allowed + high-priv semantics.
  const escalations: RoleMatrixResult["escalations"] = [];
  // Expected-matrix reconciliation (AuthMatrix/Hadrian): with expectations
  // declared, a low-priv ALLOW that the model expects to deny is a VIOLATION;
  // an expected deny that holds is coverage, not a finding.
  const expectsAllow = (role: string, endpoint: string): boolean | null => {
    const pats = input.expectations?.[role];
    if (!pats) return null;
    let out: boolean | null = null;
    for (const p of pats) {
      const [verb, pat] = p.split(":");
      if (!verb || !pat) continue;
      // Glob → regex: "*" (not inside the escape class) was never expanded before — patterns like "/admin/*" silently matched nothing.
      const re = new RegExp("^" + pat.replace(/[.+?^${}()|[\]\\]/g, (c) => `\\${c}`).replace(/\*/g, ".*") + "$");
      // Patterns are written against the PATH ("/admin/*"), never the full URL.
      let path = endpoint; try { path = new URL(endpoint).pathname; } catch { /* keep */ }
      if (re.test(path)) out = verb === "allow";
    }
    return out;
  };
  const violations: { endpoint: string; role: string; note: string }[] = [];
  for (const a of accessByEndpoint) {
    for (const role of a.allowedRoles) {
      const want = expectsAllow(role, a.endpoint);
      if (want === false) violations.push({ endpoint: a.endpoint, role, note: "expected DENY per declared matrix — access granted is a violation" });
    }
    for (const role of a.deniedRoles) {
      const want = expectsAllow(role, a.endpoint);
      if (want === true) violations.push({ endpoint: a.endpoint, role, note: "expected ALLOW per declared matrix — denial may break functionality or hint at hidden gate" });
    }
  }
  const roleRank = (n: string): number => n.toLowerCase().indexOf("admin") >= 0 || n.toLowerCase().indexOf("root") >= 0 ? 1 : 0;
  // A denied role's verdict only counts when its credential WORKS somewhere
  // (allowed on >=1 other endpoint) — otherwise "denied everywhere" is just
  // an expired cookie, not evidence of enforcement.
  const credentialWorks = (role: string): boolean => matrix.some((m) => m.role === role && m.access === "allowed");
  for (const a of accessByEndpoint) {
    const credibleDenied = a.deniedRoles.filter(credentialWorks);
    for (const r of a.allowedRoles) {
      if (roleRank(r) === 0 && credibleDenied.length > 0) {
        escalations.push({ endpoint: a.endpoint, role: r, note: `low-priv role allowed while ${credibleDenied.join(",")} (valid creds) denied — verify against declared model` });
      }
    }
  }

  const artifact = await writeJson(input.outputRoot, "role_matrix.json", { probed: endpoints.length, matrix, accessByEndpoint, escalations, violations: [...violations, ...escalations], ...(treeCodes.length ? { permissionCodes: treeCodes } : {}) });
  return { probed: endpoints.length, matrix, accessByEndpoint, escalations, violations: [...violations, ...escalations], ...(treeCodes.length ? { permissionCodes: treeCodes } : {}), artifacts: [artifact] };
};
