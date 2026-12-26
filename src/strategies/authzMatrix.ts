/**
 * strategies/authzMatrix — the endpoint × role access matrix shared by role-matrix, authz-replay
 * and graphql-authz.
 *
 * Shape: for every (url, role) cell, replay the same request under the role's identity, judge it
 * once (login redirect / denied-ish 200 / WAF / shell are core/verdict's), and land the cell as
 * allowed | denied | ambiguous. Then aggregate per url and expose which roles have a credential
 * that demonstrably works somewhere (a role denied everywhere is an expired cookie, not evidence
 * of enforcement — callers must not read those denials as enforcement).
 *
 * The caller owns: which cells exist (endpoints × roles from a recon root, a traffic recording or
 * a GraphQL schema), request bodies / headers per cell, expectations reconciliation and the
 * escalation heuristic.
 */
import { request, type RequestOptions } from "../core/http.js";
import { judge } from "../core/verdict.js";

export interface MatrixCellSpec {
  readonly url: string;
  readonly role: string;
  readonly identity?: RequestOptions["identity"];
  readonly method?: string;
  readonly body?: string;
  readonly headers?: Readonly<Record<string, string>>;
}

export type CellAccess = "allowed" | "denied" | "ambiguous";

export interface MatrixCell {
  readonly role: string;
  /** the probed url — named `endpoint` in every caller's output (role-matrix / authz-replay). */
  readonly endpoint: string;
  readonly status: number;
  readonly access: CellAccess;
  /** judge's reason for a miss; undefined when allowed. */
  readonly reason?: string;
}

export interface AccessByUrl {
  /** the probed url — named `endpoint` in every caller's output. */
  readonly endpoint: string;
  readonly allowedRoles: readonly string[];
  readonly deniedRoles: readonly string[];
  readonly ambiguousRoles: readonly string[];
}

export interface AuthzMatrixOptions {
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly concurrency?: number;
}

export interface AuthzMatrixResult {
  readonly cells: readonly MatrixCell[];
  readonly accessByUrl: readonly AccessByUrl[];
  /** true when the role was allowed on at least one url — its denials are credible. */
  readonly credentialWorks: (role: string) => boolean;
}

export const authzMatrix = async (specs: readonly MatrixCellSpec[], opts: AuthzMatrixOptions = {}): Promise<AuthzMatrixResult> => {
  const concurrency = Number.isFinite(opts.concurrency) ? Math.max(1, Math.min(16, Math.floor(opts.concurrency!))) : 4;
  const cells: MatrixCell[] = [];
  // Cells of one url are probed in sequence so a role's result cannot be skewed by another
  // role's request racing on a stateful endpoint; urls run in parallel.
  const byUrl = new Map<string, MatrixCellSpec[]>();
  for (const s of specs) { const l = byUrl.get(s.url) ?? []; l.push(s); byUrl.set(s.url, l); }
  const queue = [...byUrl.values()];
  let cursor = 0;
  const worker = async (): Promise<void> => {
    while (cursor < queue.length) {
      const group = queue[cursor++]!;
      for (const s of group) {
        const r = await request(s.url, { proxy: opts.proxy, timeoutMs: opts.timeoutMs, method: s.method ?? "GET", body: s.body, headers: s.headers, identity: s.identity });
        const v = judge({}, { ...r, url: s.url }, { requestedPath: new URL(s.url).pathname });
        const access: CellAccess = v.kind === "hit" ? "allowed" : v.reason === "denied" || v.reason === "login-redirect" ? "denied" : "ambiguous";
        cells.push({ role: s.role, endpoint: s.url, status: r.status, access, ...(v.kind === "miss" ? { reason: v.reason } : {}) });
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, queue.length) }, worker));

  const urls = [...new Set(cells.map((c) => c.endpoint))];
  const accessByUrl: AccessByUrl[] = urls.map((url) => {
    const mine = cells.filter((c) => c.endpoint === url);
    return {
      endpoint: url,
      allowedRoles: mine.filter((c) => c.access === "allowed").map((c) => c.role),
      deniedRoles: mine.filter((c) => c.access === "denied").map((c) => c.role),
      ambiguousRoles: mine.filter((c) => c.access === "ambiguous").map((c) => c.role),
    };
  });
  const working = new Set(cells.filter((c) => c.access === "allowed").map((c) => c.role));
  return { cells, accessByUrl, credentialWorks: (role) => working.has(role) };
};
