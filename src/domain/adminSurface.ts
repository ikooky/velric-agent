import { writeJson } from "../core/artifacts.js";
import {  type FetchResult } from "../core/http.js";
import { discover } from "../strategies/discovery.js";
import { discoveryOrigin, discoveryBaseline } from "./pathProbe.js";

/** Framework admin-surface discovery: well-known unauthenticated management
 *  endpoints (Spring actuator, swagger/openapi, druid, nacos, eureka,
 *  grafana/kibana/jenkins consoles). Detection only — presence + status +
 *  key sub-endpoint exposure (env/heapdump/health), no exploitation. */

export interface AdminSurfaceInput {
  readonly baseUrl: string;
  readonly outputRoot: string;
  readonly cookie?: string;
  readonly headers?: Record<string, string>;
  readonly proxy?: string;
  readonly timeoutMs?: number;
}

export interface AdminSurfaceFound {
  readonly url: string;
  readonly kind: string;
  readonly status: number;
  readonly bytes: number;
  readonly evidence?: string;
}

export interface AdminSurfaceResult {
  readonly probed: number;
  readonly found: AdminSurfaceFound[];
  /** Reachable panels without verified product content — leads, not findings. */
  readonly candidates: { url: string; reason: string }[];
  readonly artifacts: { path: string; bytes: number }[];
}

interface Sub { readonly path: string; readonly kind: string; readonly evidence?: (body: string) => string | undefined }
interface Surface { readonly path: string; readonly kind: string; readonly evidence?: (body: string) => string | undefined; readonly subs?: Sub[] }

const SENSITIVE_RE = /password|secret|key|token/i;

const SURFACES: Surface[] = [
  { path: "/actuator", kind: "spring-actuator", subs: [
    { path: "/actuator/env", kind: "actuator-env", evidence: (b) => (SENSITIVE_RE.test(b) ? `credential-looking keys in env (len ${b.length})` : undefined) },
    { path: "/actuator/heapdump", kind: "actuator-heapdump", evidence: (b) => (b.length > 1000 ? `heapdump readable (${b.length}B)` : undefined) },
    { path: "/actuator/health", kind: "actuator-health" },
    { path: "/actuator/mappings", kind: "actuator-mappings", evidence: (b) => (/GET|POST/.test(b) ? `route map leak (${b.length}B)` : undefined) },
    { path: "/actuator/configprops", kind: "actuator-configprops", evidence: (b) => (SENSITIVE_RE.test(b) ? `config properties with sensitive keys (len ${b.length})` : undefined) },
  ] },
  { path: "/swagger", kind: "swagger" },
  { path: "/swagger-ui.html", kind: "swagger-ui" },
  { path: "/swagger-ui/index.html", kind: "swagger-ui" },
  { path: "/v3/api-docs", kind: "openapi-v3", evidence: (b) => (b.trim().startsWith("{") ? "openapi json readable" : undefined) },
  { path: "/v2/api-docs", kind: "openapi-v2", evidence: (b) => (b.trim().startsWith("{") ? "openapi json readable" : undefined) },
  { path: "/openapi.json", kind: "openapi" },
  { path: "/api-docs", kind: "api-docs" },
  { path: "/druid/index.html", kind: "druid-console" },
  { path: "/nacos", kind: "nacos-console", subs: [
    { path: "/nacos/v1/console/namespaces", kind: "nacos-namespaces", evidence: (b) => (b.includes("namespace") ? "namespaces readable" : undefined) },
  ] },
  { path: "/eureka/apps", kind: "eureka-registry", evidence: (b) => (b.includes("<applications>") ? "service registry readable" : undefined) },
  { path: "/grafana", kind: "grafana" },
  { path: "/kibana", kind: "kibana" },
  { path: "/kibana/app/home", kind: "kibana" },
  { path: "/jenkins/login", kind: "jenkins" },
  { path: "/console", kind: "console-generic" },
  { path: "/admin", kind: "admin-generic" },
  { path: "/manager/html", kind: "tomcat-manager" },
  { path: "/weblogic/console", kind: "weblogic-console" },
  { path: "/_cat/indices", kind: "elasticsearch-cat" },
  { path: "/api/v1/pods", kind: "k8s-pods" },
  { path: "/version", kind: "version-endpoint" },
  { path: "/metrics", kind: "metrics-endpoint" },
];

const surfaceEvidence = (kind: string, body: string): string | undefined => {
  const text = body.slice(0, 262144);
  if (kind.startsWith("openapi") || kind === "api-docs") {
    try {
      const data = JSON.parse(text) as Record<string, unknown>;
      if (data && typeof data === "object" && (typeof data.openapi === "string" || typeof data.swagger === "string") && data.paths && typeof data.paths === "object") return "openapi document with paths";
    } catch { /* HTML UI is checked below */ }
  }
  const patterns: Record<string, RegExp> = {
    "spring-actuator": /"_links"\s*:\s*\{[\s\S]*"(?:health|self)"\s*:/,
    "actuator-env": /"propertySources"\s*:/,
    "actuator-health": /"status"\s*:\s*"(?:UP|DOWN|OUT_OF_SERVICE|UNKNOWN)"/,
    "actuator-mappings": /"(?:contexts|dispatcherServlets)"\s*:/,
    "actuator-configprops": /"(?:contexts|beans)"\s*:/,
    "actuator-heapdump": /^JAVA PROFILE 1\.0/,
    "swagger": /swagger-ui|SwaggerUIBundle|swagger-ui-bundle/i,
    "swagger-ui": /swagger-ui|SwaggerUIBundle|swagger-ui-bundle/i,
    "druid-console": /Druid Stat|druid\.js|Druid Monitor/i,
    "nacos-console": /nacos.*(?:console|login)|nacos-logo/i,
    "nacos-namespaces": /"namespace(?:ShowName)?"\s*:/,
    "eureka-registry": /<applications(?:\s|>)/,
    "grafana": /grafanaBootData|grafana-app/i,
    "kibana": /kbn-injected-metadata|kibanaLegacy/i,
    "jenkins": /jenkins\.js|Jenkins-Crumb|jenkins-head-icon/i,
    "tomcat-manager": /Tomcat Web Application Manager/i,
    "weblogic-console": /WebLogic Server Administration Console/i,
    "elasticsearch-cat": /\b(?:green|yellow|red)\s+(?:open|close)\s+/,
    "k8s-pods": /"kind"\s*:\s*"PodList"/,
    "metrics-endpoint": /^# (?:HELP|TYPE) /m,
    "version-endpoint": /"(?:version|buildVersion)"\s*:\s*"[0-9]/,
  };
  return patterns[kind]?.test(text) ? `${kind} product content` : undefined;
};


export const probeAdminSurface = async (input: AdminSurfaceInput): Promise<AdminSurfaceResult> => {
  const opts = { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 8000, headers: input.headers, identity: { kind: "cookie", value: input.cookie } as const };
  const base = discoveryOrigin(input.baseUrl);

  // Soft-404 calibration: the random-path baseline (core/baseline softBaseline) judges every probe.
  const soft = await discoveryBaseline(base, input);

  const found: AdminSurfaceFound[] = [];
  const candidates: { url: string; reason: string }[] = [];

  const targets: { url: string; tag: string; headers?: Record<string, string>; evidence?: (body: string) => string | undefined }[] = [];
  for (const s of SURFACES) {
    // Subpaths are probed INDEPENDENTLY of the parent: a locked-down /actuator
    // with an exposed /actuator/env is precisely the misconfiguration class
    // this probe exists to find.
    for (const e of [s, ...(s.subs ?? [])]) targets.push({ url: `${base}${e.path}`, tag: e.kind, headers: input.headers, evidence: e.evidence });
  }

  /** One probe, one judgment. Reachability (soft-404, login redirect/page, WAF,
   *  denial, shell) is core/verdict's; only product-content recognition is ours. */
  const { probed, hits } = await discover(targets, {
    proxy: opts.proxy, timeoutMs: opts.timeoutMs, identity: opts.identity, baseline: soft,
    onMiss: (m) => {
      // A reachable panel that turns out to be a login wall is still a LEAD
      // (the panel exists); a shell/soft-404/WAF/redirect is not.
      if (m.verdict.reason === "login-page" || m.verdict.reason === "ambiguous") candidates.push({ url: m.url, reason: "product-content-unverified" });
    },
    confirm: (h) => {
      const t = targets.find((x) => x.url === h.url)!;
      const evidence = surfaceEvidence(h.tag!, h.response.body);
      if (evidence) { (h as { data?: unknown }).data = t.evidence?.(h.response.body.slice(0, 4096)) ?? evidence; return true; }
      // A reachable panel without recognized product content is a LEAD, not a
      // finding (login walls look exactly like this) — preserved with its
      // reason instead of silently dropped.
      if (h.tag!.endsWith("console") || h.tag === "admin-generic" || h.tag === "console-generic") candidates.push({ url: h.url, reason: "product-content-unverified" });
      return false;
    },
  });
  for (const h of hits) found.push({ url: h.url, kind: h.tag!, status: h.response.status, bytes: h.response.bytes, evidence: h.data as string });

  const artifact = await writeJson(input.outputRoot, "admin_surface.json", { probed, found, candidates });
  return { probed, found, candidates, artifacts: [artifact] };
};
