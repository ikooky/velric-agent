import { writeJson } from "../core/artifacts.js";
import { request } from "../core/http.js";
import { softBaseline } from "../core/baseline.js";
import { judge, type Baseline } from "../core/verdict.js";

/** Minimal template-based matcher engine (pure JS):
 *  each template declares target paths + match conditions (status / word /
 *  regex on body or headers). Every response is judged by core/verdict BEFORE
 *  the template is consulted — a WAF page, login wall, soft-404 or SPA shell is
 *  never a hit regardless of which words it quotes. Ships a curated built-in
 *  template set for exposed panels and default pages. No PoC execution —
 *  read-only GETs. */

export interface NucleiTemplate {
  readonly id: string;
  readonly severity: "critical" | "high" | "medium" | "low" | "info";
  readonly name: string;
  readonly paths: readonly string[];
  readonly match: {
    readonly status?: readonly number[];
    readonly word?: readonly string[];
    readonly regex?: readonly string[];
    readonly negative?: boolean;
  };
}

export interface NucleiLiteInput {
  readonly baseUrl: string;
  readonly outputRoot: string;
  readonly templates?: NucleiTemplate[];
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly concurrency?: number;
}

export interface NucleiLiteResult {
  readonly baseUrl: string;
  readonly scanned: number;
  readonly matched: { id: string; severity: string; name: string; url: string; evidence: string }[];
  readonly artifacts: { path: string; bytes: number }[];
}

const BUILTIN_TEMPLATES: readonly NucleiTemplate[] = [
  {
    id: "exposed-kibana",
    severity: "high",
    name: "Kibana panel exposed",
    paths: ["/app/kibana"],
    match: { status: [200], word: ["kbn-injected-metadata", "kibanaName"] },
  },
  {
    id: "exposed-grafana",
    severity: "medium",
    name: "Grafana login page",
    paths: ["/login"],
    match: { status: [200], word: ["grafana", "ng-scope", "buildInfo"] },
  },
  {
    id: "exposed-jenkins",
    severity: "high",
    name: "Jenkins panel",
    paths: ["/login"],
    match: { status: [200], word: ["jenkins", "Jenkins-Crumb"] },
  },
  {
    id: "exposed-spring-boot-env",
    severity: "critical",
    name: "Spring Boot actuator env",
    paths: ["/actuator/env"],
    match: { status: [200], regex: ['"(?:java|sun)\\.(?:version|boot)'] },
  },
  {
    id: "exposed-swagger-ui",
    severity: "medium",
    name: "Swagger UI",
    paths: ["/swagger-ui.html", "/swagger-ui/index.html"],
    match: { status: [200], word: ["swagger", "redoc"] },
  },
  {
    id: "exposed-phpmyadmin",
    severity: "medium",
    name: "phpMyAdmin",
    paths: ["/phpmyadmin/"],
    match: { status: [200], word: ["phpMyAdmin", "pma_password"] },
  },
  {
    id: "exposed-nacos",
    severity: "high",
    name: "Nacos console",
    paths: ["/nacos/"],
    match: { status: [200], word: ["nacos", "console-ui"] },
  },
  {
    id: "default-tomcat",
    severity: "low",
    name: "Tomcat default page",
    paths: ["/"],
    match: { status: [200], word: ["Apache Tomcat"] },
  },
  {
    id: "default-nginx",
    severity: "info",
    name: "nginx default page",
    paths: ["/"],
    match: { status: [200], word: ["Welcome to nginx"] },
  },
  {
    id: "git-config",
    severity: "critical",
    name: "Git config leak",
    paths: ["/.git/config"],
    match: { status: [200], regex: ["\\[core\\]"] },
  },
  {
    id: "env-file",
    severity: "critical",
    name: ".env file leak",
    paths: ["/.env"],
    match: { status: [200], regex: ["(?:PASSWORD|SECRET|TOKEN|API_KEY)\\s*="] },
  },
  {
    id: "exposed-ds-dir",
    severity: "low",
    name: "Directory listing",
    paths: ["/static/", "/uploads/"],
    match: { status: [200], word: ["Index of /"] },
  },
];

export const runNucleiLite = async (input: NucleiLiteInput): Promise<NucleiLiteResult> => {
  const base = input.baseUrl.replace(/\/$/, "");
  const templates = input.templates ?? BUILTIN_TEMPLATES;
  const opts = { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 8000 };
  const matched: NucleiLiteResult["matched"] = [];
  let scanned = 0;

  // Soft-404 reference via core/baseline (random probes must agree). Used by
  // judge as the calibrated "not found" shape — never as a template matcher.
  const soft = await softBaseline(base, { probes: 2, proxy: opts.proxy, timeoutMs: opts.timeoutMs });
  const baseline: Baseline = { soft };

  const jobs: { tpl: NucleiTemplate; path: string }[] = [];
  for (const tpl of templates) for (const p of tpl.paths) jobs.push({ tpl, path: p });

  let cursor = 0;
  const worker = async (): Promise<void> => {
    while (cursor < jobs.length) {
      const job = jobs[cursor++]!;
      const r = await request(base + job.path, opts);
      scanned++;
      // Pre-filter: a WAF block page, a login wall, a soft-404 or an SPA shell is
      // never a template hit, no matter which words/regexes its body happens to
      // contain (catch-all bodies quote product names all the time).
      if (judge(baseline, { ...r, url: base + job.path }, { requestedPath: job.path }).kind === "miss") continue;
      const statusOk = job.tpl.match.status ? job.tpl.match.status.includes(r.status) : r.status === 200;
      if (!statusOk) continue;
      const wordsOk = job.tpl.match.word ? job.tpl.match.word.some((w) => r.body.includes(w)) !== (job.tpl.match.negative ?? false) : true;
      const regexOk = job.tpl.match.regex ? job.tpl.match.regex.some((re) => new RegExp(re, "i").test(r.body)) !== (job.tpl.match.negative ?? false) : true;

      if (statusOk && wordsOk && regexOk) {
        const evidence = job.tpl.match.word?.find((w) => r.body.includes(w)) ?? job.tpl.match.regex?.find((re) => new RegExp(re, "i").test(r.body)) ?? `status ${r.status}`;
        matched.push({ id: job.tpl.id, severity: job.tpl.severity, name: job.tpl.name, url: r.url, evidence });
      }
    }
  };
  const concurrency = Number.isFinite(input.concurrency) ? Math.max(1, Math.min(32, Math.floor(input.concurrency!))) : 6;
  await Promise.all(Array.from({ length: Math.min(concurrency, jobs.length) }, worker));

  const result: NucleiLiteResult = { baseUrl: base, scanned, matched, artifacts: [] };
  const artifact = await writeJson(input.outputRoot, "nuclei_lite.json", result);
  result.artifacts.push(artifact);
  return result;
};
