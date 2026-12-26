import { readdirSync } from "node:fs";
import { PRODUCT_IDENTITY } from "../identity.js";
import type { Ctx, CommandHandler } from "./shared.js";
import { META, type CommandMeta } from "./meta.js";

export interface GroupSpec {
  readonly id: string;
  readonly title: string;
  readonly summary: string;
  /** Golden Path rows for references/categories/<id>/README.md: [scenario, command chain, when not to use]. */
  readonly goldenPath: readonly (readonly [string, string, string])[];
  /** Display order (the order the hand-written group file listed commands in); files not listed sort last. */
  readonly order: readonly string[];
  readonly handlers: Record<string, (ctx: Ctx) => Promise<number>>;
}

/** Static half of every group; handlers are loaded from src/commands/<id>/*.ts by loadGroups(). */
const GROUP_DEFS: readonly Omit<GroupSpec, "handlers">[] = [
  { goldenPath: [["只有域名 / 未知目标", "fingerprint → subdomains → port-scan → coverage", "单页应用无子域时跳过 subdomain-alter"], ["WAF/CDN 在位", "fingerprint → waf-adapt 通报送方式后再探测", "WAF 未识别时先跑 fingerprint --deep"], ["摸面", "wayback → paths → dir-fuzz → info-leak", "paths 命中 soft-404 全部误报时改 dir-fuzz 校准"]], id: "recon", order: ["subdomains", "subdomain-alter", "port-scan", "dns-resolve", "http-probe", "enrich", "wayback", "fingerprint", "paths", "dir-fuzz", "nuclei-lite", "admin-surface", "info-leak", "coverage", "site-map", "asset-graph", "cloud-storage", "runtime-config-leak"], title: "侦察", summary: "资产与面测绘" },
  { goldenPath: [["SPA（Nuxt/Next/大 bundle）", "harvest → runtime-config-leak → extract-routes", "纯 SSR 站改 spider"], ["MPA", "spider → perm-tree", "—"], ["有 JS 目录", "deobfuscate → sourcemaps → jsAnalyze", "—"]], id: "content", order: ["harvest", "spider", "extract-routes", "sourcemaps", "deobfuscate", "git-restore", "backup-unpack", "sqlite-read", "archive-recover", "url-refine", "screenshot", "traffic-recorder", "traffic-query", "envelope-break"], title: "内容", summary: "抓取与语料" },
  { goldenPath: [["登录态行为", "session-crawl → traffic-recorder → traffic-query", "无头浏览器不可用时跳过"], ["m3u8 / 加密媒体", "hls-chain → envelope-break", "—"]], id: "runtime", order: ["runtime", "session-crawl", "perm-tree", "merge-params", "ws-schema", "proto-decode", "ws-origin-check", "hls-chain"], title: "运行时", summary: "浏览器与协议" },
  { goldenPath: [["APK/IPA/Flutter", "flutter-analyze（--pp-file）→ dex-analyze", "非 Flutter 应用用 dex-disasm"], ["ELF/WASM/DEX/Electron", "elf-analyze / wasm-analyze / asar-unpack", "—"]], id: "reverse", order: ["vm-analyze", "dom-sinks", "analyze-gates", "elf-analyze", "wasm-analyze", "dex-analyze", "wasm-disasm", "dex-disasm", "x86-disasm", "asar-unpack", "asar-patch", "flutter-analyze"], title: "逆向", summary: "静态与指令层" },
  { goldenPath: [["有参数的端点", "sqli-probe → nosqli-probe → ssti-probe", "参数来自 mine-params 时先 probe-params 看是否被接收"], ["JSON/反序列化入口", "deser-surface → proto-pollute", "—"]], id: "inject", order: ["sqli-probe", "nosqli-probe", "ldap-probe", "ssti-probe", "proto-pollute", "hpp-probe", "redirect-traverse", "deser-surface"], title: "注入", summary: "语法与参数" },
  { goldenPath: [["登录表单", "user-enum → spray → cred-brute → 2fa-bypass", "有验证码时先 user-enum 看是否锁号"], ["JWT / Bearer", "jwt-inspect → jwt-attack → jwks-forge", "—"]], id: "authn", order: ["cred-brute", "otp-brute", "pass-policy", "reset-abuse", "jwt-inspect", "jwt-attack", "jwks-forge", "login-replay", "admin-creds", "oauth-bypass", "2fa-bypass", "reset-deep", "user-enum", "spray", "hash-crack", "device-login"], title: "认证", summary: "凭证与令牌" },
  { goldenPath: [["两种以上角色", "auth-probe → idor-prescreen → idor-deep → role-matrix", "只有匿名时只跑 idor-prescreen"], ["REST 参数对象", "mass-assign → signed-url → path-auth-bypass", "—"]], id: "authz", order: ["auth-probe", "idor-prescreen", "idor-deep", "authz-replay", "role-matrix", "role-escalate", "mass-assign", "api-version", "header-bypass", "verb-matrix", "graphql-authz", "path-auth-bypass", "signed-url"], title: "授权", summary: "越权与访问控制" },
  { goldenPath: [["付费/积分/订单", "entitlement-bypass → billing-tamper → value-abuse", "—"], ["有缓存/CDN", "cache-deceive → host-poison", "—"]], id: "logic", order: ["value-abuse", "race-probe", "cache-deceive", "host-poison", "upload-probe", "graphql-batch", "entitlement-bypass", "billing-tamper"], title: "业务逻辑", summary: "值域与竞争" },
  { goldenPath: [["多目标 / 持续监控", "auto-batch → run-diff", "—"], ["需要可复核证据", "save-evidence → evidence-bind → gen-report", "—"]], id: "platform", order: ["auto", "auto-batch", "run-diff", "gen-report", "save-evidence", "evidence", "evidence-bind", "exploration-graph", "cold-graph", "retest", "export-findings", "scan-platform", "hunt-begin", "hunt-record", "hunt-overview", "waf-adapt", "oob-confirm", "smuggle-probe", "oidc-probe", "cors", "cors-deep", "ws-auth", "graphql-deep", "mine-params", "probe-params", "pii-scan", "replay-tamper", "service-unauth", "actuator-exploit", "admin-rce", "actuator-rce", "smuggle-exploit", "app-api"], title: "平台", summary: "管道/证据/hunt" },
];

const COMMANDS_DIR = new URL("../commands/", import.meta.url);
const commandFile = /^(?<cmd>[a-z0-9-]+)\.ts$/;

let groupsPromise: Promise<readonly GroupSpec[]> | undefined;

/** Load every group's handlers from src/commands/<group>/*.ts (one `export default command({...})` per file). Cached. */
export const loadGroups = (): Promise<readonly GroupSpec[]> => {
  groupsPromise ??= (async () => {
    const out: GroupSpec[] = [];
    for (const def of GROUP_DEFS) {
      const dir = new URL(`${def.id}/`, COMMANDS_DIR);
      const entries = readdirSync(dir).filter((f) => commandFile.test(f)).sort((a, b) => {
        const ia = def.order.indexOf(a.slice(0, -3)), ib = def.order.indexOf(b.slice(0, -3));
        return (ia < 0 ? 999 : ia) - (ib < 0 ? 999 : ib) || a.localeCompare(b);
      });
      const handlers: Record<string, (ctx: Ctx) => Promise<number>> = {};
      // Imports run concurrently; insertion follows `entries` so help keeps the declared order.
      const loaded = await Promise.all(entries.map(async (f) => {
        const cmd = commandFile.exec(f)!.groups!.cmd!;
        const mod = (await import(new URL(f, dir).href)) as { default: CommandHandler };
        if (typeof mod.default !== "function" || !mod.default.spec) throw new Error(`commands/${def.id}/${f}: default export must be command({ usage, desc, run })`);
        const usageCmd = mod.default.spec.usage.split(/\s+/)[0];
        if (usageCmd !== cmd) throw new Error(`commands/${def.id}/${f}: usage starts with "${usageCmd}" — file name and usage must agree`);
        return [cmd, mod.default] as const;
      }));
      for (const [cmd, fn] of loaded) handlers[cmd] = fn;
      out.push({ ...def, handlers });
    }
    return out;
  })();
  return groupsPromise;
};

/** command → handler, for dispatch. */
export const commandIndex = async (): Promise<ReadonlyMap<string, (ctx: Ctx) => Promise<number>>> => {
  const g = await loadGroups();
  return new Map(g.flatMap((x) => Object.entries(x.handlers)));
};

/** Per-command one-line usage, grouped. Rendered by `help`. */
export const usageText = (groups: readonly GroupSpec[]): string => {
  const lines: string[] = [`velric-agent ${PRODUCT_IDENTITY.packageVersion} — stateless recon toolset (CLI)`, "", "Usage:"];
  for (const g of groups) {
    lines.push(`  # ${g.title} — ${g.summary}`);
    for (const [cmd, fn] of Object.entries(g.handlers)) {
      const doc = handlerDoc(cmd, fn);
      lines.push(`  velric-agent ${doc.usage}${doc.desc ? `   ${doc.desc}` : ""}`);
    }
    lines.push("");
  }
  lines.push("Common flags: --proxy URL | --proxy-pool FILE, --rps N (global rate limit), --cookie STR, --timeout MS");
  lines.push("Hunt binding: --run-id ID [--observation-ledger-root DIR] — record every request into the observation ledger for hunt-record verification");
  return lines.join("\n");
};

/** Hand-maintained usage strings (arg shape per command), rendered into help. */
export interface CmdDoc extends CommandMeta { readonly usage?: string; readonly desc?: string; }

/** Usage/desc/playbooks/outputs for help and generated docs. Every handler is declarative, so the spec IS the documentation. */
export const handlerDoc = (cmd: string, fn: (ctx: Ctx) => Promise<number>): CmdDoc => {
  const spec = (fn as CommandHandler).spec;
  if (!spec) throw new Error(`handler without a command() spec: ${cmd}`);
  const meta = META[cmd];
  if (!meta) throw new Error(`command missing from META: ${cmd}`);
  return { usage: spec.usage, desc: spec.desc, ...meta };
};
