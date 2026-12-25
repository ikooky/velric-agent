import { PRODUCT_IDENTITY } from "../identity.js";
import { ReconHandlers } from "./groups/recon.js";
import { ContentHandlers } from "./groups/content.js";
import { RuntimeHandlers } from "./groups/runtime.js";
import { ReverseHandlers } from "./groups/reverse.js";
import { InjectHandlers } from "./groups/inject.js";
import { AuthnHandlers } from "./groups/authn.js";
import { AuthzHandlers } from "./groups/authz.js";
import { LogicHandlers } from "./groups/logic.js";
import { PlatformHandlers } from "./groups/platform.js";
import type { Ctx, CommandHandler } from "./shared.js";
import { META, type CommandMeta } from "./meta.js";

export interface GroupSpec {
  readonly id: string;
  readonly title: string;
  readonly summary: string;
  /** Golden Path rows for references/categories/<id>/README.md: [scenario, command chain, when not to use]. */
  readonly goldenPath: readonly (readonly [string, string, string])[];
  readonly handlers: Record<string, (ctx: Ctx) => Promise<number>>;
}

export const GROUPS: readonly GroupSpec[] = [
  { goldenPath: [["只有域名 / 未知目标", "fingerprint → subdomains → port-scan → coverage", "单页应用无子域时跳过 subdomain-alter"], ["WAF/CDN 在位", "fingerprint → waf-adapt 通报送方式后再探测", "WAF 未识别时先跑 fingerprint --deep"], ["摸面", "wayback → paths → dir-fuzz → info-leak", "paths 命中 soft-404 全部误报时改 dir-fuzz 校准"]], id: "recon", title: "侦察", summary: "资产与面测绘", handlers: ReconHandlers },
  { goldenPath: [["SPA（Nuxt/Next/大 bundle）", "harvest → runtime-config-leak → extract-routes", "纯 SSR 站改 spider"], ["MPA", "spider → perm-tree", "—"], ["有 JS 目录", "deobfuscate → sourcemaps → jsAnalyze", "—"]], id: "content", title: "内容", summary: "抓取与语料", handlers: ContentHandlers },
  { goldenPath: [["登录态行为", "session-crawl → traffic-recorder → traffic-query", "无头浏览器不可用时跳过"], ["m3u8 / 加密媒体", "hls-chain → envelope-break", "—"]], id: "runtime", title: "运行时", summary: "浏览器与协议", handlers: RuntimeHandlers },
  { goldenPath: [["APK/IPA/Flutter", "flutter-analyze（--pp-file）→ dex-analyze", "非 Flutter 应用用 dex-disasm"], ["ELF/WASM/DEX/Electron", "elf-analyze / wasm-analyze / asar-unpack", "—"]], id: "reverse", title: "逆向", summary: "静态与指令层", handlers: ReverseHandlers },
  { goldenPath: [["有参数的端点", "sqli-probe → nosqli-probe → ssti-probe", "参数来自 mine-params 时先 probe-params 看是否被接收"], ["JSON/反序列化入口", "deser-surface → proto-pollute", "—"]], id: "inject", title: "注入", summary: "语法与参数", handlers: InjectHandlers },
  { goldenPath: [["登录表单", "user-enum → spray → cred-brute → 2fa-bypass", "有验证码时先 user-enum 看是否锁号"], ["JWT / Bearer", "jwt-inspect → jwt-attack → jwks-forge", "—"]], id: "authn", title: "认证", summary: "凭证与令牌", handlers: AuthnHandlers },
  { goldenPath: [["两种以上角色", "auth-probe → idor-prescreen → idor-deep → role-matrix", "只有匿名时只跑 idor-prescreen"], ["REST 参数对象", "mass-assign → signed-url → path-auth-bypass", "—"]], id: "authz", title: "授权", summary: "越权与访问控制", handlers: AuthzHandlers },
  { goldenPath: [["付费/积分/订单", "entitlement-bypass → billing-tamper → value-abuse", "—"], ["有缓存/CDN", "cache-deceive → host-poison", "—"]], id: "logic", title: "业务逻辑", summary: "值域与竞争", handlers: LogicHandlers },
  { goldenPath: [["多目标 / 持续监控", "auto-batch → run-diff", "—"], ["需要可复核证据", "save-evidence → evidence-bind → gen-report", "—"]], id: "platform", title: "平台", summary: "管道/证据/hunt", handlers: PlatformHandlers },
];

/** command → group id (for usage rendering and dispatch). */
export const COMMAND_INDEX: ReadonlyMap<string, (ctx: Ctx) => Promise<number>> = new Map(
  GROUPS.flatMap((g) => Object.entries(g.handlers)),
);

/** Per-command one-line usage, grouped. Rendered by `help`. */
export const usageText = (): string => {
  const lines: string[] = [`velric-agent ${PRODUCT_IDENTITY.packageVersion} — stateless recon toolset (CLI)`, "", "Usage:"];
  for (const g of GROUPS) {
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
