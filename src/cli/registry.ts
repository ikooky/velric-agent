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

export interface GroupSpec {
  readonly id: string;
  readonly title: string;
  readonly summary: string;
  readonly handlers: Record<string, (ctx: Ctx) => Promise<number>>;
}

export const GROUPS: readonly GroupSpec[] = [
  { id: "recon", title: "侦察", summary: "资产与面测绘", handlers: ReconHandlers },
  { id: "content", title: "内容", summary: "抓取与语料", handlers: ContentHandlers },
  { id: "runtime", title: "运行时", summary: "浏览器与协议", handlers: RuntimeHandlers },
  { id: "reverse", title: "逆向", summary: "静态与指令层", handlers: ReverseHandlers },
  { id: "inject", title: "注入", summary: "语法与参数", handlers: InjectHandlers },
  { id: "authn", title: "认证", summary: "凭证与令牌", handlers: AuthnHandlers },
  { id: "authz", title: "授权", summary: "越权与访问控制", handlers: AuthzHandlers },
  { id: "logic", title: "业务逻辑", summary: "值域与竞争", handlers: LogicHandlers },
  { id: "platform", title: "平台", summary: "管道/证据/hunt", handlers: PlatformHandlers },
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
export interface CmdDoc { readonly usage?: string; readonly desc?: string; }


/** Usage/desc for help: every handler is declarative, so the spec IS the documentation. */
export const handlerDoc = (_cmd: string, fn: (ctx: Ctx) => Promise<number>): CmdDoc => {
  const spec = (fn as CommandHandler).spec;
  if (!spec) throw new Error("handler without a command() spec — help cannot render it");
  return { usage: spec.usage, desc: spec.desc };
};
