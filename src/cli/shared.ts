import { UsageError } from "../core/result.js";
import type { ProxyPool } from "../core/proxyPool.js";

/** Shared CLI context handed to every command handler. */
export interface Ctx {
  readonly positional: readonly string[];
  readonly flags: Record<string, string | boolean>;
  readonly out: (v: unknown) => void;
  readonly num: (v: string | boolean | undefined) => number | undefined;
  readonly jarr: (flags: Record<string, string | boolean | undefined>, key: string) => string[] | undefined;
  readonly jobj: <T>(flags: Record<string, string | boolean | undefined>, key: string) => Promise<T | undefined>;
  readonly jarrObj: <T>(flags: Record<string, string | boolean | undefined>, key: string) => Promise<T[] | undefined>;
  readonly resolveProxy: (flags: Record<string, string | boolean | undefined>) => Promise<string | undefined>;
  readonly oneOf: <const T extends readonly string[]>(usage: string, allowed: T, v: string | undefined) => T[number];
  readonly poolState: { pool?: ProxyPool };
}

export const num = (v: string | boolean | undefined): number | undefined => {
  if (typeof v !== "string" || v.trim() === "") return undefined;
  const n = Number(v);
  return Number.isFinite(n) ? n : undefined; // NaN flags silently corrupt timeouts/slices
};

/** Re-exported so command files import one symbol from the CLI layer; the class lives in core/result.js. */
export { UsageError };

/** Narrow a CLI string to one of the allowed literals. An unknown value raises UsageError — never a
 *  silent cast into a domain union, and never process.exit (it would skip lock release in `finally`). */
export const oneOf = <const T extends readonly string[]>(usage: string, allowed: T, v: string | undefined): T[number] => {
  if (v !== undefined && (allowed as readonly string[]).includes(v)) return v as T[number];
  throw new UsageError(usage, `${JSON.stringify(v)} is not one of: ${allowed.join(" | ")}`);
};

/** Comma-separated flag → string[] (e.g. --urls a,b,c). */
export const jarr = (flags: Record<string, string | boolean | undefined>, key: string): string[] | undefined => {
  const v = flags[key];
  if (typeof v !== "string" || v.trim() === "") return undefined;
  return v.split(",").map((x) => x.trim()).filter(Boolean);
};

/** Structured flag: `--<key>-file FILE` (JSON file) wins, else inline `--<key> JSON`. */
export const jobj = async <T>(flags: Record<string, string | boolean | undefined>, key: string): Promise<T | undefined> => {
  const file = flags[`${key}-file`];
  if (typeof file === "string" && file !== "") {
    const { readFile } = await import("node:fs/promises");
    return JSON.parse(await readFile(file, "utf8")) as T;
  }
  const inline = flags[key];
  if (typeof inline === "string" && inline.trim() !== "") {
    try { return JSON.parse(inline) as T; } catch { return undefined; }
  }
  return undefined;
};

/** Resolve effective proxy: --proxy single URI, or round-robin from --proxy-pool <file>. */
export const poolState: { pool?: ProxyPool } = {};

export const resolveProxy = async (flags: Record<string, string | boolean | undefined>): Promise<string | undefined> => {
  const { setGlobalRateLimit } = await import("../core/http.js");
  if (typeof flags.rps === "string" && Number(flags.rps) > 0) setGlobalRateLimit(Number(flags.rps));
  if (typeof flags.proxy === "string") return flags.proxy;
  if (typeof flags["proxy-pool"] === "string") {
    if (!poolState.pool) {
      const { ProxyPool } = await import("../core/proxyPool.js");
      poolState.pool = await ProxyPool.fromFile(flags["proxy-pool"]);
    }
    return poolState.pool.next() ?? undefined;
  }
  return undefined;
};

/** Array flag via --<key>-file/--<key> JSON, else comma list. */
export const jarrObj = async <T>(flags: Record<string, string | boolean | undefined>, key: string): Promise<T[] | undefined> => {
  const v = await jobj<T[]>(flags, key);
  if (v !== undefined) return v;
  return jarr(flags, key) as unknown as T[] | undefined;
};

/** Minimal argv parser: command-first, --flag value pairs, --bool flags. */
export interface ParsedArgs {
  readonly command: string;
  readonly positional: string[];
  readonly flags: Record<string, string | boolean>;
}

export const parseArgs = (argv: readonly string[]): ParsedArgs => {
  const [command = "help", ...rest] = argv;
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = rest[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(a);
    }
  }
  return { command, positional, flags };
};

// ---------------------------------------------------------------------------
// Declarative handler. A command is `command({ usage, desc, run })`: the usage
// string is the ONE source — `help` renders it and a missing-argument error
// prints it — so the two can never drift again. `run` receives the same Ctx
// helpers and returns the exit code; the wrapper enforces the exit-code
// convention (0 hit / 1 ran-no-finding / 2 usage) on the usage path only.
// ---------------------------------------------------------------------------

export type CommandBody = (ctx: Ctx) => Promise<number>;

export interface CommandSpec {
  /** Full usage line WITHOUT the program name, e.g. "sqli-probe <url> <outdir> --param q". */
  readonly usage: string;
  /** One line for `help`. */
  readonly desc: string;
  /** Number of leading <placeholder>s in `usage` that are required positionals. Derived from the
   *  usage string when omitted: every `<…>` before the first `[` counts. */
  readonly minArgs?: number;
  readonly run: CommandBody;
}

export type CommandHandler = CommandBody & { spec: CommandSpec };

/** Count the required positionals in a usage string: `<a> <b> [c]` → 2. */
export const requiredPositionals = (usage: string): number => {
  const head = usage.replace(/\s\[.*$/, "");
  return (head.match(/<[^>]+>/g) ?? []).length;
};

export const command = (spec: CommandSpec): CommandHandler => {
  const min = spec.minArgs ?? requiredPositionals(spec.usage);
  const handler: CommandHandler = async (ctx) => {
    if (ctx.positional.length < min) {
      console.error(`usage: velric-agent ${spec.usage}`);
      return 2;
    }
    try { return await spec.run(ctx); }
    catch (e) {
      // Usage errors (oneOf, parse rejections) are exit 2 with the usage line; everything else propagates to runCli.
      if (e instanceof UsageError) { console.error(`usage: velric-agent ${e.usage}`); console.error(`  ${e.message}`); return 2; }
      throw e;
    }
  };
  handler.spec = spec;
  return handler;
};
