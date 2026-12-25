import http from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { dispatch } from "../src/cli/index.js";

/** Shared test doubles. Every new test uses these instead of hand-rolling servers. */

export interface Hit { readonly method: string; readonly path: string; readonly query: string; readonly headers: http.IncomingHttpHeaders; readonly body: string }

export type RouteHandler = (hit: Hit, res: http.ServerResponse) => void;

export interface MockServer {
  readonly url: string;
  readonly hits: Hit[];
  readonly close: () => Promise<void>;
}

const started: MockServer[] = [];
export const closeAllServers = async (): Promise<void> => { for (const s of started.splice(0)) await s.close(); };

/** Start a local server. `routes` keys are "METHOD /path" (exact) or "METHOD /prefix*" ; "*" catches the rest (404). */
export const mockServer = (routes: Record<string, RouteHandler> = {}): Promise<MockServer> => new Promise((resolve) => {
  const hits: Hit[] = [];
  const s = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      const u = new URL(req.url ?? "/", "http://x");
      const hit: Hit = { method: req.method ?? "GET", path: u.pathname, query: u.search, headers: req.headers, body };
      hits.push(hit);
      const key = `${hit.method} ${hit.path}`;
      const handler = routes[key] ?? Object.entries(routes).find(([k]) => k.endsWith("*") && key.startsWith(k.slice(0, -1)))?.[1] ?? routes["*"];
      if (handler) handler(hit, res);
      else { res.writeHead(404, { "content-type": "text/html" }).end("<html><body>The page you requested does not exist. Please check the address and try again.</body></html>"); }
    });
  });
  s.listen(0, "127.0.0.1", () => {
    const addr = s.address() as { port: number };
    const ms: MockServer = { url: `http://127.0.0.1:${addr.port}`, hits, close: () => new Promise<void>((r) => s.close(() => r())) };
    started.push(ms); resolve(ms);
  });
});

export const respond = (status: number, body: string, headers: Record<string, string> = {}): RouteHandler => (_h, res) => {
  res.writeHead(status, { "content-type": typeof body === "string" && body.trimStart().startsWith("{") ? "application/json" : "text/html", ...headers }).end(body);
};

export interface RunResult { readonly code: number; readonly json: unknown; readonly stderr: string }

/** Run one CLI command end-to-end through dispatch(); captures stdout JSON. */
export const runCommand = async (cmd: string, positional: readonly string[], flags: Record<string, string | boolean> = {}): Promise<RunResult> => {
  let json: unknown;
  const code = await dispatch(cmd, positional, flags, (v) => { json = v; });
  return { code, json, stderr: "" };
};

/** A fresh absolute output dir; caller removes it. */
export const tmpOut = async (prefix = "velric-"): Promise<string> => mkdtemp(join(tmpdir(), prefix));
export const rmOut = (dir: string): Promise<void> => rm(dir, { recursive: true, force: true });
