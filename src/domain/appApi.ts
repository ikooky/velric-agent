import { createHmac, randomUUID } from "node:crypto";
import { fetchUrl } from "../adapters/http.js";
import { writeArtifact } from "../adapters/artifacts.js";
import { unwrapEnvelope } from "./envelopeBreak.js";

/** Mobile-app signed-request protocol: replay the exact header scheme a Flutter
 *  / native app uses once the scheme + key are known (from flutter-analyze or a
 *  packet capture). Signs every request (template form, or `JSON:` canonical
 *  form), carries the session token, and decrypts the app's response envelope
 *  when the body-cipher key is supplied. This is the bridge from "reverse
 *  engineered the protocol" to "every app API callable from the CLI". */

export interface AppApiInput {
  /** Request list, one per call. */
  readonly calls: readonly AppApiCall[];
  readonly outputRoot: string;
  readonly proxy?: string;
  readonly timeoutMs?: number;
}

export interface AppApiCall {
  readonly name: string;
  readonly url: string;
  readonly method?: string;
  readonly body?: string;
  /** HMAC scheme parameters. */
  readonly scheme: {
    readonly header: string;
    readonly algo: "sha1" | "sha256";
    readonly key: string;
    /** Message layout. Two forms:
     *   - `JSON:<field,…>` → JSON.stringify({nonce, path, timestamp, token,
     *     userAgent}) with only the listed keys, in that order (e.g.
     *     `JSON:nonce,path,timestamp,token,userAgent`).
     *   - any other string → template with {nonce} {path} {ts} {token} {ua}. */
    readonly message: string;
    /** Header value layout; same placeholders plus {sign}. */
    readonly headerValue: string;
  };
  readonly token?: string;
  readonly userAgent?: string;
  readonly extraHeaders?: Record<string, string>;
  /** AES-256-CBC response envelope key (dual-SHA256 split). When set, `data`
   *  fields are decrypted. */
  readonly bodyCipherKey?: string;
}

export interface AppApiCallResult {
  readonly name: string;
  readonly url: string;
  readonly status: number;
  readonly ms: number;
  readonly bodyPrefix: string;
  readonly decrypted?: unknown;
  readonly decryptError?: string;
}

export interface AppApiResult {
  readonly results: AppApiCallResult[];
  readonly artifacts: { path: string; bytes: number }[];
}

const JSON_FORM = /^JSON:([A-Za-z]+(?:,[A-Za-z]+)*)$/;
/** JSON-form field name → the placeholder variable that carries its value. */
const JSON_FIELD_VAR: Record<string, "nonce" | "path" | "ts" | "token" | "ua"> = { nonce: "nonce", path: "path", timestamp: "ts", ts: "ts", token: "token", userAgent: "ua", ua: "ua" };

export const callAppApi = async (input: AppApiInput): Promise<AppApiResult> => {
  const results: AppApiCallResult[] = [];
  for (const call of input.calls) {
    const u = new URL(call.url);
    const ts = Math.floor(Date.now() / 1000);
    const nonce = randomUUID().replaceAll("-", "");
    const ua = call.userAgent ?? "okhttp/4.12.0";
    const vars: Record<string, string> = { nonce, path: u.pathname, ts: String(ts), token: call.token ?? "", ua };
    const fill = (tpl: string): string => tpl.replace(/\{(nonce|path|ts|token|ua)\}/g, (m, k: string) => vars[k] ?? m);

    const jf = JSON_FORM.exec(call.scheme.message);
    let message: string;
    if (jf) {
      const obj: Record<string, string | number> = {};
      for (const f of jf[1]!.split(",")) {
        const v = JSON_FIELD_VAR[f];
        if (!v) throw new Error(`JSON form: unknown field "${f}"`);
        // Canonical key names as emitted by the app (timestamp, not ts; userAgent, not ua).
        const out = f === "ts" ? "timestamp" : f === "ua" ? "userAgent" : f;
        obj[out] = out === "timestamp" ? ts : (vars[v] ?? "");
      }
      message = JSON.stringify(obj);
    } else {
      message = fill(call.scheme.message);
    }
    const signature = createHmac(call.scheme.algo, call.scheme.key).update(message).digest("hex");
    const headers: Record<string, string> = {
      ...(call.extraHeaders ?? {}),
      "user-agent": ua,
      [call.scheme.header.toLowerCase()]: fill(call.scheme.headerValue).replaceAll("{sign}", signature),
    };
    if (call.token) headers.authorization = call.token;
    if (call.body) headers["content-type"] ??= "application/json";
    const t0 = Date.now();
    const r = await fetchUrl(call.url, {
      method: call.method ?? (call.body ? "POST" : "GET"),
      body: call.body,
      headers,
      maxAttempts: 1, redirect: "manual", proxy: input.proxy, timeoutMs: input.timeoutMs ?? 12_000, maxBytes: 2 * 1024 * 1024,
    });
    const ms = Date.now() - t0;
    let decrypted: unknown;
    let decryptError: string | undefined;
    if (call.bodyCipherKey && r.status === 200) {
      try {
        const doc = JSON.parse(r.body) as { data?: unknown };
        if (typeof doc.data === "string" && doc.data.length > 24) {
          const d = unwrapEnvelope(call.bodyCipherKey, doc.data);
          if (d) decrypted = d.json; else decryptError = "envelope present but key rejected (padding mismatch)";
        }
      } catch { /* not an envelope */ }
    }
    results.push({ name: call.name, url: call.url, status: r.status, ms, bodyPrefix: r.body.slice(0, 200), decrypted, decryptError });
  }
  const body = JSON.stringify({ results }, null, 2);
  const artifact = await writeArtifact(input.outputRoot, "app_api.json", body);
  return { results, artifacts: [artifact] };
};
