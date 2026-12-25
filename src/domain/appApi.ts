import { request, type FetchResult, type Identity, ANON } from "../core/http.js";
import { signRequest, type SigningScheme } from "../core/signing.js";
import { unwrapEnvelope } from "./envelopeBreak.js";
import { writeJson } from "../core/artifacts.js";

/** Mobile-app signed-request replay: once the protocol is known (flutter-analyze,
 *  a capture, a solved scheme), call every app API from the CLI with the exact
 *  signature the app produces. Signing lives in core/signing; this module only
 *  adds the session token, the envelope decryption and the artifact. */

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
  /** The app's signature protocol — placement (header/query/body), material (template/json), algo. */
  readonly scheme: SigningScheme;
  /** Session token sent verbatim as the Authorization header value (no prefix added). */
  readonly token?: string;
  /** Full control over the identity when `token` is not enough (cookie, custom header). */
  readonly identity?: Identity;
  readonly userAgent?: string;
  readonly extraHeaders?: Record<string, string>;
  /** Response envelope key (dual-SHA256 split). When set, `{"data":"<b64>"}` bodies are decrypted. */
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

export const callAppApi = async (input: AppApiInput): Promise<AppApiResult> => {
  const results: AppApiCallResult[] = [];
  for (const call of input.calls) {
    const identity: Identity = call.identity ?? (call.token ? { kind: "header", value: `Authorization: ${call.token}` } : ANON);
    const t0 = Date.now();
    const r: FetchResult = await signRequest(call.scheme, { url: call.url, method: call.method, body: call.body, identity, headers: call.extraHeaders, userAgent: call.userAgent }, { request: { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 12_000, maxBytes: 2 * 1024 * 1024 } });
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
  const artifact = await writeJson(input.outputRoot, "app_api.json", { results });
  return { results, artifacts: [artifact] };
};
