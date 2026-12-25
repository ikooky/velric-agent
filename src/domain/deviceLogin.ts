import { randomUUID } from "node:crypto";
import { request, type FetchResult, ANON } from "../core/http.js";
import { signRequest, type SigningScheme } from "../core/signing.js";
import { writeJson } from "../core/artifacts.js";
import { unwrapEnvelopeBody } from "./envelopeBreak.js";

/** Anonymous device-registration login: many mobile backends hand out session
 *  tokens to a bare deviceId with no phone/email/captcha. Enumerates the
 *  device-id field name (devId/deviceId/uuid/…), finds the one the endpoint
 *  accepts, and proves whether unlimited accounts are mintable (second id on
 *  the winning field). A hit means the entire app API is reachable without
 *  owning a phone number. Signed logins are supported: pass the app's scheme
 *  (core/signing) and every attempt is signed like the real app. */

export interface DeviceLoginInput {
  readonly url: string;
  readonly outputRoot: string;
  /** Restrict probe bodies; {DEVICE} is substituted with a fresh id. When
   *  set, only this body shape is tried (field matrix skipped). */
  readonly bodyTemplate?: string;
  /** Companion fields sent with every attempt (platform/os/model/appVersion…). */
  readonly extraBody?: Readonly<Record<string, unknown>>;
  /** The app's request-signing scheme — required by backends that reject bare POSTs. */
  readonly signScheme?: SigningScheme;
  readonly userAgent?: string;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly headers?: Record<string, string>;
  /** AES envelope key; when set, {"data":"…"} responses are decrypted before
   *  the token hunt. */
  readonly cipherKey?: string;
}

export interface DeviceLoginTry {
  readonly field: string;
  readonly deviceId: string;
  readonly status: number;
  readonly accepted: boolean;
  readonly tokenField?: string;
  readonly tokenPrefix?: string;
  /** Whether this try carried a signature. */
  readonly signed: boolean;
  readonly evidence: string;
}

export interface DeviceLoginResult {
  readonly working: DeviceLoginTry[];
  /** true when a second, independent id on the winning field was accepted with a DIFFERENT token. */
  readonly unlimited: boolean;
  readonly minted: { count: number; distinctTokens: number };
  readonly artifacts: { path: string; bytes: number }[];
}

const FIELDS = ["devId", "deviceId", "device_id", "uuid", "udid", "did", "androidId", "installationId", "clientId"];
const TOKEN_KEYS = new Set(["token", "accessToken", "access_token", "sessionToken", "sessionId", "jwt", "webToken"]);
/** Keys that merely TALK about a token (error / refresh / expiry) are not a session. */
const TOKEN_NEGATIVE = /invalid|error|expired|expir|refresh|revoke|blacklist/i;

const findToken = (body: string): { field: string; value: string } | null => {
  try {
    const walk = (o: unknown): { field: string; value: string } | null => {
      if (!o || typeof o !== "object") return null;
      if (Array.isArray(o)) { for (const x of o) { const r = walk(x); if (r) return r; } return null; }
      for (const [k, v] of Object.entries(o as Record<string, unknown>)) {
        if (typeof v === "string" && v.length > 20 && !TOKEN_NEGATIVE.test(k) && (TOKEN_KEYS.has(k) || /token/i.test(k))) return { field: k, value: v };
        const nested = walk(v);
        if (nested) return nested;
      }
      return null;
    };
    return walk(JSON.parse(body));
  } catch { return null; }
};

export const probeDeviceLogin = async (input: DeviceLoginInput): Promise<DeviceLoginResult> => {
  const working: DeviceLoginTry[] = [];
  const tries: DeviceLoginTry[] = [];
  const tokens = new Map<string, string>(); // deviceId → token value

  const send = async (body: string, json: boolean): Promise<FetchResult> => {
    const headers: Record<string, string> = { "content-type": json ? "application/json" : "application/x-www-form-urlencoded", ...(input.headers ?? {}) };
    const wire = { url: input.url, method: "POST", body, identity: ANON, headers, userAgent: input.userAgent };
    const o = { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 12_000, maxBytes: 512 * 1024 };
    return input.signScheme ? signRequest(input.signScheme, wire, { request: o }) : request(wire.url, { ...wire, ...o });
  };

  // `attempt` mints the id itself and records the SAME id it put on the wire,
  // so the artifact's deviceId is the one the server actually saw.
  const attempt = async (field: string, makeBody: (id: string) => string, json: boolean): Promise<DeviceLoginTry> => {
    const id = randomUUID();
    const r = await send(makeBody(id), json);
    const tok = findToken(unwrapEnvelopeBody(r.body, input.cipherKey));
    const accepted = r.status >= 200 && r.status < 300 && tok !== null;
    if (tok) tokens.set(id, tok.value);
    const evidence = tok ? `token field "${tok.field}" (${tok.value.slice(0, 16)}…)` : `${r.status} ${r.body.slice(0, 60)}`;
    return { field, deviceId: id, status: r.status, accepted, tokenField: tok?.field, tokenPrefix: tok?.value.slice(0, 16), signed: input.signScheme !== undefined, evidence };
  };

  const templated = input.bodyTemplate !== undefined;
  const makeBody = (field: string) => (id: string): string => {
    if (templated) return input.bodyTemplate!.replaceAll("{DEVICE}", id);
    return JSON.stringify({ ...(input.extraBody ?? {}), [field]: id });
  };
  const fields = templated ? ["template"] : FIELDS;
  for (const field of fields) {
    const row = await attempt(field, makeBody(field), templated ? input.bodyTemplate!.trim().startsWith("{") : true);
    tries.push(row);
    if (row.accepted) working.push(row);
  }

  // Second, independent id on the winning field proves unlimited minting — and
  // the token must be DIFFERENT (a fixed token is a constant, not a session).
  let unlimited = false;
  const win = working[0];
  if (win) {
    const body = makeBody(win.field)(randomUUID());
    const r2 = await send(body, body.trim().startsWith("{"));
    const tok2 = findToken(unwrapEnvelopeBody(r2.body, input.cipherKey));
    unlimited = tok2 !== null && r2.status >= 200 && r2.status < 300 && ![...tokens.values()].includes(tok2.value);
  }
  const artifact = await writeJson(input.outputRoot, "device_login.json", { url: input.url, tries, working, unlimited, signed: input.signScheme !== undefined });
  return { working, unlimited, minted: { count: tokens.size, distinctTokens: new Set(tokens.values()).size }, artifacts: [artifact] };
};
