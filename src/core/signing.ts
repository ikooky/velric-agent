import { createHmac, createHash, randomUUID } from "node:crypto";
import { request, type FetchResult, type Identity, type RequestOptions, ANON } from "./http.js";

/** The one request-signing implementation. A mobile / web front's protocol is
 *  described by a SigningScheme; `signRequest` builds the signed material,
 *  places the signature where the scheme says (header / query / body), and
 *  sends the request. Commands supply the scheme, never their own crypto. */

export type SigningAlgo = "hmac-sha1" | "hmac-sha256" | "md5" | "sha256" | "sha1";

export type SigningMaterial =
  /** Template with placeholders: {nonce} {path} {ts} {token} {ua} {body} {bodyMd5} {bodySha256} {t} (= ms) */
  | { readonly kind: "template"; readonly template: string }
  /** JSON canonical form: only the listed keys, in order. Field names: nonce path timestamp(ts)
   *  token userAgent(ua) body bodyMd5 bodySha256. timestamp is emitted as a NUMBER. */
  | { readonly kind: "json"; readonly fields: readonly string[] };

export type SigningPlacement =
  | { readonly kind: "header"; readonly header: string; readonly template: string }
  | { readonly kind: "query"; readonly param: string; readonly extraQuery?: Readonly<Record<string, string>> }
  | { readonly kind: "body"; readonly field: string; readonly insert: "json" | "form"; readonly extraBody?: Readonly<Record<string, string>> };

export interface SigningScheme {
  readonly algo: SigningAlgo;
  /** HMAC key (ignored for md5/sha*). */
  readonly key: string;
  readonly material: SigningMaterial;
  readonly placement: SigningPlacement;
}

export interface SigningVars {
  readonly nonce: string;
  readonly path: string;
  /** seconds */
  readonly ts: string;
  /** milliseconds */
  readonly t: string;
  readonly token: string;
  readonly ua: string;
  readonly body: string;
  readonly bodyMd5: string;
  readonly bodySha256: string;
}

const identityToken = (id: Identity | undefined): string => {
  if (!id) return "";
  if (id.kind === "bearer") return id.value.replace(/^bearer\s+/i, "");
  if (id.kind === "header") return /^authorization\s*:\s*(?:bearer\s+)?(.*)$/i.exec(id.value)?.[1] ?? "";
  if (id.kind === "headers") { const a = Object.entries(id.value).find(([k]) => /^authorization$/i.test(k))?.[1]; return a ? a.replace(/^bearer\s+/i, "") : ""; }
  return "";
};

export const signingVars = (req: { url: string; body?: string; identity?: Identity; userAgent?: string }, o: { now?: () => number; nonce?: () => string } = {}): SigningVars => {
  const ms = (o.now ?? Date.now)();
  const body = req.body ?? "";
  return {
    nonce: (o.nonce ?? (() => randomUUID().replaceAll("-", "")))(),
    path: new URL(req.url).pathname,
    ts: String(Math.floor(ms / 1000)),
    t: String(ms),
    token: identityToken(req.identity),
    ua: req.userAgent ?? "okhttp/4.12.0",
    body,
    bodyMd5: body ? createHash("md5").update(body).digest("hex") : "",
    bodySha256: body ? createHash("sha256").update(body).digest("hex") : "",
  };
};

const JSON_FIELD: Record<string, { out: string; v: keyof SigningVars; num?: boolean }> = {
  nonce: { out: "nonce", v: "nonce" }, path: { out: "path", v: "path" },
  timestamp: { out: "timestamp", v: "ts", num: true }, ts: { out: "timestamp", v: "ts", num: true },
  token: { out: "token", v: "token" }, userAgent: { out: "userAgent", v: "ua" }, ua: { out: "userAgent", v: "ua" },
  body: { out: "body", v: "body" }, bodyMd5: { out: "bodyMd5", v: "bodyMd5" }, bodySha256: { out: "bodySha256", v: "bodySha256" },
};

/** The canonical bytes that get signed. */
export const buildMessage = (s: Pick<SigningScheme, "material">, v: SigningVars): string => {
  if (s.material.kind === "template") return s.material.template.replace(/\{(nonce|path|ts|t|token|ua|body|bodyMd5|bodySha256|body\.[A-Za-z0-9_]+)\}/g, (m, k: string) => {
    if (k.startsWith("body.")) {
      // A single top-level JSON field of the request body ("{body.devId}") — the common shape when the app signs a form field.
      try { const val = (JSON.parse(v.body) as Record<string, unknown>)[k.slice(5)]; return typeof val === "string" || typeof val === "number" ? String(val) : m; } catch { return m; }
    }
    return v[k as keyof SigningVars] ?? m;
  });
  const obj: Record<string, string | number> = {};
  for (const f of s.material.fields) {
    const def = JSON_FIELD[f];
    if (!def) throw new Error(`JSON form: unknown field "${f}"`);
    obj[def.out] = def.num ? Number(v[def.v]) : v[def.v];
  }
  return JSON.stringify(obj);
};

export const computeSignature = (algo: SigningAlgo, key: string, message: string): string => {
  switch (algo) {
    case "hmac-sha1": return createHmac("sha1", key).update(message).digest("hex");
    case "hmac-sha256": return createHmac("sha256", key).update(message).digest("hex");
    case "md5": return createHash("md5").update(message).digest("hex");
    case "sha256": return createHash("sha256").update(message).digest("hex");
    case "sha1": return createHash("sha1").update(message).digest("hex");
  }
};

const fill = (tpl: string, v: SigningVars, sign: string): string => tpl.replace(/\{(sign|nonce|path|ts|t|token|ua)\}/g, (m, k: string) => k === "sign" ? sign : (v as unknown as Record<string, string>)[k] ?? m);

export interface SignOptions {
  readonly fetch?: (url: string, o?: RequestOptions) => Promise<FetchResult>;
  readonly now?: () => number;
  readonly nonce?: () => string;
  readonly request?: Omit<RequestOptions, "url" | "headers" | "body" | "method">;
}

/** Sign `req` per `scheme` and send it. Identity travels as given (bearer/cookie/header). */
export const signRequest = async (scheme: SigningScheme, req: { url: string; method?: string; body?: string; identity?: Identity; headers?: Record<string, string>; userAgent?: string }, o: SignOptions = {}): Promise<FetchResult> => {
  const v = signingVars(req, o);
  const sign = computeSignature(scheme.algo, scheme.key, buildMessage(scheme, v));
  const headers: Record<string, string> = { ...(req.headers ?? {}) };
  let url = req.url;
  let body = req.body;
  let method = req.method ?? (body ? "POST" : "GET");

  const p = scheme.placement;
  if (p.kind === "header") {
    headers[p.header.toLowerCase()] = fill(p.template, v, sign);
  } else if (p.kind === "query") {
    const u = new URL(url);
    u.searchParams.set(p.param, sign);
    for (const [k, tpl] of Object.entries(p.extraQuery ?? {})) u.searchParams.set(k, fill(tpl, v, sign));
    url = u.toString();
  } else {
    const fields: Record<string, string> = { [p.field]: sign };
    for (const [k, tpl] of Object.entries(p.extraBody ?? {})) fields[k] = fill(tpl, v, sign);
    if (p.insert === "json") {
      let obj: Record<string, unknown> = {};
      try { obj = body ? JSON.parse(body) as Record<string, unknown> : {}; } catch { obj = { _raw: body }; }
      for (const [k, val] of Object.entries(fields)) obj[k] = val;
      body = JSON.stringify(obj);
      headers["content-type"] ??= "application/json";
    } else {
      const form = new URLSearchParams(body ?? "");
      for (const [k, val] of Object.entries(fields)) form.set(k, val);
      body = form.toString();
      headers["content-type"] ??= "application/x-www-form-urlencoded";
    }
    method = "POST";
  }
  return (o.fetch ?? request)(url, { ...(o.request ?? {}), method, body, headers, identity: req.identity ?? ANON });
};
