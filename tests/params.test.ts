import { describe, it, expect } from "vitest";
import { mergeParams, paramRequestSample, type ParamSample } from "../src/domain/params.js";

// params.ts: shared parameter inventory helpers (used by param-merge / probe-params). Pure functions, no HTTP, no judge.

describe("params.paramRequestSample", () => {
  it("folds a separate ?query into the URL, preserving a #fragment", () => {
    const r = paramRequestSample({ method: "get", url: "https://app.example/search#results", query: "?q=a&page=2" });
    expect(r.url).toBe("https://app.example/search?q=a&page=2#results");
    expect(r.method).toBe("GET");
  });
  it("leaves a URL that already carries a query untouched and uses the body as-is", () => {
    const r = paramRequestSample({ method: "POST", url: "https://app.example/items?x=1", query: "y=2", body: '{"a":1}', headers: { "content-type": "application/json" } });
    expect(r.url).toBe("https://app.example/items?x=1");
    expect(r.body).toBe('{"a":1}');
  });
  it("infers application/x-www-form-urlencoded for a key=value body without a content-type (not for JSON-looking bodies)", () => {
    expect(paramRequestSample({ method: "POST", url: "https://a.example/", body: "a=1&b=2" }).headers?.["content-type"]).toBe("application/x-www-form-urlencoded");
    expect(paramRequestSample({ method: "POST", url: "https://a.example/", body: '{"a":1}' }).headers?.["content-type"]).toBeUndefined();
    expect(paramRequestSample({ method: "POST", url: "https://a.example/", body: "a=1", headers: { "Content-Type": "text/plain" } }).headers?.["content-type"]).toBeUndefined();
  });
  it("accepts a leading ? on the query and no body", () => {
    const r = paramRequestSample({ method: "GET", url: "https://a.example/p", query: "?z=9" });
    expect(r.url).toBe("https://a.example/p?z=9");
    expect(r.body).toBeUndefined();
  });
});

describe("params.mergeParams", () => {
  const s = (o: Partial<ParamSample> & { url: string }): ParamSample => ({ method: "GET", ...o });

  it("groups by METHOD + path (query stripped), counts per-field sample hits and confidence", () => {
    const m = mergeParams([
      s({ url: "https://app.example/search?q=a&page=1" }),
      s({ url: "https://app.example/search?q=b&lang=en" }),
      s({ url: "https://app.example/search" }),
    ]);
    expect(m.length).toBe(1);
    const ep = m[0]!;
    expect(ep.method).toBe("GET");
    expect(ep.path).toBe("https://app.example/search");
    expect(ep.sampleCount).toBe(3);
    const by = Object.fromEntries(ep.fields.map((f) => [f.name, f]));
    expect(by["q"]).toMatchObject({ in: "query", samples: 2, totalSamples: 3, confidence: "medium" });
    expect(by["page"]).toMatchObject({ samples: 1, totalSamples: 3, confidence: "medium" });
    expect(by["lang"]).toMatchObject({ samples: 1, confidence: "medium" });
    // requestSamples keep the full URL with the real values
    expect(ep.requestSamples.map((x) => x.url)).toEqual(["https://app.example/search?q=a&page=1", "https://app.example/search?q=b&lang=en", "https://app.example/search"]);
  });

  it("confidence high when a field is in every sample (≥2), pending never happens for present fields", () => {
    const m = mergeParams([
      s({ method: "POST", url: "https://app.example/orders", body: '{"item":"x","qty":1}', headers: { "content-type": "application/json" } }),
      s({ method: "POST", url: "https://app.example/orders", body: '{"item":"y","qty":2,"gift":true}', headers: { "content-type": "application/json" } }),
    ]);
    const by = Object.fromEntries(m[0]!.fields.map((f) => [f.name, f]));
    expect(by["item"]).toMatchObject({ in: "body", samples: 2, totalSamples: 2, confidence: "high" });
    expect(by["qty"]?.confidence).toBe("high");
    expect(by["gift"]).toMatchObject({ samples: 1, totalSamples: 2, confidence: "medium" });
  });

  it("JSON body slots: only TOP-LEVEL fields are inventoried; nested ones stay for mutation only", () => {
    const m = mergeParams([s({ method: "PATCH", url: "https://app.example/me", body: '{"name":"Ana","address":{"city":"Lisbon","zip":"1000"},"tags":["a","b"]}', headers: { "content-type": "application/json" } })]);
    expect(m[0]!.fields.map((f) => f.name).sort()).toEqual(["address", "name", "tags"]);
    expect(m[0]!.fields.every((f) => f.in === "body")).toBe(true);
  });

  it("form bodies are parsed as key/value slots; a body with duplicate keys counts once per sample", () => {
    const m = mergeParams([
      s({ method: "POST", url: "https://app.example/cart", body: "item=a&item=b&qty=1", headers: { "content-type": "application/x-www-form-urlencoded" } }),
      s({ method: "POST", url: "https://app.example/cart", body: "item=c", headers: { "content-type": "application/x-www-form-urlencoded" } }),
    ]);
    const by = Object.fromEntries(m[0]!.fields.map((f) => [f.name, f]));
    expect(by["item"]).toMatchObject({ in: "body", samples: 2, totalSamples: 2, confidence: "high" });
    expect(by["qty"]).toMatchObject({ samples: 1, confidence: "medium" });
  });

  it("a sample whose body has no explicit content-type is still scanned as JSON when it parses", () => {
    const m = mergeParams([s({ method: "PUT", url: "https://app.example/x", body: '{"a":1}' })]);
    expect(m[0]!.fields.map((f) => f.name)).toEqual(["a"]);
  });

  it("skips malformed samples (no url / no method / non-http url) and tolerates a null entry", () => {
    const m = mergeParams([null as unknown as ParamSample, { url: "https://ok.example/a" } as ParamSample, { method: "GET", url: "" } as ParamSample, s({ url: "https://ok.example/a?k=1" })]);
    expect(m.length).toBe(1);
    expect(m[0]!.sampleCount).toBe(1);
  });

  it("same path with different methods are separate endpoints; fields sorted by name then location; endpoints sorted by path then method", () => {
    const m = mergeParams([
      s({ method: "POST", url: "https://app.example/z", body: '{"b":1,"a":2}', headers: { "content-type": "application/json" } }),
      s({ method: "GET", url: "https://app.example/z?c=3" }),
      s({ method: "GET", url: "https://app.example/a?x=1" }),
    ]);
    expect(m.map((e) => `${e.method} ${e.path}`)).toEqual(["GET https://app.example/a", "GET https://app.example/z", "POST https://app.example/z"]);
    expect(m[1]!.fields.map((f) => `${f.in}:${f.name}`)).toEqual(["query:c"]);
    expect(m[2]!.fields.map((f) => f.name)).toEqual(["a", "b"]);
  });

  it("a body field and a query field with the same name are two entries (in distinguishes them)", () => {
    const m = mergeParams([s({ method: "POST", url: "https://app.example/p?id=7", body: '{"id":8}', headers: { "content-type": "application/json" } })]);
    expect(m[0]!.fields.map((f) => `${f.in}:${f.name}`)).toEqual(["body:id", "query:id"]);
  });

  it("a field present in only one of two samples is 'medium'; present in one of one is 'medium' too (needs ≥2 for high)", () => {
    const one = mergeParams([s({ url: "https://app.example/only?x=1" })]);
    expect(one[0]!.fields[0]?.confidence).toBe("medium");
    const three = mergeParams([s({ url: "https://app.example/t?x=1" }), s({ url: "https://app.example/t?x=1" }), s({ url: "https://app.example/t?x=1&y=2" })]);
    const by = Object.fromEntries(three[0]!.fields.map((f) => [f.name, f.confidence]));
    expect(by).toEqual({ x: "high", y: "medium" });
  });
});
