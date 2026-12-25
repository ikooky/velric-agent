import { describe, it, expect } from "vitest";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { zipSync, strToU8 } from "fflate";
import { runCommand, tmpOut, rmOut } from "./helpers.js";

const PP = `pool heap offset: 0x4a000
[pp+0x0] String: /v1/session/open
[pp+0x8] String: devId
[pp+0x10] String: /v1/ping
[pp+0x18] Unknown: 0x7f3a
[pp+0x20] String: https://api.sample-app.test
[pp+0x28] String: interfaceKey
[pp+0x30] String: a3f1c9d2e7b405869a1c3d5e7f9b1a3c
[pp+0x38] String: okhttp/4.12.0
[pp+0x40] String: x-api-key
[pp+0x48] String: timestamp={ts};sign={sign};nonce={nonce}
[pp+0x50] String: ffffffffffffffffffffffffffffffff
[pp+0x58] String: sha1
[pp+0x60] UnlinkedCall: 0x7f2100 - package:app/api_service.dart::signRequest
[pp+0x68] String: /v1/stream/playlist/
`;

describe("flutter-analyze --pp-file (blutter object pool)", () => {
  it("strings are extracted in pool order; a label directly preceding a key-shaped value is paired (confidence labeled)", async () => {
    const dir = await tmpOut("fa-");
    const pp = join(dir, "pp.txt");
    await writeFile(pp, PP);
    const so = join(dir, "libapp.so");
    await writeFile(so, Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(64), Buffer.from("Dart version: 3.5.4\0")]));
    const r = await runCommand("flutter-analyze", [so, join(dir, "o")], { "pp-file": pp });
    await rmOut(dir);
    expect(r.code).toBe(0);
    const j = r.json as { keys: { value: string; label?: string; confidence: string }[]; endpoints: { path: string; host?: string }[]; extraction: string; poolStrings: number };
    expect(j.extraction).toBe("object-pool");
    expect(j.poolStrings).toBe(12);
    const labeled = j.keys.find((k) => k.value === "a3f1c9d2e7b405869a1c3d5e7f9b1a3c");
    expect(labeled).toMatchObject({ label: "interfaceKey", confidence: "labeled" });
    expect(j.keys.some((k) => k.value.startsWith("ffffffff"))).toBe(false); // mask constant filtered
    // host is paired with routes that FOLLOW it in pool order; routes before the first host carry none
    expect(j.endpoints.find((e) => e.path === "/v1/session/open")).toEqual({ path: "/v1/session/open" });
    expect(j.endpoints.find((e) => e.path === "/v1/ping")?.host).toBeUndefined();
    expect(j.endpoints.find((e) => e.path === "/v1/stream/playlist/")?.host).toBe("https://api.sample-app.test");
    // the signing header / template lines surface as `signing` hints
    const sig = (r.json as { signing: { header?: string; template?: string; algo?: string } }).signing;
    expect(sig.header).toBe("x-api-key");
    expect(sig.template).toBe("timestamp={ts};sign={sign};nonce={nonce}");
    expect(sig.algo).toBe("sha1");
  });

  it("falls back to strings when no pp-file is given and says so", async () => {
    const dir = await tmpOut("fa2-");
    const strings = ["https://api.sample-app.test", "/v1/media/info", 'interfaceKey="abcdef1234567890abcdef1234567890"', "onTapDown\u00ff0123456789abcdef0123456789abcdef\u00ffHeroMode", "Dart version: 3.5.4"].join("\n");
    const lib = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]), Buffer.alloc(64), Buffer.from(strings, "latin1")]);
    const apk = join(dir, "app.apk");
    await writeFile(apk, Buffer.from(zipSync({ "lib/arm64-v8a/libapp.so": lib, "lib/arm64-v8a/libflutter.so": lib, "classes.dex": strToU8("x"), "lib/armeabi-v7a/libapp.so": Buffer.from("ELF\u00ffother") })));
    const r = await runCommand("flutter-analyze", [apk, join(dir, "o")], {});
    await rmOut(dir);
    expect(r.code).toBe(0);
    const j = r.json as { extraction: string; dartVersion: string; keys: { value: string; confidence: string }[] };
    expect(j.extraction).toBe("strings-fallback");
    expect(j.dartVersion).toBe("3.5.4");
    expect(j.keys.some((k) => k.value === "abcdef1234567890abcdef1234567890" && k.confidence === "labeled")).toBe(true);
    expect(j.keys.some((k) => k.value === "0123456789abcdef0123456789abcdef" && k.confidence === "entropy")).toBe(true);
  });

  it("a pp-file with no String lines is reported, not treated as empty success", async () => {
    const dir = await tmpOut("fa3-");
    const pp = join(dir, "pp.txt");
    await writeFile(pp, "pool heap offset: 0x1\n[pp+0x0] Unknown: 0x1\n");
    const so = join(dir, "libapp.so");
    await writeFile(so, Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(64)]));
    const r = await runCommand("flutter-analyze", [so, join(dir, "o")], { "pp-file": pp });
    await rmOut(dir);
    expect(r.code).toBe(1);
    expect((r.json as { extraction: string; note: string }).extraction).toBe("object-pool-empty");
  });
});
