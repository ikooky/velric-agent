import { describe, it, expect, afterAll } from "vitest";
import tls from "node:tls";
import type { SecureVersion } from "node:tls";
import net from "node:net";
import forge from "node-forge";
import { connectTlsAudit, tlsCertificate } from "../src/domain/tlsAudit.js";

// tls-audit (tlsAudit.ts, used by fingerprint / probe): certificate facts and weak-protocol probing over a
// real local TLS listener. No HTTP responses exist here, so core/verdict has nothing to judge — these tests lock
// the cert checks: subject/issuer/dates, daysRemaining/expired math, protocol/cipher, policy, TLSv1/1.1 probes.

const pki = (opts: { cn?: string; notBefore?: Date; notAfter?: Date; issuerCn?: string } = {}): { cert: string; key: string } => {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = "01";
  cert.validity.notBefore = opts.notBefore ?? new Date(Date.now() - 86400000);
  cert.validity.notAfter = opts.notAfter ?? new Date(Date.now() + 90 * 86400000);
  const attrs = [{ name: "commonName", value: opts.cn ?? "intranet.corp.example" }, { name: "organizationName", value: "Acme" }, { name: "countryName", value: "NL" }];
  cert.setSubject(attrs);
  cert.setIssuer([{ name: "commonName", value: opts.issuerCn ?? "Acme Root CA" }, { name: "organizationName", value: "Acme" }]);
  cert.setExtensions([{ name: "basicConstraints", cA: false }, { name: "keyUsage", digitalSignature: true, keyEncipherment: true }, { name: "subjectAltName", altNames: [{ type: 2, value: opts.cn ?? "intranet.corp.example" }] }]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  return { cert: forge.pki.certificateToPem(cert), key: forge.pki.privateKeyToPem(keys.privateKey) };
};

const listenTls = (certPem: string, keyPem: string, versions?: { min: SecureVersion; max: SecureVersion }): Promise<{ port: number; close: () => Promise<void> }> => new Promise((resolve) => {
  const sockets = new Set<tls.TLSSocket>();
  const s = tls.createServer({ cert: certPem, key: keyPem, ...(versions ? { minVersion: versions.min, maxVersion: versions.max } : {}) }, (socket) => { sockets.add(socket); socket.on("error", () => {}); socket.on("close", () => sockets.delete(socket)); socket.end(); });
  s.listen(0, "127.0.0.1", () => resolve({ port: (s.address() as { port: number }).port, close: () => new Promise<void>((r) => { for (const x of sockets) x.destroy(); s.close(() => r()); }) }));
});
const listenPlain = (): Promise<{ port: number; close: () => Promise<void> }> => new Promise((resolve) => {
  const sockets = new Set<net.Socket>();
  const s = net.createServer((socket) => { sockets.add(socket); socket.on("error", () => {}); socket.on("close", () => sockets.delete(socket)); socket.end(); });
  s.listen(0, "127.0.0.1", () => resolve({ port: (s.address() as { port: number }).port, close: () => new Promise<void>((r) => { for (const x of sockets) x.destroy(); s.close(() => r()); }) }));
});

describe("tls-audit", () => {
  const closers: (() => Promise<void>)[] = [];
  afterAll(async () => { for (const c of closers) await c(); });
  const track = <T extends { close: () => Promise<void> }>(s: T): T => { closers.push(s.close); return s; };

  it("valid self-signed cert: subject/issuer strings, dates, daysRemaining in range, not expired, policy insecure by default, 3 protocol probes", async () => {
    const { cert, key } = pki();
    const srv = track(await listenTls(cert, key));
    const r = await connectTlsAudit(new URL(`https://127.0.0.1:${srv.port}`), { rejectUnauthorized: false, timeoutMs: 4000 });
    expect(r.error).toBeUndefined();
    expect(r.certificatePolicy).toBe("insecure");
    expect(r.negotiated?.protocol).toMatch(/^TLSv1\.[23]$/);
    expect(r.negotiated?.cipher).toBeTruthy();
    expect(r.cert?.subject).toContain("intranet.corp.example");
    expect(r.cert?.issuer).toContain("Acme Root CA");
    expect(r.cert?.validFrom).toMatch(/^[A-Z][a-z]{2} \d{1,2} \d{2}:\d{2}:\d{2} \d{4} GMT$/); // Node's PeerCertificate format
    expect(r.cert?.validTo).toMatch(/^[A-Z][a-z]{2} \d{1,2} \d{2}:\d{2}:\d{2} \d{4} GMT$/);
    expect(new Date(r.cert!.validTo).getTime()).toBeGreaterThan(Date.now());
    expect(r.cert?.daysRemaining).toBeGreaterThanOrEqual(85);
    expect(r.cert?.daysRemaining).toBeLessThanOrEqual(90);
    expect(r.cert?.expired).toBe(false);
    expect(r.certificateAuthorized).toBe(false); // self-signed, never chains to a trusted root
    expect(r.certificateError).toBeTruthy();
    expect(r.weakProtocols).toEqual([]);
    expect(r.protocolProbes?.map((p) => p.version)).toEqual(["TLSv1", "TLSv1.1"]);
    for (const p of r.protocolProbes ?? []) expect(["inconclusive", "client-unsupported"]).toContain(p.outcome);
  });

  it("expired cert → expired:true, negative daysRemaining", async () => {
    const { cert, key } = pki({ notBefore: new Date(Date.now() - 40 * 86400000), notAfter: new Date(Date.now() - 10 * 86400000) });
    const srv = track(await listenTls(cert, key));
    const r = await connectTlsAudit(new URL(`https://127.0.0.1:${srv.port}`), { rejectUnauthorized: false, timeoutMs: 4000 });
    expect(r.cert?.expired).toBe(true);
    expect(r.cert?.daysRemaining).toBeLessThanOrEqual(-10);
    expect(r.cert?.daysRemaining).toBeGreaterThanOrEqual(-11);
  });

  it("certificatePolicy reflects rejectUnauthorized:true (verify): an untrusted cert fails the handshake and the error names it", async () => {
    const { cert, key } = pki();
    const srv = track(await listenTls(cert, key));
    const r = await connectTlsAudit(new URL(`https://127.0.0.1:${srv.port}`), { rejectUnauthorized: true, timeoutMs: 4000 });
    expect(r.certificatePolicy).toBe("verify");
    // the handshake never completes under a verifying client; the audit reports the failure, not a cert it never saw
    expect(r.negotiated).toBeNull();
    expect(r.cert).toBeNull();
    expect(r.error).toMatch(/SELF_SIGNED_CERT_IN_CHAIN|self.signed|certificate/i);
    expect(r.certificateAuthorized).toBeUndefined();
  });

  it("plain TCP (no TLS) → handshake error surfaces as error, no cert", async () => {
    const srv = track(await listenPlain());
    const r = await connectTlsAudit(new URL(`https://127.0.0.1:${srv.port}`), { rejectUnauthorized: false, timeoutMs: 4000 });
    expect(r.error).toBeTruthy();
    expect(r.cert).toBeNull();
    expect(r.negotiated).toBeNull();
    expect(r.weakProtocols).toEqual([]);
    expect(r.protocolProbes).toEqual([]);
  });

  it("connection refused → error, empty probes", async () => {
    const r = await connectTlsAudit(new URL("https://127.0.0.1:1"), { rejectUnauthorized: false, timeoutMs: 1500 });
    expect(r.error).toBeTruthy();
    expect(r.error).toMatch(/ECONNREFUSED|refused/i);
    expect(r.protocolProbes).toEqual([]);
  });

  it("tlsCertificate returns the peer certificate (with subject CN) and destroys the socket", async () => {
    const { cert, key } = pki({ cn: "api.corp.example" });
    const srv = track(await listenTls(cert, key));
    const peer = await tlsCertificate(new URL(`https://127.0.0.1:${srv.port}`), { rejectUnauthorized: false, timeoutMs: 4000 });
    expect((peer.subject as { CN?: string }).CN).toBe("api.corp.example");
    expect(peer.valid_to).toBeTruthy();
  });

  it("IPv6 bracket host: hostname brackets are stripped before connecting", async () => {
    const { cert, key } = pki();
    const srv = await new Promise<{ port: number; close: () => Promise<void> } | null>((resolve) => {
      const sockets = new Set<tls.TLSSocket>();
      const s = tls.createServer({ cert, key }, (socket) => { sockets.add(socket); socket.on("error", () => {}); socket.on("close", () => sockets.delete(socket)); socket.end(); });
      s.once("error", () => resolve(null));
      s.listen(0, "::1", () => resolve({ port: (s.address() as { port: number }).port, close: () => new Promise<void>((r) => { for (const x of sockets) x.destroy(); s.close(() => r()); }) }));
    });
    if (!srv) return; // no IPv6 loopback here
    track(srv);
    const r = await connectTlsAudit(new URL(`https://[::1]:${srv.port}`), { rejectUnauthorized: false, timeoutMs: 4000 });
    expect(r.error).toBeUndefined();
    expect(r.cert?.subject).toContain("intranet.corp.example");
  });
});
