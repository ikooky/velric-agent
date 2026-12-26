
import { ensureDir, writeJson } from "../core/artifacts.js";
import { softBaseline } from "../core/baseline.js";
import { discover } from "../strategies/discovery.js";

/** Backup-file discovery (Wapiti mod_backup-style): probes common backup
 *  suffixes and sibling-dump names for a KNOWN live path — index.php ->
 *  index.php.bak / index.php~ / index.php.old / www.tar.gz... A readable
 *  backup of server code/config is source disclosure by definition.
 *
 *  Downstream: backup-unpack consumes the discovered URLs. Soft-404
 *  calibration (core/baseline softBaseline — random probes must agree by
 *  status and body SIMILARITY, so a nonce on the 404 page does not defeat it)
 *  and core/verdict keep catch-all routers, login walls and denials honest. */

export interface BackupFindInput {
  /** base URL of the target app (origin for relative candidates). */
  readonly baseUrl: string;
  readonly outputRoot: string;
  /** known live files/dirs to derive backups from; default: common app entries. */
  readonly targets?: readonly string[];
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly maxCandidates?: number;
}

export interface BackupFindResult {
  readonly probed: number;
  readonly found: { url: string; status: number; bytes: number; contentType: string }[];
  readonly artifacts: { path: string; bytes: number }[];
}

const DEFAULT_TARGETS: readonly string[] = [
  "/", "index.php", "index.html", "admin/", "admin/index.php", "config.php",
  "wp-config.php", "wp-login.php", ".env", "composer.json", "package.json",
  "backup/", "db/", "dump/",
];

/** backup suffix vocabulary (Wapiti + reconFTW high-signal union). */
const SUFFIXES: readonly string[] = [
  ".bak", ".back", ".backup", ".old", ".orig", ".original", ".copy", ".save",
  ".swp", ".swo", ".tmp", ".temp", "~", ".txt",
  ".tar", ".tar.gz", ".tgz", ".zip", ".rar", ".7z", ".gz", ".bz2",
];

const ROOT_DUMPS: readonly string[] = [
  "www.tar.gz", "web.tar.gz", "site.tar.gz", "backup.tar.gz", "backup.zip",
  "www.zip", "web.zip", "site.zip", "html.zip", "public.zip", "src.zip",
  "dump.sql", "db.sql", "database.sql", "backup.sql", "db_dump.sql",
  "dump.sqlite", "db.sqlite", "database.sqlite",
];

export const findBackups = async (input: BackupFindInput): Promise<BackupFindResult> => {
  await ensureDir(input.outputRoot);
  const origin = new URL(input.baseUrl).origin;
  const opts = { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 8000 };

  // soft-404 calibration: random paths through core/baseline softBaseline.
  // A fingerprint is only learnable from AGREEING random baselines (same status,
  // pairwise body similarity ≥0.95) — two random paths with different bodies
  // prove the origin serves real, distinct content, and treating the first body
  // as the catch-all shape would delete genuine files that happen to share it.
  const soft = await softBaseline(origin, { probes: 2, proxy: opts.proxy, timeoutMs: opts.timeoutMs });

  // candidate set: targets x suffixes + root dumps
  const targets = input.targets ?? DEFAULT_TARGETS;
  const candidates = new Set<string>();
  const derived: string[] = [];
  for (const t of targets) {
    if (typeof t !== "string" || /[\\\x00-\x20\x7f]/.test(t)) continue;
    try {
      // Targets are file/dir names relative to the SITE ROOT (the probe's own
      // docstring: index.php -> /index.php.bak), never relative to the
      // baseUrl's path — a session URL like /a/?x=2 must not shift candidates
      // into /a/. Absolute-path targets keep their path.
      const isAbsolute = t.startsWith("/");
      const target = new URL(isAbsolute ? t : `/${t.replace(/^\/+/, "")}`, `${origin}/`);
      if (target.origin !== origin || target.username || target.password || target.search || target.hash) continue;
      const path = target.pathname.replace(/\/+$/, "");
      if (!path) continue;
      for (const sfx of SUFFIXES) {
        const candidate = new URL(origin);
        candidate.pathname = `${path}${sfx}`;
        if (candidate.origin === origin) derived.push(candidate.href);
      }
    } catch { /* a dirty target must not abort the remaining candidates */ }
  }
  // Reserve root dumps even when the target/suffix product exceeds the budget.
  if (derived[0]) candidates.add(derived[0]);
  for (const d of ROOT_DUMPS) candidates.add(new URL(`/${d}`, origin).href);
  for (const url of derived) candidates.add(url);
  const budget = Number.isFinite(input.maxCandidates) ? Math.max(0, Math.min(3000, Math.floor(input.maxCandidates!))) : 300;
  const list = [...candidates].slice(0, budget);

  // A backup is a non-empty 200 that is not the soft-404 page, a login wall, a denial,
  // a WAF page or an SPA shell — reachability is core/verdict's, the 200/non-empty
  // product-content rule is ours.
  const { probed, hits } = await discover(list.map((url) => ({ url })), {
    proxy: opts.proxy, timeoutMs: opts.timeoutMs, baseline: soft,
    confirm: (h) => h.response.status === 200 && h.response.bytes > 0,
  });
  const found: BackupFindResult["found"] = hits.map((h) => ({ url: h.url, status: h.response.status, bytes: h.response.bytes, contentType: h.response.contentType }));

  const art = await writeJson(input.outputRoot, "backup_candidates.json", { probed, found });
  return { probed, found, artifacts: [art] };
};
