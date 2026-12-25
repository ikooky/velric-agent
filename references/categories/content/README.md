# 内容（content）— 抓取与语料

## Golden Path

| 场景 | 主命令链 | 何时不用 |
|---|---|---|
| SPA（Nuxt/Next/大 bundle） | harvest → runtime-config-leak → extract-routes | 纯 SSR 站改 spider |
| MPA | spider → perm-tree | — |
| 有 JS 目录 | deobfuscate → sourcemaps → jsAnalyze | — |

## 命令

- [harvest](tools/harvest.md) — static SPA bundle harvest
- [spider](tools/spider.md) — MPA crawl (--cookie/--max/--depth/--exclude)
- [extract-routes](tools/extract-routes.md) — routes from JS corpus
- [sourcemaps](tools/sourcemaps.md) — source-map leak detection (--base URL)
- [deobfuscate](tools/deobfuscate.md) — JS corpus deobfuscation (--action analyze)
- [git-restore](tools/git-restore.md) — rebuild source from leaked .git
- [backup-unpack](tools/backup-unpack.md) — dump unpack + secret scan
- [sqlite-read](tools/sqlite-read.md) — SQLite leak reader
- [archive-recover](tools/archive-recover.md) — blocked-page archive recovery
- [url-refine](tools/url-refine.md) — URL dedupe/classify (--action classify, --fuzzy)
- [screenshot](tools/screenshot.md) — headless screenshot capture (--cluster)
- [traffic-recorder](tools/traffic-recorder.md) — traffic recording proxy
- [traffic-query](tools/traffic-query.md) — traffic search/get
- [envelope-break](tools/envelope-break.md) — encrypted response envelope breaker (bundle-key candidates) (6 built-in derivation schemes)
