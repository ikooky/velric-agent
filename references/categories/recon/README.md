# 侦察（recon）— 资产与面测绘

## Golden Path

| 场景 | 主命令链 | 何时不用 |
|---|---|---|
| 只有域名 / 未知目标 | fingerprint → subdomains → port-scan → coverage | 单页应用无子域时跳过 subdomain-alter |
| WAF/CDN 在位 | fingerprint → waf-adapt 通报送方式后再探测 | WAF 未识别时先跑 fingerprint --deep |
| 摸面 | wayback → paths → dir-fuzz → info-leak | paths 命中 soft-404 全部误报时改 dir-fuzz 校准 |

## 命令

- [subdomains](tools/subdomains.md) — subdomain enum (crt.sh + CNAME + wordlist)
- [subdomain-alter](tools/subdomain-alter.md) — alteration-based subdomain generation (+ --resolve)
- [port-scan](tools/port-scan.md) — TCP top-ports scan (--ports/--timeout)
- [dns-resolve](tools/dns-resolve.md) — resolve A/AAAA/CNAME
- [http-probe](tools/http-probe.md) — probe one URL (status/title/hash)
- [enrich](tools/enrich.md) — asset graph from seeds (DNS+HTTP)
- [wayback](tools/wayback.md) — historical URLs from web.archive.org
- [fingerprint](tools/fingerprint.md) — WAF/CDN id + method enum + cookie audit
- [paths](tools/paths.md) — sensitive paths w/ soft-404 calibration
- [dir-fuzz](tools/dir-fuzz.md) — wordlist fuzzing
- [nuclei-lite](tools/nuclei-lite.md) — template matcher (panels/leaks)
- [admin-surface](tools/admin-surface.md) — admin/panel surface map
- [info-leak](tools/info-leak.md) — information disclosure (paths/stack/banners/secrets)
- [coverage](tools/coverage.md) — interactive coverage enumeration
- [site-map](tools/site-map.md) — structured site map
- [asset-graph](tools/asset-graph.md) — asset graph store
- [cloud-storage](tools/cloud-storage.md) — anonymous S3/GCS/Azure bucket list/read/write
- [runtime-config-leak](tools/runtime-config-leak.md) — SPA runtime config leakage (config.js/.env, 20 paths, secret classes)
