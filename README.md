<p align="center">
  <img src="assets/velric-lockup-horizontal.png" alt="velric" width="420">
</p>

Agent 自主渗透测试工具包 —— Web 应用攻击面测绘。覆盖子域/端口/敏感路径/CORS/WAF 指纹的纵深侦察，SPA/MPA 接口枚举，无头浏览器运行时流量录制，前端权限树重建，鉴权面测绘与凭据分析。提供纯 CLI 形态与 agent skill 包（skills/velric/）。仅用于已授权的安全测试。

<!-- commands:start -->
## 功能

按组列出，与 `velric-agent help` 同源（每个 handler 的 `command()` spec）；本节由 `scripts/gen-readme-commands.ts` 生成。

**侦察 — 资产与面测绘**
- `subdomains <domain> <outdir>` — subdomain enum (crt.sh + CNAME + wordlist)
- `subdomain-alter <domain> <outdir> --hosts a,b` — alteration-based subdomain generation (+ --resolve)
- `port-scan <host> <outdir>` — TCP top-ports scan (--ports/--timeout)
- `dns-resolve <host> [...]` — resolve A/AAAA/CNAME
- `http-probe <url>` — probe one URL (status/title/hash)
- `enrich <seed...> --out DIR` — asset graph from seeds (DNS+HTTP)
- `wayback <domain> <outdir>` — historical URLs from web.archive.org
- `fingerprint <baseUrl> <outdir>` — WAF/CDN id + method enum + cookie audit
- `paths <baseUrl> <outdir>` — sensitive paths w/ soft-404 calibration
- `dir-fuzz <outdir> (--url URL [--wordlist-file F] | --preset sensitive|backups --base URL)` — wordlist fuzzing
- `nuclei-lite <baseUrl> <outdir>` — template matcher (panels/leaks)
- `admin-surface <baseUrl> <outdir>` — admin/panel surface map
- `info-leak <baseUrl> <outdir>` — information disclosure (paths/stack/banners/secrets)
- `coverage <baseUrl> <outdir>` — interactive coverage enumeration
- `site-map <baseUrl> <outdir>` — structured site map
- `asset-graph <dir> <action>` — asset graph store
- `cloud-storage <buckets> <outdir> [--provider p] [--write]` — anonymous S3/GCS/Azure bucket list/read/write
- `runtime-config-leak <baseUrl> <outdir>` — SPA runtime config leakage (config.js/.env, 20 paths, secret classes)

**内容 — 抓取与语料**
- `harvest <url> <outdir>` — static SPA bundle harvest
- `spider <url> <outdir>` — MPA crawl (--cookie/--max/--depth/--exclude)
- `extract-routes <jsdir> <outdir>` — routes from JS corpus
- `sourcemaps <jsDir> <outdir>` — source-map leak detection (--base URL)
- `deobfuscate <jsDir> <outdir>` — JS corpus deobfuscation (--action analyze)
- `git-restore <baseUrl> <outdir>` — rebuild source from leaked .git
- `backup-unpack <urls.txt> <outdir>` — dump unpack + secret scan
- `sqlite-read <file.db> <outdir>` — SQLite leak reader
- `archive-recover <url> <outdir>` — blocked-page archive recovery
- `url-refine <outdir> --urls a,b` — URL dedupe/classify (--action classify, --fuzzy)
- `screenshot <outdir> --urls a,b` — headless screenshot capture (--cluster)
- `traffic-recorder <outdir>` — traffic recording proxy
- `traffic-query <dir> <action>` — traffic search/get
- `envelope-break <envelope.json|inline> <outdir> --keys k1,k2 | --keys-file F | --keys-from-bundle D [--scheme all|name,…]` — encrypted response envelope breaker (bundle-key candidates) (6 built-in derivation schemes)

**运行时 — 浏览器与协议**
- `runtime <url> <outdir>` — headless runtime capture (--chromium/--routes/--wait/--per-route/--api-pattern)
- `session-crawl <baseUrl> <loginUrl> <user> <pass> <outdir>` — authenticated crawl w/ relogin
- `perm-tree <jsdir> <outdir>` — permission tree rebuild (--role NAME)
- `merge-params <samples.json> <outdir>` — param matrix merge
- `ws-schema <runtime_api.json> <outdir>` — WS message field schemas
- `proto-decode <hex|base64> <outdir>` — protobuf heuristic decode
- `ws-origin-check <wsUrl> <outdir>` — WS cross-origin check (CSWSH)
- `hls-chain <gateway-{PATH}|url> <playlistPath|url> <outdir> [--key-url U] [--token T] [--max-segments 2 | --all] [--no-probe-arbitrary]` — HLS capability chain: playlist + key rotation + fMP4 init + segment decrypt (TS sync / fMP4 box verified); --all resumable full download + concat list

**逆向 — 静态与指令层**
- `vm-analyze <jsDir> <outdir>` — JS VM interpreter static reverse (opcode table, dispatch, state slots)
- `dom-sinks <jsDir> <outdir>` — DOM-XSS taint chain scan
- `analyze-gates <jsDir> <outdir>` — auth-gate static analysis
- `elf-analyze <binary> <outdir>` — ELF static analysis (sections/symbols/hardening/imports)
- `wasm-analyze <file.wasm> <outdir>` — WASM static analysis (imports/exports/symbol recovery)
- `dex-analyze <file.dex|.apk> <outdir>` — DEX static analysis (strings/classes/methods/URLs)
- `wasm-disasm <file.wasm> <outdir>` — full WASM disassembly (all opcodes, callgraph)
- `dex-disasm <file.dex|.apk> <outdir>` — Dalvik bytecode disassembly (smali-level, string xrefs)
- `x86-disasm <elf> <outdir>` — x86 ELF instruction-level disassembly (capstone-wasm optional)
- `asar-unpack <app.asar> <outdir> [--list-only]` — Electron asar extract + license-check localization
- `asar-patch <app.asar> <out.asar> --patches-file F` — asar text patch + repack (license-check crack)
- `flutter-analyze <app.apk|libapp.so> <outdir> [--pp-file blutter/pp.txt]` — Flutter AOT static: domains/endpoints(host-paired)/keys(labeled|entropy)/signing hints/Dart version; real Object Pool via --pp-file

**注入 — 语法与参数**
- `sqli-probe <url> <outdir> --param q` — SQL injection differential (error/boolean/time blind/auth-bypass)
- `nosqli-probe <url> <outdir> --param id` — NoSQL operator injection ($ne/$gt/$regex/$where, type juggling)
- `ldap-probe <url> <outdir> --param uid` — LDAP injection (wildcard/filter-widening/boolean-OR, row divergence)
- `ssti-probe <url> <outdir> --param q` — SSTI canary arithmetic (11 engine grammars, 49-reflection verdict)
- `proto-pollute <url> <outdir>` — prototype pollution vectors (__proto__/constructor, JSON body)
- `hpp-probe <url> <outdir> --params a,b` — HTTP parameter pollution (duplicate/array/comma strategies)
- `redirect-traverse <url> <outdir> --params a,b` — open redirect + path traversal encodings (Location analysis, passwd oracle)
- `deser-surface <url> <outdir> [--params a,b] [--cookie-name C]` — deserialization surface (Java/PHP/pickle/YAML, ViewState MAC)

**认证 — 凭证与令牌**
- `cred-brute <url> <outdir> --pairs-file F` — credential spray (semantic classification)
- `otp-brute <url> <outdir> --body-template T` — OTP/2FA rate-limit & lockout measurement (+2FA secret leak detection)
- `pass-policy <url> <outdir> --body-template T` — password policy surface (10-tier weak acceptance)
- `reset-abuse <resetUrl> <loginUrl> <outdir>` — static security-answer takeover (spray → reset → login proof)
- `jwt-inspect <outdir>` — JWT decode + weak-secret crack (--wordlist a,b for a custom dictionary)
- `jwt-attack <token> <endpoint> <outdir>` — JWT attack suite (alg confusion/weak key/kid, --public-key-file)
- `jwks-forge <token> <oracleUrl> <outdir> --jwks-url U` — JWT jku/x5u header forgery (attacker JWKS + claim elevation)
- `login-replay <url> <u> <p> <outdir>` — login + cookie export
- `admin-creds <baseUrl> <outdir> [--panels ids]` — vendor default-credential takeover on admin panels (10 panels, marker-verified)
- `oauth-bypass <authzUrl-{REDIRECT}> <legitRedirect> <outdir>` — OAuth redirect_uri matrix + PKCE downgrade (takeover)
- `2fa-bypass <loginUrl> <verifyUrl> <protectedUrl> <outdir> --body-template T --user U --pass P` — 2FA step skip / OTP replay
- `reset-deep <requestUrl> <outdir> --body-template T --email E [--token T]` — reset token shape/reuse/host-poison/alias depth
- `user-enum <url> <outdir> --mode login|register|reset --body-template T --known-user U --candidates a,b` — account enumeration oracle (dual baseline)
- `spray <url> <outdir> --body-template T --users a,b --passwords p1,p2` — lockout-aware password spray (per-user budget)
- `hash-crack <hash[,hash]|file> <outdir> [--wordlist-file F]` — identify + dictionary/rule crack (md5/sha/scrypt/pbkdf2)
- `device-login <loginUrl> <outdir> [--body-template T] [--extra-body[-file] J] [--sign-scheme[-file] J] [--cipher-key K]` — anonymous device-registration login probe (unlimited account minting) — signed logins supported

**授权 — 越权与访问控制**
- `auth-probe <api_merged.txt> <outdir>` — anonymous vs auth access mapping
- `idor-prescreen <params_merged.json> <outdir>` — IDOR candidate prescreen
- `idor-deep <outdir> --endpoints[-file] JSON` — three-reference IDOR oracle probing (--write for write-IDOR)
- `authz-replay <recordRoot> <outdir> --roles[-file] JSON` — authz differential replay (live-baseline verdicts)
- `role-matrix <reconRoot> <outdir> --roles[-file] JSON [--role-levels[-file] J] [--expectations[-file] J]` — cross-role access matrix (judged by core/verdict; expectation reconciliation)
- `role-escalate <url> <outdir> --body-template {}` — privilege escalation params (role field injection differential)
- `mass-assign <recordRoot> <outdir>` — mass-assignment sink probe (--fields a,b)
- `api-version <versioned-api-url> <outdir>` — API version authz drift (v0..v4 downgrade leaks)
- `header-bypass <outdir> --urls a,b` — auth-header bypass variants (X-Original-URL etc.)
- `verb-matrix <outdir> --urls a,b [--allow-destructive]` — HTTP verb override matrix probe (judged by core/verdict; mutating verbs only with --allow-destructive)
- `graphql-authz <endpoint> <schemaFile> <outdir>` — GraphQL per-field authz differential
- `path-auth-bypass <protectedUrl> <outdir>` — path-confusion filter bypass (20 vector matrix, soft-404 calibrated)
- `signed-url <signedUrl> <outdir>` — signed-URL enforcement (signature/expiry strip, key case, dot-segment)

**业务逻辑 — 值域与竞争**
- `value-abuse <url> <outdir> --body-template T` — business-logic value abuse (negative/overflow, read-back persistence)
- `race-probe <url> <outdir>` — TOCTOU race (concurrent mutation + read-back divergence)
- `cache-deceive <baseUrl> <outdir> --private-path /api/me` — web cache deception + unkeyed header poisoning
- `host-poison <url> <outdir>` — Host-header/reset poisoning (9-vector canary reflection)
- `upload-probe <url> <outdir>` — file-upload surface (11 vectors, exec-risk + stored URL)
- `graphql-batch <endpoint> <outdir>` — GraphQL depth/alias-bombing limit measurement
- `entitlement-bypass <premiumUrl> <accountUrl> <outdir>` — paywall enforcement test (anon/free/claim forgery)
- `billing-tamper <checkoutUrl> <outdir> --body-template T --amount N [--order-url U/{ID}]` — price/currency/qty/coupon tampering with order read-back

**平台 — 管道/证据/hunt**
- `auto <seed> <outdir>` — deterministic pipeline (checkpoint resume, --fresh)
- `auto-batch <seeds.txt> <outdir>` — batch pipeline + summary (--notify URL)
- `run-diff <oldDir> <newDir>` — diff two recon runs (attack-surface monitoring)
- `gen-report <report.json> <outdir>` — findings markdown report
- `save-evidence <items.json> <outdir>` — content-addressed evidence blobs
- `evidence <dir> <action>` — evidence blob store
- `evidence-bind <dir> <action>` — evidence binding lifecycle
- `exploration-graph <dir> <action>` — exploration lineage graph
- `cold-graph <dir> <action>` — exploration graph compaction
- `retest <dir> <action>` — finding retest lifecycle
- `export-findings <f> <dir> <fmt>` — findings csv/json/md/sarif export
- `scan-platform <dir> <action>` — native scan platform (projects/tasks/pipeline/assets)
- `hunt-begin <goal> <outdir>` — open hunt loop (--max-rounds/--max-cost/--max-duration-min)
- `hunt-record <outdir> --record[-file] F` — write host observations back (goals/facts/findings/assets)
- `hunt-overview <outdir>` — read hunt state + snapshot ledger evidence
- `waf-adapt <url> <payload> <outdir>` — payload transport adaptation vs WAF (--in query|body|header|path)
- `oob-confirm <url> <outdir> --payloads a,b` — OOB callback confirmation (interactsh)
- `smuggle-probe <baseUrl> <outdir>` — request-smuggling differential
- `oidc-probe <baseUrl> <outdir>` — OAuth/OIDC/SAML config probe
- `cors <baseUrl> <outdir>` — CORS misconfiguration probe
- `cors-deep <url> <outdir>` — CORS exploitability matrix (reflection × credentials, preflight)
- `ws-auth <wsUrl> <outdir>` — WebSocket auth gap (anonymous upgrade, cross-origin, push; raw RFC6455)
- `graphql-deep <endpoint> <outdir>` — GraphQL introspection + schema
- `mine-params <outdir> (--url URL | --remove-diff --merged F --base URL)` — hidden param mining (bucket bisection / remove-diff)
- `probe-params <params_merged.json> <outdir>` — per-param differential probe (--max N)
- `pii-scan <recordRoot> <outdir>` — PII/credential exposure scan over recorded traffic
- `replay-tamper <recordRoot> <outdir>` — replay recorded exchanges with tamper rules (--rules-file, --apply)
- `service-unauth <host> <outdir> [--services ids] [--ports redis=N]` — unauthenticated infra sweep (Redis/Docker/etcd/k8s/ES/prom/Nacos...)
- `actuator-exploit <baseUrl> <outdir> [--no-rce]` — Spring Actuator: env/heapdump secret mining + gateway SpEL RCE
- `admin-rce <baseUrl> <panel> <user> <pass> <outdir> [--command id]` — post-login exploit (Tomcat WAR shell/Jenkins console/loot)
- `actuator-rce <baseUrl> <outdir> [--shutdown]` — Jolokia sysprops/env-write/sessions/heap tokens
- `smuggle-exploit <httpBaseUrl> <protectedPath> <outdir>` — CL.TE/TE.CL smuggling into an admin bypass + h2c upgrade
- `app-api <outdir> --calls-file F` — replay app signed-request protocol (header/query/body placement, hmac/md5/sha, JSON/template material + response envelope decrypt)

<!-- commands:end -->

## 命令面

所有命令经 `velric-agent help` 列出；`auto` 管道与 hunt 循环在进程内消费簿记子命令(asset-graph/exploration-graph/traffic-query/retest)。方法论全文见 `skills/velric/references/workflow.md`。


## 安装

要求 Node ≥ 22;`runtime` 需要系统 Chromium(`--chromium` 或 `VELRIC_CHROMIUM`)。

```bash
git clone https://github.com/ikooky/velric-agent.git
cd velric-agent
bash bootstrap.sh
node scripts/velric-agent.mjs <command>
```

`bootstrap.sh` 一条命令完成：Node ≥ 22.13 检查（缺则给出安装指引）→ 运行时依赖安装 → 自验证（`help` 命令矩阵完整性）。零构建：CLI 直接从 TypeScript 源码运行（Node 原生类型剥离）。`--verify` 只验不装。

## CLI

```bash
velric-agent auto <target> <outdir> --chromium /usr/bin/chromium
velric-agent subdomains <domain> <outdir>
velric-agent port-scan <host> <outdir>
velric-agent paths <baseUrl> <outdir>
velric-agent auth-probe <api_merged.txt> <outdir> [--cookie STR]
velric-agent authz-replay <recordRoot> <outdir> --roles-file roles.json
velric-agent pii-scan <recordRoot> <outdir>
velric-agent harvest <baseUrl> <outdir>
velric-agent runtime <baseUrl> <outdir> --chromium <path>
velric-agent help
```

## Skill 接入（agent 宿主）

仓库根即 skill 根：`SKILL.md` 是入口（触发关键词 + ACTION REQUIRED + 命令矩阵 + 门禁与自检），`references/` 是方法论与已验证链。

- `SKILL.md` — 入口
- `references/workflow.md` — Phase 0-5 侦察方法论（阶段依赖与门禁）
- `references/exploitation-chains.md` — 已验证的命令链（trigger → steps → 成功判据 → 阴性对照）

把整个仓库放进宿主的技能目录即可；工具面全部是 `velric-agent <subcommand>` CLI 命令，无协议层依赖。

## 免责声明

本项目仅供安全研究与**已获得书面授权**的安全测试使用。使用者必须：

- 在测试前确保已获得目标系统所有者的明确授权；
- 遵守所在地的法律法规，不得用于任何非法用途；
- 自行承担使用本工具产生的一切后果。

作者不对任何因滥用、误用或未经授权使用本工具造成的损失负责。下载或使用本工具即视为已阅读并同意本声明。

## License

MIT
