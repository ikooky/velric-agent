<a id="web-application"></a>
# Web 应用 Playbook

SPA / MPA 的内容收割、泄漏语料、运行时、注入入口、二进制前端。什么信号进来：大 bundle、sourcemap、`.git`、备份文件、登录态行为、带参数的端点。

## Inputs

- 基址；SPA 入口 URL 或 MPA 根
- 可选：`--cookie` 登录态（session-crawl / runtime 用）
- 泄漏的 JS 目录（harvest 产物）供 deobfuscate / perm-tree / vm-analyze 用

## Workflow

<a id="spa"></a>
### 阶段 1 — 内容收割
→ [`velric-agent harvest <url> <outdir>`](../categories/content/tools/harvest.md) `(unverified)`
   判据：`robotsRoutes, scriptsInHtml, jsDownloaded, manifestUrls, unreachable, apiEndpoints`
→ [`velric-agent spider <url> <outdir>`](../categories/content/tools/spider.md) `(unverified)`
   判据：`crawled, forms, inlineApiUrls, links, scriptsDownloaded`
→ [`velric-agent extract-routes <jsdir> <outdir>`](../categories/content/tools/extract-routes.md) `(unverified)`
   判据：`toLocaleString, pop, push, concat, join, reverse`
→ [`velric-agent sourcemaps <jsDir> <outdir>`](../categories/content/tools/sourcemaps.md) `(unverified)`
   判据：`checked, leaked, recovered`
   SPA → `harvest`：`apiEndpoints` / `routes` / `secrets`；chunk manifest 迭代下载，`jsDownloaded` 是收割量
   MPA → `spider`：`forms` / `inlineApis`；`perm-tree` 从页面抽权限树
   `sourcemaps` 的 `recovered > 0` 且 `missing == 0` → chain `spa_sourcemap_leak`，recovered 源码进 `harvest` 扫 secrets
   阴性：`sourcemaps.leaked` 非空但 `recovered == 0` → sourcesContent 被剥，只有映射没有源码

<a id="leak"></a>
### 阶段 2 — 泄漏语料
→ [`velric-agent git-restore <baseUrl> <outdir>`](../categories/content/tools/git-restore.md) `(unverified)`
   判据：`gitFound, objectsRecovered, commits, filesRestored, workDir, objectRequests`
→ [`velric-agent backup-unpack <urls.txt> <outdir>`](../categories/content/tools/backup-unpack.md) `(unverified)`
   判据：`charAt, charCodeAt, concat, indexOf, lastIndexOf, localeCompare`
→ [`velric-agent sqlite-read <file.db> <outdir>`](../categories/content/tools/sqlite-read.md) `(unverified)`
   判据：`opened, tables, sensitive`
→ [`velric-agent archive-recover <url> <outdir>`](../categories/content/tools/archive-recover.md) `(unverified)`
   判据：`liveStatus, blocked, recoveredFrom, snapshotUrl, contentSha256, bytes`
   `git-restore` 的 `gitFound` + `filesRestored ≥ 1` → chain `git_exposure`（critical）；目录列表但没有对象 = 阴性
   `backup-unpack` 的 `archives[].files` 非空才算解开；`secrets` 是解开后扫到的
   `archive-recover` 针对被 WAF 拦的页面（`liveStatus` 403）从快照站恢复内容
   `sqlite-read` 读本地 `.db`（来自 backup-unpack 产物）；`sensitive` 是敏感表

<a id="deobfuscate"></a>
### 阶段 3 — 去混淆与前端逻辑
→ [`velric-agent deobfuscate <jsDir> <outdir>`](../categories/content/tools/deobfuscate.md) `(unverified)`
   判据：`files, renamed, graphs, processed, skipped, restored`
→ [`velric-agent perm-tree <jsdir> <outdir>`](../categories/runtime/tools/perm-tree.md) `(unverified)`
   判据：`authSourceFile, entries, codes, treeRoots, tree, mode`
→ [`velric-agent vm-analyze <jsDir> <outdir>`](../categories/reverse/tools/vm-analyze.md) `(unverified)`
   判据：`files, scanned, vmFiles, analyses`
→ [`velric-agent dom-sinks <jsDir> <outdir>`](../categories/reverse/tools/dom-sinks.md) `(unverified)`
   判据：`scanned, chains, sinks, skipped`
→ [`velric-agent analyze-gates <jsDir> <outdir>`](../categories/reverse/tools/analyze-gates.md) `(unverified)`
   判据：`renderGate, interceptorGate, contentGate, suggestedConfig, storageCandidates, evidence`
   `deobfuscate` 先跑，后面的都吃它的 `jsDir` 产物
   `vm-analyze` 的 `dispatch` 是自定义 opcode 表的入口；有就进 [binary-reverse](binary-reverse.md)
   `dom-sinks` 的 `sinks[]` 是 DOM-XSS **候选**（`confidence: candidate`），不是实锤，宿主复核后才升级
   `analyze-gates` 的 `gates[]` 是鉴权门（前端守卫）；前端守卫绕过 = 直接请求 API，进 [api-security](api-security.md)

<a id="runtime"></a>
### 阶段 4 — 运行时
→ [`velric-agent runtime <url> <outdir>`](../categories/runtime/tools/runtime.md) `(unverified)`
   判据：`shell, routesVisited, uniqueCalls, perRoute, details, wsEndpoints`
→ [`velric-agent session-crawl <baseUrl> <loginUrl> <user> <pass> <outdir>`](../categories/runtime/tools/session-crawl.md) `(unverified)`
   判据：`crawled, pages, relogins, tokenRefreshes, blocked, sessionCookieNames`
→ [`velric-agent traffic-recorder <outdir>`](../categories/content/tools/traffic-recorder.md) `(unverified)`
   判据：`见 tools 页`
→ [`velric-agent traffic-query <dir> <action>`](../categories/content/tools/traffic-query.md) `(unverified)`
   判据：`见 tools 页`；0 on success, 2 on usage
→ [`velric-agent merge-params <samples.json> <outdir>`](../categories/runtime/tools/merge-params.md) `(unverified)`
   判据：`samples, endpoints`
→ [`velric-agent url-refine <outdir> --urls a,b`](../categories/content/tools/url-refine.md) `(unverified)`
   判据：`input, kept, urls`
→ [`velric-agent screenshot <outdir> --urls a,b`](../categories/content/tools/screenshot.md) `(unverified)`
   判据：`captured, failed, entries, clusters, clusterMethod`
   需 Chromium；没有时静态面（阶段 1-3）兜底，记入 limitations
   `runtime` 的 `wsEndpoints` / `sseEndpoints` 是静态扫不出来的；`uniqueCalls` 去重后的 XHR/fetch
   `session-crawl` 带登录态爬，`endpoints` 喂 [api-security](api-security.md) 阶段 1
   `traffic-recorder` 产物 `traffic.ndjson` 是 mass-assign / replay-tamper / pii-scan 的输入（[api-security](api-security.md) 阶段 4）
   `merge-params` 把多来源参数表合成 `params_merged.json` → [api-security](api-security.md) 阶段 2

<a id="injection"></a>
### 阶段 5 — 注入
带参数的端点（来自 `mine-params` / `merge-params` / `extract-routes`）。
→ [`velric-agent sqli-probe <url> <outdir> --param q`](../categories/inject/tools/sqli-probe.md)
   判据：`confirmed[]`
→ [`velric-agent nosqli-probe <url> <outdir> --param id`](../categories/inject/tools/nosqli-probe.md)
   判据：`confirmed[]`
→ [`velric-agent ldap-probe <url> <outdir> --param uid`](../categories/inject/tools/ldap-probe.md)
   判据：`confirmed[]`
→ [`velric-agent ssti-probe <url> <outdir> --param q`](../categories/inject/tools/ssti-probe.md) `(unverified)`
   判据：`confirmed[]`
→ [`velric-agent proto-pollute <url> <outdir>`](../categories/inject/tools/proto-pollute.md)
   判据：`findings[]`
→ [`velric-agent hpp-probe <url> <outdir> --params a,b`](../categories/inject/tools/hpp-probe.md)
   判据：`findings[]`
→ [`velric-agent redirect-traverse <url> <outdir> --params a,b`](../categories/inject/tools/redirect-traverse.md)
   判据：`redirectFindings, traversalFindings`
→ [`velric-agent deser-surface <url> <outdir> [--params a,b] [--cookie-name C]`](../categories/inject/tools/deser-surface.md)
   判据：`exploitable[]`
   四条注入（sqli / nosqli / ldap / ssti）`confirmed[]` 要求 error 签名 / 布尔差分 / 时延 ≥ 2.8s / 回显标记任一，每个 case 有 `evidence`
   WAF 在位时先 [transport#waf](transport.md#waf) 拿到 `deliveredBy`，再用 `--auth-bypass` 变体
   `deser-surface` 的 `exploitable[].gadget`：Java / PHP / pickle / YAML 差分 + ViewState MAC 缺失；只回 500 不是
   `hpp-probe` 的 `findings[]` 要求同一参数出现两次时响应**不同于**单次；登录墙回显不算（judge 已排除）
   阴性：`confirmed` 为空且 `cases` 全部 `same-as-baseline` → 参数未被后端解释，不是注入点

<a id="binary-frontend"></a>
### 阶段 6 — 二进制前端
WASM / Electron / 混淆 VM → [binary-reverse](binary-reverse.md)

## Depth Enforcement

- 阶段 1 的 `secrets` 是正则候选，每条要人工看是密钥还是示例值
- 注入每类都跑，不因为 sqli 空就跳过 nosqli
- `runtime` 跑完的 `traffic.ndjson` 必须落盘（后面三个命令依赖）

## Cross-References

- `secrets` / `sourcemaps.recovered` → chain `secret_leak_chain` / `spa_sourcemap_leak`
- 参数表 → [api-security](api-security.md) 阶段 2
- 鉴权门 / 权限树 → [api-security](api-security.md) 阶段 3-4
- 自定义 VM / WASM → [binary-reverse](binary-reverse.md)
- 加密响应信封 → [mobile-application](mobile-application.md) `envelope-break`

## Expected Artifacts

- `<outdir>/harvest/` — bundle + `harvest.json`（`apiEndpoints` / `secrets`）
- `<outdir>/traffic.ndjson` — 运行时交换
- `<outdir>/params_merged.json` — 参数矩阵
- `<outdir>/sqli_cases.json` 等 — 每个注入变体的 case

## Stop When

- [ ] SPA 走了 harvest、MPA 走了 spider（或两者）
- [ ] 泄漏四件（git / backup / sqlite / archive）各有结论
- [ ] 八类注入各有 `confirmed` 或 `cases` 证据
- [ ] `traffic.ndjson` 存在且 `uniqueCalls > 0`（或 limitations 标明无浏览器）
