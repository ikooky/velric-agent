<a id="external-attack-surface"></a>
# 外部攻击面 Playbook

只有域名 / 未知目标 → 画出资产、端口、历史面、敏感路径、云存储、管理面。这是所有其他 playbook 的起点。

## Inputs

- 域名（或主机 / IP）；多个用 `auto-batch`
- 可选：子域词表 `--wordlist-file`、代理 `--proxy`；全局限速 `--rps`

## Workflow

<a id="fingerprint"></a>
### 阶段 0 — 指纹先行
**第一步永远跑这个**：WAF/CDN 在位 → 后面全部降速；SPA 还是 MPA → 决定走 harvest 还是 spider。
→ [`velric-agent fingerprint <baseUrl> <outdir>`](../categories/recon/tools/fingerprint.md) `(unverified)`
   判据：`waf, methods, cookies, securityHeaders, missingHeaders, cspFindings`
   `waf` / `cdn` 非空 → 全局 `--rps 2`，并先进 [transport#waf](transport.md#waf)
   `methods` 里的 TRACE / PUT / DELETE 是 [api-security](api-security.md) 阶段 6 的输入
   `securityHeaders` / `cspFindings` 只做记录，不是漏洞

<a id="subdomains"></a>
### 阶段 1 — 资产
→ [`velric-agent subdomains <domain> <outdir>`](../categories/recon/tools/subdomains.md) `(unverified)`
   判据：`crtSh, cnameChain, bruteFound, wildcardDns, takeovers, total`
→ [`velric-agent subdomain-alter <domain> <outdir> --hosts a,b`](../categories/recon/tools/subdomain-alter.md) `(unverified)`
   判据：`generated, wildcardDns, resolved, samples`
→ [`velric-agent dns-resolve <host> [...]`](../categories/recon/tools/dns-resolve.md) `(unverified)`
   判据：`host, answers, error`
→ [`velric-agent port-scan <host> <outdir>`](../categories/recon/tools/port-scan.md) `(unverified)`
   判据：`open[]`
→ [`velric-agent enrich <seed...> --out DIR`](../categories/recon/tools/enrich.md) `(unverified)`
   判据：`assets, counts`
→ [`velric-agent wayback <domain> <outdir>`](../categories/recon/tools/wayback.md) `(unverified)`
   判据：`urls`
   `subdomains` 的 `takeovers[]` = 悬空 CNAME 指向托管商（chain `takeover_chain`）；`bruteFound` 是词表命中的
   `subdomain-alter` 只在 CT / 词表都很少时跑（`generated` 要 `--resolve` 才知道活没活）
   `port-scan` 的 `open[]` 里非 80/443 的端口直接进 [backend-services](backend-services.md) `service-unauth`
   `enrich` 的 `assets[].dns` / `.http` 把上面所有合成一张图；`wayback.urls` 是历史面，死接口 / 老管理面在这里
   矩阵：每个活子域都要过一遍阶段 2

<a id="surface"></a>
### 阶段 2 — 面测绘（每个活主机）
→ [`velric-agent runtime-config-leak <baseUrl> <outdir>`](../categories/recon/tools/runtime-config-leak.md)
   判据：`secrets[]`
→ [`velric-agent cloud-storage <buckets> <outdir> [--provider p] [--write]`](../categories/recon/tools/cloud-storage.md) `(unverified)`
   判据：`findings[].state`
→ [`velric-agent paths <baseUrl> <outdir>`](../categories/recon/tools/paths.md)
   判据：`found[]`
→ [`velric-agent dir-fuzz <outdir> (--url URL [--wordlist-file F] | --preset sensitive|backups --base URL)`](../categories/recon/tools/dir-fuzz.md)
   判据：`hits[]`
→ [`velric-agent info-leak <baseUrl> <outdir>`](../categories/recon/tools/info-leak.md) `(unverified)`
   判据：`findings[]`
→ [`velric-agent admin-surface <baseUrl> <outdir>`](../categories/recon/tools/admin-surface.md)
   判据：`found[]`
→ [`velric-agent nuclei-lite <baseUrl> <outdir>`](../categories/recon/tools/nuclei-lite.md)
   判据：`matched[]`
   `runtime-config-leak` 的 `secrets[].kind`（Stripe / Firebase / Supabase…）直接进 [web-application](web-application.md) 的 secrets 链
   `paths` / `dir-fuzz` 都做了 soft-404 校准：`found[]` / `hits[]` 里状态 200 但长度和随机路径一致的**已被排除**；仍可疑的看 `evidence`
   `info-leak` 三档严重度：堆栈 / banner / inline secret；`findings[].severity` high 的优先
   `admin-surface` 的 `found[].panel` 是指纹名；有面板 → [authn](authn.md) 阶段 2 `admin-creds`
   阴性：`dir-fuzz` 的 `hits` 全部是 soft-404 校准后残留 → 换词表或放弃，不要手点
   `nuclei-lite` 是暴露面板 / 泄漏特征的模板匹配，`matched[].template` 是模板名，不是漏洞名

<a id="coverage"></a>
### 阶段 3 — 覆盖与地图
→ [`velric-agent site-map <baseUrl> <outdir>`](../categories/recon/tools/site-map.md) `(unverified)`
   判据：`site, runtimeMode, appType, routeGuardStrategy, frontendRoutes, apis`
→ [`velric-agent coverage <baseUrl> <outdir>`](../categories/recon/tools/coverage.md) `(unverified)`
   判据：`routesVisited, interactions, apiLog, paramSamples, requests, limitations`
→ [`velric-agent asset-graph <dir> <action>`](../categories/recon/tools/asset-graph.md) `(unverified)`
   判据：`per subcommand`；CRUD over subcommands; 0 on success, 2 on usage
   `coverage.gaps[]` 是交互面上没点到的类别；`site-map.apis` 是页面里出现的接口（静态 + 运行时合并）
   `asset-graph` 把整个 run 的资产落图，`--run-id` 绑定后 [reporting-workflow](reporting-workflow.md) 的 `hunt-*` 读它

## Depth Enforcement

- 每个活子域都跑阶段 2，不抽样；WAF 拦的记入 `limitations` 不硬打
- `subdomains.total` 与 `crtSh` / `bruteFound` / `cnameChain` 的来源要分开报
- soft-404 校准失败的路径（`evidence` 里标 ambiguous）不进 findings

## Cross-References

- `.git` / `.env` / 备份可达 → [web-application#leak](web-application.md#leak)（chains `git_exposure` / `sensitive_path_exposure`）
- SPA（大 bundle / `__NUXT__` / `__NEXT_DATA__`）→ [web-application#spa](web-application.md#spa)
- 管理面板 → [authn](authn.md) 阶段 2
- 非 Web 端口 → [backend-services](backend-services.md)
- 悬空 CNAME → chain `takeover_chain`

## Expected Artifacts

- `<outdir>/subdomains.json` — 来源分开（crtSh / cname / brute / alter）
- `<outdir>/ports.json` — 每个主机的 `open[]`
- `<outdir>/paths_found.json` / `dirfuzz_hits.json` — 带校准证据
- `<outdir>/asset_graph/` — 节点 + 边

## Stop When

- [ ] 每个活子域有阶段 2 的产物（或 `limitations` 标明被 WAF 拦）
- [ ] `coverage.gaps[]` 每条有原因
- [ ] 每条 finding 有 URL + 状态码 + 产物路径
