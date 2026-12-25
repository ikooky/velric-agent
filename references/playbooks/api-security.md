<a id="api-security"></a>
# API 安全 Playbook

REST / GraphQL / WebSocket / JWT / 对象级授权 / 参数绑定。什么信号进来：`/api/` 前缀、JSON 响应、`Authorization: Bearer`、introspection 可用、两份以上凭据。

## Inputs

- 基址或 API 根（`--url`）；有登录态时 `--cookie` / `--header "Authorization: …"`
- 有两种以上角色时：`--roles roles.json`（`{"anon":"","user":"Cookie: …","admin":"Cookie: …"}`），角色名含 `admin`/`root` 的自动排高位
- 流量录制产物 `<outdir>/traffic.ndjson`（来自 [runtime](../categories/runtime/tools/runtime.md) / `traffic-recorder`），mass-assign / replay-tamper / pii-scan 读它
- 参数表 `params_merged.json`（来自 [content](web-application.md) 的 `mine-params` / `merge-params`）

## Workflow

<a id="api-surface"></a>
### 阶段 1 — 画出 API 面与鉴权面
不带凭据逐端点打一遍，看哪些匿名就通、哪些 401/403、哪些跳登录。
→ [`velric-agent auth-probe <api_merged.txt> <outdir>`](../categories/authz/tools/auth-probe.md)
   判据：`probed, anonymous, authRequired, ambiguous, edgeBlocked`；always 0; the auth surface is a map, not a verdict
   阴性：`authRequired` 为 0 且 `anonymous` 全通 → 整个 API 无鉴权，直接进 [backend-services](backend-services.md) 或 [business-logic](business-logic.md)
   阴性：`edgeBlocked` 全量 → 边缘 WAF/CDN 拦匿名，先过 [transport#waf](transport.md#waf)

<a id="hidden-params"></a>
### 阶段 2 — 隐藏参数与参数行为
找出后端接收但文档没写的参数（ `role` / `isAdmin` / `debug` / `internal` 这类），以及每个参数对请求的影响。
→ [`velric-agent mine-params <outdir> (--url URL | --remove-diff --merged F --base URL)`](../categories/platform/tools/mine-params.md)
   判据：`found[]`
→ [`velric-agent probe-params <params_merged.json> <outdir>`](../categories/platform/tools/probe-params.md) `(unverified)`
   判据：`probed, endpointResults, skipped, skippedRelativeEndpoints`；always 0; per-endpoint differential map
   阴性：`found` 全部在 junk-anagram 对照下也反应 → 端点对任意输入过敏，`found` 不可信
   阴性：`probe-params` 的 `delta=status` 大多是 400 → 只是"必填参数"，不是行为差异；看 `endpointResults` 里 delta 为 body/length 的

<a id="idor"></a>
### 阶段 3 — 对象级授权（IDOR / BOLA）
把阶段 1 的 `candidates`（匿名可达、带对象 ID 的端点）逐一做三参考 oracle：owner 响应 vs 匿名 vs 替换 ID。
→ [`velric-agent idor-prescreen <params_merged.json> <outdir>`](../categories/authz/tools/idor-prescreen.md) `(unverified)`
   判据：`candidates[].verdict`
→ [`velric-agent idor-deep <outdir> --endpoints[-file] JSON`](../categories/authz/tools/idor-deep.md)
   判据：`candidates[].verdict`
→ [`velric-agent authz-replay <recordRoot> <outdir> --roles[-file] JSON`](../categories/authz/tools/authz-replay.md)
   判据：`bypassed[]`；0 only with --apply and bypassed.length > 0
→ [`velric-agent role-matrix <reconRoot> <outdir> --roles[-file] JSON [--role-levels[-file] J] [--expectations[-file] J]`](../categories/authz/tools/role-matrix.md)
   判据：`escalations[], violations[]`
   矩阵：端点 × 角色，每格必须落 allowed / denied / error 之一；空格 = 没测
   阴性：`candidates[].verdict` 为 `public-or-unprotected` → 匿名拿到的和 owner 一样，端点是公开的，不是 IDOR
   阴性：`role-matrix` 的 `escalations` 里高权角色对 `/admin/*` 的 allowed 是基线，只有**低权角色 allowed** 才算；`roleRank` 靠名字猜，角色名不含 admin/root 时用 `--ranks` 显式给
   深度：`idor-deep` 的 `--write` 模式只在授权范围内用；服务器返回 modified 计数才算写成功

<a id="role-escalation"></a>
### 阶段 4 — 角色提升与字段绑定
不是换 ID，是换自己能改的字段：把 `role=user` 改成 `role=admin`，服务器是否绑定并持久化。
→ [`velric-agent role-escalate <url> <outdir> --body-template {}`](../categories/authz/tools/role-escalate.md)
   判据：`findings[]`
→ [`velric-agent mass-assign <recordRoot> <outdir>`](../categories/authz/tools/mass-assign.md)
   判据：`sinks[]`
→ [`velric-agent signed-url <signedUrl> <outdir>`](../categories/authz/tools/signed-url.md)
   判据：`exploitable`
→ [`velric-agent path-auth-bypass <protectedUrl> <outdir>`](../categories/authz/tools/path-auth-bypass.md)
   判据：`bypassed[]`
   阴性：`mass-assign` 回读原值不变 → 字段没绑定，`sinks` 里的是候选不是实锤
   阴性：`signed-url` 剥掉签名后拿到的和带签名**不同** → 签名有效；拿到同样内容才是签名被忽略
   阴性：`path-auth-bypass` 的 `bypassed` 要求 admissible 响应与 denied 基线不同；登录页回显不算

<a id="jwt"></a>
### 阶段 5 — JWT
收集令牌 → 看弱密钥 / alg:none → 用 oracle 资源做差分攻击 → jku/x5u 伪造。
→ [`velric-agent jwt-inspect <outdir>`](../categories/authn/tools/jwt-inspect.md)
   判据：`analyses[].weakSecret, analyses[].algNone`
→ [`velric-agent jwt-attack <token> <endpoint> <outdir>`](../categories/authn/tools/jwt-attack.md)
   判据：`attacks[].verdict`
→ [`velric-agent jwks-forge <token> <oracleUrl> <outdir> --jwks-url U`](../categories/authn/tools/jwks-forge.md) `(unverified)`
   判据：`forged`
   oracle 选法：匿名访问返 401、带合法令牌返 200 的**资源型**路由（不是 `/me` 这种回显型）；没有这种路由时所有攻击 `inconclusive`
   阴性：`attacks[].verdict` 全部 `inconclusive` → oracle 死，换路由；不是"JWT 安全"
   阴性：`analyses[].weakSecret` 非空但 `jwt-attack` 未确认 → 弱密钥只是候选，攻击命令用 `--secret` 带上再跑一次

<a id="version-header-verb"></a>
### 阶段 6 — 版本 / 头 / 动词绕过
→ [`velric-agent api-version <versioned-api-url> <outdir>`](../categories/authz/tools/api-version.md) `(unverified)`
   判据：`leaks[]`
→ [`velric-agent header-bypass <outdir> --urls a,b`](../categories/authz/tools/header-bypass.md)
   判据：`bypasses[]`
→ [`velric-agent verb-matrix <outdir> --urls a,b [--allow-destructive]`](../categories/authz/tools/verb-matrix.md)
   判据：`verbGaps[]`
   阴性：`header-bypass` 的 `bypasses` 要求 2xx/3xx 且**不同于**基线；403 变 200 才算，403 变 302→login 不算（judge 已排除）
   阴性：`verb-matrix` 的 `verbGaps` 里 GET 通但 PUT 不通是正常；要的是基线 denied 而**非标准动词**（PATCH/X-HTTP-Method-Override）allowed

<a id="graphql"></a>
### 阶段 7 — GraphQL
→ [`velric-agent graphql-deep <endpoint> <outdir>`](../categories/platform/tools/graphql-deep.md) `(unverified)`
   判据：`introspected, typeCount, queryCount, mutationCount, subscriptionCount, diff`；always 0; introspection has no verdict
→ [`velric-agent graphql-authz <endpoint> <schemaFile> <outdir>`](../categories/authz/tools/graphql-authz.md) `(unverified)`
   判据：`unauthed[], lowPriv[].dataLeak`
→ [`velric-agent graphql-batch <endpoint> <outdir>`](../categories/logic/tools/graphql-batch.md) `(unverified)`
   判据：`unboundedDepth, unboundedAliases`
   阴性：`graphql-deep` 的 `introspected: false` → 内省关闭，`graphql-authz` 只能用 `--schema-file` 喂 schema
   阴性：`graphql-batch` 的 `unboundedDepth` / `unboundedAliases` 为 false → 服务端有深度/别名限制，不是漏洞
   矩阵：schema 里每个 mutation × {匿名, 低权}，`unauthed[]` 要能对上

## Depth Enforcement

- 阶段 3 的端点 × 角色矩阵**填满**才算做完；只跑 owner vs 匿名 = 预筛，不是结论
- `idor-prescreen` 的 `different-response` 是候选，必须过 `idor-deep` 才升级为 `idor-confirmed`
- 任何 `lead` / `candidate` / `probable` 不进报告的 confirmed 区
- WAF 在位时 `--rps 2` 起步；被 429 就降，不要换 IP 硬打

## Cross-References

- 发现 `.git` / `.env` 可达 → [web-application#leak](web-application.md#leak)
- 发现 JWT 在用 → 本页阶段 5；JWT 攻击面同时属 [authn#jwt](authn.md#jwt)
- 付费/积分相关端点 → [business-logic](business-logic.md)
- Spring / Actuator / Redis 响应 → [backend-services](backend-services.md)
- 已验证链：[exploitation-chains.md](../exploitation-chains.md) 的 `idor_suspect_chain` / `jwt_oracle_chain` / `mass_assign_chain` / `cache_poisoning_surface`

## Expected Artifacts

- `<outdir>/auth_probe.json` — 鉴权面（`entries[].state`）
- `<outdir>/idor_cases.json` — 三参考 oracle 每个变体的 case
- `<outdir>/role_matrix.json` — 端点 × 角色矩阵
- `<outdir>/jwt_attacks.json` — 每个攻击的 verdict 与证据

## Stop When

- [ ] 端点 × 角色矩阵无空格，每格 allowed / denied / error
- [ ] 每条 `confirmed` / `exploitable` 有状态码 + 产物路径 + 与基线的差异证据
- [ ] 所有 `lead` 要么升级为 confirmed 要么标明为何停在候选
- [ ] JWT oracle 路由已选定并记录（或记录"无资源型路由，攻击 inconclusive"）
