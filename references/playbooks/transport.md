<a id="transport"></a>
# 传输层 Playbook

CORS / 请求走私 / OIDC 配置 / WebSocket / WAF 适配 / 带外确认 / 私有协议解码。什么信号进来：`Origin`/`Access-Control-*` 头、`CL`/`TE` 双头、`Upgrade: websocket`、403/406/429 拦截页、`application/grpc-web`/protobuf 二进制。

## Inputs

- 基址；WebSocket 端点 `wss://…`
- WAF 在位时：`fingerprint` 的 `waf` 字段（见 [external-attack-surface](external-attack-surface.md)）
- 带外：interactsh 类回调域（`oob-confirm` 需要）

## Workflow

<a id="cors"></a>
### 阶段 1 — CORS
→ [`velric-agent cors <baseUrl> <outdir>`](../categories/platform/tools/cors.md) `(unverified)`
   判据：`misconfigured`
→ [`velric-agent cors-deep <url> <outdir>`](../categories/platform/tools/cors-deep.md) `(unverified)`
   判据：`exploitable[]`
   阴性：`cors.misconfigured` 要求 `Access-Control-Allow-Origin` 反射请求 Origin **且** 带 credentials；`*` 不配 credentials 不是漏洞
   `cors-deep` 的 `exploitable[]` 要求预检放行自定义头 / 方法；只放行 GET 读不到东西

<a id="smuggle"></a>
### 阶段 2 — 请求走私
→ [`velric-agent smuggle-probe <baseUrl> <outdir>`](../categories/platform/tools/smuggle-probe.md)
   判据：`differentials[]`
→ [`velric-agent smuggle-exploit <httpBaseUrl> <protectedPath> <outdir>`](../categories/platform/tools/smuggle-exploit.md) `(unverified)`
   判据：`bypass`
   阴性：`smuggle-probe` 的 `differentials` 为空且基线可达 → CL.TE/TE.CL/TE.TE 都超时一致，无走私面
   `smuggle-exploit` 的 `bypass` 要拿到受保护路径的内容；只拿到 400 不是
   纪律：走私 exploit 会让后端连接串包，**只在隔离目标上跑**，一次一个

<a id="oidc"></a>
### 阶段 3 — OIDC 配置
→ [`velric-agent oidc-probe <baseUrl> <outdir>`](../categories/platform/tools/oidc-probe.md) `(unverified)`
   判据：`findings[]`
   `findings[]` 按 kind 分：open-redirect / PKCE 缺失 / state 缺失；每条看 `evidence` 里的原始 URL

<a id="websocket"></a>
### 阶段 4 — WebSocket
→ [`velric-agent ws-auth <wsUrl> <outdir>`](../categories/platform/tools/ws-auth.md) `(unverified)`
   判据：`anonymousAccepted, crossOriginAccepted, pushWithoutAuth`
→ [`velric-agent ws-origin-check <wsUrl> <outdir>`](../categories/runtime/tools/ws-origin-check.md) `(unverified)`
   判据：`vulnerable`
→ [`velric-agent ws-schema <runtime_api.json> <outdir>`](../categories/runtime/tools/ws-schema.md) `(unverified)`
   判据：`endpoints, framesParsed, schemas`
   阴性：`ws-auth` 的 `anonymousAccepted` 要求握手 101 且**首帧之后**服务端不关闭；101 后立即关 = 鉴权在帧层
   `ws-origin-check` 的 `vulnerable` 要求带外域 Origin 握手成功；403 = 安全
   `ws-schema` 从 `runtime_api.json` 的 WS 帧里抽字段表，不主动连

<a id="waf"></a>
### 阶段 5 — WAF 适配
WAF 在位时**先跑这个**再跑注入 / 授权矩阵，找出哪种变形能送达。
→ [`velric-agent waf-adapt <url> <payload> <outdir>`](../categories/platform/tools/waf-adapt.md)
   判据：`deliveredBy`
   `deliveredBy` = 第一个通过 WAF 的变形名；`null` = 全部被拦
   纪律：`deliveredBy` 要求响应**不含 WAF 签名**且状态不在 403/406/429/400/501；200 的拦截页不算送达（judge 已排除）

<a id="oob"></a>
### 阶段 6 — 带外确认
盲 SSRF / 盲 XXE / 盲 RCE 的假设，用唯一回调域 + 轮询证实。
→ [`velric-agent oob-confirm <url> <outdir> --payloads a,b`](../categories/platform/tools/oob-confirm.md) `(unverified)`
   判据：`confirmed[]`
   阴性：`confirmed[]` 为空且轮询窗口内零交互 → 盲打仍是 suspected，不升级

<a id="proto"></a>
### 阶段 7 — 私有协议
→ [`velric-agent proto-decode <hex|base64> <outdir>`](../categories/runtime/tools/proto-decode.md) `(unverified)`
   判据：`looksLikeProtobuf, fields, consumed, totalBytes`
   `looksLikeProtobuf: false` 直接换思路；`fields` 是启发解码，不是 schema

## Depth Enforcement

- WAF 在位时注入 / 授权类命令全部 `--rps 2` 起步；`waf-adapt` 的 `deliveredBy` 为 null 时不要硬打，换路径
- 走鲜 exploit 前必须有 probe 的 differential 证据
- CORS 要区分 "反射 Origin" 和 "配 credentials"，两者缺一不可

## Cross-References

- 走私拿到后台路径 → [backend-services](backend-services.md)
- WAF 适配出 `deliveredBy` → [web-application](web-application.md) 注入阶段用它做 `--auth-bypass` 变体
- 盲 SSRF 信号来自 [business-logic](business-logic.md) `value-abuse` 的回显 → 来这里阶段 6
- 已验证链：[exploitation-chains.md](../exploitation-chains.md) `smuggle_chain` / `oob_confirmation` / `ws_origin_chain`

## Expected Artifacts

- `<outdir>/cors.json` / `cors_deep.json`
- `<outdir>/smuggle_differentials.json`
- `<outdir>/waf_adapt.json` — 每个变形的状态码 + 签名
- `<outdir>/oob_interactions.json`

## Stop When

- [ ] CORS 两种模式（反射 / 预检）都有结论
- [ ] WAF 在位时 `deliveredBy` 有值或明确"全部被拦"
- [ ] 每条 `confirmed` 带原始响应证据
