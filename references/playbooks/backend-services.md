<a id="backend-services"></a>
# 后端服务 Playbook

未授权服务 / Spring Actuator / 管理面板 RCE。什么信号进来：`/actuator`、Redis/Docker/etcd/k8s 端口开放、管理面板可达且有凭据（来自 [authn](authn.md)）。

## Inputs

- 主机（`service-unauth` 扫的是端口级，不是 URL）
- Spring 基址（actuator 两条）
- 管理面板 URL + 凭据（`admin-rce`）

## Workflow

<a id="unauth-services"></a>
### 阶段 1 — 未授权服务
→ [`velric-agent service-unauth <host> <outdir> [--services ids] [--ports redis=N]`](../categories/platform/tools/service-unauth.md) `(unverified)`
   判据：`findings[].state`
   `findings[].state` 为 `unauth-access` 才算；`open-but-auth` 是开了口但要求认证
   纪律：`service-unauth` 只做读操作（INFO / version / list），不写

<a id="actuator"></a>
### 阶段 2 — Spring Actuator
→ [`velric-agent actuator-exploit <baseUrl> <outdir> [--no-rce]`](../categories/platform/tools/actuator-exploit.md) `(unverified)`
   判据：`endpoints[].status`
→ [`velric-agent actuator-rce <baseUrl> <outdir> [--shutdown]`](../categories/platform/tools/actuator-rce.md) `(unverified)`
   判据：`actions[]`
   `actuator-exploit` 的 `endpoints[].status` 200 且 body 是 JSON（env/heapdump）才算暴露；403 = 有保护
   `actuator-rce` 的 `actions[]`（Jolokia / env 写 / restart）：`actions` 非空即确认；**restart 会让服务中断**，只在隔离目标跑

<a id="admin-rce"></a>
### 阶段 3 — 管理面板
→ [`velric-agent admin-rce <baseUrl> <panel> <user> <pass> <outdir> [--command id]`](../categories/platform/tools/admin-rce.md) `(unverified)`
   判据：`authenticated`
   `authenticated` 只是登录成功；下面 `rce` / `dump` 字段才是拿到的东西

## Depth Enforcement

- 这里的命令大多会改状态（restart / write / exec）；每步之前确认目标在授权范围
- `heapdump` 里的凭据进 [authn](authn.md) 阶段 2 的 pairs

## Cross-References

- 管理面板凭据来自 [authn](authn.md) 阶段 2 → 来这里阶段 3
- 走鲜绕过反代拿到 actuator → [transport#smuggle](transport.md#smuggle)
- 服务端口来自 [external-attack-surface](external-attack-surface.md) `port-scan` 的 `open[]`

## Expected Artifacts

- `<outdir>/service_unauth.json`
- `<outdir>/actuator.json` — 每个端点的状态码 + 响应片段
- `<outdir>/admin_rce.json`

## Stop When

- [ ] 每个 `unauth-access` 有原始响应（version / INFO 输出）
- [ ] actuator 每个端点有状态码；200 的有 body 证据
- [ ] admin-rce 的 `authenticated` 与 `rce` 分开记录
