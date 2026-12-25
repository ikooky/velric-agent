<a id="business-logic"></a>
# 业务逻辑 Playbook

付费墙 / 计价 / 数值 / 竞争 / 缓存 / Host / 上传。什么信号进来：`/order` `/checkout` `/coupon` `/points`、价格或数量字段、`X-Forwarded-Host` 生效、`Cache-Control` + CDN。

## Inputs

- 受保护资源 URL（付费后才能看的）+ 账户页 URL（看权益字段）
- 请求体模板（`--body-template`，含 `{PRICE}` `{QTY}` 等占位符按目标实际字段改）
- 带凭据：`--cookie` 或 `--roles`（有免费/付费两种账户最好）

## Workflow

<a id="entitlement"></a>
### 阶段 1 — 权益是否服务端强制
→ [`velric-agent entitlement-bypass <premiumUrl> <accountUrl> <outdir>`](../categories/logic/tools/entitlement-bypass.md)
   判据：`exploitable`
   `exploitable` 要求 gate 被绕过**且**拿到内容；只改了账户页的权益字段（没拿到资源）是候选
   阴性：免费账户直接拿 200 → 无付费墙，这是设计不是漏洞；要看的是"服务端说不行但实际给了"

<a id="price-value"></a>
### 阶段 2 — 计价与数值
→ [`velric-agent billing-tamper <checkoutUrl> <outdir> --body-template T --amount N [--order-url U/{ID}]`](../categories/logic/tools/billing-tamper.md) `(unverified)`
   判据：`accepted[]`
→ [`velric-agent value-abuse <url> <outdir> --body-template T`](../categories/logic/tools/value-abuse.md) `(unverified)`
   判据：`confirmed[]`
   `billing-tamper` 的 `accepted[]` 要求 2xx **且回读价格变了**；2xx 但回读原价 = 服务端重算，不是漏洞
   `value-abuse` 的 `confirmed[]` 同理：负数 / 溢出 / 科学计数法被接受**并持久化**

<a id="race"></a>
### 阶段 3 — 竞争
→ [`velric-agent race-probe <url> <outdir>`](../categories/logic/tools/race-probe.md) `(unverified)`
   判据：`raceSuspected`
   `raceSuspected` 要求并发后最终状态超出单次能达成的；只看响应都是 200 不算

<a id="cache-host"></a>
### 阶段 4 — 缓存与 Host
→ [`velric-agent cache-deceive <baseUrl> <outdir> --private-path /api/me`](../categories/logic/tools/cache-deceive.md) `(unverified)`
   判据：`deceptionSuspects[], poisonSurface[]`
→ [`velric-agent host-poison <url> <outdir>`](../categories/logic/tools/host-poison.md) `(unverified)`
   判据：`poisoned[]`
   `cache-deceive` 先带 cookie 定私有路径再匿名复核；`deceptionSuspects` 是缓存里残留私有内容，`poisonSurface` 是可投毒的 unkeyed 输入
   `host-poison` 的 `poisoned[]` 要求 Host 变化反映在响应里（重置链接 / 绝对 URL）；只在 `Location` 里不算

<a id="upload"></a>
### 阶段 5 — 上传
→ [`velric-agent upload-probe <url> <outdir>`](../categories/logic/tools/upload-probe.md) `(unverified)`
   判据：`dangerous[]`
   `dangerous[]` 要求落地 URL 可访问**且**类型可执行（exec-risk）；只允许扩展名白名单不算

## Depth Enforcement

- 每个篡改必须**回读**确认持久化；2xx 不是证据
- 竞争测试并发 ≤ 10，重复 ≥ 3 次，记最终状态
- 付费相关改动用测试账户，不碰真实订单

## Cross-References

- 盲 SSRF 回显 → [transport#oob](transport.md#oob)
- 缓存投毒面 → [api-security](api-security.md) 阶段 2 的 `mine-params` 找 unkeyed header（chain `cache_poisoning_surface`）
- 已验证链：[exploitation-chains.md](../exploitation-chains.md) `cache_poisoning_surface`

## Expected Artifacts

- `<outdir>/entitlement.json` — gate 聚合
- `<outdir>/billing_cases.json` — 每次篡改的请求 / 响应 / 回读
- `<outdir>/race.json` — 并发前后的状态快照

## Stop When

- [ ] 每条 confirmed 有"改了什么 → 服务器回了什么 → 回读是什么"三样
- [ ] 竞争测试有 ≥ 3 次重复
- [ ] 缓存 / Host 结论带原始响应头
