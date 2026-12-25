# 业务逻辑（logic）— 值域与竞争

## Golden Path

| 场景 | 主命令链 | 何时不用 |
|---|---|---|
| 付费/积分/订单 | entitlement-bypass → billing-tamper → value-abuse | — |
| 有缓存/CDN | cache-deceive → host-poison | — |

## 命令

- [value-abuse](tools/value-abuse.md) — business-logic value abuse (negative/overflow, read-back persistence)
- [race-probe](tools/race-probe.md) — TOCTOU race (concurrent mutation + read-back divergence)
- [cache-deceive](tools/cache-deceive.md) — web cache deception + unkeyed header poisoning
- [host-poison](tools/host-poison.md) — Host-header/reset poisoning (9-vector canary reflection)
- [upload-probe](tools/upload-probe.md) — file-upload surface (11 vectors, exec-risk + stored URL)
- [graphql-batch](tools/graphql-batch.md) — GraphQL depth/alias-bombing limit measurement
- [entitlement-bypass](tools/entitlement-bypass.md) — paywall enforcement test (anon/free/claim forgery)
- [billing-tamper](tools/billing-tamper.md) — price/currency/qty/coupon tampering with order read-back
