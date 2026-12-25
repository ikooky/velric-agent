# 运行时（runtime）— 浏览器与协议

## Golden Path

| 场景 | 主命令链 | 何时不用 |
|---|---|---|
| 登录态行为 | session-crawl → traffic-recorder → traffic-query | 无头浏览器不可用时跳过 |
| m3u8 / 加密媒体 | hls-chain → envelope-break | — |

## 命令

- [runtime](tools/runtime.md) — headless runtime capture (--chromium/--routes/--wait/--per-route/--api-pattern)
- [session-crawl](tools/session-crawl.md) — authenticated crawl w/ relogin
- [perm-tree](tools/perm-tree.md) — permission tree rebuild (--role NAME)
- [merge-params](tools/merge-params.md) — param matrix merge
- [ws-schema](tools/ws-schema.md) — WS message field schemas
- [proto-decode](tools/proto-decode.md) — protobuf heuristic decode
- [ws-origin-check](tools/ws-origin-check.md) — WS cross-origin check (CSWSH)
- [hls-chain](tools/hls-chain.md) — HLS capability chain: playlist + key rotation + fMP4 init + segment decrypt (TS sync / fMP4 box verified); --all resumable full download + concat list
