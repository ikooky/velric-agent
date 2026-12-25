<a id="mobile-application"></a>
# 移动应用 Playbook

Flutter / 原生 Android / 加密信封 / 设备登录 / 签名 API / HLS 媒体。什么信号进来：APK / IPA / `libapp.so`、响应体是 base64 密文、登录用设备号、API 请求带签名头、m3u8 播放。

## Inputs

- APK 或 `libapp.so`；可选 blutter 产物 `pp.txt`
- 抓包里的：登录请求（device-login）、带签名头的请求（app-api `--calls-file`）、密文样本（envelope-break `--envelope`）、m3u8 URL（hls-chain）
- 密钥候选：`--cipher-key` / `--cipher-key-file`（来自 flutter-analyze 的 keys）

## Workflow

<a id="flutter"></a>
### 阶段 1 — 静态：Flutter 对象池
→ [`velric-agent flutter-analyze <app.apk|libapp.so> <outdir> [--pp-file blutter/pp.txt]`](../categories/reverse/tools/flutter-analyze.md)
   判据：`findings[].kind`
   `findings[].kind`：`domain` / `route` / `key` / `header`；`extraction` 为 `object-pool` 时是解析出来的，`strings-fallback` 是正则兜底（可信度低）
   `keys[].label` / `confidence` 高的进阶段 3；`endpoints{host,path}` 进 [api-security](api-security.md)
   `--pp-file blutter/pp.txt` 给了才解析对象池（3.x 格式），否则只跑 printableRuns

<a id="native"></a>
### 阶段 2 — 静态：原生
→ [`velric-agent dex-analyze <file.dex|.apk> <outdir>`](../categories/reverse/tools/dex-analyze.md) `(unverified)`
   判据：`slice, subarray, write, toJSON, equals, compare`
   `urlLike` / `secretLike` 直接可用；深度反汇编 → [binary-reverse](binary-reverse.md)

<a id="envelope"></a>
### 阶段 3 — 破信封
→ [`velric-agent envelope-break <envelope.json|inline> <outdir> --keys k1,k2 | --keys-file F | --keys-from-bundle D [--scheme all|name,…]`](../categories/content/tools/envelope-break.md)
   判据：`cracked`
   `--scheme all` 跑 6 种 deriver（双 SHA / MD5 拼接 / HKDF / PBKDF2 / 硬编码 IV / 零 IV）；`cracked` 非空时 `scheme` 是命中的派生
   阴性：`cracked: false` 且 6 种都试过 → 密钥不在静态产物里，去 `device-login` 看响应是否回传密钥

<a id="device-login"></a>
### 阶段 4 — 设备登录
→ [`velric-agent device-login <loginUrl> <outdir> [--body-template T] [--extra-body[-file] J] [--sign-scheme[-file] J] [--cipher-key K]`](../categories/authn/tools/device-login.md)
   判据：`working[]`
   `--sign-scheme` 给签名方式（json / @file），`--extra-body` 加字段；`working[].scheme` 是通过的签名方案
   `working` 要求返回 token 与基线**不同**；`--body-template` 里的 `{DEVICE}` 每次替换成新随机 id，设备号字段名用 FIELDS 候选逐个试

<a id="app-api"></a>
### 阶段 5 — 签名 API 重放
→ [`velric-agent app-api <outdir> --calls-file F`](../categories/platform/tools/app-api.md)
   判据：`results[].status`；0 when every signed request returned 2xx
   `--calls-file` 是抓包导出的调用列表；`results[].status` 全 2xx 才 exit 0
   scheme 里 `placement` / `tokenPlacement` / `timestamp` 决定签名放 header / query / body 哪里；`{body.field}` 引用请求体字段

<a id="hls"></a>
### 阶段 6 — 媒体
→ [`velric-agent hls-chain <gateway-{PATH}|url> <playlistPath|url> <outdir> [--key-url U] [--token T] [--max-segments 2 | --all] [--no-probe-arbitrary]`](../categories/runtime/tools/hls-chain.md)
   判据：`decrypted[].syncOk`
   `--all` 全量下载（并发 ≤ 3，已有文件跳过）；多 KEY 轮换时 `keyCount > 1`，每段用自己的 KEY tag
   `decrypted[].syncOk` 要求解密后 TS 有同步字节；`container` 为 fMP4 时 `init` 是 EXT-X-MAP
   能力 URL 纪律：只解密能拿到的 KEY，不猜路径

## Depth Enforcement

- Flutter 3.x 必须给 `--pp-file`，否则对象池解析不出来
- 信封 6 种 deriver 跑完再说"破不了"
- 签名重放用 `--rps 1`；别用真实设备号

## Cross-References

- 深度反汇编 → [binary-reverse](binary-reverse.md)
- `endpoints` / `urlLike` → [api-security](api-security.md) 阶段 1
- `secretLike` → [authn](authn.md) 阶段 2
- WS 帧（app 的长连接）→ [transport#websocket](transport.md#websocket)

## Expected Artifacts

- `<outdir>/flutter_analysis.json` — keys / endpoints / findings
- `<outdir>/envelope.json` — 每种 deriver 的尝试
- `<outdir>/app_api_results.json` — 每个调用的状态码
- `<outdir>/hls/` — 解密后的 TS / MP4

## Stop When

- [ ] Flutter 有 `extraction: object-pool`（或标明 blutter 不可用）
- [ ] 信封有 `cracked` + `scheme`（或 6 种全阴性）
- [ ] 签名 API 至少一个调用 2xx
- [ ] HLS 每段 `syncOk`
