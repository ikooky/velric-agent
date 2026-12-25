<a id="authn"></a>
# 认证 Playbook

登录表单 / 凭证 / OTP / 重置 / OAuth / 设备登录 / JWT。什么信号进来：`/login`、`/api/auth`、`Authorization` 头、JWT、`otp`/`code` 字段、找回密码流程。

## Inputs

- 登录端点 URL；请求体模板（`--body-template '{"u":"{USER}","p":"{PASS}"}'`，占位符 `{USER} {PASS} {EMAIL} {ANSWER} {NEWPASS} {DEVICE}`）
- 用户名清单：来自 [api-security](api-security.md) 阶段 2 或 `user-enum` 的 `existing[]`
- 可选：泄露的哈希文件、JWT（来自 [web-application](web-application.md) 的 harvest/traffic）

## Workflow

<a id="enum"></a>
### 阶段 1 — 用户枚举
登录 / 注册 / 找回三个入口里哪个泄露"用户存在"。
→ [`velric-agent user-enum <url> <outdir> --mode login|register|reset --body-template T --known-user U --candidates a,b`](../categories/authn/tools/user-enum.md)
   判据：`existing[]`
   阴性：`existing` 为空且三种模式都没差 → 枚举闭合；跳过 spray，直接 `cred-brute` 单用户
   阴性：注册模式返回 "已发送验证邮件" 对任何输入都一样 → 文案一致，不是 oracle
   注意：反枚举文案（"如果账号存在我们会发邮件"）不算有效用户；`user-enum` 已排除，复核 `evidence` 里的原始响应

<a id="credentials"></a>
### 阶段 2 — 拿到第一份凭据
顺序：默认口令 → 设备号匿名登录 → 低并发喷洒 → 已知单用户深爆破。
→ [`velric-agent admin-creds <baseUrl> <outdir> [--panels ids]`](../categories/authn/tools/admin-creds.md) `(unverified)`
   判据：`hits[]`
→ [`velric-agent device-login <loginUrl> <outdir> [--body-template T] [--extra-body[-file] J] [--sign-scheme[-file] J] [--cipher-key K]`](../categories/authn/tools/device-login.md)
   判据：`working[]`
→ [`velric-agent spray <url> <outdir> --body-template T --users a,b --passwords p1,p2`](../categories/authn/tools/spray.md) `(unverified)`
   判据：`hits[].classification`
→ [`velric-agent cred-brute <url> <outdir> --pairs-file F`](../categories/authn/tools/cred-brute.md) `(unverified)`
   判据：`valid[]`
→ [`velric-agent hash-crack <hash[,hash]|file> <outdir> [--wordlist-file F]`](../categories/authn/tools/hash-crack.md) `(unverified)`
   判据：`cracked[]`
   阴性：`spray` 的 `hits[].classification` 为 `throttled` / `locked` → 立即停，等窗口；不是 "无有效凭据"
   阴性：`cred-brute` 的 `valid[]` 要求语义分类（长度 / 状态码 / 跳转 / Set-Cookie 任一与基线不同）；登录页回显 200 不算 valid
   `device-login` 的 `working[]` 要求 token 值与基线**不同**；同 token 只是会话复用
   `--rps 1` 起；锁定感知命令自己会在 `lockoutSigns` 里报

<a id="otp-2fa"></a>
### 阶段 3 — 第二因子
→ [`velric-agent otp-brute <url> <outdir> --body-template T`](../categories/authn/tools/otp-brute.md)
   判据：`bruteForceable, secretLeak[]`
→ [`velric-agent 2fa-bypass <loginUrl> <verifyUrl> <protectedUrl> <outdir> --body-template T --user U --pass P`](../categories/authn/tools/2fa-bypass.md)
   判据：`exploitable`
   阴性：`otp-brute` 的 `rateLimited` 为真且窗口内未满 → 节流生效，`bruteForceable: false` 是结论不是失败
   `secretLeak[]` 非空 = 响应里直接回了 OTP，无需爆破
   阴性：`2fa-bypass` 的 `exploitable` 要求 `vectors` 里至少一条带 `evidence`；只有 `otpStepDetected` 不算

<a id="reset"></a>
### 阶段 4 — 重置流程
→ [`velric-agent reset-deep <requestUrl> <outdir> --body-template T --email E [--token T]`](../categories/authn/tools/reset-deep.md)
   判据：`probes[].verdict`
→ [`velric-agent reset-abuse <resetUrl> <loginUrl> <outdir>`](../categories/authn/tools/reset-abuse.md)
   判据：`takeover, acceptedAnswers[]`
   阴性：`reset-deep` 的 `probes[].verdict` 为 `reusable` → 链接可重用；`consumed` 一次即失效是正常
   `reset-abuse` 的 `takeover` 是三段自证：答案喷洒 → 重置 → **用新密码登录成功**；只有 `acceptedAnswers` 没登录成功不算 takeover

<a id="oauth"></a>
### 阶段 5 — OAuth / OIDC
→ [`velric-agent oauth-bypass <authzUrl-{REDIRECT}> <legitRedirect> <outdir>`](../categories/authn/tools/oauth-bypass.md)
   判据：`takeoverRisk`
   跳转到 [transport#oidc](transport.md#oidc) 做配置面
   阴性：`takeoverRisk` 要求 redirect URI 被接受且 code 发到攻击者控制域；只接受精确匹配 = 安全

<a id="jwt"></a>
### 阶段 6 — JWT
→ [`velric-agent jwt-inspect <outdir>`](../categories/authn/tools/jwt-inspect.md)
   判据：`analyses[].weakSecret, analyses[].algNone`
→ [`velric-agent jwt-attack <token> <endpoint> <outdir>`](../categories/authn/tools/jwt-attack.md)
   判据：`attacks[].verdict`
→ [`velric-agent jwks-forge <token> <oracleUrl> <outdir> --jwks-url U`](../categories/authn/tools/jwks-forge.md) `(unverified)`
   判据：`forged`
   完整打法见 [api-security#jwt](api-security.md#jwt)；这里只做入口：`jwt-inspect` 的 `weakSecret` / `algNone` 命中即进那边阶段 5

<a id="replay"></a>
### 阶段 7 — 登录态复用
→ [`velric-agent login-replay <url> <u> <p> <outdir>`](../categories/authn/tools/login-replay.md) `(unverified)`
   判据：`formFound, submitted, authenticated, authEvidence, landedUrl`；always 0; acceptance is per-item
   `authenticated` 看响应是否落在登录后页面（`loggedInRegex`），`authEvidence` 是判定依据；exit 恒 0，看字段不看退出码

## Depth Enforcement

- spray 命中后**立刻**用该凭据跑一遍 [api-security](api-security.md) 阶段 3-4 的矩阵；拿凭据不是终点
- 锁定/节流信号出现即停 10 分钟以上，不换 IP 硬打
- `hash-crack` 跑完的明文进 spray 的 pairs

## Cross-References

- 有效凭据 → [api-security](api-security.md) 阶段 3（IDOR 矩阵）
- 登录后管理面板 → [backend-services](backend-services.md) `admin-rce`
- 登录态行为录制成 traffic → [web-application](web-application.md) `session-crawl`
- 已验证链：[exploitation-chains.md](../exploitation-chains.md) `jwt_oracle_chain`

## Expected Artifacts

- `<outdir>/enum.json` — `existing[]` 带证据
- `<outdir>/spray_cases.json` / `cred_cases.json` — 每次尝试的 case（状态码 / 长度 / 分类）
- `<outdir>/otp_cases.json` — 节流 / 锁定 / 窗口估计
- `<outdir>/reset_probes.json` — 每个 probe 的 verdict

## Stop When

- [ ] 三种枚举模式都跑过或标明为何跳过
- [ ] 每个有效凭据有 case 证据（不是"感觉能登"）
- [ ] OTP 窗口 / 节流结论有数字（`estimateSeconds`、`rateLimited`）
- [ ] 重置链路每一步有状态码
