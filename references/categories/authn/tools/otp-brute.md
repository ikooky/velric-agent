# otp-brute

authn · OTP/2FA rate-limit & lockout measurement (+2FA secret leak detection)

**Playbooks**: [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent otp-brute <url> <outdir> --body-template T`

位置参数：`<url>` `<outdir>`

必填 flags：`--body-template`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

bruteForceable, secretLeak[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authn/otp-brute.ts` → `src/domain/otpBrute.ts`
