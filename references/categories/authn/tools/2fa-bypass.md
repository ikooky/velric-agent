# 2fa-bypass

authn · 2FA step skip / OTP replay

**Playbooks**: [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent 2fa-bypass <loginUrl> <verifyUrl> <protectedUrl> <outdir> --body-template T --user U --pass P`

位置参数：`<loginUrl>` `<verifyUrl>` `<protectedUrl>` `<outdir>`

必填 flags：`--body-template` `--user` `--pass`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

exploitable

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authn/2fa-bypass.ts` → `src/domain/twoFaBypass.ts`
