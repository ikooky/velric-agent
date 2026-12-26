# oauth-bypass

authn · OAuth redirect_uri matrix + PKCE downgrade (takeover)

**Playbooks**: [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent oauth-bypass <authzUrl-{REDIRECT}> <legitRedirect> <outdir>`

位置参数：`<authzUrl-{REDIRECT}>` `<legitRedirect>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

takeoverRisk

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authn/oauth-bypass.ts` → `src/domain/oauthBypass.ts`
