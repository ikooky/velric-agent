# pass-policy

authn · password policy surface (10-tier weak acceptance)

**Playbooks**: [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent pass-policy <url> <outdir> --body-template T`

位置参数：`<url>` `<outdir>`

必填 flags：`--body-template`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

weakAccepted[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authn/pass-policy.ts` → `src/domain/passPolicy.ts`
