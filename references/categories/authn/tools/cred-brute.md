# cred-brute

authn · credential spray (semantic classification)

**Playbooks**: [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent cred-brute <url> <outdir> --pairs-file F`

位置参数：`<url>` `<outdir>`

必填 flags：`--pairs-file`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

valid[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authn/cred-brute.ts` → `src/domain/credBrute.ts`
