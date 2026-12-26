# spray

authn · lockout-aware password spray (per-user budget)

**Playbooks**: [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent spray <url> <outdir> --body-template T --users a,b --passwords p1,p2`

位置参数：`<url>` `<outdir>`

必填 flags：`--body-template` `--users` `--passwords`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

hits[].classification

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authn/spray.ts` → `src/domain/spray.ts`
