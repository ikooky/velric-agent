# value-abuse

logic · business-logic value abuse (negative/overflow, read-back persistence)

**Playbooks**: [business-logic.md](../../playbooks/business-logic.md)

## Usage

`velric-agent value-abuse <url> <outdir> --body-template T`

位置参数：`<url>` `<outdir>`

必填 flags：`--body-template`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

confirmed[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/logic/value-abuse.ts` → `src/domain/valueAbuse.ts`
