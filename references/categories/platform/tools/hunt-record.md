# hunt-record

platform · write host observations back (goals/facts/findings/assets)

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent hunt-record <outdir> --record[-file] F`

位置参数：`<outdir>`

必填 flags：`--record[-file`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

graph, accepted, dropped, dropReasons, budgetExceeded

**Exit**: 0 on success, 2 on usage

## Handler

`src/commands/platform/hunt-record.ts` → `src/application/huntDriver.ts`
