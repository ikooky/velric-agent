# hunt-begin

platform · open hunt loop (--max-rounds/--max-cost/--max-duration-min)

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent hunt-begin <goal> <outdir>`

位置参数：`<goal>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

goal, runId, version, driverPlaybook, next, budget

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/hunt-begin.ts` → `src/application/huntDriver.ts`
