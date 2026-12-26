# hunt-overview

platform · read hunt state + snapshot ledger evidence

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent hunt-overview <outdir>`

位置参数：`<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

hash, bytes, overview, goalsMet, goalsTotal, ledgerEntries

**Exit**: 0 on success, 2 on usage

## Handler

`src/commands/platform/hunt-overview.ts` → `src/application/huntDriver.ts`
