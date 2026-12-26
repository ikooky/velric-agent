# auto-batch

platform · batch pipeline + summary (--notify URL)

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent auto-batch <seeds.txt> <outdir>`

位置参数：`<seeds.txt>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

note, targets, summary

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/auto-batch.ts` → `src/application/batch.ts`
