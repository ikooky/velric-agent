# gen-report

platform · findings markdown report

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent gen-report <report.json> <outdir>`

位置参数：`<report.json>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

charAt, charCodeAt, concat, indexOf, lastIndexOf, localeCompare

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/gen-report.ts` → `src/application/report.ts`
