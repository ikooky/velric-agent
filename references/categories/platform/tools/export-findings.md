# export-findings

platform · findings csv/json/md/sarif export

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent export-findings <f> <dir> <fmt>`

位置参数：`<f>` `<dir>` `<fmt>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

files[] (csv/json/md/sarif paths)

**Exit**: 0 on success, 2 on usage

## Handler

`src/commands/platform/export-findings.ts` → `src/application/report.ts`
