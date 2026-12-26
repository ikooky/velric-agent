# save-evidence

platform · content-addressed evidence blobs

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent save-evidence <items.json> <outdir>`

位置参数：`<items.json>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

charAt, charCodeAt, concat, indexOf, lastIndexOf, localeCompare

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/save-evidence.ts` → `src/application/evidence.ts`
