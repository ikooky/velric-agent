# scan-platform

platform · native scan platform (projects/tasks/pipeline/assets)

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent scan-platform <dir> <action>`

位置参数：`<dir>` `<action>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

per subcommand

**Exit**: CRUD over subcommands; 0 on success, 2 on usage

## Handler

`src/commands/platform/scan-platform.ts` → `src/domain/scanPlatform.ts`
