# retest

platform · finding retest lifecycle

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent retest <dir> <action>`

位置参数：`<dir>` `<action>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

per subcommand

**Exit**: CRUD over subcommands; 0 on success, 2 on usage

## Handler

`src/commands/platform/retest.ts` → `src/domain/retest.ts`
