# evidence-bind

platform · evidence binding lifecycle

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent evidence-bind <dir> <action>`

位置参数：`<dir>` `<action>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

bindings[].findingId, version

**Exit**: 0 on success, 2 on usage

## Handler

`src/commands/platform/evidence-bind.ts` → `src/domain/evidenceBinding.ts`
