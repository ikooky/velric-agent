# replay-tamper

platform · replay recorded exchanges with tamper rules (--rules-file, --apply)

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent replay-tamper <recordRoot> <outdir>`

位置参数：`<recordRoot>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

accepted[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/replay-tamper.ts` → `src/domain/replayTamper.ts`
