# authz-replay

authz · authz differential replay (live-baseline verdicts)

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent authz-replay <recordRoot> <outdir> --roles[-file] JSON`

位置参数：`<recordRoot>` `<outdir>`

必填 flags：`--roles[-file`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

bypassed[]

**Exit**: 0 only with --apply and bypassed.length > 0

## Handler

`src/commands/authz/authz-replay.ts` → `src/domain/authzReplay.ts`
