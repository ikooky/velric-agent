# oob-confirm

platform · OOB callback confirmation (interactsh)

**Playbooks**: [transport.md](../../playbooks/transport.md)

## Usage

`velric-agent oob-confirm <url> <outdir> --payloads a,b`

位置参数：`<url>` `<outdir>`

必填 flags：`--payloads`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

confirmed[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/oob-confirm.ts` → `src/domain/oobConfirm.ts`
