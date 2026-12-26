# ws-origin-check

runtime · WS cross-origin check (CSWSH)

**Playbooks**: [transport.md](../../playbooks/transport.md)

## Usage

`velric-agent ws-origin-check <wsUrl> <outdir>`

位置参数：`<wsUrl>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

vulnerable

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/runtime/ws-origin-check.ts` → `src/domain/wsOrigin.ts`
