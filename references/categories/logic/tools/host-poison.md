# host-poison

logic · Host-header/reset poisoning (9-vector canary reflection)

**Playbooks**: [business-logic.md](../../playbooks/business-logic.md)

## Usage

`velric-agent host-poison <url> <outdir>`

位置参数：`<url>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

poisoned[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/logic/host-poison.ts` → `src/domain/hostPoison.ts`
