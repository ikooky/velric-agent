# ws-schema

runtime · WS message field schemas

**Playbooks**: [transport.md](../../playbooks/transport.md)

## Usage

`velric-agent ws-schema <runtime_api.json> <outdir>`

位置参数：`<runtime_api.json>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

endpoints, framesParsed, schemas

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/runtime/ws-schema.ts` → `src/domain/wsSchema.ts`
