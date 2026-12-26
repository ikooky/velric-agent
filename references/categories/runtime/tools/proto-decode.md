# proto-decode

runtime · protobuf heuristic decode

**Playbooks**: [transport.md](../../playbooks/transport.md)

## Usage

`velric-agent proto-decode <hex|base64> <outdir>`

位置参数：`<hex|base64>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

looksLikeProtobuf, fields, consumed, totalBytes

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/runtime/proto-decode.ts` → `src/domain/protoDecode.ts`
