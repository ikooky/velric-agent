# wasm-disasm

reverse · full WASM disassembly (all opcodes, callgraph)

**Playbooks**: [binary-reverse.md](../../playbooks/binary-reverse.md)

## Usage

`velric-agent wasm-disasm <file.wasm> <outdir>`

位置参数：`<file.wasm>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

bytes, functions, disassembled, callgraph, details

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/reverse/wasm-disasm.ts` → `src/domain/wasmDisasm.ts`
