# x86-disasm

reverse · x86 ELF instruction-level disassembly (capstone-wasm optional)

**Playbooks**: [binary-reverse.md](../../playbooks/binary-reverse.md)

## Usage

`velric-agent x86-disasm <elf> <outdir>`

位置参数：`<elf>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

bytes, engine, arch, functions, disassembled, strings

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/reverse/x86-disasm.ts` → 
