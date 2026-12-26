# dex-disasm

reverse · Dalvik bytecode disassembly (smali-level, string xrefs)

**Playbooks**: [binary-reverse.md](../../playbooks/binary-reverse.md)

## Usage

`velric-agent dex-disasm <file.dex|.apk> <outdir>`

位置参数：`<file.dex|.apk>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

slice, subarray, write, toJSON, equals, compare

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/reverse/dex-disasm.ts` → `src/domain/dexDisasm.ts`
