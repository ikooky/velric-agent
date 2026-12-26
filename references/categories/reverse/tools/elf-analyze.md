# elf-analyze

reverse · ELF static analysis (sections/symbols/hardening/imports)

**Playbooks**: [binary-reverse.md](../../playbooks/binary-reverse.md)

## Usage

`velric-agent elf-analyze <binary> <outdir>`

位置参数：`<binary>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

bytes, valid, reason, class, endianness, machine

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/reverse/elf-analyze.ts` → `src/domain/elfAnalyze.ts`
