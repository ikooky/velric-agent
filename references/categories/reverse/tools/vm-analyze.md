# vm-analyze

reverse · JS VM interpreter static reverse (opcode table, dispatch, state slots)

**Playbooks**: [binary-reverse.md](../../playbooks/binary-reverse.md)

## Usage

`velric-agent vm-analyze <jsDir> <outdir>`

位置参数：`<jsDir>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

files, scanned, vmFiles, analyses

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/reverse/vm-analyze.ts` → `src/domain/vmAnalyze.ts`
