# deobfuscate

content · JS corpus deobfuscation (--action analyze)

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent deobfuscate <jsDir> <outdir>`

位置参数：`<jsDir>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

files, renamed, graphs, processed, skipped, restored

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/content/deobfuscate.ts` → `src/domain/jsAnalyze.ts` → `src/domain/deobf.ts`
