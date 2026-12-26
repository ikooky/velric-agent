# wasm-analyze

reverse · WASM static analysis (imports/exports/symbol recovery)

**Playbooks**: [binary-reverse.md](../../playbooks/binary-reverse.md)

## Usage

`velric-agent wasm-analyze <file.wasm> <outdir>`

位置参数：`<file.wasm>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

bytes, valid, reason, version, sections, imports

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/reverse/wasm-analyze.ts` → `src/domain/wasmAnalyze.ts`
