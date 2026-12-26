# dex-analyze

reverse · DEX static analysis (strings/classes/methods/URLs)

**Playbooks**: [mobile-application.md](../../playbooks/mobile-application.md)

## Usage

`velric-agent dex-analyze <file.dex|.apk> <outdir>`

位置参数：`<file.dex|.apk>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

slice, subarray, write, toJSON, equals, compare

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/reverse/dex-analyze.ts` → `src/domain/dexAnalyze.ts`
