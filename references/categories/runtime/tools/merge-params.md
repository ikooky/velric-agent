# merge-params

runtime · param matrix merge

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent merge-params <samples.json> <outdir>`

位置参数：`<samples.json>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

samples, endpoints

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/runtime/merge-params.ts` → `src/application/paramMerge.ts`
