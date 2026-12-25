# extract-routes

content · routes from JS corpus

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent extract-routes <jsdir> <outdir>`

位置参数：`<jsdir>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

toLocaleString, pop, push, concat, join, reverse

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/cli/groups/content.ts` → `src/domain/harvest.ts` → `src/domain/artifacts.ts`
