# cache-deceive

logic · web cache deception + unkeyed header poisoning

**Playbooks**: [business-logic.md](../../playbooks/business-logic.md)

## Usage

`velric-agent cache-deceive <baseUrl> <outdir> --private-path /api/me`

位置参数：`<baseUrl>` `<outdir>`

必填 flags：`--private-path`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

deceptionSuspects[], poisonSurface[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/logic/cache-deceive.ts` → `src/domain/cacheDeceive.ts`
