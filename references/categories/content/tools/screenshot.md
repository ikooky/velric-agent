# screenshot

content · headless screenshot capture (--cluster)

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent screenshot <outdir> --urls a,b`

位置参数：`<outdir>`

必填 flags：`--urls`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

captured, failed, entries, clusters, clusterMethod

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/content/screenshot.ts` → `src/domain/screenshot.ts`
