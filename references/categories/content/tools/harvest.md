# harvest

content · static SPA bundle harvest

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent harvest <url> <outdir>`

位置参数：`<url>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

robotsRoutes, scriptsInHtml, jsDownloaded, manifestUrls, unreachable, apiEndpoints

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/content/harvest.ts` → `src/application/harvest.ts`
