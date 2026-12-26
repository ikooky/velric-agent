# spider

content · MPA crawl (--cookie/--max/--depth/--exclude)

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent spider <url> <outdir>`

位置参数：`<url>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

crawled, forms, inlineApiUrls, links, scriptsDownloaded

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/content/spider.ts` → `src/application/spider.ts`
