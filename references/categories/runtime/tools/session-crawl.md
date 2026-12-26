# session-crawl

runtime · authenticated crawl w/ relogin

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent session-crawl <baseUrl> <loginUrl> <user> <pass> <outdir>`

位置参数：`<baseUrl>` `<loginUrl>` `<user>` `<pass>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

crawled, pages, relogins, tokenRefreshes, blocked, sessionCookieNames

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/runtime/session-crawl.ts` → `src/domain/sessionCrawl.ts`
