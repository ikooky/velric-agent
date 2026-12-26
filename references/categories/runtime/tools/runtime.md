# runtime

runtime · headless runtime capture (--chromium/--routes/--wait/--per-route/--api-pattern)

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent runtime <url> <outdir>`

位置参数：`<url>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

shell, routesVisited, uniqueCalls, perRoute, details, wsEndpoints

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/runtime/runtime.ts` → `src/application/runtime.ts` → `src/domain/preload.ts`
