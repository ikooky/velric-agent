# site-map

recon · structured site map

**Playbooks**: [external-attack-surface.md](../../playbooks/external-attack-surface.md)

## Usage

`velric-agent site-map <baseUrl> <outdir>`

位置参数：`<baseUrl>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

site, runtimeMode, appType, routeGuardStrategy, frontendRoutes, apis

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/recon/site-map.ts` → `src/domain/siteMap.ts`
