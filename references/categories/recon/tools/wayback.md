# wayback

recon · historical URLs from web.archive.org

**Playbooks**: [external-attack-surface.md](../../playbooks/external-attack-surface.md)

## Usage

`velric-agent wayback <domain> <outdir>`

位置参数：`<domain>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

urls

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/recon/wayback.ts` → `src/domain/sourcemap.ts`
