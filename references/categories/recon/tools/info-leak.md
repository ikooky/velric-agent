# info-leak

recon · information disclosure (paths/stack/banners/secrets)

**Playbooks**: [external-attack-surface.md](../../playbooks/external-attack-surface.md)

## Usage

`velric-agent info-leak <baseUrl> <outdir>`

位置参数：`<baseUrl>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

findings[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/recon/info-leak.ts` → `src/domain/infoLeak.ts`
