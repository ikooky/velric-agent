# http-probe

recon · probe one URL (status/title/hash)

**Playbooks**: [external-attack-surface.md](../../playbooks/external-attack-surface.md)

## Usage

`velric-agent http-probe <url>`

位置参数：`<url>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

finalUrl, status, ok, contentType, title, server

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/recon/http-probe.ts` → `src/application/probe.ts`
