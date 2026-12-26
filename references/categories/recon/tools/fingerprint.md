# fingerprint

recon · WAF/CDN id + method enum + cookie audit

**Playbooks**: [external-attack-surface.md](../../playbooks/external-attack-surface.md)

## Usage

`velric-agent fingerprint <baseUrl> <outdir>`

位置参数：`<baseUrl>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

waf, methods, cookies, securityHeaders, missingHeaders, cspFindings

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/recon/fingerprint.ts` → `src/domain/fingerprint.ts`
