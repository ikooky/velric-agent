# subdomains

recon · subdomain enum (crt.sh + CNAME + wordlist)

**Playbooks**: [external-attack-surface.md](../../playbooks/external-attack-surface.md)

## Usage

`velric-agent subdomains <domain> <outdir>`

位置参数：`<domain>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

crtSh, cnameChain, bruteFound, wildcardDns, takeovers, total

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/recon/subdomains.ts` → `src/domain/subdomains.ts`
