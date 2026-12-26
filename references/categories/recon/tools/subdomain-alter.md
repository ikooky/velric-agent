# subdomain-alter

recon · alteration-based subdomain generation (+ --resolve)

**Playbooks**: [external-attack-surface.md](../../playbooks/external-attack-surface.md)

## Usage

`velric-agent subdomain-alter <domain> <outdir> --hosts a,b`

位置参数：`<domain>` `<outdir>`

必填 flags：`--hosts`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

generated, wildcardDns, resolved, samples

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/recon/subdomain-alter.ts` → `src/domain/subdomainAlter.ts`
