# dns-resolve

recon · resolve A/AAAA/CNAME

**Playbooks**: [external-attack-surface.md](../../playbooks/external-attack-surface.md)

## Usage

`velric-agent dns-resolve <host> [...]`

位置参数：`<host>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

host, answers, error

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/recon/dns-resolve.ts` → `src/application/dns.ts`
