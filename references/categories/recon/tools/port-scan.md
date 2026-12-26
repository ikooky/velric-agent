# port-scan

recon · TCP top-ports scan (--ports/--timeout)

**Playbooks**: [external-attack-surface.md](../../playbooks/external-attack-surface.md)

## Usage

`velric-agent port-scan <host> <outdir>`

位置参数：`<host>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

open[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/recon/port-scan.ts` → `src/domain/portScan.ts`
