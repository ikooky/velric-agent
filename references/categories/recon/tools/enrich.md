# enrich

recon · asset graph from seeds (DNS+HTTP)

**Playbooks**: [external-attack-surface.md](../../playbooks/external-attack-surface.md)

## Usage

`velric-agent enrich <seed...> --out DIR`

位置参数：`<seed...>`

必填 flags：`--out`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

assets, counts

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/recon/enrich.ts` → `src/application/enrich.ts`
