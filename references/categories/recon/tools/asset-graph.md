# asset-graph

recon · asset graph store

**Playbooks**: [external-attack-surface.md](../../playbooks/external-attack-surface.md)

## Usage

`velric-agent asset-graph <dir> <action>`

位置参数：`<dir>` `<action>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

per subcommand

**Exit**: CRUD over subcommands; 0 on success, 2 on usage

## Handler

`src/commands/recon/asset-graph.ts` → `src/domain/graphs.ts`
