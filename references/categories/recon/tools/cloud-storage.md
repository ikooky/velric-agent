# cloud-storage

recon · anonymous S3/GCS/Azure bucket list/read/write

**Playbooks**: [external-attack-surface.md](../../playbooks/external-attack-surface.md)

## Usage

`velric-agent cloud-storage <buckets> <outdir> [--provider p] [--write]`

位置参数：`<buckets>` `<outdir>`

可选 flags：`--provider p` `--write`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

findings[].state

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/recon/cloud-storage.ts` → `src/domain/cloudStorage.ts`
