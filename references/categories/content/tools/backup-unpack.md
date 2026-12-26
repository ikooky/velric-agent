# backup-unpack

content · dump unpack + secret scan

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent backup-unpack <urls.txt> <outdir>`

位置参数：`<urls.txt>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

charAt, charCodeAt, concat, indexOf, lastIndexOf, localeCompare

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/content/backup-unpack.ts` → `src/domain/backupUnpack.ts`
