# archive-recover

content · blocked-page archive recovery

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent archive-recover <url> <outdir>`

位置参数：`<url>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

liveStatus, blocked, recoveredFrom, snapshotUrl, contentSha256, bytes

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/content/archive-recover.ts` → `src/domain/archive.ts`
