# git-restore

content · rebuild source from leaked .git

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent git-restore <baseUrl> <outdir>`

位置参数：`<baseUrl>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

gitFound, objectsRecovered, commits, filesRestored, workDir, objectRequests

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/content/git-restore.ts` → `src/domain/gitRestore.ts`
