# sourcemaps

content · source-map leak detection (--base URL)

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent sourcemaps <jsDir> <outdir>`

位置参数：`<jsDir>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

checked, leaked, recovered

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/content/sourcemaps.ts` → `src/domain/sourcemap.ts`
