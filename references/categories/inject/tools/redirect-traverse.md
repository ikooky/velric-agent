# redirect-traverse

inject · open redirect + path traversal encodings (Location analysis, passwd oracle)

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent redirect-traverse <url> <outdir> --params a,b`

位置参数：`<url>` `<outdir>`

必填 flags：`--params`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

redirectFindings, traversalFindings

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/inject/redirect-traverse.ts` → `src/domain/redirectTraverse.ts`
