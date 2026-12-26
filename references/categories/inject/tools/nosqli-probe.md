# nosqli-probe

inject · NoSQL operator injection ($ne/$gt/$regex/$where, type juggling)

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent nosqli-probe <url> <outdir> --param id`

位置参数：`<url>` `<outdir>`

必填 flags：`--param`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

confirmed[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/inject/nosqli-probe.ts` → `src/domain/nosqliProbe.ts`
