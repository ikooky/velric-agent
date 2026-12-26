# deser-surface

inject · deserialization surface (Java/PHP/pickle/YAML, ViewState MAC)

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent deser-surface <url> <outdir> [--params a,b] [--cookie-name C]`

位置参数：`<url>` `<outdir>`

可选 flags：`--params a,b` `--cookie-name C`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

exploitable[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/inject/deser-surface.ts` → `src/domain/deserSurface.ts`
