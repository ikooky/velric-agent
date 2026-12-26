# hpp-probe

inject · HTTP parameter pollution (duplicate/array/comma strategies)

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent hpp-probe <url> <outdir> --params a,b`

位置参数：`<url>` `<outdir>`

必填 flags：`--params`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

findings[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/inject/hpp-probe.ts` → `src/domain/hppProbe.ts`
