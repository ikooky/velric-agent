# sqli-probe

inject · SQL injection differential (error/boolean/time blind/auth-bypass)

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent sqli-probe <url> <outdir> --param q`

位置参数：`<url>` `<outdir>`

必填 flags：`--param`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

confirmed[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/inject/sqli-probe.ts` → `src/domain/sqliProbe.ts`
