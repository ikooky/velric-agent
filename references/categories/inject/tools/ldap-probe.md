# ldap-probe

inject · LDAP injection (wildcard/filter-widening/boolean-OR, row divergence)

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent ldap-probe <url> <outdir> --param uid`

位置参数：`<url>` `<outdir>`

必填 flags：`--param`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

confirmed[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/inject/ldap-probe.ts` → `src/domain/ldapProbe.ts`
