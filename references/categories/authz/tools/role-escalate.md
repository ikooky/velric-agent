# role-escalate

authz · privilege escalation params (role field injection differential)

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent role-escalate <url> <outdir> --body-template {}`

位置参数：`<url>` `<outdir>`

必填 flags：`--body-template`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

findings[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authz/role-escalate.ts` → `src/domain/roleEscalate.ts`
