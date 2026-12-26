# role-matrix

authz · cross-role access matrix (judged by core/verdict; expectation reconciliation)

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent role-matrix <reconRoot> <outdir> --roles[-file] JSON [--role-levels[-file] J] [--expectations[-file] J]`

位置参数：`<reconRoot>` `<outdir>`

必填 flags：`--roles[-file`

可选 flags：`--role-levels[-file` `--expectations[-file`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

escalations[], violations[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authz/role-matrix.ts` → `src/domain/roleMatrix.ts`
