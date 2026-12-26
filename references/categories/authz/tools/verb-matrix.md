# verb-matrix

authz · HTTP verb override matrix probe (judged by core/verdict; mutating verbs only with --allow-destructive)

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent verb-matrix <outdir> --urls a,b [--allow-destructive]`

位置参数：`<outdir>`

必填 flags：`--urls`

可选 flags：`--allow-destructive`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

verbGaps[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authz/verb-matrix.ts` → `src/domain/verbMatrix.ts`
