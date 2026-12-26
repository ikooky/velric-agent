# idor-deep

authz · three-reference IDOR oracle probing (--write for write-IDOR)

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent idor-deep <outdir> --endpoints[-file] JSON`

位置参数：`<outdir>`

必填 flags：`--endpoints[-file`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

candidates[].verdict

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authz/idor-deep.ts` → `src/domain/idorDeep.ts`
