# header-bypass

authz · auth-header bypass variants (X-Original-URL etc.)

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent header-bypass <outdir> --urls a,b`

位置参数：`<outdir>`

必填 flags：`--urls`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

bypasses[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authz/header-bypass.ts` → `src/domain/headerBypass.ts`
