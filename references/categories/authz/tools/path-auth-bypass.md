# path-auth-bypass

authz · path-confusion filter bypass (20 vector matrix, soft-404 calibrated)

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent path-auth-bypass <protectedUrl> <outdir>`

位置参数：`<protectedUrl>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

bypassed[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authz/path-auth-bypass.ts` → `src/domain/pathAuthBypass.ts`
