# entitlement-bypass

logic · paywall enforcement test (anon/free/claim forgery)

**Playbooks**: [business-logic.md](../../playbooks/business-logic.md)

## Usage

`velric-agent entitlement-bypass <premiumUrl> <accountUrl> <outdir>`

位置参数：`<premiumUrl>` `<accountUrl>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

exploitable

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/logic/entitlement-bypass.ts` → `src/domain/entitlementBypass.ts`
