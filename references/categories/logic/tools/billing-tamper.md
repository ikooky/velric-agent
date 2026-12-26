# billing-tamper

logic · price/currency/qty/coupon tampering with order read-back

**Playbooks**: [business-logic.md](../../playbooks/business-logic.md)

## Usage

`velric-agent billing-tamper <checkoutUrl> <outdir> --body-template T --amount N [--order-url U/{ID}]`

位置参数：`<checkoutUrl>` `<outdir>`

必填 flags：`--body-template` `--amount`

可选 flags：`--order-url U/{ID}`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

accepted[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/logic/billing-tamper.ts` → `src/domain/billingTamper.ts`
