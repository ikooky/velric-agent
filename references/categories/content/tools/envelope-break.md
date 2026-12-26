# envelope-break

content · encrypted response envelope breaker (bundle-key candidates) (6 built-in derivation schemes)

**Playbooks**: [mobile-application.md](../../playbooks/mobile-application.md)

## Usage

`velric-agent envelope-break <envelope.json|inline> <outdir> --keys k1,k2 | --keys-file F | --keys-from-bundle D [--scheme all|name,…]`

位置参数：`<envelope.json|inline>` `<outdir>`

必填 flags：`--keys` `--keys-file` `--keys-from-bundle`

可选 flags：`--scheme all|name,…`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

cracked

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/content/envelope-break.ts` → `src/domain/envelopeBreak.ts`
