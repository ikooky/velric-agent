# waf-adapt

platform · payload transport adaptation vs WAF (--in query|body|header|path)

**Playbooks**: [transport.md](../../playbooks/transport.md)

## Usage

`velric-agent waf-adapt <url> <payload> <outdir>`

位置参数：`<url>` `<payload>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

deliveredBy

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/waf-adapt.ts` → `src/domain/wafAdapt.ts`
