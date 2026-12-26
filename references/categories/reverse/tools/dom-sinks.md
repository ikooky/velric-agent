# dom-sinks

reverse · DOM-XSS taint chain scan

**Playbooks**: [binary-reverse.md](../../playbooks/binary-reverse.md)

## Usage

`velric-agent dom-sinks <jsDir> <outdir>`

位置参数：`<jsDir>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

scanned, chains, sinks, skipped

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/reverse/dom-sinks.ts` → `src/domain/domSinks.ts`
