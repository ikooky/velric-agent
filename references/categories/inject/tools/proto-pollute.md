# proto-pollute

inject · prototype pollution vectors (__proto__/constructor, JSON body)

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent proto-pollute <url> <outdir>`

位置参数：`<url>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

findings[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/inject/proto-pollute.ts` → `src/domain/protoPollute.ts`
