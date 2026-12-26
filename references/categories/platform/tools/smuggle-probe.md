# smuggle-probe

platform · request-smuggling differential

**Playbooks**: [transport.md](../../playbooks/transport.md)

## Usage

`velric-agent smuggle-probe <baseUrl> <outdir>`

位置参数：`<baseUrl>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

differentials[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/smuggle-probe.ts` → `src/domain/smuggle.ts`
