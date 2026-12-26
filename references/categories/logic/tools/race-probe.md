# race-probe

logic · TOCTOU race (concurrent mutation + read-back divergence)

**Playbooks**: [business-logic.md](../../playbooks/business-logic.md)

## Usage

`velric-agent race-probe <url> <outdir>`

位置参数：`<url>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

raceSuspected

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/logic/race-probe.ts` → `src/domain/raceProbe.ts`
