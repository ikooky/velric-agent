# auto

platform · deterministic pipeline (checkpoint resume, --fresh)

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent auto <seed> <outdir>`

位置参数：`<seed>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

stages, reportPath, artifactCounts

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/auto.ts` → `src/application/auto.ts`
