# cold-graph

platform · exploration graph compaction

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent cold-graph <dir> <action>`

位置参数：`<dir>` `<action>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

graph (assets gone cold after coldAfterRounds)

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/cold-graph.ts` → `src/domain/graphs.ts` → `src/domain/coldGraph.ts`
