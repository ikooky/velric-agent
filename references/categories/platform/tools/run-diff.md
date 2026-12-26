# run-diff

platform · diff two recon runs (attack-surface monitoring)

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent run-diff <oldDir> <newDir>`

位置参数：`<oldDir>` `<newDir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

addedApi, removedApi, addedRoutes, addedParams, assetsDelta, summary

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/run-diff.ts` → `src/application/runDiff.ts`
