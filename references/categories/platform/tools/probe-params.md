# probe-params

platform · per-param differential probe (--max N)

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent probe-params <params_merged.json> <outdir>`

位置参数：`<params_merged.json>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

probed, endpointResults, skipped, skippedRelativeEndpoints

**Exit**: always 0; per-endpoint differential map

## Handler

`src/commands/platform/probe-params.ts` → `src/application/paramProbe.ts`
