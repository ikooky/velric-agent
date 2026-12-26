# pii-scan

platform · PII/credential exposure scan over recorded traffic

**Playbooks**: [reporting-workflow.md](../../playbooks/reporting-workflow.md)

## Usage

`velric-agent pii-scan <recordRoot> <outdir>`

位置参数：`<recordRoot>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

exposures[], credentialPairs[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/pii-scan.ts` → `src/domain/piiScan.ts`
