# actuator-rce

platform · Jolokia sysprops/env-write/sessions/heap tokens

**Playbooks**: [backend-services.md](../../playbooks/backend-services.md)

## Usage

`velric-agent actuator-rce <baseUrl> <outdir> [--shutdown]`

位置参数：`<baseUrl>` `<outdir>`

可选 flags：`--shutdown`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

actions[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/actuator-rce.ts` → `src/domain/actuatorRce.ts`
