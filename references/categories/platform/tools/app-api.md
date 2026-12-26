# app-api

platform · replay app signed-request protocol (header/query/body placement, hmac/md5/sha, JSON/template material + response envelope decrypt)

**Playbooks**: [mobile-application.md](../../playbooks/mobile-application.md)

## Usage

`velric-agent app-api <outdir> --calls-file F`

位置参数：`<outdir>`

必填 flags：`--calls-file`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

results[].status

**Exit**: 0 when every signed request returned 2xx

## Handler

`src/commands/platform/app-api.ts` → `src/domain/appApi.ts`
