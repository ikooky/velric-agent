# signed-url

authz · signed-URL enforcement (signature/expiry strip, key case, dot-segment)

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent signed-url <signedUrl> <outdir>`

位置参数：`<signedUrl>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

exploitable

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authz/signed-url.ts` → `src/domain/signedUrl.ts`
