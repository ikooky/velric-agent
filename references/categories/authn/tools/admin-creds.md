# admin-creds

authn · vendor default-credential takeover on admin panels (10 panels, marker-verified)

**Playbooks**: [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent admin-creds <baseUrl> <outdir> [--panels ids]`

位置参数：`<baseUrl>` `<outdir>`

可选 flags：`--panels ids`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

hits[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authn/admin-creds.ts` → `src/domain/adminCreds.ts`
