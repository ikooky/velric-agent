# cors-deep

platform · CORS exploitability matrix (reflection × credentials, preflight)

**Playbooks**: [transport.md](../../playbooks/transport.md)

## Usage

`velric-agent cors-deep <url> <outdir>`

位置参数：`<url>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

exploitable[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/cors-deep.ts` → `src/domain/corsDeep.ts`
