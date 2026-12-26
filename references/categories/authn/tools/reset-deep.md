# reset-deep

authn · reset token shape/reuse/host-poison/alias depth

**Playbooks**: [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent reset-deep <requestUrl> <outdir> --body-template T --email E [--token T]`

位置参数：`<requestUrl>` `<outdir>`

必填 flags：`--body-template` `--email`

可选 flags：`--token T`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

probes[].verdict

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authn/reset-deep.ts` → `src/domain/resetDeep.ts`
