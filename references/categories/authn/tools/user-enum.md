# user-enum

authn · account enumeration oracle (dual baseline)

**Playbooks**: [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent user-enum <url> <outdir> --mode login|register|reset --body-template T --known-user U --candidates a,b`

位置参数：`<url>` `<outdir>`

必填 flags：`--mode` `--body-template` `--known-user` `--candidates`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

existing[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authn/user-enum.ts` → `src/domain/userEnum.ts`
