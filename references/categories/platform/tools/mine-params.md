# mine-params

platform · hidden param mining (bucket bisection / remove-diff)

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent mine-params <outdir> (--url URL | --remove-diff --merged F --base URL)`

位置参数：`<outdir>`

必填 flags：`--remove-diff` `--merged` `--base`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

found[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/mine-params.ts` → `src/application/paramProbe.ts` → `src/domain/hiddenParams.ts`
