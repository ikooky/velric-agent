# mass-assign

authz · mass-assignment sink probe (--fields a,b)

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent mass-assign <recordRoot> <outdir>`

位置参数：`<recordRoot>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

sinks[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authz/mass-assign.ts` → `src/domain/massAssign.ts`
