# idor-prescreen

authz · IDOR candidate prescreen

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent idor-prescreen <params_merged.json> <outdir>`

位置参数：`<params_merged.json>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

candidates[].verdict

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authz/idor-prescreen.ts` → `src/domain/authProbe.ts`
