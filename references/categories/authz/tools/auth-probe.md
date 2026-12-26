# auth-probe

authz · anonymous vs auth access mapping

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent auth-probe <api_merged.txt> <outdir>`

位置参数：`<api_merged.txt>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

probed, anonymous, authRequired, ambiguous, edgeBlocked

**Exit**: always 0; the auth surface is a map, not a verdict

## Handler

`src/commands/authz/auth-probe.ts` → `src/domain/authProbe.ts`
