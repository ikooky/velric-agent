# jwks-forge

authn · JWT jku/x5u header forgery (attacker JWKS + claim elevation)

**Playbooks**: [api-security.md](../../playbooks/api-security.md) · [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent jwks-forge <token> <oracleUrl> <outdir> --jwks-url U`

位置参数：`<token>` `<oracleUrl>` `<outdir>`

必填 flags：`--jwks-url`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

forged

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authn/jwks-forge.ts` → `src/domain/jwtJwksForge.ts`
