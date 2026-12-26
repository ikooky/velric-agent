# jwt-attack

authn · JWT attack suite (alg confusion/weak key/kid, --public-key-file)

**Playbooks**: [api-security.md](../../playbooks/api-security.md) · [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent jwt-attack <token> <endpoint> <outdir>`

位置参数：`<token>` `<endpoint>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

attacks[].verdict

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authn/jwt-attack.ts` → `src/domain/jwtAttack.ts`
