# jwt-inspect

authn · JWT decode + weak-secret crack (--wordlist a,b for a custom dictionary)

**Playbooks**: [api-security.md](../../playbooks/api-security.md) · [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent jwt-inspect <outdir>`

位置参数：`<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

analyses[].weakSecret, analyses[].algNone

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authn/jwt-inspect.ts` → `src/domain/jwt.ts`
