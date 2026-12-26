# hash-crack

authn · identify + dictionary/rule crack (md5/sha/scrypt/pbkdf2)

**Playbooks**: [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent hash-crack <hash[,hash]|file> <outdir> [--wordlist-file F]`

位置参数：`<hash[,hash]|file>` `<outdir>`

可选 flags：`--wordlist-file F`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

cracked[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authn/hash-crack.ts` → `src/domain/hashCrack.ts`
