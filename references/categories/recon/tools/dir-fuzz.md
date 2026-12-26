# dir-fuzz

recon · wordlist fuzzing

**Playbooks**: [external-attack-surface.md](../../playbooks/external-attack-surface.md)

## Usage

`velric-agent dir-fuzz <outdir> (--url URL [--wordlist-file F] | --preset sensitive|backups --base URL)`

位置参数：`<outdir>`

可选 flags：`--wordlist-file F` `--preset` `--base`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

hits[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/recon/dir-fuzz.ts` → `src/domain/pathProbe.ts` → `src/domain/backupFind.ts` → `src/domain/dirFuzz.ts`
