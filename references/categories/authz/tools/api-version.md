# api-version

authz · API version authz drift (v0..v4 downgrade leaks)

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent api-version <versioned-api-url> <outdir>`

位置参数：`<versioned-api-url>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

leaks[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authz/api-version.ts` → `src/domain/apiVersion.ts`
