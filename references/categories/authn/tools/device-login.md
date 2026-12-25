# device-login

authn · anonymous device-registration login probe (unlimited account minting) — signed logins supported

**Playbooks**: [authn.md](../../playbooks/authn.md) · [mobile-application.md](../../playbooks/mobile-application.md)

## Usage

`velric-agent device-login <loginUrl> <outdir> [--body-template T] [--extra-body[-file] J] [--sign-scheme[-file] J] [--cipher-key K]`

位置参数：`<loginUrl>` `<outdir>`

可选 flags：`--body-template T` `--extra-body[-file` `--sign-scheme[-file` `--cipher-key K`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

working[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/cli/groups/authn.ts` → `src/domain/deviceLogin.ts` → `src/domain/signing.ts`
