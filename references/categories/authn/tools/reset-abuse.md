# reset-abuse

authn · static security-answer takeover (spray → reset → login proof)

**Playbooks**: [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent reset-abuse <resetUrl> <loginUrl> <outdir>`

位置参数：`<resetUrl>` `<loginUrl>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

takeover, acceptedAnswers[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authn/reset-abuse.ts` → `src/domain/resetAbuse.ts`
