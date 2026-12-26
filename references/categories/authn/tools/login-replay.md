# login-replay

authn · login + cookie export

**Playbooks**: [authn.md](../../playbooks/authn.md)

## Usage

`velric-agent login-replay <url> <u> <p> <outdir>`

位置参数：`<url>` `<u>` `<p>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

formFound, submitted, authenticated, authEvidence, landedUrl

**Exit**: always 0; acceptance is per-item

## Handler

`src/commands/authn/login-replay.ts` → `src/domain/loginReplay.ts`
