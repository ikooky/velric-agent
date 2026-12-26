# hls-chain

runtime · HLS capability chain: playlist + key rotation + fMP4 init + segment decrypt (TS sync / fMP4 box verified); --all resumable full download + concat list

**Playbooks**: [mobile-application.md](../../playbooks/mobile-application.md)

## Usage

`velric-agent hls-chain <gateway-{PATH}|url> <playlistPath|url> <outdir> [--key-url U] [--token T] [--max-segments 2 | --all] [--no-probe-arbitrary]`

位置参数：`<gateway-{PATH}|url>` `<playlistPath|url>` `<outdir>`

可选 flags：`--key-url U` `--token T` `--max-segments 2 | --all` `--no-probe-arbitrary`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

decrypted[].syncOk

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/runtime/hls-chain.ts` → `src/domain/hlsChain.ts`
