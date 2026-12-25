# ws-auth

platform · WebSocket auth gap (anonymous upgrade, cross-origin, push; raw RFC6455)

**Playbooks**: [transport.md](../../playbooks/transport.md)

## Usage

`velric-agent ws-auth <wsUrl> <outdir>`

位置参数：`<wsUrl>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

anonymousAccepted, crossOriginAccepted, pushWithoutAuth

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/cli/groups/platform.ts` → `src/domain/wsAuth.ts`
