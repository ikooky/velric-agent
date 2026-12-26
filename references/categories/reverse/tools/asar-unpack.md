# asar-unpack

reverse · Electron asar extract + license-check localization

**Playbooks**: [binary-reverse.md](../../playbooks/binary-reverse.md)

## Usage

`velric-agent asar-unpack <app.asar> <outdir> [--list-only]`

位置参数：`<app.asar>` `<outdir>`

可选 flags：`--list-only`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

findings[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/reverse/asar-unpack.ts` → `src/domain/asarUnpack.ts`
