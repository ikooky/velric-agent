# asar-patch

reverse · asar text patch + repack (license-check crack)

**Playbooks**: [binary-reverse.md](../../playbooks/binary-reverse.md)

## Usage

`velric-agent asar-patch <app.asar> <out.asar> --patches-file F`

位置参数：`<app.asar>` `<out.asar>`

必填 flags：`--patches-file`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

toLocaleString, pop, push, concat, join, reverse

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/reverse/asar-patch.ts` → `src/domain/asarPatch.ts`
