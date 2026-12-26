# upload-probe

logic · file-upload surface (11 vectors, exec-risk + stored URL)

**Playbooks**: [business-logic.md](../../playbooks/business-logic.md)

## Usage

`velric-agent upload-probe <url> <outdir>`

位置参数：`<url>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

dangerous[]

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/logic/upload-probe.ts` → `src/domain/uploadProbe.ts`
