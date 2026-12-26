# traffic-query

content · traffic search/get

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent traffic-query <dir> <action>`

位置参数：`<dir>` `<action>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

per subcommand (list / filter)

**Exit**: 0 on success, 2 on usage

## Handler

`src/commands/content/traffic-query.ts` → `src/domain/trafficRecorder.ts`
