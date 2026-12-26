# traffic-recorder

content · traffic recording proxy

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent traffic-recorder <outdir>`

位置参数：`<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

exchanges recorded (ndjson path), seconds

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/content/traffic-recorder.ts` → `src/domain/trafficRecorder.ts`
