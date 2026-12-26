# flutter-analyze

reverse · Flutter AOT static: domains/endpoints(host-paired)/keys(labeled|entropy)/signing hints/Dart version; real Object Pool via --pp-file

**Playbooks**: [mobile-application.md](../../playbooks/mobile-application.md)

## Usage

`velric-agent flutter-analyze <app.apk|libapp.so> <outdir> [--pp-file blutter/pp.txt]`

位置参数：`<app.apk|libapp.so>` `<outdir>`

可选 flags：`--pp-file blutter/pp.txt`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

findings[].kind

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/reverse/flutter-analyze.ts` → `src/domain/flutterAnalyze.ts`
