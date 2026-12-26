# admin-rce

platform · post-login exploit (Tomcat WAR shell/Jenkins console/loot)

**Playbooks**: [backend-services.md](../../playbooks/backend-services.md)

## Usage

`velric-agent admin-rce <baseUrl> <panel> <user> <pass> <outdir> [--command id]`

位置参数：`<baseUrl>` `<panel>` `<user>` `<pass>` `<outdir>`

可选 flags：`--command id`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

authenticated

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/admin-rce.ts` → `src/domain/adminRce.ts`
