# service-unauth

platform · unauthenticated infra sweep (Redis/Docker/etcd/k8s/ES/prom/Nacos...)

**Playbooks**: [backend-services.md](../../playbooks/backend-services.md)

## Usage

`velric-agent service-unauth <host> <outdir> [--services ids] [--ports redis=N]`

位置参数：`<host>` `<outdir>`

可选 flags：`--services ids` `--ports redis=N`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

findings[].state

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/platform/service-unauth.ts` → `src/domain/serviceUnauth.ts`
