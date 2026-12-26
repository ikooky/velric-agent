# graphql-batch

logic · GraphQL depth/alias-bombing limit measurement

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent graphql-batch <endpoint> <outdir>`

位置参数：`<endpoint>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

unboundedDepth, unboundedAliases

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/logic/graphql-batch.ts` → `src/domain/graphqlBatch.ts`
