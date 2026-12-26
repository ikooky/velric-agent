# graphql-deep

platform · GraphQL introspection + schema

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent graphql-deep <endpoint> <outdir>`

位置参数：`<endpoint>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

introspected, typeCount, queryCount, mutationCount, subscriptionCount, diff

**Exit**: always 0; introspection has no verdict

## Handler

`src/commands/platform/graphql-deep.ts` → `src/domain/graphqlDeep.ts`
