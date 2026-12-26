# graphql-authz

authz · GraphQL per-field authz differential

**Playbooks**: [api-security.md](../../playbooks/api-security.md)

## Usage

`velric-agent graphql-authz <endpoint> <schemaFile> <outdir>`

位置参数：`<endpoint>` `<schemaFile>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

unauthed[], lowPriv[].dataLeak

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/authz/graphql-authz.ts` → `src/domain/graphqlAuthz.ts`
