# perm-tree

runtime · permission tree rebuild (--role NAME)

**Playbooks**: [web-application.md](../../playbooks/web-application.md)

## Usage

`velric-agent perm-tree <jsdir> <outdir>`

位置参数：`<jsdir>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

authSourceFile, entries, codes, treeRoots, tree, mode

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/runtime/perm-tree.ts` → `src/application/permTreeService.ts`
