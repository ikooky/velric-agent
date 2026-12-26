# analyze-gates

reverse · auth-gate static analysis

**Playbooks**: [binary-reverse.md](../../playbooks/binary-reverse.md)

## Usage

`velric-agent analyze-gates <jsDir> <outdir>`

位置参数：`<jsDir>` `<outdir>`

通用：--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR

## Output

renderGate, interceptorGate, contentGate, suggestedConfig, storageCandidates, evidence

**Exit**: 0 命中 / 1 运行无发现 / 2 用法错

## Handler

`src/commands/reverse/analyze-gates.ts` → `src/domain/gates.ts`
