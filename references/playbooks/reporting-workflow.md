<a id="reporting-workflow"></a>
# 报告与工作流 Playbook

hunt 循环、自动管道、证据绑定、导出。什么信号进来：需要可复核的证据链、多目标对比、持续监控。

## Inputs

- 本轮所有 `<outdir>/`；`--run-id` 绑定的观察台账（`--observation-ledger-root`）
- 报告输入 `report.json`（`gen-report` 的格式）

## Workflow

<a id="hunt"></a>
### 阶段 1 — 开 hunt
先开循环再跑侦察命令，这样每个请求都有台账回执。
→ [`velric-agent hunt-begin <goal> <outdir>`](../categories/platform/tools/hunt-begin.md) `(unverified)`
   判据：`goal, runId, version, driverPlaybook, next, budget`
   `runId` 带进后面每个命令的 `--run-id`；`budget.maxSteps` 控制轮数
   侦察命令跑完后：
→ [`velric-agent hunt-record <outdir> --record[-file] F`](../categories/platform/tools/hunt-record.md) `(unverified)`
   判据：`graph, accepted, dropped, dropReasons, budgetExceeded`；0 on success, 2 on usage
→ [`velric-agent hunt-overview <outdir>`](../categories/platform/tools/hunt-overview.md) `(unverified)`
   判据：`hash, bytes, overview, goalsMet, goalsTotal, ledgerEntries`；0 on success, 2 on usage
   `hunt-record` 的反幻觉闸门：写回的观察必须在台账里有真实记录且状态码一致，否则 drop
   `hunt-overview` 读态势 + 台账证据快照；exit 恒 0

<a id="auto"></a>
### 阶段 2 — 自动管道
→ [`velric-agent auto <seed> <outdir>`](../categories/platform/tools/auto.md) `(unverified)`
   判据：`stages, reportPath, artifactCounts`
→ [`velric-agent auto-batch <seeds.txt> <outdir>`](../categories/platform/tools/auto-batch.md) `(unverified)`
   判据：`note, targets, summary`
→ [`velric-agent run-diff <oldDir> <newDir>`](../categories/platform/tools/run-diff.md) `(unverified)`
   判据：`addedApi, removedApi, addedRoutes, addedParams, assetsDelta, summary`
   `auto` 是确定性管道（`stages` 固定顺序，checkpoint 断点续跑）；不是"智能"，别指望它替代 playbook
   `auto-batch` 多目标；`run-diff` 对比两轮 `added / removed / changed`，持续监控用

<a id="evidence"></a>
### 阶段 3 — 证据
→ [`velric-agent save-evidence <items.json> <outdir>`](../categories/platform/tools/save-evidence.md) `(unverified)`
   判据：`charAt, charCodeAt, concat, indexOf, lastIndexOf, localeCompare`
→ [`velric-agent evidence <dir> <action>`](../categories/platform/tools/evidence.md) `(unverified)`
   判据：`per subcommand`；CRUD over subcommands; 0 on success, 2 on usage
→ [`velric-agent evidence-bind <dir> <action>`](../categories/platform/tools/evidence-bind.md) `(unverified)`
   判据：`bindings[].findingId, version`；0 on success, 2 on usage
→ [`velric-agent retest <dir> <action>`](../categories/platform/tools/retest.md) `(unverified)`
   判据：`per subcommand`；CRUD over subcommands; 0 on success, 2 on usage
   `save-evidence` 按 sha256 寻址存 blob；`evidence` 是 CRUD（put / get / entries）
   `evidence-bind` 把 finding 绑到 blob（`bindings[].findingId`）；没绑证据的 finding 不进报告
   `retest` 是 finding 生命周期（open → retested → fixed / still-open）

<a id="graphs"></a>
### 阶段 4 — 图
→ [`velric-agent asset-graph <dir> <action>`](../categories/recon/tools/asset-graph.md) `(unverified)`
   判据：`per subcommand`；CRUD over subcommands; 0 on success, 2 on usage
→ [`velric-agent exploration-graph <dir> <action>`](../categories/platform/tools/exploration-graph.md) `(unverified)`
   判据：`per subcommand`；CRUD over subcommands; 0 on success, 2 on usage
→ [`velric-agent cold-graph <dir> <action>`](../categories/platform/tools/cold-graph.md) `(unverified)`
   判据：`graph, expanded[]`
   `asset-graph` 资产节点 + 边；`exploration-graph` 探索覆盖；`cold-graph` 是 `coldAfterRounds` 轮没碰的资产（`expanded[]`）

<a id="export"></a>
### 阶段 5 — 导出
→ [`velric-agent gen-report <report.json> <outdir>`](../categories/platform/tools/gen-report.md) `(unverified)`
   判据：`charAt, charCodeAt, concat, indexOf, lastIndexOf, localeCompare`
→ [`velric-agent export-findings <f> <dir> <fmt>`](../categories/platform/tools/export-findings.md) `(unverified)`
   判据：`files[] (csv/json/md/sarif paths)`；0 on success, 2 on usage
→ [`velric-agent pii-scan <recordRoot> <outdir>`](../categories/platform/tools/pii-scan.md) `(unverified)`
   判据：`exposures[], credentialPairs[]`
→ [`velric-agent replay-tamper <recordRoot> <outdir>`](../categories/platform/tools/replay-tamper.md)
   判据：`accepted[]`
→ [`velric-agent scan-platform <dir> <action>`](../categories/platform/tools/scan-platform.md) `(unverified)`
   判据：`per subcommand`；CRUD over subcommands; 0 on success, 2 on usage
   `gen-report` 读 `report.json` 出报告；`export-findings` 出 `files[]`（csv / json / md / sarif）
   `pii-scan` 读 `traffic.ndjson` 找 `exposures[]` / `credentialPairs[]`——这是报告里的 PII 段
   `replay-tamper` 读录制流量重放并篡改，`accepted[]` 是服务端接受的篡改；属"报告前最后一遍验证"
   `scan-platform` 是原生扫描簿记（project / task CRUD），exit 2 = 用法错

## Depth Enforcement

- 报告里每条 finding 必须有 `evidence-bind` 绑定的 blob；没绑的不写
- `hunt-record` 被 drop 的观察不要手改台账，回去重跑命令
- 导出前跑一遍 `retest` 把已修的标掉

## Cross-References

- `pii-scan` 的凭据对 → [authn](authn.md) 阶段 2
- `replay-tamper` 的 `accepted[]` → [api-security](api-security.md) 阶段 4（mass-assign 同类）
- `run-diff` 的新增资产 → 回 [external-attack-surface](external-attack-surface.md) 阶段 2

## Expected Artifacts

- `<outdir>/report.json` + `gen-report` 产物
- `<outdir>/evidence/` — blob 存储 + bindings
- `<outdir>/exports/` — 四种格式

## Stop When

- [ ] 每条 finding 有 blob hash + 状态码
- [ ] `retest` 跑过，状态已更新
- [ ] 四种导出格式都生成（或标明只要哪几种）
