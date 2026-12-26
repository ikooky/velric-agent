# AGENTS.md — 设计原理

给改这个仓库的人（或 agent）看。宿主 agent 跑工具时不需要读本文件，读 `SKILL.md`。

## 这个仓库是什么

一个 skill。仓库根 = skill 根：`SKILL.md` 是入口，`references/` 是方法论，`src/` 是它的脚本。没有单独的"skill 包"目录——不要把 `SKILL.md` 挪进子目录，也不要在 README 里复制命令表。

## 目录与依赖方向

```
src/core/         基础：http / verdict(judge, classifyResponse) / baseline / signing / artifacts / storage / ledger / rawTunnel
src/strategies/   可复用循环：differential（变体差分）/ discovery（候选探测）/ authzMatrix（端点×角色）/ credential（逐 pair）
                  + 编排：auto / batch / huntDriver / runDiff / checkpoint
src/domain/       每条命令独有的探测逻辑（一个命令一个模块；被别的模块复用的解析器也在这里）
src/commands/     每条命令一个文件 ≤60 行：usage / desc / 参数拼装 / 输出形状 / exit code
src/cli/          registry（扫 commands/）/ command() / meta（playbooks、outputs、exitNote）/ dispatch
```

依赖只许向下：commands → domain → strategies → core。domain 不 import commands；core 不 import 任何上层。

为什么 domain 还在：判定只有一份（judge）、循环只有四份（strategies）之后，剩下的 domain 文件不是重复骨架，是每条命令自己的探测逻辑——它必须住在某处。塞进 4 个 strategies 文件会让它们变成几千行的杂物间，塞进 commands 会破 ≤60 行。

## 无状态契约

每条命令：读参数 → 打目标 → stdout 一份 JSON + `<outdir>/` 落产物。**不写任何跨命令的状态文件**。原因：命令之间互读产物（`gates_report.json` / `permissions_tree.json` / `traffic.ndjson`）是显式的路径传递，宿主 agent 知道每条数据从哪来到哪去；一旦有隐式状态（profile / 上次结果缓存），结论就不可复现，重跑和审计都做不到。

hunt 的观察台账（`--run-id` + `--observation-ledger-root`）是唯一例外，且它是**追加式证据**不是状态：`hunt-record` 写回的观察必须在台账里有真实记录，否则 drop。

## exit code

0 命中 / 1 运行无发现 / 2 用法错。探测类命令的 handler 最后一行是命中数组的长度判定；测绘 / 产出类（枚举、反汇编、报告）恒 0。例外在 `src/cli/meta.ts` 的 `exitNote` 里写明，生成到 tools 页。

## 观察台账反幻觉闸门

差分类命令的结论靠"与基线不同"。没有台账时，agent 可以叙述一个从未发出的请求。台账记录每个出网请求 + 状态码，`hunt-record` 对照台账——叙述的 PoC URL 和状态码必须对得上，否则 drop。

## 预筛 = 候选

`secrets` 正则、`dom-sinks` 污点、`idor-prescreen` 的 `different-response`、`analyze-gates` 的守卫——这些是**候选**，输出里 `confidence: candidate` / `verdict: lead`。升级为实锤要过对应的确认命令（`idor-deep` / 手工复核）。playbook 的 Depth Enforcement 写死了哪些不升级。

## 四者同源

命令分组 = 代码里的 `GROUPS`（`src/cli/registry.ts`）= `references/categories/` 目录 = `velric-agent help` 的分节。加命令只改一处：handler 文件 + `src/cli/meta.ts` 的元数据，然后 `node scripts/gen-command-docs.ts --write`。

## 生成文档必须 `--check` 通过

`references/categories/<group>/README.md` 和 `tools/<cmd>.md` 是生成物，进 git。改了 usage / desc / meta 不重新生成 → `--check` exit 1 → `bootstrap.sh --verify` 失败 → 测试红。不要手改生成物。

`--check` 还校验：每条命令 ≥1 playbook 且锚点存在；handler 内的 `console.error("usage: …")` 与声明一致；`SKILL.md` 不含命令表行（入口只路由，不列命令）。

## 判定只有一份

`src/core/verdict.ts` 的 `judge()` 是所有命令的"这算不算命中"：soft-404 / login-redirect / deniedish-200 / shell-page / WAF 签名。模块只传阈值。差分循环只有一份：`src/strategies/differential.ts`。不套引擎的模块（原始 socket 帧 / 跨 probe 状态机 / canary 优先级）在文件头注释里写明原因。

## 公开仓库纪律

代码、提交信息、README、注释里不出现真实目标站名、不出现与目标相关的任何人名。测试用合成数据（mock server + 假 token）。
