---
name: velric
description: |
  Web 应用攻击面测绘与越权检测工具链（velric-agent CLI，本仓库即 skill 根）。覆盖子域/端口/敏感路径/CORS/WAF 指纹侦察、
  SPA/MPA 接口枚举、无头运行时流量录制、前端权限树重建、鉴权面差分（authz-replay/role-matrix/IDOR/mass-assign）、
  JWT/GraphQL/Header/Verb 绕过、PII 与凭据泄漏扫描、移动端信封/签名/HLS。纯 Node 本地执行，无 LLM 依赖。
  触发关键词：攻击面测绘、接口枚举、越权、IDOR、未授权访问、水平垂直越权、参数探测、隐藏参数、
  权限树、流量录制、CORS、敏感路径、WAF 指纹、sourcemap 泄漏、JWT 攻击、GraphQL 鉴权、mass assignment、PII 扫描、
  移动端抓包重放、信封解密、签名 API、HLS 下载。
---

# velric-agent — Web 攻击面测绘工具链

130 条命令的无状态 CLI。每条命令只做一件事：读参数 → 打目标 → stdout 一份 JSON + `<outdir>/` 落产物。命令之间不共享状态，**跨命令的数据由你（宿主 agent）传**：上一条的产物路径就是下一条的输入。

## ACTION REQUIRED（读完后立刻执行）

1. `NOW`: 确认目标在授权测试范围内（本工具链仅用于已授权的安全测试）
2. `NOW`: 校验工具可用 —— `bash <repo>/bootstrap.sh --verify` 通过即就绪；未安装则 `git clone` 仓库后 `bash bootstrap.sh`
3. `NEXT`: 按下方路由表选 playbook，从它的阶段 1 开始；**不要**脱离 playbook 直接挑命令
4. `ACT`: 每条命令产物落各自的 `<outdir>/`，结论必须引用产物文件与真实状态码
5. `ACT`: 需要出网代理时所有命令共用 `--proxy URL` / `--proxy-pool FILE` / `--rps N` 全局限速

工具根目录 = 本仓库路径（记为 `$VELRIC`，命令一律 `node $VELRIC/scripts/velric-agent.mjs <subcommand>`，下文省略前缀）。

## 怎么用这个 skill

每条命令的 usage / flags / 输出字段 / exit 语义在 `references/categories/<group>/tools/<cmd>.md`。**先读 tools 页再调命令**，别凭 usage 字符串猜输出字段——判据字段名以 tools 页的 Output 段为准。

exit code 约定：**0 命中 / 1 运行无发现 / 2 用法错**。少数命令例外，tools 页 Exit 行标明。无参跑任何命令 → 打 usage + exit 2。

## 路由表（按目标信号选 playbook）

| 目标信号 | playbook | 第一批命令 |
|---|---|---|
| 只有域名 / 未知 | [external-attack-surface](references/playbooks/external-attack-surface.md) | fingerprint → subdomains → port-scan → coverage |
| SPA（Nuxt/Next/大 bundle） | [web-application#spa](references/playbooks/web-application.md#spa) → [api-security](references/playbooks/api-security.md) | harvest → runtime-config-leak → auth-probe |
| .git/.env/备份 可达 | [web-application#leak](references/playbooks/web-application.md#leak) | git-restore → backup-unpack → sqlite-read |
| 登录表单 | [authn](references/playbooks/authn.md) | user-enum → spray → cred-brute → 2fa-bypass |
| JWT / Bearer | [authn#jwt](references/playbooks/authn.md#jwt) + [api-security#jwt](references/playbooks/api-security.md#jwt) | jwt-inspect → jwt-attack → auth-probe |
| GraphQL | [api-security#graphql](references/playbooks/api-security.md#graphql) | graphql-deep → graphql-authz → graphql-batch |
| 两种以上角色 / 对象 ID | [api-security#idor](references/playbooks/api-security.md#idor) | auth-probe → idor-prescreen → idor-deep → role-matrix |
| 付费/积分/订单 | [business-logic](references/playbooks/business-logic.md) | entitlement-bypass → billing-tamper → race-probe |
| WAF 在位 | [transport#waf](references/playbooks/transport.md#waf) | waf-adapt 先行，`--rps` 降速 |
| CORS / 走私 / WebSocket / OIDC | [transport](references/playbooks/transport.md) | cors → smuggle-probe → ws-auth |
| Spring/Actuator/Redis/Docker | [backend-services](references/playbooks/backend-services.md) | actuator-exploit → service-unauth |
| APK/IPA/Flutter/抓包 | [mobile-application](references/playbooks/mobile-application.md) | flutter-analyze（--pp-file）→ envelope-break → app-api |
| ELF/WASM/DEX/Electron | [binary-reverse](references/playbooks/binary-reverse.md) | elf-analyze / wasm-analyze / asar-unpack |
| m3u8 / 加密响应信封 | [mobile-application#hls](references/playbooks/mobile-application.md#hls) / [#envelope](references/playbooks/mobile-application.md#envelope) | hls-chain / envelope-break |
| 多目标 / 持续监控 / 出报告 | [reporting-workflow](references/playbooks/reporting-workflow.md) | auto-batch → run-diff → gen-report |
| 带参数的端点（任何来源） | [web-application#injection](references/playbooks/web-application.md#injection) | sqli-probe → nosqli-probe → ssti-probe |

每个 playbook 有阶段（做什么 → 哪条命令 → 看哪个字段 → 什么结果证伪）、Depth Enforcement（本场景必须填满的矩阵）、Stop When（可勾选清单）。**Stop When 不满足不结束。**

## 四档模式

- **assist**：单命令问答。读 `references/categories/<group>/tools/<cmd>.md`，给 usage + 输出字段 + exit 语义，不跑。
- **playbook**：单场景按 Workflow 走到底，Stop When 不满足不结束。
- **hunt**：`hunt-begin <goal> <outdir>` 拿 `runId` → 侦察命令带 `--run-id <runId> --observation-ledger-root <outdir>` 产生台账回执 → `hunt-record <outdir> --record-file F` 写回观察（facts/findings 须有回执支撑，否则 drop）→ `hunt-overview <outdir>` 读态势。打法见 [reporting-workflow#hunt](references/playbooks/reporting-workflow.md#hunt)。
- **interact**：陪打。用户给一步，你看产物给下一步（仍按路由表切 playbook）。

## 命令索引

9 组，每组 README 有 Golden Path（场景 → 主命令链 → 何时不用）和本组命令列表：

- [侦察 recon](references/categories/recon/README.md) — 资产与面测绘
- [内容 content](references/categories/content/README.md) — 抓取与语料
- [运行时 runtime](references/categories/runtime/README.md) — 浏览器与协议
- [逆向 reverse](references/categories/reverse/README.md) — 静态与指令层
- [注入 inject](references/categories/inject/README.md) — 语法与参数
- [认证 authn](references/categories/authn/README.md) — 凭证与令牌
- [授权 authz](references/categories/authz/README.md) — 越权与访问控制
- [业务逻辑 logic](references/categories/logic/README.md) — 值域与竞争
- [平台 platform](references/categories/platform/README.md) — 管道/证据/hunt

`velric-agent help` 列全部 130 条 usage。已验证的命令链（trigger → steps → 成功判据 → 阴性对照）见 [references/exploitation-chains.md](references/exploitation-chains.md)。

## 门禁（不可绕过）

1. 观察台账反幻觉闸门：叙述的事实/PoC URL 必须来自台账真实记录，状态码一致，否则 drop
2. 响应状态码必须真实可见才可写入结论；软 404 页面不得当作命中（paths/dir-fuzz 已做校准，`evidence` 里标 ambiguous 的不算）
3. 所有输出到 report 的条目须带证据（文件/URL/状态码）
4. 诚实报告：各阶段数量、未覆盖模块、每条结论的来源（静态/运行时/合并）
5. 预筛类结果 = 候选，不是实锤：`secrets` / `dom-sinks` / `idor-prescreen` 的 `candidates` / `analyze-gates` 须复核后才可升级
6. 差分类命令的 2xx 不是证据：要求**与基线不同**；302→login 不是 allowed（judge 已排除，但你写结论时也要看 `evidence`）

## 任务完成自检（声称完成前 MUST 通过）

- [ ] 每条结论都有产物文件 + 真实状态码支撑（不是"应该存在"）
- [ ] 当前 playbook 的 Stop When 全部勾上，或写明哪条为何不满足
- [ ] 矩阵类（端点×角色）无空格；空格有原因（WAF / 超时 / 无凭据）
- [ ] 预筛类结论标注"候选"，未当实锤
- [ ] WAF 在位时已降速降并发（fingerprint 命中 → --rps 全局限速）
- [ ] exit 1 的命令记为"跑了无发现"，不是"没跑"
