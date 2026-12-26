<p align="center">
  <img src="assets/velric-lockup-horizontal.png" alt="velric" width="420">
</p>

Agent 自主渗透测试工具包 —— Web 应用攻击面测绘。覆盖子域/端口/敏感路径/CORS/WAF 指纹的纵深侦察，SPA/MPA 接口枚举，无头浏览器运行时流量录制，前端权限树重建，鉴权面测绘与凭据分析。提供纯 CLI 形态与 agent skill 包（skills/velric/）。仅用于已授权的安全测试。

## 功能

130 条命令按 9 组列在 `references/categories/`（与 `velric-agent help` 同源，由 `scripts/gen-command-docs.ts` 生成）：

- [侦察 recon](references/categories/recon/README.md) — 资产与面测绘
- [内容 content](references/categories/content/README.md) — 抓取与语料
- [运行时 runtime](references/categories/runtime/README.md) — 浏览器与协议
- [逆向 reverse](references/categories/reverse/README.md) — 静态与指令层
- [注入 inject](references/categories/inject/README.md) — 语法与参数
- [认证 authn](references/categories/authn/README.md) — 凭证与令牌
- [授权 authz](references/categories/authz/README.md) — 越权与访问控制
- [业务逻辑 logic](references/categories/logic/README.md) — 值域与竞争
- [平台 platform](references/categories/platform/README.md) — 管道/证据/hunt

每组 README 有 Golden Path（场景 → 主命令链 → 何时不用），每条命令有 `tools/<cmd>.md`（usage / flags / 输出字段 / exit 语义 / 代码路径）。场景打法见 `references/playbooks/`。

## 命令面

所有命令经 `velric-agent help` 列出；`auto` 管道与 hunt 循环在进程内消费簿记子命令(asset-graph/exploration-graph/traffic-query/retest)。方法论全文见 `skills/velric/references/workflow.md`。


## 安装

要求 Node ≥ 22;`runtime` 需要系统 Chromium(`--chromium` 或 `VELRIC_CHROMIUM`)。

```bash
git clone https://github.com/ikooky/velric-agent.git
cd velric-agent
bash bootstrap.sh
node scripts/velric-agent.mjs <command>
```

`bootstrap.sh` 一条命令完成：Node ≥ 22.13 检查（缺则给出安装指引）→ 运行时依赖安装 → 自验证（`help` 命令矩阵完整性）。零构建：CLI 直接从 TypeScript 源码运行（Node 原生类型剥离）。`--verify` 只验不装。

## CLI

```bash
velric-agent auto <target> <outdir> --chromium /usr/bin/chromium
velric-agent subdomains <domain> <outdir>
velric-agent port-scan <host> <outdir>
velric-agent paths <baseUrl> <outdir>
velric-agent auth-probe <api_merged.txt> <outdir> [--cookie STR]
velric-agent authz-replay <recordRoot> <outdir> --roles-file roles.json
velric-agent pii-scan <recordRoot> <outdir>
velric-agent harvest <baseUrl> <outdir>
velric-agent runtime <baseUrl> <outdir> --chromium <path>
velric-agent help
```

## Skill 接入（agent 宿主）

仓库根即 skill 根：`SKILL.md` 是入口（触发关键词 + ACTION REQUIRED + 命令矩阵 + 门禁与自检），`references/` 是方法论与已验证链。

- `SKILL.md` — 入口
- `references/workflow.md` — Phase 0-5 侦察方法论（阶段依赖与门禁）
- `references/exploitation-chains.md` — 已验证的命令链（trigger → steps → 成功判据 → 阴性对照）

把整个仓库放进宿主的技能目录即可；工具面全部是 `velric-agent <subcommand>` CLI 命令，无协议层依赖。

## 免责声明

本项目仅供安全研究与**已获得书面授权**的安全测试使用。使用者必须：

- 在测试前确保已获得目标系统所有者的明确授权；
- 遵守所在地的法律法规，不得用于任何非法用途；
- 自行承担使用本工具产生的一切后果。

作者不对任何因滥用、误用或未经授权使用本工具造成的损失负责。下载或使用本工具即视为已阅读并同意本声明。

## License

[MITNC-1.1](https://github.com/the-shop/mitnc) (MIT + No Capture)。`NC` = No Capture，非 NonCommercial：对非排除方保留 MIT 全部权限（含商业使用）；仅对「训练于公开作品却封锁公众研究或 VIP 门控前沿模型」的实体保留权利。
