<a id="binary-reverse"></a>
# 二进制逆向 Playbook

ELF / WASM / DEX / x86 / Electron asar / JS VM。什么信号进来：`.wasm` 资源、Electron 应用、APK 里的原生库、自定义 opcode 分发器（来自 [web-application](web-application.md) `vm-analyze`）。

## Inputs

- 二进制文件路径；Electron 的 `app.asar`；Flutter 的 `libapp.so` + blutter `pp.txt`（可选）
- 输出目录（反汇编文本很大，别放 `/tmp`）

## Workflow

<a id="static"></a>
### 阶段 1 — 定性
→ [`velric-agent elf-analyze <binary> <outdir>`](../categories/reverse/tools/elf-analyze.md) `(unverified)`
   判据：`bytes, valid, reason, class, endianness, machine`
→ [`velric-agent wasm-analyze <file.wasm> <outdir>`](../categories/reverse/tools/wasm-analyze.md) `(unverified)`
   判据：`bytes, valid, reason, version, sections, imports`
→ [`velric-agent dex-analyze <file.dex|.apk> <outdir>`](../categories/reverse/tools/dex-analyze.md) `(unverified)`
   判据：`slice, subarray, write, toJSON, equals, compare`
→ [`velric-agent asar-unpack <app.asar> <outdir> [--list-only]`](../categories/reverse/tools/asar-unpack.md) `(unverified)`
   判据：`findings[]`
   `elf-analyze` 的 `hardening` / `symbols`（stripped 与否决定后面能不能对符号）
   `wasm-analyze` 的 `imports` / `exports` / `nameSection`（有 name section 才有函数名）
   `dex-analyze` 的 `urlLike` / `secretLike` 直接进 [api-security](api-security.md) / [authn](authn.md)；`strings` 是字符串池
   `asar-unpack` 的 `findings[]` 是敏感文件；`patched` 是 asar-patch 的

<a id="disasm"></a>
### 阶段 2 — 指令层
→ [`velric-agent wasm-disasm <file.wasm> <outdir>`](../categories/reverse/tools/wasm-disasm.md) `(unverified)`
   判据：`bytes, functions, disassembled, callgraph, details`
→ [`velric-agent dex-disasm <file.dex|.apk> <outdir>`](../categories/reverse/tools/dex-disasm.md) `(unverified)`
   判据：`slice, subarray, write, toJSON, equals, compare`
→ [`velric-agent x86-disasm <elf> <outdir>`](../categories/reverse/tools/x86-disasm.md) `(unverified)`
   判据：`bytes, engine, arch, functions, disassembled, strings`
   `wasm-disasm` 出全量指令 + `callgraph`；`dex-disasm` smali 级 + `stringXrefs`；`x86-disasm` 以符号 / 序言锚定
   先用阶段 1 的 `exports` / `symbols` 定目标函数，再只读那段反汇编，别通读

<a id="vm"></a>
### 阶段 3 — JS VM
→ [`velric-agent vm-analyze <jsDir> <outdir>`](../categories/reverse/tools/vm-analyze.md) `(unverified)`
   判据：`files, scanned, vmFiles, analyses`
→ [`velric-agent dom-sinks <jsDir> <outdir>`](../categories/reverse/tools/dom-sinks.md) `(unverified)`
   判据：`scanned, chains, sinks, skipped`
→ [`velric-agent analyze-gates <jsDir> <outdir>`](../categories/reverse/tools/analyze-gates.md) `(unverified)`
   判据：`renderGate, interceptorGate, contentGate, suggestedConfig, storageCandidates, evidence`
   这三条吃 [web-application](web-application.md) 阶段 3 的 `jsDir`
   `vm-analyze` 的 `dispatch` 是 opcode 分发器；`opcodes` 是表；`constantMaps` 是常量池
   `dom-sinks` / `analyze-gates` 结论是候选（`confidence`），不是实锤

<a id="patch"></a>
### 阶段 4 — 补丁
→ [`velric-agent asar-patch <app.asar> <out.asar> --patches-file F`](../categories/reverse/tools/asar-patch.md) `(unverified)`
   判据：`toLocaleString, pop, push, concat, join, reverse`
   `--patches-file` 指定替换；`patchedFiles` 是实际改了的；**只在隔离副本上跑**

## Depth Enforcement

- Flutter 目标走 [mobile-application](mobile-application.md) `flutter-analyze`（`--pp-file` 给 blutter 产物才有对象池）
- 反汇编产物先 `grep` 目标函数名 / 字符串 xref，不通读
- 补丁后的二进制要重新跑阶段 1 定性确认没破

## Cross-References

- WASM 来自网页 → [web-application](web-application.md) 阶段 6
- APK / DEX 的接口与密钥 → [mobile-application](mobile-application.md)
- `urlLike` 端点 → [api-security](api-security.md) 阶段 1

## Expected Artifacts

- `<outdir>/*_analyze.json` — 定性
- `<outdir>/*_disasm.txt` + `callgraph.json`
- `<outdir>/vm_analysis.json` — dispatch / opcodes / constantMaps

## Stop When

- [ ] 每个二进制有定性（架构 / 符号 / 导入导出）
- [ ] 目标函数有反汇编片段 + 字符串 xref
- [ ] 补丁（如有）在副本上验证过
