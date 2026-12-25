# 逆向（reverse）— 静态与指令层

## Golden Path

| 场景 | 主命令链 | 何时不用 |
|---|---|---|
| APK/IPA/Flutter | flutter-analyze（--pp-file）→ dex-analyze | 非 Flutter 应用用 dex-disasm |
| ELF/WASM/DEX/Electron | elf-analyze / wasm-analyze / asar-unpack | — |

## 命令

- [vm-analyze](tools/vm-analyze.md) — JS VM interpreter static reverse (opcode table, dispatch, state slots)
- [dom-sinks](tools/dom-sinks.md) — DOM-XSS taint chain scan
- [analyze-gates](tools/analyze-gates.md) — auth-gate static analysis
- [elf-analyze](tools/elf-analyze.md) — ELF static analysis (sections/symbols/hardening/imports)
- [wasm-analyze](tools/wasm-analyze.md) — WASM static analysis (imports/exports/symbol recovery)
- [dex-analyze](tools/dex-analyze.md) — DEX static analysis (strings/classes/methods/URLs)
- [wasm-disasm](tools/wasm-disasm.md) — full WASM disassembly (all opcodes, callgraph)
- [dex-disasm](tools/dex-disasm.md) — Dalvik bytecode disassembly (smali-level, string xrefs)
- [x86-disasm](tools/x86-disasm.md) — x86 ELF instruction-level disassembly (capstone-wasm optional)
- [asar-unpack](tools/asar-unpack.md) — Electron asar extract + license-check localization
- [asar-patch](tools/asar-patch.md) — asar text patch + repack (license-check crack)
- [flutter-analyze](tools/flutter-analyze.md) — Flutter AOT static: domains/endpoints(host-paired)/keys(labeled|entropy)/signing hints/Dart version; real Object Pool via --pp-file
