# 注入（inject）— 语法与参数

## Golden Path

| 场景 | 主命令链 | 何时不用 |
|---|---|---|
| 有参数的端点 | sqli-probe → nosqli-probe → ssti-probe | 参数来自 mine-params 时先 probe-params 看是否被接收 |
| JSON/反序列化入口 | deser-surface → proto-pollute | — |

## 命令

- [sqli-probe](tools/sqli-probe.md) — SQL injection differential (error/boolean/time blind/auth-bypass)
- [nosqli-probe](tools/nosqli-probe.md) — NoSQL operator injection ($ne/$gt/$regex/$where, type juggling)
- [ldap-probe](tools/ldap-probe.md) — LDAP injection (wildcard/filter-widening/boolean-OR, row divergence)
- [ssti-probe](tools/ssti-probe.md) — SSTI canary arithmetic (11 engine grammars, 49-reflection verdict)
- [proto-pollute](tools/proto-pollute.md) — prototype pollution vectors (__proto__/constructor, JSON body)
- [hpp-probe](tools/hpp-probe.md) — HTTP parameter pollution (duplicate/array/comma strategies)
- [redirect-traverse](tools/redirect-traverse.md) — open redirect + path traversal encodings (Location analysis, passwd oracle)
- [deser-surface](tools/deser-surface.md) — deserialization surface (Java/PHP/pickle/YAML, ViewState MAC)
