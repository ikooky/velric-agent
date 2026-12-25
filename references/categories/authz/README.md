# 授权（authz）— 越权与访问控制

## Golden Path

| 场景 | 主命令链 | 何时不用 |
|---|---|---|
| 两种以上角色 | auth-probe → idor-prescreen → idor-deep → role-matrix | 只有匿名时只跑 idor-prescreen |
| REST 参数对象 | mass-assign → signed-url → path-auth-bypass | — |

## 命令

- [auth-probe](tools/auth-probe.md) — anonymous vs auth access mapping
- [idor-prescreen](tools/idor-prescreen.md) — IDOR candidate prescreen
- [idor-deep](tools/idor-deep.md) — three-reference IDOR oracle probing (--write for write-IDOR)
- [authz-replay](tools/authz-replay.md) — authz differential replay (live-baseline verdicts)
- [role-matrix](tools/role-matrix.md) — cross-role access matrix (judged by core/verdict; expectation reconciliation)
- [role-escalate](tools/role-escalate.md) — privilege escalation params (role field injection differential)
- [mass-assign](tools/mass-assign.md) — mass-assignment sink probe (--fields a,b)
- [api-version](tools/api-version.md) — API version authz drift (v0..v4 downgrade leaks)
- [header-bypass](tools/header-bypass.md) — auth-header bypass variants (X-Original-URL etc.)
- [verb-matrix](tools/verb-matrix.md) — HTTP verb override matrix probe (judged by core/verdict; mutating verbs only with --allow-destructive)
- [graphql-authz](tools/graphql-authz.md) — GraphQL per-field authz differential
- [path-auth-bypass](tools/path-auth-bypass.md) — path-confusion filter bypass (20 vector matrix, soft-404 calibrated)
- [signed-url](tools/signed-url.md) — signed-URL enforcement (signature/expiry strip, key case, dot-segment)
