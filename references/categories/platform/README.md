# 平台（platform）— 管道/证据/hunt

## Golden Path

| 场景 | 主命令链 | 何时不用 |
|---|---|---|
| 多目标 / 持续监控 | auto-batch → run-diff | — |
| 需要可复核证据 | save-evidence → evidence-bind → gen-report | — |

## 命令

- [auto](tools/auto.md) — deterministic pipeline (checkpoint resume, --fresh)
- [auto-batch](tools/auto-batch.md) — batch pipeline + summary (--notify URL)
- [run-diff](tools/run-diff.md) — diff two recon runs (attack-surface monitoring)
- [gen-report](tools/gen-report.md) — findings markdown report
- [save-evidence](tools/save-evidence.md) — content-addressed evidence blobs
- [evidence](tools/evidence.md) — evidence blob store
- [evidence-bind](tools/evidence-bind.md) — evidence binding lifecycle
- [exploration-graph](tools/exploration-graph.md) — exploration lineage graph
- [cold-graph](tools/cold-graph.md) — exploration graph compaction
- [retest](tools/retest.md) — finding retest lifecycle
- [export-findings](tools/export-findings.md) — findings csv/json/md/sarif export
- [scan-platform](tools/scan-platform.md) — native scan platform (projects/tasks/pipeline/assets)
- [hunt-begin](tools/hunt-begin.md) — open hunt loop (--max-rounds/--max-cost/--max-duration-min)
- [hunt-record](tools/hunt-record.md) — write host observations back (goals/facts/findings/assets)
- [hunt-overview](tools/hunt-overview.md) — read hunt state + snapshot ledger evidence
- [waf-adapt](tools/waf-adapt.md) — payload transport adaptation vs WAF (--in query|body|header|path)
- [oob-confirm](tools/oob-confirm.md) — OOB callback confirmation (interactsh)
- [smuggle-probe](tools/smuggle-probe.md) — request-smuggling differential
- [oidc-probe](tools/oidc-probe.md) — OAuth/OIDC/SAML config probe
- [cors](tools/cors.md) — CORS misconfiguration probe
- [cors-deep](tools/cors-deep.md) — CORS exploitability matrix (reflection × credentials, preflight)
- [ws-auth](tools/ws-auth.md) — WebSocket auth gap (anonymous upgrade, cross-origin, push; raw RFC6455)
- [graphql-deep](tools/graphql-deep.md) — GraphQL introspection + schema
- [mine-params](tools/mine-params.md) — hidden param mining (bucket bisection / remove-diff)
- [probe-params](tools/probe-params.md) — per-param differential probe (--max N)
- [pii-scan](tools/pii-scan.md) — PII/credential exposure scan over recorded traffic
- [replay-tamper](tools/replay-tamper.md) — replay recorded exchanges with tamper rules (--rules-file, --apply)
- [service-unauth](tools/service-unauth.md) — unauthenticated infra sweep (Redis/Docker/etcd/k8s/ES/prom/Nacos...)
- [actuator-exploit](tools/actuator-exploit.md) — Spring Actuator: env/heapdump secret mining + gateway SpEL RCE
- [admin-rce](tools/admin-rce.md) — post-login exploit (Tomcat WAR shell/Jenkins console/loot)
- [actuator-rce](tools/actuator-rce.md) — Jolokia sysprops/env-write/sessions/heap tokens
- [smuggle-exploit](tools/smuggle-exploit.md) — CL.TE/TE.CL smuggling into an admin bypass + h2c upgrade
- [app-api](tools/app-api.md) — replay app signed-request protocol (header/query/body placement, hmac/md5/sha, JSON/template material + response envelope decrypt)
