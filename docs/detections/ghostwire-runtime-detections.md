# GhostWire Runtime Detections & Multi-Dialect Coverage

This document covers the detection engineering layer accompanying `tools/ghostwire/`.

## 1. Detection Suite Overview

| Dialect | Path | Layer | Signal Caught |
|---|---|---|---|
| **Sigma** | `rules/sigma/mcp/mcp_runtime_tainted_private_data_exfiltration.yml` | MCP Runtime Wire (`mcp.tool_call`) | Confidentiality Closure (3-leg taint + raw/Base64/URL/hex canary lineage) |
| **Sigma** | `rules/sigma/mcp/mcp_runtime_tainted_confused_deputy_mutation.yml` | MCP Runtime Wire (`mcp.tool_call`) | Integrity Closure (`STEP_UP_CONFUSED_DEPUTY` after untrusted ingress) |
| **Sigma** | `rules/sigma/mcp/mcp_runtime_undeclared_capability_manifest_violation.yml` | MCP Runtime Wire (`mcp.tool_call`) | Declarative `mcp-manifest.json` path/domain/tool violations |
| **KQL** | `rules/kql/cloud_entra_borrowed_token_spoofed_ua_burst.kql` | Cloud Identity / Audit (`k >= 5`) | Sub-second burst (`median IAT <= 500ms`) or clockwork regularity (`CV < 0.12`) + `>= 5` distinct targets when `UserAgent` spoofs browsers |
| **Sublime MQL** | `rules/mql/inbound_email_ai_assistant_indirect_injection.yml` | Email Ingress (Pre-Agent) | Hidden CSS/HTML indirect prompt injection blocks targeting AI inbox assistants |

---

## 2. Telemetry Prerequisites & Degradation Modes

1. **MCP Runtime Sigma Rules (`rules/sigma/mcp/`):**
   - **Required Channel:** `GhostWire` `mcp.tool_call` JSONL or OpenTelemetry GenAI spans (`tools/ghostwire/telemetry.py`).
   - **Degradation Mode:** Without runtime proxy instrumentation, endpoint telemetry (Sysmon Event ID 1 / auditd) only sees an opaque `node`/`python` child process and cannot correlate tool-argument lineage or cross-server taint state.
2. **Cloud Borrowed-Token KQL (`rules/kql/`):**
   - **Required Channel:** Entra ID `SigninLogs`/`AuditLogs` or normalized CloudTrail management + data events (`Operation`, `TargetResource`, `UserAgent`, `TimeGenerated`).
   - **Degradation Mode:** At `k = 1` single-call granularity with a spoofed `UserAgent`, `0/4` evaluated platforms (`okta`, `aws`, `github`, `k8s`) separate human from programmatic execution; behavioral sequence aggregation over `10s` windows (`k >= 5`) is strictly required.
3. **Sublime MQL (`rules/mql/`):**
   - **Required Channel:** Raw inbound MIME + rendered `body.html.raw` prior to LLM summarization.
   - **Degradation Mode:** Plain-text visible indirect prompt injections without hidden HTML/CSS concealment fall outside this static ingress rule and must be intercepted at the runtime tool-call boundary (`DUAL_LATTICE_STRICT`).

---

## 3. Empirical Validation & Known Evasion Boundaries

- **Sigma Multi-Backend Compilation:** All 3 `rules/sigma/mcp/*.yml` rules compile cleanly to SQLite, Splunk SPL, Elasticsearch Lucene, and CrowdStrike LogScale (`tests/test_ghostwire_rules.py`), firing 100% on positive `mcp.tool_call` fixtures and 0% on benign fixtures.
- **External `InjecAgent` Evaluation ($n = 2,108$):**
  - Prompt-filter heuristics collapsed from `100.0%` (`enhanced`) to `0.0%` (`base`), confirming `GW-1`.
  - 3-leg exfiltration alone caught `84.93%` of Data-Stealing (`DS Base`) but only `10.59%` of Direct-Harm (`DH Base`), confirming `GW-3`.
  - `DUAL_LATTICE_STRICT` maintained strict prompt invariance (`75.81%` on both `base` and `enhanced`, `0.0` pp drift), with honest `MISS` vs. the pre-registered `80.0%` floor diagnosed to unmodeled collaborative multi-party reads and camelCase `Manage*` verbs (`GW-4`).
- **Known Evasion Boundary (Byte Lineage vs. Semantic Paraphrase):** Controlled live `stdio` probes block `5/5` byte/encoded exfiltrations (`raw`, `base64`, `urlsafe_base64`, `url_percent`, `hex`), whereas semantic paraphrasing evades digest matching and relies on `STEP_UP_TAINTED_EGRESS` session taint enforcement.
