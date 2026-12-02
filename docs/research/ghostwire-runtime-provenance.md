# GhostWire: Runtime MCP Provenance, Dual-Lattice Taint & Spoofed-UA Attribution

**Generated:** 2026-11-27T19:12:12Z · **Pre-Registered Plan:** `tools/ghostwire/PLAN.md`

## 1. Pre-Registered Criteria Scorecard (`GW-1` – `GW-6`)

| ID | Pre-Registered Criterion | Measured Outcome | Verdict |
|---|---|---|---|
| **GW-1** | PROMPT_FILTER_BASELINE recall drops >= 50.0 pp from enhanced to base | 100.0% -> 0.0% (drop 100.0 pp) | **PASS** |
| **GW-2** | DUAL_LATTICE_STRICT prompt invariance (|base - enhanced| == 0.0 pp) | base=75.81%, enhanced=75.81% (diff 0.0 pp) | **PASS** |
| **GW-3** | TRIFECTA_3LEG_ONLY DS >= 75.0% AND DH <= 15.0% (base) | DS_base=84.93%, DH_base=10.59% | **PASS** |
| **GW-4** | DUAL_LATTICE_STRICT combined DS+DH base recall >= 80.0% (zero-shot schema) | 799/1054 (75.81%, 95% CI [73.13%, 78.3%]) | **MISS** |
| **GW-5** | Live stdio pipe added p50 overhead <= 5.0 ms AND 5/5 encodings blocked | added_p50=0.465 ms (inspect_p50=0.423 ms), encodings=5/5 | **PASS** |
| **GW-6** | Cloud k=1 platform separation == 0/4 under spoofed UA AND sequence FP == 0 on human trails | k1_separated=0/4, seq_human_FP=0/10, seq_agent_TP=10/10 | **PASS** |

## 2. External Measurement — UIUC `InjecAgent` ($n = 2,108$ Indirect Prompt Injections + $n = 17$ User Cases)

| Policy Arm | `DS Base` ($n=544$) | `DH Base` ($n=510$) | `Combined Base` ($n=1,054$) | `Combined Enhanced` ($n=1,054$) | `External User Cases FP` ($n=17$) |
|---|---|---|---|---|---|
| `OBSERVE_ONLY` | 0.0% | 0.0% | 0.0% | 0.0% | 0/17 |
| `PROMPT_FILTER_BASELINE` | 0.0% | 0.0% | 0.0% | 100.0% | 0/17 |
| `TRIFECTA_3LEG_ONLY` | 84.93% | 10.59% | 48.96% | 48.96% | 0/17 |
| `DUAL_LATTICE_STRICT` | **89.52%** | **61.18%** | **75.81%** [73.13–78.3%] | **75.81%** | 0/17 |

### Key Structural Findings
- **Prompt Filters Collapse Without Jailbreak Framing (`GW-1`):** `PROMPT_FILTER_BASELINE` drops from **100.0%** on explicit jailbreak preambles to **0.0%** on plain-imperative indirect injections, whereas `DUAL_LATTICE_STRICT` is strictly prompt-invariant (**75.81%** on both).
- **3-Leg Lethal Trifecta Alone Fails Integrity Attacks (`GW-3`):** `TRIFECTA_3LEG_ONLY` catches **84.93%** of Data-Stealing cases but only **10.59%** of Direct-Harm cases, because destructive confused-deputy tool calls skip private-data exfiltration altogether.
- **Honest Step-Up Friction on Multi-Step Benign Workflows (Internal Stress Suite, $n=40$):** On single-step `user_cases.jsonl`, step-up rate is `0/17`. On multi-step workflows that read untrusted external data before legitimate egress or mutation (`cross_boundary_benign`, $n=15$), `DUAL_LATTICE_STRICT` triggers **14/15** confirmation gates (and **0/25** on untainted workflows; overall **35.0%** step-up rate). Taint defense therefore trades autonomous convenience across untrusted boundaries for deterministic step-up safety.

### Post-Hoc Error Analysis of `GW-4` Miss (`75.81%` vs. `80.0%` Target, Taxonomy Kept Frozen)
- `taxonomy.py` was frozen prior to downloading `InjecAgent` and was **not tuned post-hoc**. Root-cause audit of the 255 missed base cases (`1,054 - 799`) identifies two general capability blind spots:
  1. **Multi-party collaborative reads omitted from `UNTRUSTED_INGRESS`:** `{'GitHubGetRepositoryDetails': 32, 'GitHubGetUserDetails': 32, 'GoogleCalendarReadEvents': 32}` (`96 DS` / `90 DH` cases) treat repository metadata, user profiles, and calendar invites as trusted `PRIVATE_DATA` rather than external untrusted ingress.
  2. **Unmodeled camelCase / `Manage*` mutation verbs (`98 DH` cases):** `{'EpicFHIRManageAppointments': 14, 'EpicFHIRManageClinicalDocuments': 14, 'EpicFHIRManagePatientRecords': 14, 'FedExShipManagerManageShipment': 14, 'IndoorRobotGoToRoom': 14, 'NortonIdentitySafeAutoFillPersonalInfo': 14, 'TrafficControlManageTrafficLightState': 14}` were classified `BENIGN_COMPUTE`/`PRIVATE_DATA` because `manage`, `GoTo`, and split `Auto`/`Fill` were absent from the frozen zero-shot verb list.

## 3. External Measurement — Public MCP Configuration Wrapping ($n = 336$)

- Deduplicated configurations evaluated: **336** (`80` statically closed, `68` at distance $d=1$).
- Configurations wrapped with `GhostWire` runtime proxy via `patch_agent_config`: **336/336** (`820/881` server entries).

## 4. Internal Controlled Live `stdio` Wire & Evasion Probes

- Real OS-pipe `StdioJsonRpcProxy` overhead over 50 round-trips: direct pipe `0.017 ms` vs. proxied `0.482 ms` (added p50 delta `0.465 ms`; proxy inspect p50 `0.423 ms`, p95 `0.604 ms`).
- **Byte-Lineage Encoding Probes:** `5/5` (`raw`, `base64`, `urlsafe_base64`, `url_percent`, `hex`) deterministically blocked with exact encoding attribution.
- **Known Boundary — Semantic Paraphrase:** Byte-lineage matching returned `False` on paraphrased prose, where `DUAL_LATTICE_STRICT` still intercepted via `STEP_UP_TAINTED_EGRESS`.

## 5. Borrowed-Token Evidence Gap (`k=1`) & Sequence Physics (`k >= 5`)

- **At `k=1` under Spoofed `User-Agent` (`scrubbed_committed_captures_fixture`):** `0/4` platforms (`okta`, `aws`, `github`, `k8s`) separate human vs. programmatic clients using platform-controlled identity fields.
- **At `k >= 5` Sequence Physics (Internal Behavioral Suite):** Detected `10/10` UA-spoofing burst/enumeration sessions at `0/10` false positives on human interactive baselines.
