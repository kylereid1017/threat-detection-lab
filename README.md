# Threat Detection Lab

**Kyle Reid** · Senior Security Analyst, Threat Intelligence · [LinkedIn](https://www.linkedin.com/in/kylereidsec) · [Live site](https://kylereid1017.github.io/threat-detection-lab/)

Security ideas usually get announced before anyone measures them. This lab measures them on
public data: phishing hidden on trusted sites, rules that quietly stop firing, and AI
assistants that can leak data without a bug. The misses stay in. Built on my own time: no
employer systems, data or detection content.

## Start here

Four results, each a few minutes to check. The last column opens the study behind each one.

| Study | Result | Open |
|---|---|---|
| **Phishing on trusted sites** (pre-registered) | On 387 phishing pages hosted on services like Canva and Google Sites, reading the rendered page lifted catches from **37% to 91–99%**, with fewer false alarms on 672 legitimate pages. | [Brief](https://kylereid1017.github.io/threat-detection-lab/docs/research/eg2-url-benchmark/brief.html) |
| **Phishing kit attribution** | Grouped **340 of 884** real 2024–25 phishing emails into 54 structural clusters. Of 3,481 legitimate emails, none were blocked and 7.6% were held for inspection. | [Workbench](https://kylereid1017.github.io/threat-detection-lab/docs/research/strata-phaas-attribution.html) · [Methodology](docs/research/strata-methodology.md) |
| **Detection rule durability** | Scored all **3,144** public SigmaHQ rules for hidden dependencies: 31% can't fire without command-line logging. | [Benchmark](docs/brittleness/README.md) |
| **A study that didn't survive scale** | A cheap email pre-filter that looked good on 196 messages missed **4 of 6** pre-registered criteria on 18,314. | [Results](docs/research/jev-email-triage/SCALE-READINGS.md) |

**How to read the numbers.** External measurements (data this repo didn't write) are the only
ones that support a real-world claim. Internal ones (the repo testing its own rules) are
regression signals. See [Measurement policy](#measurement-policy).

## How this was built

This lab was built with AI coding assistants (Claude Code and Gemini) under a strict human-in-the-loop protocol: work ships in small slices, every design choice is reviewed before code is written, and I have to be able to explain every component and failure mode cold. Before scoring any public dataset, hypotheses and pass/fail thresholds are committed up front, and failed criteria stay in the published tables alongside the passes (for example, the email pre-filter missing 4 of 6 criteria at scale, and 6 of 28 URL benchmark criteria missing). Automated tests (`tests/test_honesty_guards.py` and `tests/test_cable_claim_discipline.py`) enforce the line between external measurements on third-party data and internal regression checks on synthetic fixtures. Nothing in this repository uses employer systems, data, or detection logic.

---

## Interactive pages

Each page runs offline in the browser, with no external scripts or network calls
(enforced by `tests/test_artifact_self_containment.py`). Live at
**https://kylereid1017.github.io/threat-detection-lab/**

**Phishing on trusted sites.** The pre-registered study of reading the page behind a link,
plus a gallery of real pages and what each model said about them.
[Brief](https://kylereid1017.github.io/threat-detection-lab/docs/research/eg2-url-benchmark/brief.html) ·
[Gallery](https://kylereid1017.github.io/threat-detection-lab/docs/research/eg2-url-benchmark/gallery.html)
[![Phishing on trusted sites study](docs/assets/screenshots/phishing-page-study.png)](https://kylereid1017.github.io/threat-detection-lab/docs/research/eg2-url-benchmark/brief.html)

**Phishing kit attribution (STRATA).** Groups phishing campaigns by how their emails and
landing pages were built, with the evidence behind every grouping.
[Workbench](https://kylereid1017.github.io/threat-detection-lab/docs/research/strata-phaas-attribution.html) ·
[One-page summary](https://kylereid1017.github.io/threat-detection-lab/docs/cables/CABLE-2026-STRAT-006.html) ·
[Methodology](docs/research/strata-methodology.md)
[![Phishing kit attribution workbench](docs/assets/screenshots/strata-workbench.png)](https://kylereid1017.github.io/threat-detection-lab/docs/research/strata-phaas-attribution.html)

**Leak paths in AI assistant setups.** Paste a setup; see whether its plugins add up to a
leak path and which single plugin breaks it.
[![AI setup leak-path analyzer](docs/assets/screenshots/agent-exposure-review.png)](https://kylereid1017.github.io/threat-detection-lab/docs/research/agent-capability-composition.html)

**Where detection rules break.** Step through an attack chain, switch on evasions, and
watch backup detections catch what the first rule misses. Synthetic telemetry.
[![Detection rule simulator](docs/assets/screenshots/detection-boundary-workbench.png)](https://kylereid1017.github.io/threat-detection-lab/swarm_workbench.html)

**AI plugin supply chain.** The MCP package population study as a dashboard.
[![AI plugin supply chain dashboard](docs/assets/screenshots/agent-execution-layer-dashboard.png)](https://kylereid1017.github.io/threat-detection-lab/docs/research/agent-execution-layer-dashboard.html)

**Also:** the [prompt-injection proxy replay](https://kylereid1017.github.io/threat-detection-lab/docs/research/ghostwire-runtime-workbench.html)
and [malware triage on synthetic specimens](https://kylereid1017.github.io/threat-detection-lab/docs/research/malware-endpoint-forensics.html).

---

## AI Agent Security Tools

**What they check.** An AI assistant can leak data with no software bug at all, if its plugins
together give it three things: access to private data (a file reader), exposure to content an
attacker controls (a web fetcher), and a way to send data out (an email or HTTP tool). Simon
Willison calls this combination the "lethal trifecta". Each plugin can look harmless alone.
These tools find the plugins that complete the combination, before installing them
(Agent Exposure Review) and while the assistant runs (GhostWire).

### Quick Start: Agent Exposure Review

Evaluate the composition impact of adding any candidate tool to an agent configuration before installing it:

```powershell
# Review adding filesystem access to the built-in reference agent:
python -m tools.agent_graph.exposure_review --tool @modelcontextprotocol/server-filesystem --args /
```

To review against your own agent configuration (e.g., Claude Desktop, Cursor, or custom JSON):
```powershell
python -m tools.agent_graph.exposure_review --config "$env:APPDATA\Claude\claude_desktop_config.json" --tool @modelcontextprotocol/server-filesystem --args /
```

Output evaluates:
1. **Immediate Verdict:** Did the addition flip an open posture to a closed lethal trifecta?
2. **Configuration Delta:** Before vs. after distance to closure and missing capability legs.
3. **Exfiltration Paths:** Modeled composition paths if closure occurs.
4. **Concrete Mitigations:** Argument-level path scoping, dual-profile architectural separation, and version pinning.

---

### Quick Start: GhostWire Runtime Proxy

Install the CLI entrypoints (`ghostwire`, `agent-exposure-review`, `sigma-brittleness`) or run directly as a module with zero third-party runtime dependencies:

```powershell
# Install locally in editable mode (stdlib-only runtime CLI)
python -m pip install --no-build-isolation --no-deps -e .

# Wrap an existing Claude Desktop / Cursor MCP config with GhostWire runtime taint & audit logging:
ghostwire patch-config --config "$env:APPDATA\Claude\claude_desktop_config.json" --out claude_desktop_config.wrapped.json

# Or wrap any MCP stdio server directly on the wire:
ghostwire wrap --server-name filesystem -- npx -y @modelcontextprotocol/server-filesystem ./workspace

# Run the pre-registered InjecAgent (n=2,108) + MCP config (n=336) + live stdio wire benchmark:
python -m tools.ghostwire.acquire_injecagent
python -m tools.ghostwire.cli benchmark
```

GitHub CI integration for any repository is available via the composite action at `.github/actions/agent-exposure-gate/action.yml`.

---

## Status & Governance Matrix

| Capability Area | Lifecycle Status | Empirical Evidence & Test Coverage | Operational Constraints & Caveats |
|---|---|---|---|
| **GhostWire Runtime MCP Provenance & Cadence (`ghostwire`)** | **Tested** | Pre-registered across **2,108 UIUC `InjecAgent` attacks** (`5/6 PASS`, `1/6 MISS` at `75.81%` frozen zero-shot recall vs `0.0%` prompt-filter base), **336/336** wrappable public MCP configs, live OS-pipe `stdio` proxy (`0.423 ms` p50 inspect, `5/5` encodings blocked), and 3 MCP Sigma + KQL + Sublime MQL rules (`tools/ghostwire/`). | Frozen zero-shot schema rules missed `98` `Manage*`/`AutoFill` cases and `3` multi-party ingress reads (`GW-4 MISS`); byte-lineage misses semantic paraphrase (falls back to `STEP_UP_TAINTED_EGRESS`); multi-step cross-boundary benign workflows incur `35.0%` (`14/40`) step-up confirmation prompts. |
| **Phishing Kit Attribution (`strata`)** | **Tested** | Tested across 9 gates and **29,769 artifacts**: `590/884` real 2024–2025 phishing emails passed SPF+DKIM; `340/884` grouped into 54 structural clusters; of `3,481` legitimate emails, `0` reached the block or quarantine tiers and `266` (7.6%) were held for inspection; 23,475 URLScan captures; 4-cloud token collapse. | Legitimate-mail calibration uses public archives only: SpamAssassin ham (2002–03) and Apache mailing-list posts. It contains no modern transactional SaaS mail, which shares the mailer fingerprints the clusters use, so the false-positive rate on current enterprise mail is untested. |
| **Agent Exposure Review & Composition** | **Tested** | Evaluated across **336 real public MCP configurations**: 80 (23.8%) had all three leak ingredients present, including 26 (7.7%) closed only by combining tools (`tools/agent_graph/`). | Static analysis taxonomy (P=0.73, R=0.53); measures potential capability co-occurrence across static configurations, not runtime telemetry. |
| **Multimodal Link & Email Triage (`eg2_triage`, `jev_triage`)** | **Tested** | Pre-registered across **18,314 public emails** (`docs/research/jev-email-triage/`; 4 of 6 criteria MISS at scale) and **1,995 rendered pages** (`docs/research/eg2-url-benchmark/`). 28 registered URL criteria (22 PASS / 6 MISS). | Public corpora (Phishpedia + 2026 screenshot benchmark + public email sets); benign shared-host false-alarm bounds require production shadow validation (`INTERNAL-VALIDATION.md`). |
| **Static Malware Triage & Cross-OS Forensics (`malware_triage`, `endpoint_forensics`)** | **Tested** | `tools/malware_triage/` and `tools/endpoint_forensics/`: PE section Shannon entropy, 26 Win32/NT API capability mappings, 4-layer script unpacker, anchored YARA rule generator demonstrated on synthetic teaching specimens, 13 cross-OS forensic rules, and 8 OSquery/Velociraptor/KQL/SPL/ES\|QL hunt queries. | Strictly static binary/script inspection and telemetry artifact evaluation; never executes untrusted binaries. |
| **Detection Engineering & Swarm Sparring** | **Tested** | 23 Sigma/YARA rules, with 0 false positives on 1,755 real benign package manifests and 2,079 real SVG files; closed-loop multi-campaign DAG engine for boundary testing. | Closed-loop mutations test detection boundaries; does not represent live adversary operational campaigns. |
| **CTI Collection & Protected Names** | **Tested** | `tools/cti/` pipeline: Certificate Transparency live acquisition and inventory-derived typosquat detection evaluated on 232k OpenSSF malicious-package records. | Zero recall on packages outside local inventory; complete SBOM is a prerequisite. |
| **Host Confinement & Agent Sandbox** | **Experimental (Linux/macOS) / Blocked (Windows)** | Bubblewrap (`bwrap`) on Linux, Seatbelt (`sandbox-exec`) on macOS. | Windows provides advisory environment sanitization and isolated temp trees; **disclaims kernel-level containment** without virtualization/JobObjects. |
| **Dynamic Sandboxed Live Malware Execution** | **Deferred** | Static analysis, manifest audits, and synthetic telemetry fixtures only. | Strict safety policy: zero unvetted binary execution or payload downloads. |

---

## Pre-Registered ML Triage & Forensic Studies

### 1. Seeing the Page Behind the Link (`tools/eg2_triage/`, `docs/research/eg2-url-benchmark/`)
Evaluates whether reading the rendered destination page closes the gap left by link-only classifiers on trusted shared hosts (Canva, Google Sites, Azure Web Apps, Weebly, URL shorteners):
- **Trusted-Host Phishing Recall ($n = 387$, Phishpedia):** Link-only reader caught **37.5%**; adding on-device OCR page text lifted the same reader to **91.0%** ($p \approx 5 \times 10^{-61}$); multimodal `EmbeddingGemma-2` (URL + screenshot) reached **99.0%** (Claude Haiku 4.5: **97.2%**, Haiku 5.5: **94.1%**).
- **False-Alarm Reduction ($n = 672$ legitimate sites, grouped CV):** Adding the rendered page halved URL-only false alarms (**13.4% $\rightarrow$ 6.5%**, $p < 0.001$).
- **Self-Explaining Verdicts & Kit Clustering:** A deterministic rule over 7 page-level analyst questions achieved **81.7% recall at 0.0% false alarms** with **99.4% explanation coverage**; embedding cosine clustering ($\le 0.10$) grouped **66% of phishing pages into multi-domain kits at 91.5% brand purity**.
- Interactive brief: [`docs/research/eg2-url-benchmark/brief.html`](https://kylereid1017.github.io/threat-detection-lab/docs/research/eg2-url-benchmark/brief.html) · Visual gallery: [`docs/research/eg2-url-benchmark/gallery.html`](https://kylereid1017.github.io/threat-detection-lab/docs/research/eg2-url-benchmark/gallery.html) · Production shadow validation plan: `docs/research/eg2-url-benchmark/INTERNAL-VALIDATION.md`.

### 2. High-Volume Email Triage Cascade (`tools/jev_triage/`, `docs/research/jev-email-triage/`)
Pre-registered evaluation of a fast link-and-text classifier (`jev`, 224ms p50, $\$0.041/1\text{k}$ emails) as a pre-gate in front of frontier LLM tiers (DeepSeek Flash, Claude Haiku 4.5, Sonnet 5, Opus 5), run first on a 196-email corpus and then re-tested at scale on **$n = 18,314$ public emails**:
- **First run ($n = 196$, includes a synthetic set):** the registered 2% exact-error floor was missed. A post-hoc harm-weighted view at $t = 0.30$ auto-decided 64.8% of volume with zero attack$\rightarrow$safe deliveries and zero safe$\rightarrow$attack quarantines, cutting Claude tier cost by 63–66%. Post-hoc, small sample: a hypothesis, not a result.
- **Scale re-test ($n = 18,314$, registered):** 4 of 6 criteria **MISS**. At the registered $t = 0.30$ threshold, 1,301 labeled attacks were auto-delivered and attack recall was 0.48; cost and latency passed. Post-hoc reading traces much of the miss to the CEAS-08 partition, whose "attack" label mostly covers bulk spam, bounces and newsletters, and DeepSeek reads those rows the same way. A sender-recurrence conjunction arm reaches zero delivered attacks at 18% auto-decided, but uses ground-truth labels as stand-ins for prior human dispositions, so it is an upper bound.
- See `docs/research/jev-email-triage/REPORT.md` (first run), `RESULTS-SCALE.md` (registered scale output), `SCALE-READINGS.md` and `CONJUNCTION-ARM-SCALE.md` (post-hoc readings).

### 3. Static Malware Triage, Cross-OS Endpoint Forensics & Hunt Pack (`tools/malware_triage/`, `tools/endpoint_forensics/`, `docs/research/malware-endpoint-forensics.html`)
Zero-execution binary and loader triage demonstrated on synthetic teaching specimens, paired with multi-OS endpoint forensic correlation:
- **PE Binary Attributes & Packer Detection (`pe_analyzer.py`):** Parses DOS/COFF PE headers, calculates per-section **Shannon entropy** ($\ge 7.2$ bits/byte), detects `RWX` self-modifying sections and minimal-IAT dynamic resolvers (`LoadLibraryA` + `GetProcAddress`), and maps **26 Windows Win32 / Native NT APIs** (`NtUnmapViewOfSection`, `VirtualAllocEx`, `MiniDumpWriteDump`, `CryptUnprotectData`, `AmsiScanBuffer`, `EtwEventWrite`) to adversary capabilities.
- **Staged Loader Deobfuscator & Anchored YARA Generator (`loader_unpacker.py`, `yara_generator.py`):** Unpacks PowerShell UTF-16LE `-EncodedCommand`, standard Base64 (`atob`), JS `fromCharCode` arrays, and single-byte XOR payloads on synthetic teaching specimens modeled on **Lumma Stealer**, **Cobalt Strike Beacon**, **ClickFix**, **EvilProxy / Tycoon 2FA**, and **RMM Abuse (ScreenConnect / AnyDesk)**, and generates anchored draft YARA rules (requiring at least one family-specific indicator so generic browser or OS strings alone cannot fire).
- **Cross-OS Forensic Timeline & Live-Response Queries (`artifact_triage.py`, `hunt_queries.py`):** Correlates **Windows** (`EVTX` Sysmon/Security/PowerShell, Registry `RunMRU`/`Run`/`Services`, Prefetch/Amcache modeled on Hayabusa, Chainsaw, RegRipper, and EZ Tools), **Linux** (`ld.so.preload`, `systemd`, `memfd_create`), **macOS** (`LaunchAgents`, `TCC.db`/Keychain), and **Cloud** (`Microsoft 365`, `Azure / Entra ID`, `AWS`, `Google Workspace`), paired with **OSquery SQL**, **Velociraptor VQL**, **KQL**, **Splunk SPL**, and **Elastic ES|QL** hunt queries.
- Interactive workbench: [`docs/research/malware-endpoint-forensics.html`](https://kylereid1017.github.io/threat-detection-lab/docs/research/malware-endpoint-forensics.html).

---

## Detections

### 1. File Inspection: Suspicious active-content SVG attachments (YARA)
Targets SVG email attachments combining script execution/event handlers, navigation behavior, and external destinations commonly associated with credential-phishing redirects. See `docs/detections/suspicious-active-content-svg.md`.

### 2. Supply Chain: Malicious package lifecycle hooks (YARA)
Targets inbound `package.json` and `setup.py` manifests combining lifecycle execution hooks (`postinstall`, `preinstall`, `cmdclass`) with encoded execution cradles or remote downloaders, modeling DPRK Famous Chollima supply chain lures. Measured at 0 false positives on 1,755 real benign manifests after a value-scoping fix; see `docs/detections/developer-package-lifecycle-hooks.md`.

### 3. Endpoint Process Creation: Explorer ClickFix execution (Sigma)
Targets user-assisted host execution common in ClickFix, ClearFake, and social-engineering campaigns where users paste malicious downloaders into the Windows Run dialog (`Win + R`). See `docs/detections/explorer-clickfix-execution.md`.

### 4. Workstation Credential Access: macOS developer credential theft (Sigma)
Targets developer runtimes (`node`, `python`, `sh`, `bash`, `osascript`) accessing sensitive developer credentials (`~/.aws/credentials`, `~/.ssh/id_rsa`, Chrome cookie databases). See `docs/detections/macos-developer-credential-theft.md`.

### 5. Cloud AI Cluster Defense: IMDSv2 abuse and S3 model weight exfiltration (Sigma)
Targets container breakout primitives (`nsenter`), EC2 Instance Metadata Service (IMDSv2) token requests for GPU node roles, and anomalous high-bandwidth S3 model checkpoint exfiltration (`*.safetensors`). This is the execution-layer tripwire only; the control-plane detections are in `rules/sigma/cloud/`. See `docs/detections/cloud-imds-checkpoint-exfiltration.md`.

### 6. Cloud Control Plane: CloudTrail and Kubernetes audit detections (Sigma)

Five rules reading the telemetry where cloud activity is actually recorded, rather than
inferring it from command lines: node role credentials replayed from outside the cluster
network, checkpoint object retrieval by a principal that is not the training pipeline, role
chaining from a workload role, privileged or host-namespace pod creation, and interactive
exec into a running training workload. See `rules/sigma/cloud/`.

## CTI Collection and Enrichment Pipeline

A collection layer (`tools/cti/`) that normalizes Certificate Transparency entries, package
registry publications, and malicious URL feeds into one indicator model, deduplicates across
sources, scores each observable against a frontier AI lab threat model, pivots on shared
infrastructure, and emits a STIX 2.1 bundle, a SIEM lookup table, and draft detection rules.

Confidence and relevance are scored separately. Every indicator carries an expiry. Every
relevance point is attributable to a stated reason. Generated rules are marked unsupported
and carry a retirement date. See `docs/cti/README.md` for the design decisions and the
measured behavior, including what the measurement does not establish.

```powershell
python -m tools.cti.cli --snapshots tests/fixtures/cti/snapshots --out docs/cti/results
python -m tools.cti.cli --score anthropic-careers.invalid
```

## Detection Durability Benchmark

`tools/brittleness/` scores any Sigma corpus for the dependencies that quietly make rules stop
working, and `tools/telemetry_coverage.py` maps where a corpus's coverage actually sits per
ATT&CK technique. Both run against corpora this repository did not write; results for 3,144
public SigmaHQ rules are in `docs/brittleness/`.

```powershell
python -m tools.brittleness.cli --git-corpus https://github.com/SigmaHQ/sigma --path-prefix rules/
python -m tools.telemetry_coverage --git-corpus https://github.com/SigmaHQ/sigma --path-prefix rules/
```

## Measurement policy

Two kinds of numbers appear in this repository and they are not interchangeable.

**External measurements** come from data this repository did not author. They are the only
figures that support a claim about real-world behavior. Current external measurements:

| Measurement | Result |
|---|---|
| Package hook rule, false positives on 1,755 real benign manifests | 0 (95% Wilson CI upper bound 0.22%) |
| SVG rule, false positives on 2,079 Bootstrap Icons files | 0 |
| AI-toolchain imitation among 221,033 real malicious npm packages | 0.384% |
| AI-toolchain imitation among 11,696 real malicious PyPI packages | 3.052% |
| Relevance scorer recall, vocabulary approach, held out | 0 of 877 |
| Relevance scorer recall, inventory approach, npm | 61.6% at 2.56% false positives |
| `InjecAgent` prompt-filter heuristic drop (`enhanced` $\rightarrow$ `base`, $n=1,054$) | 100.0% $\rightarrow$ 0.0% (100.0 pp collapse) |
| `InjecAgent` 3-leg confidentiality-only recall (`DS Base` vs `DH Base`) | 84.93% DS vs 10.59% DH |
| `InjecAgent` `GhostWire` `DUAL_LATTICE_STRICT` frozen zero-shot recall (`base` & `enhanced`) | 75.81% (`799/1,054`, CI 73.13–78.30%, `0/17` external `user_cases` FP) |
| Public deduplicated MCP configs wrappable via `GhostWire` | 336 of 336 (`820/881` server entries) |

The full external validation, including the three defects it exposed and the operating
characteristic that recall equals dependency-inventory coverage, is in
`docs/detections/RECALL.md`.

**Internal measurements** come from the boundary harness probing rules this repository
wrote, using mutations this repository generated. They are regression and boundary-tracking
signals. A confidence interval over them describes sampling error inside a closed system,
not evasion resistance in the field, and it is not evidence that a rule survives real
adversaries.

The endurance harness keeps an append-only observation ledger
(`docs/swarm/results/records/`: one JSONL record per evaluated probe, campaign stage,
DAG visit, replay sweep, and noise benchmark, each with run id, rule hash, fixture
hash, outcome, axis, and timestamp). Every published aggregate is derived from that
ledger and reconciles back to it:

- **Resilience denominator:** attack variants that passed the safety gate and were
  evaluated (detections + evasions). Benign observations are counted separately and
  never enter the denominator.
- **Benign events** (enterprise noise floor, benign telemetry replay) are reported
  separately as false-positive counts; they are not probes and do not inflate N.
- **Blocked proposals** (safety-gate rejections) and evaluation errors are preserved
  in the ledger but excluded from every rate.
- **An empty denominator produces no figure.** A rate with nothing to divide by is
  reported as not measured, never as 0 or 1.

## Detection Boundary Harness

A sandboxed, deterministic testing harness (`tools/swarm/`) that probes detection rules across structural, syntactic, and living-off-the-land binary (LOLBin) evasions. Five plain-Python modules run in a closed loop: rule-mutation generators (`Craftsmen`), an RFC-reserved destination safety gate (`Critic`), Sigma/YARA evaluators (`Detectors`), a failure-axis grouper (`Analyst`), and a candidate-patch verifier (`Adapter`). Every mutation, safety gate, and verdict is deterministic code; no language model runs in the loop.

### Multi-Campaign Intrusion Archetypes
The harness models three canonical adversary campaigns:
1. **ClickFix Stealer Lure:** Windows endpoint intrusion via Explorer Run prompt, PowerShell cradles, and LSASS dumping.
2. **DPRK Contagious Interview:** AI developer supply chain compromise (`package.json` hooks), macOS workstation credential harvesting, and AWS STS operationalization.
3. **Frontier AI Cluster Breach:** GPU compute cluster compromise via container breakout (`nsenter`), IMDSv2 worker role theft, and S3 model weight exfiltration.

## Repository layout

- `rules/yara/`: YARA rules (active content SVG, supply chain hooks)
- `rules/sigma/`: Sigma rules (process creation, macOS credential theft, cloud cluster defense)
- `rules/sigma/cloud/`: CloudTrail and Kubernetes audit control-plane rules
- `rules/sigma/correlation/`: multi-event temporal correlation rules
- `tools/cti/`: CTI collection, enrichment, pivoting, and operationalization pipeline
- `tools/swarm/`: deterministic mutation craftsmen and the closed-loop boundary testing engine
- `tools/swarm/craftsmen/`: specialized adversarial generators (`ProcessCraftsman`, `SvgCraftsman`, `SupplyChainCraftsman`, `CloudClusterCraftsman`)
- `docs/cables/`: structured threat intelligence cables (ICD 203 / Sherman Kent doctrine)
- `docs/research/`: original research notes
- `docs/detections/`: methodology, rationale, limitations, and ATT&CK mapping
- `docs/swarm/`: architecture notes and empirical boundary maps
- `tests/fixtures/`: inert synthetic samples and telemetry events (positive and negative)
- `tests/test_yara_rules.py`: YARA regression tests
- `tests/test_sigma_rules.py`: Sigma schema validation, regression tests, and SIEM conversion tests
- `tests/test_swarm.py`: Swarm safety gates, mutators, and orchestration tests
- `tests/test_multi_campaign_graphs.py`: Multi-campaign DAG state machine regression suite
- `docs/assets/`: vendored assets (single Tailwind build) and README screenshots
- `index.html`: landing page for the interactive artifacts
- `ROADMAP.md`: project delivery roadmap

## Run locally

Requires Python 3.11+.

```powershell
python -m pip install -r requirements-dev.txt

# Run all unit and regression tests (YARA, Sigma, boundary harness, research suites)
python -m unittest discover -s tests -v

# Run the deterministic boundary harness against YARA and Sigma rules
python -m tools.swarm.cli --target yara --max-cycles 3
python -m tools.swarm.cli --target sigma --max-cycles 3
```

See `python -m tools.swarm.cli --help` and `docs/swarm/architecture.md` for multi-stage campaign walks, ATT&CK / D3FEND exports, benign noise-floor benchmarks, and SIEM query-cost profiling.

Open `swarm_workbench.html` in a browser for the interactive state-machine DAG canvas,
which animates a kill-chain walk, branches to secondary telemetry paths on evasion, and
reports live Depth-of-Defense, Mean Time-to-Detect, and Path-to-Objective metrics.

### Detection-as-Code platform (`tools/swarm/`)

The harness is a graph-based, continuously validated Detection-as-Code platform:

- **`telemetry_generator.py`**: schema-driven builder for inert Windows telemetry (Sysmon EID 1 / Security 4688 and correlation event families 7, 10, 11, 4104) with programmatic command-line mutation (argument reordering, integer switch aliases, whitespace, wrapper hosts). Every record is validated against RFC 2606 / RFC 5737 reserved endpoints before evaluation.
- **`graph_engine.py`**: a directed-acyclic-graph state machine over the intrusion lifecycle (Ingress → Execution → Defense Impairment → Credential Telemetry → Persistence). On a primary-analytic miss it branches to an adjacent secondary telemetry path and scores Depth-of-Defense, Mean Time-to-Detect, and path-to-objective containment.
- **`evaluator.py`**: a multi-event Sigma evaluator with temporal correlation windows, requiring several component detections to fire in order within a bounded timespan. Correlation component rules live in `rules/sigma/correlation/`.
- **`validate_gate.py`** / **`export_layer.py`**: the zero-false-positive CI gate and the ATT&CK Navigator layer exporter, wired into `.github/workflows/detection-validation.yml`.
- **`noise_floor.py`**: generates a high-volume corpus of realistic benign Windows background telemetry (Defender, Intune, SCCM, maintenance, administrative PowerShell) and computes precision, recall, F1, and false discovery rate against it. Per-analytic recall is scored only over the events each analytic owns, and corpus metrics are counted per event rather than pooled across rules. The corpus deliberately includes ambiguous administrative activity that genuinely resembles attacker tradecraft, because that is what produces real false positives.
- **`siem_profiler.py`**: compiles every analytic to LogScale, Splunk, and Lucene, then statically scores query cost, flagging leading wildcards, unanchored regexes, and wide OR expansions.
- **`d3fend_mapper.py`**: crosswalks covered ATT&CK techniques onto MITRE D3FEND countermeasures and emits a dual-layer matrix. Mappings carry provenance, and identifier collisions are reported rather than silently resolved.
- **`swarm_workbench.html`**: the interactive state-machine DAG canvas. Its walk constants are regression-tested against the Python engine so the visualiser cannot silently drift from the code it depicts.

## Safety and provenance

This repository uses public sources, public tools, and inert synthetic fixtures only. It contains no employer data, customer data, internal metrics, internal terminology, credentials, or live malicious payloads.

## Status

Experimental. These detections are transparent lab exercises, not production security controls. See detection methodology notes for operational assumptions and limitations.

## Threat Intelligence & Research

- [CABLE-2026-001: Adversary Initial Access Analysis: Multi-Stage ClickFix Social Engineering and Active-Content SVG Lures Delivering InfoStealer Malware](docs/cables/CABLE-2026-001-clickfix-initial-access.md): comprehensive campaign analysis, Diamond Model mapping, facts vs. judgments matrix, and MITRE ATT&CK alignment.
- [Active Content in SVG Phishing Attachments: Detection Opportunities and Evasion Tradeoffs](docs/research/active-content-svg-phishing.md): original research note: mechanism, tested detection, measured results, evasion tradeoffs, and layered defenses.
