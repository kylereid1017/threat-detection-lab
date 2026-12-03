# STRATA Methodology: Structural Phishing Attribution Beyond Sender Authentication

Project STRATA (`tools/strata/`) groups phishing emails, landing pages, and post-login cloud sessions by how they were built rather than by sender domains or brand text. This document explains the data sources across all 9 validation gates, how clusters and disposition tiers are formed, why 7.6% of benign mail is held for inspection, and a worked audit of two Gate 5 clusters showing where structural clustering separates a phishing kit from a bare mailer library.

Companion artifacts:
- Interactive workbench: [`docs/research/strata-phaas-attribution.html`](https://kylereid1017.github.io/threat-detection-lab/docs/research/strata-phaas-attribution.html)
- One-page executive brief: [`docs/cables/CABLE-2026-STRAT-006.html`](https://kylereid1017.github.io/threat-detection-lab/docs/cables/CABLE-2026-STRAT-006.html)

---

## 1. Why `SPF=pass` and `DKIM=pass` Do Not Block Phishing

`SPF=pass` and `DKIM=pass` prove that a message was authorized by the sending domain's DNS records and signed with that domain's key. They do not establish that the sender is benign. Attackers pass both checks routinely by sending from attacker-registered lookalike domains, compromised user mailboxes, or abused legitimate mail services.

In Gate 5 (`tools/strata/eval_gates.py`), across **884** real 2024-2025 phishing emails from the Nazario archive (`phishing-2024.mbox` and `phishing-2025.mbox`), **590 messages (66.7%)** carried both `SPF=pass` and `DKIM=pass` in their authentication headers. STRATA ignores sender reputation and brand strings and instead extracts structural signals across five stages:

1. **Stage 1 (`luredna.py`):** RFC-822 MIME boundary formats, `Message-ID` syntax, `X-Mailer` contradictions, hidden DOM padding nodes, Unicode/HTML-table QR matrices, and encoded target email `#fragment` chains.
2. **Stages 2-3 (`gatelens.py`):** Anti-crawler landing-page traps (CSS honeypots, `ipapi.is` ASN checks, `event.isTrusted` proof-of-work, `PageValidator`), WebCrypto decryption workers, OAuth/AiTM relay endpoints, and shared JS bundle hashes.
3. **Stages 4-5 (`ghosttrace.py`):** Post-login token lifecycle signals (`SoftwareTokenActivated` with `NO_DEVICE` plus dormancy, 12-hour `BAV2ROPC` token replay cadence, fast mailbox sweeps, and stolen human browser tokens replayed from script/cloud infrastructure).

---

## 2. Data Sources Across All 9 Gates (29,769 Artifacts)

Every artifact in the published 9-gate run (`docs/research/strata-phaas-attribution.html`) falls into one of the sources below. External public corpora are kept separate from synthetic anchor cases and structured cloud captures.

| Gate | Source | Count | Kind | What it tests |
|---|---|---:|---|---|
| Gates 1, 2, 4, 9 | Synthetic multi-stage anchors (`VENOM-01..04`, `EVIL-01..03`, `TYCOON-01..02`) | 9 | Synthetic teaching fixtures | Blind `v1 -> v2` kit linkage across rotated brand themes, line-cited provenance, secret-leak guard, counterfactual evasion error (`0`) |
| Gate 3 | SpamAssassin public ham (`20030228_easy_ham`, `20030228_hard_ham`) | 2,750 | External public email | Benign supernode suppression and false-positive rate (`0` Tier 1/2, `185` Tier 3 holds) |
| Gate 8 | Apache mailing-list archives 2024-2025 (`dev@maven`, `users@kafka`, `users@tomcat`, `users@httpd`; 489 SPF/DKIM authenticated) | 731 | External public email | Modern benign contrast combined with Gate 3 (`3,481` total benign emails: `0` Tier 1/2, `81` Tier 3 holds in Gate 8, `266` / `7.6%` combined) |
| Gate 5a | SpamAssassin public spam (`20030228_spam`, `20050311_spam_2`) | 1,896 | External public email | Historical wild corpus clustering (`42` clusters covering `159` messages) |
| Gate 5b | Nazario phishing mbox (`phishing-2024.mbox`: 403; `phishing-2025.mbox`: 481) | 884 | External public phishing | Auth-pass rate (`590/884 = 66.7%`) and structural clustering (`54` clusters covering `340` messages) |
| Gate 6 | Public URLScan captures (`scans.jsonl`: `21,271` benign + `2,204` malicious) | 23,475 | External web captures | Runtime JS bundle supernode suppression (`166` suppressed), `95` clusters (`336` scans), `4` multi-host Vercel kits |
| Gate 7 | Two-client lab captures across Okta, AWS, GitHub, Kubernetes (scrubbed via HMAC-SHA256) | 24 | Structured cloud telemetry | Stolen-token replay detection (`human` browser vs `agent` script) across `4/4` platforms |
| **Total** | **All 9 gates combined** | **29,769** | | |

---

## 3. How a Cluster Is Formed (`tools/strata/bipartite_graph.py`)

STRATA builds an undirected bipartite graph connecting each artifact (email, web scan, or session) to normalized structural feature nodes keyed by `(invariant_id, value_norm)`. Each node belongs to an `invariant_family` (such as `mime_transport`, `message_id_grammar`, `mailer_header`, `dom_skeleton`, `url_fragment`, or `auth_paradox`).

1. **Benign prevalence calibration (`calibrate_benign_prevalence`):**
   Given $N_{\text{benign}}$ legitimate artifacts, STRATA counts the document frequency $\text{df}(k)$ of every key $k = (\text{invariant\_id}, \text{value\_norm})$.
   - Any key appearing in more than **2%** of benign artifacts ($\text{df}(k) / N_{\text{benign}} > 0.02$) or more than **25** benign artifacts ($\text{df}(k) > 25$) is marked as a **suppressed supernode** and excluded from clustering and scoring. In Gates 3 and 8, this automatically suppresses `generic_boundary` (`139/2,750` in SpamAssassin; `416/3,481 = 12.0%` combined) and `outlook_exchange_part` (`62/3,481`).
   - Remaining keys receive an inverse-document-frequency rarity weight:
     $$w(k) = \ln\left(\frac{N_{\text{benign}} + 1}{\text{df}(k) + 1}\right)$$
     For Gate 5 (`N_benign = 2,750`), a feature unseen in SpamAssassin ham ($\text{df} = 0$) carries weight $\ln(2751 / 1) = 7.9197$.

2. **Edge formation and connected components (`build_clusters`):**
   Two artifacts $A$ and $B$ receive an undirected edge if and only if:
   - They share non-suppressed keys spanning **at least 2 distinct `invariant_family` values** (`min_shared_families = 2`), and
   - The sum of rarity weights across their shared keys is **at least 10.0** (`min_rarity_score = 10.0`).
   Every edge writes a line-cited `AttributionProof` recording the exact header line, DOM XPath, or byte offset in both artifacts. Connected components of size $\ge 2$ form `CampaignCluster` objects sorted by member count.

---

## 4. Disposition Tiers and the 7.6% Benign Hold Rate (`tools/strata/disposition.py`)

Clustering groups related artifacts; `DispositionEngine` decides what action to take on each single artifact or cluster.

### Per-family scoring (preventing double-counting)

Instead of summing raw feature weights (which lets ten slightly different variations of one HTML template inflate confidence), `DispositionEngine` groups evidence by `invariant_family`:
- For each family $f$, it takes the rarest observed key in that family and computes its one-sided 95% Wilson upper bound $u_f$ on benign prevalence over $N_{\text{benign}}$.
- Each family contributes a single capped log-likelihood ratio against an assumed kit prior emission rate ($p_{\text{kit}} = 0.25$):
  $$\text{LLR}_f = \max\left(0, \ln\left(\frac{0.25}{\max(u_f, 10^{-6})}\right)\right)$$
- Total score is $\text{LLR} = \sum_f \text{LLR}_f$. On $N_{\text{benign}} = 2,750$ with $\text{df} = 0$, one family has Wilson upper bound $u_f \approx 0.001395$, giving $\text{LLR}_f \approx 5.19$.
- **Counterfactual evasion cost:** `DispositionEngine` removes the highest-LLR families one at a time until the remaining set drops below the Tier 2 requirement (`min_families = 2`, `min_llr = 9.0` for clusters; `10.2` for single artifacts). That count is the minimum number of independent layers an attacker must rewrite to break the cluster.

### Four tiers and exact thresholds

| Tier | Action constant | Cluster threshold | Single-artifact threshold |
|---|---|---|---|
| `TIER_1_CONFIRMED_PHAAS_CAMPAIGN` | `AUTO_INTERDICT_AND_PUBLISH_RULE` | $\ge 3$ active families, $\ge 2$ members, $\text{LLR} \ge 14.0$, and ($\ge 2$ stages or $\ge 4$ families) | ($\ge 4$ families, $\ge 2$ stages, $\text{LLR} \ge 18.0$) or ($\ge 5$ families, $\text{LLR} \ge 22.0$) |
| `TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER` | `QUARANTINE_AND_KIT_DIFF_ALERT` | $\ge 2$ active families, $\ge 2$ members, $\text{LLR} \ge 9.0$ | ($\ge 3$ families, $\text{LLR} \ge 13.5$) or ($\ge 2$ families, $\text{LLR} \ge 10.2$, high-specificity feature present) |
| `TIER_3_STRUCTURAL_ANOMALY_HOLD` | `SANDBOX_DEEP_INSPECT_OR_HOLD` | Fallback when non-suppressed features remain below Tier 2 | Fallback when any non-suppressed feature remains below Tier 2 |
| `TIER_4_BENIGN_SUPPRESSED` | `ALLOW_NORMAL_DELIVERY` | No non-suppressed shared core invariants | All observed features suppressed as benign supernodes (or none fired) |

### Why 7.6% of benign mail lands in `TIER_3`

Across the **3,481** legitimate emails tested in Gates 3 and 8:
- **0** reached `TIER_1` or `TIER_2` (zero blocks and zero quarantines).
- **3,215** (**92.4%**: `2,565` SpamAssassin + `650` Apache) landed in `TIER_4_BENIGN_SUPPRESSED`.
- **266** (**7.6%**: `185` of `2,750` SpamAssassin ham + `81` of `731` Apache list posts) landed in `TIER_3_STRUCTURAL_ANOMALY_HOLD`.

Why: `evaluate_artifact` routes **any** single message with even one non-suppressed structural feature below the Tier 2 bar into `TIER_3`. On live mail, holding or delaying 7.6% of clean messages inline is unacceptable for user delivery. Operationally, `TIER_3` has to function as an **asynchronous sandbox enrichment trigger** (for example, queuing URL rendering or attaching a risk signal to downstream rules) rather than a mail-delivery hold.

---

## 5. Worked Cluster Audit: Phishing Kit vs. Mailer Library (Gate 5)

A fair technical critique of MIME clustering is: *if a cluster shares Go `multipart.Writer` or Python `email.mime` headers, is that a phishing kit or just a popular programming-language mailer library?* Inspecting the top Gate 5 clusters (`MOD-CLU-001` through `MOD-CLU-006` in `docs/research/strata-phaas-attribution.html`) shows both sides clearly.

### Worked Phishing-Kit Cluster: `MOD-CLU-004` (33 messages, `TIER_1`, `LLR = 25.94`)

`MOD-CLU-004` groups 33 real 2024-2025 Nazario phishing emails across **4 independent invariant families** (`family_entropy_bits = 2.171`, counterfactual evasion cost = **4 families**). It is demonstrably a credential-phishing kit rather than generic Python mail because the sender serializer is paired with forged client headers and victim-tracking lure URLs:

1. **Programmatic Python transport (`mime_transport`, 32/33 messages):** `python_email_mime_19digit` MIME boundaries (`===============<19 digits>==`), which Python's `email.mime` generator emits.
2. **Programmatic Message-ID (`message_id_grammar`, 16/33 messages):** `python_stdlib_make_msgid` format.
3. **Auth-paradox pairing (`auth_paradox`, 23/33 messages):** `spf_dkim_pass_with_python_stdlib` (`SPF=pass` + `DKIM=pass` alongside Python stdlib serialization).
4. **Forged desktop client contradiction (`INV_MIME_BOUNDARY_MAILER_CONTRADICTION`) + victim-email `#fragment` chain (`url_fragment`, 4/33 messages):** The kit explicitly spoofs desktop `X-Mailer: Microsoft Outlook` and `X-Mailer: Apple Mail` headers on top of Python-generated boundaries (a contradiction ordinary Python scripts do not forge), and embeds **double-Base64-encoded target email addresses in the landing URL `#fragment`** (`fragment_double_base64_target_email`) so the phishing page pre-fills the victim's address on load.

A second clear kit example is **`MOD-CLU-003`** (42 messages, `TIER_2`, `LLR = 15.57`): it combines a custom `timestamp14_hex16_msgid` generator (`42/42` messages) with single-Base64 target email `#fragment` lures (`35/42` messages) and shared HTML DOM skeletons (`simhash64:8cd5b44169fd803a` and `simhash64:0a487f0cfd08bd11`).

### Honest Counterpoint: `MOD-CLU-001` (67 messages, `TIER_2`, `LLR = 15.57`)

By contrast, inspecting `MOD-CLU-001` honestly exposes a weakness in the current two-family threshold:
- Every one of the `67` messages shares two invariants: `golang_multipart_hex60` (`mime_transport`, `67/67`) and `spf_dkim_pass_with_golang_multipart` (`auth_paradox`, `67/67`), while only small subsets (`6` and `4` messages) share HTML `dom_skeleton` SimHashes.
- Because `INV_AUTH_RELAY_SERIALIZER_PARADOX` emits a second family (`auth_paradox`) whenever `SPF=pass` and `DKIM=pass` co-occur with a programmatic serializer absent from the SpamAssassin baseline, a Go mailer passing SPF and DKIM automatically satisfies `min_shared_families = 2` and `min_rarity_score >= 10.0` (`7.92 + 7.92 = 15.84`), even without a kit-specific URL fragment, forged `X-Mailer`, or shared HTML skeleton.
- That is **a mailer library + valid auth signature**, not proof of a single phishing kit across all 67 messages.

---

## 6. Known Limitations and What Production Validation Needs

1. **Outdated and wrong-type benign mail baseline (most important):** The `3,481` benign emails are `2,750` SpamAssassin ham messages from 2002-2003 plus `731` Apache developer mailing-list posts from 2024-2025. Neither corpus represents **modern enterprise transactional SaaS mail** (SendGrid, Amazon SES, Postmark, Stripe, DocuSign), which routinely sends `SPF=pass` + `DKIM=pass` mail generated by Go, Python, PHPMailer, or JavaMail. Until calibrated on a modern transactional benign corpus, the false-positive rate on enterprise email is **untested**.
2. **Correlated two-family credit between `mime_transport` and `auth_paradox`:** As shown in `MOD-CLU-001`, `auth_paradox` currently derives from the same serializer token plus auth-pass headers. Tightening clustering to require either a non-transport third family (DOM skeleton, URL fragment chain, forged `X-Mailer` contradiction, or JS gate hash) or calibrating against modern SaaS transactional mail will prevent mailer libraries from forming standalone clusters.
3. **Draft YARA rules are triage skeletons:** `bipartite_graph._synthesize_yara_rule` maps cluster invariants to literal strings (`Rule STRATA_STRATA_CLU_*`). Clusters whose top invariants lack literal tokens (e.g., `MOD-CLU-003` or `MOD-CLU-001` matching `dkim=pass` alone) produce overly broad or placeholder YARA drafts and must be treated as analyst starting points, not deployable gateway rules.
