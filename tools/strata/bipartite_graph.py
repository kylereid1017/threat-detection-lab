"""Rarity-weighted bipartite invariant graph, kit evolution diffing & rule synthesis."""

from __future__ import annotations

import hashlib
import math
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from tools.strata.models import ArtifactRecord, EvidenceRecord, assert_no_raw_secrets


@dataclass
class AttributionProof:
    """Plain-English, line-cited proof explaining why two artifacts cluster together."""

    source_artifact_id: str
    target_artifact_id: str
    shared_invariants: list[dict[str, Any]]
    shared_families: list[str]
    total_rarity_score: float
    explanation: str


@dataclass
class CampaignCluster:
    """Connected component of artifacts linked by multi-family structural invariants."""

    cluster_id: str
    artifact_ids: list[str]
    lure_themes_observed: list[str]
    kit_versions_observed: list[str]
    stages_spanned: list[str]
    core_invariants: list[dict[str, Any]]
    attribution_proofs: list[AttributionProof]
    draft_yara_rule: str
    draft_sigma_rule: str


@dataclass
class KitEvolutionDiff:
    """Structural delta comparing an earlier kit version against an evolved version."""

    campaign_label: str
    from_version: str
    to_version: str
    retained_invariants: list[str]
    added_hardening_invariants: list[str]
    retired_invariants: list[str]
    rotated_lure_themes: list[str]
    summary: str


def _invariant_to_yara_literal(invariant_id: str, value_norm: str) -> str | None:
    """Map a verified structural invariant to a concrete Stage 1-3 literal token."""
    if value_norm == "python_email_mime_19digit":
        return "==============="
    if invariant_id == "INV_MIME_BOUNDARY_MAILER_CONTRADICTION":
        if "apple_mail" in value_norm:
            return "Apple Mail"
        if "microsoft_outlook" in value_norm:
            return "Microsoft Outlook"
    if invariant_id == "INV_THREAD_FABRICATED_REPLY_PADDING":
        return "Sent:"
    if invariant_id == "INV_QR_UNICODE_PRE_MATRIX":
        return "Courier New" if "courier_new" in value_norm else "<pre"
    if invariant_id == "INV_QR_HTML_TABLE_MATRIX":
        return "<table"
    if invariant_id == "INV_GATE_CSS_HONEYPOT_TRAP":
        return ".hp-trap"
    if invariant_id == "INV_GATE_ASN_GEO_LOOKUP":
        return value_norm.split(":", 1)[1]
    if invariant_id == "INV_GATE_ISTRUSTED_HMAC_POW":
        return "isTrusted"
    if invariant_id == "INV_GATE_PAGEVALIDATOR_BEHAVIOR_CLASS":
        return "PageValidator"
    if invariant_id == "INV_GATE_PLATFORM_MAGIC_CONSTANT":
        if value_norm.startswith("platform_constant:"):
            return value_norm.split(":", 1)[1]
        if value_norm.startswith("bot_filter_v"):
            return value_norm.replace("bot_filter_v", "").replace("_", ".")
        if value_norm == "turnstile_gate":
            return "challenges.cloudflare.com/turnstile"
    if invariant_id == "INV_GATE_WEBCRYPTO_AES_GCM_WORKER":
        return "crypto.subtle.decrypt"
    if invariant_id == "INV_GATE_FRAGMENT_ACTIVATION_KEY":
        return "#" + value_norm.split("#", 1)[1] if "#" in value_norm else None
    if invariant_id == "INV_AUTH_FLOW_MODE":
        if "device_code" in value_norm:
            return "/oauth2/v2.0/devicecode"
        if "aitm" in value_norm:
            return "ESTSAUTH"
    if invariant_id == "INV_SINK_EXFIL_ENDPOINT":
        if value_norm.startswith("telegram_bot:"):
            return "api.telegram.org/bot"
        if value_norm.startswith("discord_webhook:"):
            return "discord.com/api/webhooks"
    if invariant_id == "INV_PANEL_ARCHITECTURE_SIGNATURE":
        if "mailvault" in value_norm:
            return "MailVault"
        if "refresh_token_valid" in value_norm:
            return "refresh_token_valid"
    if invariant_id == "INV_HEADER_FORGED_MAILER":
        if value_norm == "bare_outlook_express_no_version":
            return "X-Mailer: Microsoft Outlook Express"
        if value_norm == "outlook_express_dm_ratware":
            return "5.00.2919.6900"
        if value_norm == "quicksender_bulk_engine":
            return "QuickSender"
    if invariant_id == "INV_HEADER_MAILER_PRIORITY_CONTRADICTION":
        return "X-MSMail-Priority"
    if invariant_id == "INV_MESSAGE_ID_RATWARE_GRAMMAR" and value_norm == "zero_padded_dollar_hex_msgid":
        return "Message-ID: <0000"
    if value_norm == "secatt_000_alpha_boundary":
        return "===_SecAtt_000_"
    if value_norm in ("phpmailer_b1_md5_hex32", "phpmailer_coupled_md5_boundary_msgid"):
        return "b1_"
    if value_norm == "autogen_java_uuid_msgid":
        return "<autogen-java-"
    if invariant_id == "INV_AUTH_RELAY_SERIALIZER_PARADOX":
        return "dkim=pass" if "spf_dkim_pass" in value_norm else "outbound.protection.outlook.com"
    if invariant_id == "INV_WEB_BUNDLE_SHA256":
        return "bundle_sha256"
    if invariant_id == "INV_WEB_DOM_SHA256":
        return "dom_sha256"
    if invariant_id == "INV_SVG_ACTIVE_REDIRECT":
        return "<svg"
    if invariant_id == "INV_OAUTH_REDIRECT_CHAIN":
        return "redirect_uri="
    return None


def _synthesize_yara_rule(cluster_id: str, core_invariants: list[dict[str, Any]]) -> str:
    """Generate a compilable YARA rule grounded in verified cluster invariants."""
    tokens: list[str] = []
    comments: list[str] = []
    for item in core_invariants:
        lit = _invariant_to_yara_literal(item["invariant_id"], item["value_norm"])
        if lit and lit not in tokens:
            tokens.append(lit)
            comments.append(f"{item['invariant_id']}={item['value_norm']}")
        if len(tokens) >= 6:
            break

    if not tokens:
        tokens.append("strata_structural_placeholder")
        comments.append("telemetry_only_cluster")

    safe_name = "STRATA_" + cluster_id.replace("-", "_")
    string_lines = []
    for idx, tok in enumerate(tokens, start=1):
        escaped = tok.replace("\\", "\\\\").replace('"', '\\"')
        string_lines.append(
            f'        $s{idx} = "{escaped}" ascii wide nocase  // {comments[idx - 1]}'
        )
    min_match = min(2, len(tokens))
    rule_text = (
        f"rule {safe_name} {{\n"
        f"    meta:\n"
        f'        description = "STRATA glass-box structural rule for {cluster_id}"\n'
        f'        status = "experimental"\n'
        f"    strings:\n"
        + "\n".join(string_lines)
        + "\n    condition:\n"
        f"        {min_match} of ($s*)\n"
        f"}}"
    )
    assert_no_raw_secrets(rule_text, context=f"yara:{cluster_id}")
    return rule_text


def _synthesize_sigma_rule(
    cluster_id: str,
    core_invariants: list[dict[str, Any]],
    stages_spanned: list[str],
) -> str:
    """Generate a Sigma YAML detection grounded in cluster invariants."""
    rule_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"strata:{cluster_id}"))
    has_postauth = any(
        s in ("stage_4_token_lifecycle", "stage_5_post_auth_automation") for s in stages_spanned
    )
    logsource = (
        "    product: m365\n    service: entra_audit"
        if has_postauth
        else "    category: mail_gate_structural\n    product: email_gateway"
    )
    inv_lines = [
        f"            - '{item['invariant_id']}:{item['value_norm']}'"
        for item in core_invariants[:6]
    ]
    yaml_text = (
        f"title: STRATA Cluster Detection - {cluster_id}\n"
        f"id: {rule_uuid}\n"
        f"status: experimental\n"
        f"description: Glass-box invariant conjunction synthesized from verified {cluster_id} evidence.\n"
        f"logsource:\n"
        f"{logsource}\n"
        f"detection:\n"
        f"    selection:\n"
        f"        strata.invariant|contains:\n"
        + "\n".join(inv_lines)
        + "\n    condition: selection\n"
        f"level: high\n"
    )
    assert_no_raw_secrets(yaml_text, context=f"sigma:{cluster_id}")
    return yaml_text


class BipartiteInvariantGraph:
    """Explicit rarity-weighted Artifact <-> Invariant attribution graph."""

    def __init__(self) -> None:
        self.total_benign: int = 0
        self.calibrated: bool = False
        self.max_prevalence: float = 0.02
        self.max_fanout: int = 25
        self.benign_df: dict[tuple[str, str], int] = {}
        self.suppressed_invariants: dict[tuple[str, str], dict[str, Any]] = {}
        self.artifacts: dict[str, ArtifactRecord] = {}
        self.artifact_evidence: dict[str, dict[tuple[str, str], EvidenceRecord]] = {}
        self.ledger: list[EvidenceRecord] = []

    def calibrate_benign_prevalence(
        self,
        benign_evidence: list[EvidenceRecord],
        total_benign_artifacts: int,
        *,
        max_prevalence: float = 0.02,
        max_fanout: int = 25,
    ) -> None:
        """Compute benign background frequencies and register common supernode suppressions."""
        self.total_benign = max(1, total_benign_artifacts)
        self.max_prevalence = max_prevalence
        self.max_fanout = max_fanout
        self.benign_df.clear()
        self.suppressed_invariants.clear()

        seen_pairs: dict[tuple[str, str], set[str]] = defaultdict(set)
        for rec in benign_evidence:
            seen_pairs[rec.node_key].add(rec.artifact_id)

        for key, art_ids in sorted(seen_pairs.items()):
            df = len(art_ids)
            prevalence = df / self.total_benign
            self.benign_df[key] = df
            if prevalence > max_prevalence or df > max_fanout:
                self.suppressed_invariants[key] = {
                    "invariant_id": key[0],
                    "value_norm": key[1],
                    "benign_df": df,
                    "benign_prevalence": round(prevalence, 6),
                    "reason": (
                        f"df={df} (prevalence={prevalence:.4f}) exceeds "
                        f"max_prevalence={max_prevalence} or max_fanout={max_fanout}"
                    ),
                }
        self.calibrated = True

    def _score_key(self, key: tuple[str, str]) -> tuple[float, float, bool]:
        if not self.calibrated:
            n_ref = 1000
            return 0.0, math.log(n_ref + 1.0), False
        df = self.benign_df.get(key, 0)
        prevalence = df / self.total_benign
        weight = math.log((self.total_benign + 1.0) / (df + 1.0))
        suppressed = key in self.suppressed_invariants
        return prevalence, weight, suppressed

    def ingest(self, artifact: ArtifactRecord, evidence_records: list[EvidenceRecord]) -> None:
        """Store an artifact and calibrate/append its EvidenceRecords to the graph ledger."""
        self.artifacts[artifact.artifact_id] = artifact
        bucket: dict[tuple[str, str], EvidenceRecord] = {}
        for rec in evidence_records:
            key = rec.node_key
            prevalence, weight, suppressed = self._score_key(key)
            rec.benign_prevalence = round(prevalence, 6)
            rec.rarity_weight = round(weight, 4)
            rec.suppressed_supernode = suppressed
            self.ledger.append(rec)
            if key not in bucket:
                bucket[key] = rec
        self.artifact_evidence[artifact.artifact_id] = bucket

    def build_clusters(
        self,
        *,
        min_shared_families: int = 2,
        min_rarity_score: float = 10.0,
    ) -> list[CampaignCluster]:
        """Link artifacts sharing multi-family rare invariants into glass-box clusters."""
        art_ids = sorted(self.artifact_evidence)
        adj: dict[str, set[str]] = defaultdict(set)
        edge_proofs: dict[tuple[str, str], AttributionProof] = {}

        for i, aid in enumerate(art_ids):
            ev_a = self.artifact_evidence[aid]
            keys_a = {k for k, rec in ev_a.items() if not rec.suppressed_supernode}
            for bid in art_ids[i + 1 :]:
                ev_b = self.artifact_evidence[bid]
                keys_b = {k for k, rec in ev_b.items() if not rec.suppressed_supernode}
                shared_keys = sorted(keys_a & keys_b)
                if not shared_keys:
                    continue

                shared_families = sorted({ev_a[k].invariant_family for k in shared_keys})
                total_score = sum(ev_a[k].rarity_weight for k in shared_keys)
                if len(shared_families) < min_shared_families or total_score < min_rarity_score:
                    continue

                adj[aid].add(bid)
                adj[bid].add(aid)

                shared_items = [
                    {
                        "invariant_id": k[0],
                        "invariant_family": ev_a[k].invariant_family,
                        "value_norm": k[1],
                        "rarity_weight": ev_a[k].rarity_weight,
                        "benign_prevalence": ev_a[k].benign_prevalence,
                        "source_locator": ev_a[k].raw_locator,
                        "target_locator": ev_b[k].raw_locator,
                    }
                    for k in shared_keys
                ]
                shared_items.sort(key=lambda d: (-d["rarity_weight"], d["invariant_id"]))
                inv_summary = ", ".join(
                    f"{d['invariant_id']}={d['value_norm']} ({d['source_locator']} <-> {d['target_locator']})"
                    for d in shared_items[:4]
                )
                explanation = (
                    f"{aid} <-> {bid} linked across {len(shared_families)} families "
                    f"({', '.join(shared_families)}), score={total_score:.2f}: {inv_summary}"
                )
                edge_proofs[(aid, bid)] = AttributionProof(
                    source_artifact_id=aid,
                    target_artifact_id=bid,
                    shared_invariants=shared_items,
                    shared_families=shared_families,
                    total_rarity_score=round(total_score, 4),
                    explanation=explanation,
                )

        visited: set[str] = set()
        raw_components: list[list[str]] = []
        for aid in art_ids:
            if aid in visited or not adj[aid]:
                continue
            stack = [aid]
            comp: list[str] = []
            visited.add(aid)
            while stack:
                curr = stack.pop()
                comp.append(curr)
                for nxt in sorted(adj[curr]):
                    if nxt not in visited:
                        visited.add(nxt)
                        stack.append(nxt)
            if len(comp) >= 2:
                raw_components.append(sorted(comp))

        raw_components.sort(key=lambda members: (-len(members), members[0]))

        clusters: list[CampaignCluster] = []
        for idx, members in enumerate(raw_components, start=1):
            cluster_id = f"STRATA-CLU-{idx:03d}"
            themes = sorted(
                {
                    self.artifacts[m].lure_theme
                    for m in members
                    if m in self.artifacts and self.artifacts[m].lure_theme != "unknown"
                }
            )
            versions = sorted(
                {
                    self.artifacts[m].kit_version
                    for m in members
                    if m in self.artifacts and self.artifacts[m].kit_version != "unknown"
                }
            )
            stages_set: set[str] = set()
            inv_counts: dict[tuple[str, str], dict[str, Any]] = {}
            for m in members:
                for key, rec in self.artifact_evidence[m].items():
                    stages_set.add(rec.stage)
                    if rec.suppressed_supernode:
                        continue
                    entry = inv_counts.setdefault(
                        key,
                        {
                            "invariant_id": rec.invariant_id,
                            "invariant_family": rec.invariant_family,
                            "value_norm": rec.value_norm,
                            "rarity_weight": rec.rarity_weight,
                            "benign_prevalence": rec.benign_prevalence,
                            "member_count": 0,
                        },
                    )
                    entry["member_count"] += 1

            core = sorted(
                (item for item in inv_counts.values() if item["member_count"] >= 2),
                key=lambda d: (-d["member_count"], -d["rarity_weight"], d["invariant_id"]),
            )
            member_set = set(members)
            proofs = [
                proof
                for (a, b), proof in sorted(edge_proofs.items())
                if a in member_set and b in member_set
            ]
            clusters.append(
                CampaignCluster(
                    cluster_id=cluster_id,
                    artifact_ids=members,
                    lure_themes_observed=themes,
                    kit_versions_observed=versions,
                    stages_spanned=sorted(stages_set),
                    core_invariants=core,
                    attribution_proofs=proofs,
                    draft_yara_rule=_synthesize_yara_rule(cluster_id, core),
                    draft_sigma_rule=_synthesize_sigma_rule(cluster_id, core, sorted(stages_set)),
                )
            )
        return clusters

    def diff_kit_versions(
        self,
        v1_artifacts: list[str],
        v2_artifacts: list[str],
        *,
        campaign_label: str = "Cluster",
    ) -> KitEvolutionDiff:
        """Compute structural invariants retained, added, and retired between kit versions."""

        def _collect_set(art_ids: list[str]) -> tuple[set[str], list[str]]:
            inv_set: set[str] = set()
            versions: set[str] = set()
            for aid in art_ids:
                if aid in self.artifacts and self.artifacts[aid].kit_version != "unknown":
                    versions.add(self.artifacts[aid].kit_version)
                for key, rec in self.artifact_evidence.get(aid, {}).items():
                    if not rec.suppressed_supernode:
                        inv_set.add(f"{key[0]}={key[1]}")
            return inv_set, sorted(versions)

        set_v1, vers_v1 = _collect_set(v1_artifacts)
        set_v2, vers_v2 = _collect_set(v2_artifacts)
        retained = sorted(set_v1 & set_v2)
        added = sorted(set_v2 - set_v1)
        retired = sorted(set_v1 - set_v2)
        themes = sorted(
            {
                self.artifacts[aid].lure_theme
                for aid in (v1_artifacts + v2_artifacts)
                if aid in self.artifacts and self.artifacts[aid].lure_theme != "unknown"
            }
        )
        from_ver = ", ".join(vers_v1) if vers_v1 else "v1"
        to_ver = ", ".join(vers_v2) if vers_v2 else "v2"
        summary = (
            f"{campaign_label} evolved from {from_ver} to {to_ver}: retained {len(retained)} "
            f"core structural invariant(s), added {len(added)} hardening/evasion invariant(s), "
            f"retired {len(retired)} invariant(s), across {len(themes)} rotated lure theme(s)."
        )
        return KitEvolutionDiff(
            campaign_label=campaign_label,
            from_version=from_ver,
            to_version=to_ver,
            retained_invariants=retained,
            added_hardening_invariants=added,
            retired_invariants=retired,
            rotated_lure_themes=themes,
            summary=summary,
        )

    def snapshot_summary(self) -> dict[str, Any]:
        """Recompute graph and ledger totals deterministically from the ledger."""
        artifact_ids = sorted(self.artifact_evidence)
        return {
            "total_ingested_artifacts": len(artifact_ids),
            "total_ledger_records": len(self.ledger),
            "suppressed_supernodes_count": len(self.suppressed_invariants),
            "provenance_verified_records": sum(
                1 for r in self.ledger if r.raw_locator.strip() and r.verbatim_excerpt.strip()
            ),
            "ledger_sha256": hashlib.sha256(
                "\n".join(r.to_json() for r in self.ledger).encode("utf-8")
            ).hexdigest()[:16],
        }
