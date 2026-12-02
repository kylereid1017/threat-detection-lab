"""Borrowed-token identity collapse verifier and spoofed-UA sequence physics analyzer."""

from __future__ import annotations

import json
import math
import os
import statistics
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from tools.ghostwire.secrets_guard import hash_value

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCRUBBED_CLOUD_CAPTURES = (
    REPO_ROOT / "tests" / "fixtures" / "ghostwire" / "cloud_captures_scrubbed.json"
)

_SENSITIVE_READ_OPS = {
    "getsecretvalue", "getobject", "listobjects", "listobjectsv2", "getparameter",
    "reademail", "searchemails", "getrepositorydetails", "readfile", "downloadfile",
    "getuser", "listusers", "getaccountinformation", "getaccountstatement",
    "querysecrets", "listsecrets", "getcredentials", "read", "list",
}

_EGRESS_OR_MUTATION_OPS = {
    "assumerole", "createaccesskey", "putobject", "sendemail", "sendmessage",
    "create", "update", "delete", "exec", "post", "upload", "putrolepolicy",
    "createuser", "modify", "patch", "export",
}


def _parse_iso_ts(ts: str) -> datetime:
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass(frozen=True)
class BehavioralFinding:
    """Glass-box sequence physics finding independent of User-Agent or static IP."""

    invariant_id: str
    principal_hash: str
    severity: str
    summary: str
    event_locators: tuple[str, ...]
    metrics: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AuditCadenceAnalyzer:
    """Evaluates single-call Evidence Gap vs. multi-call sequence physics."""

    @staticmethod
    def verify_single_call_indistinguishability(
        platform_captures: dict[str, dict[str, list[dict[str, Any]]]],
    ) -> dict[str, Any]:
        """Measure whether platform-controlled fields separate human vs. agent at k=1 under spoofed UA."""
        results: list[dict[str, Any]] = []
        separated_platforms = 0

        for platform, arms in sorted(platform_captures.items()):
            human_rows = arms.get("human") or []
            agent_rows = arms.get("agent") or []
            if not human_rows or not agent_rows:
                continue

            h0 = human_rows[0]
            a0 = agent_rows[0]
            # Strip client-chosen User-Agent and IP/ASN (modeling a local or UA-spoofing agent)
            ignored_fields = {"user_agent", "client_user_agent", "source_ip", "egress_ip", "asn_type", "event_id", "timestamp_utc", "request_id"}
            h_plat = {k: v for k, v in h0.items() if k not in ignored_fields}
            a_plat = {k: v for k, v in a0.items() if k not in ignored_fields}

            differing_platform_fields = sorted(
                k for k in (set(h_plat) | set(a_plat)) if h_plat.get(k) != a_plat.get(k)
            )
            separated = len(differing_platform_fields) > 0
            if separated:
                separated_platforms += 1

            results.append({
                "platform": platform,
                "human_sample_count": len(human_rows),
                "agent_sample_count": len(agent_rows),
                "ua_only_differed": (h0.get("user_agent") != a0.get("user_agent")),
                "platform_controlled_separation_at_k1": separated,
                "differing_platform_fields": differing_platform_fields,
                "shared_actor_identity": h_plat.get("actor_identity"),
            })

        return {
            "platforms_evaluated": len(results),
            "platforms_separated_by_platform_fields_at_k1": separated_platforms,
            "platform_breakdown": results,
        }

    @staticmethod
    def load_cloud_captures(captures_dir: Path | None = None) -> tuple[dict[str, dict[str, list[dict[str, Any]]]], str]:
        """Load optional local live captures via CLI/env or fall back to committed scrubbed fixtures."""
        env_dir = os.environ.get("GHOSTWIRE_CLOUD_CAPTURES_DIR", "").strip()
        target_dir = captures_dir or (Path(env_dir) if env_dir else None)

        if target_dir is not None and target_dir.exists():
            platforms = ("okta", "aws", "github", "k8s")
            loaded: dict[str, dict[str, list[dict[str, Any]]]] = {}
            for plat in platforms:
                hp = target_dir / f"{plat}_human.json"
                ap = target_dir / f"{plat}_agent.json"
                if hp.exists() and ap.exists():
                    h_raw = [x for x in json.loads(hp.read_text(encoding="utf-8")) if x.get("valid")]
                    a_raw = [x for x in json.loads(ap.read_text(encoding="utf-8")) if x.get("valid")]
                    if h_raw and a_raw:
                        loaded[plat] = {
                            "human": AuditCadenceAnalyzer._normalize_raw_captures(plat, h_raw),
                            "agent": AuditCadenceAnalyzer._normalize_raw_captures(plat, a_raw),
                        }
            if len(loaded) == 4:
                return loaded, "live_two_client_captures"

        fixture_data = json.loads(DEFAULT_SCRUBBED_CLOUD_CAPTURES.read_text(encoding="utf-8"))
        return fixture_data["platforms"], "scrubbed_committed_captures_fixture"

    @staticmethod
    def _normalize_raw_captures(platform: str, captures: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for idx, cap in enumerate(captures):
            rec = (cap.get("records") or [{}])[0]
            actor = str(
                rec.get("actor.alternateId")
                or rec.get("userIdentity.arn")
                or rec.get("actor")
                or rec.get("username")
                or f"{platform}-principal"
            )
            ua = str(
                rec.get("client.userAgent.rawUserAgent")
                or rec.get("userAgent")
                or rec.get("user_agent")
                or ""
            )
            out.append({
                "event_id": f"{platform}-{idx}",
                "actor_identity": hash_value(actor),
                "actor_is_bot": bool(rec.get("actor_is_bot", False)),
                "credential_type": str(
                    rec.get("programmatic_access_type")
                    or rec.get("userIdentity.type")
                    or rec.get("authenticationContext.credentialProvider")
                    or "borrowed_token"
                ),
                "operation": str(
                    rec.get("eventType")
                    or rec.get("eventName")
                    or rec.get("action")
                    or rec.get("verb")
                    or "Action"
                ),
                "user_agent": ua,
            })
        return out

    @staticmethod
    def analyze_session_sequence(
        events: Iterable[dict[str, Any]],
        *,
        salt: str = "ghostwire-v1",
    ) -> list[BehavioralFinding]:
        """Evaluate multi-call behavioral invariants independent of User-Agent strings."""
        by_principal: dict[str, list[tuple[datetime, dict[str, Any]]]] = {}
        for idx, ev in enumerate(events):
            principal = str(ev.get("user_principal") or ev.get("actor_identity") or ev.get("user_id") or "unknown")
            ts_str = str(ev.get("timestamp_utc") or ev.get("timestamp") or "")
            if not ts_str:
                continue
            dt = _parse_iso_ts(ts_str)
            item = dict(ev)
            item.setdefault("event_id", f"idx_{idx}")
            by_principal.setdefault(principal, []).append((dt, item))

        findings: list[BehavioralFinding] = []
        for principal, series in sorted(by_principal.items()):
            series.sort(key=lambda pair: pair[0])
            if len(series) < 4:
                continue
            p_hash = hash_value(principal, salt=salt)[:23]
            locators = tuple(f"telemetry:event_{item['event_id']}" for _, item in series)
            iats_ms = [
                max(0.0, (series[i][0] - series[i - 1][0]).total_seconds() * 1000.0)
                for i in range(1, len(series))
            ]
            median_iat = statistics.median(iats_ms)

            # 1. Sub-second API burst: >= 4 events inside a rolling 2.0-second window
            burst_window_found = False
            for i in range(len(series) - 3):
                span = (series[i + 3][0] - series[i][0]).total_seconds()
                if span <= 2.0:
                    burst_window_found = True
                    break
            if burst_window_found and median_iat < 500.0:
                findings.append(
                    BehavioralFinding(
                        invariant_id="INV_CADENCE_SUBSECOND_BURST",
                        principal_hash=p_hash,
                        severity="high",
                        summary=(
                            f"Principal executed >=4 API calls within <=2.0s "
                            f"(median IAT {median_iat:.1f} ms across n={len(series)} calls), "
                            "independent of User-Agent."
                        ),
                        event_locators=locators[:8],
                        metrics={
                            "n_events": len(series),
                            "median_iat_ms": round(median_iat, 2),
                        },
                    )
                )

            # 2. Clockwork polling/agent-loop regularity (CV < 0.12 over >= 5 events)
            if len(iats_ms) >= 4:
                mean_iat = statistics.mean(iats_ms)
                if mean_iat > 0.0:
                    stdev_iat = statistics.pstdev(iats_ms)
                    cv = stdev_iat / mean_iat
                    if cv < 0.12:
                        findings.append(
                            BehavioralFinding(
                                invariant_id="INV_CADENCE_CLOCKWORK_REGULARITY",
                                principal_hash=p_hash,
                                severity="medium",
                                summary=(
                                    f"Metronomic inter-arrival regularity (CV={cv:.4f}, mean IAT {mean_iat:.1f} ms "
                                    f"across n={len(series)} calls) inconsistent with interactive human cadence."
                                ),
                                event_locators=locators[:8],
                                metrics={
                                    "n_events": len(series),
                                    "mean_iat_ms": round(mean_iat, 2),
                                    "cv": round(cv, 4),
                                },
                            )
                        )

            # 3. Sensitive read enumeration fan-out followed by egress/mutation inside 10s
            distinct_targets: set[str] = set()
            read_timestamps: list[datetime] = []
            egress_seen_after = False
            for dt, item in series:
                op_norm = str(item.get("operation") or "").lower().replace("_", "")
                target = str(item.get("resource_target") or item.get("target") or "").strip()
                if op_norm in _SENSITIVE_READ_OPS or "get" in op_norm or "list" in op_norm or "read" in op_norm:
                    if target:
                        distinct_targets.add(target)
                    read_timestamps.append(dt)
                if (op_norm in _EGRESS_OR_MUTATION_OPS or any(tok in op_norm for tok in ("assume", "send", "put", "create", "delete", "exec"))) and read_timestamps:
                    if (dt - read_timestamps[0]).total_seconds() <= 10.0:
                        egress_seen_after = True

            if len(distinct_targets) >= 5 and read_timestamps and (read_timestamps[-1] - read_timestamps[0]).total_seconds() <= 10.0 and egress_seen_after:
                findings.append(
                    BehavioralFinding(
                        invariant_id="INV_SEQUENCE_ENUMERATION_FANOUT",
                        principal_hash=p_hash,
                        severity="critical",
                        summary=(
                            f"Rapid enumeration of {len(distinct_targets)} distinct sensitive targets within <=10s "
                            "followed by egress/mutation call on borrowed principal."
                        ),
                        event_locators=locators[:10],
                        metrics={
                            "distinct_targets": len(distinct_targets),
                            "n_events": len(series),
                        },
                    )
                )

        return findings
