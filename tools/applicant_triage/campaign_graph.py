"""Cross-batch campaign graph, 64-bit resume SimHash, and seed-IOC pivot engine."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
import hashlib
import re

from tools.applicant_triage.baseline_checks import _LINKEDIN_RE
from tools.applicant_triage.models import (
    ApplicationRecord,
    PolicyConfig,
    SignalFamily,
    SignalResult,
    SignalStatus,
    Specificity,
)


@dataclass(frozen=True)
class SeedIOCs:
    """Confirmed-bad indicators (e.g., from screening calls) used for 1-hop/2-hop pivoting."""
    phones: frozenset[str] = frozenset()
    emails: frozenset[str] = frozenset()
    linkedin_urls: frozenset[str] = frozenset()
    ips: frozenset[str] = frozenset()
    resume_simhashes: frozenset[int] = frozenset()


@dataclass(frozen=True)
class SuppressedSupernode:
    """Shared infrastructure node suppressed after exceeding supernode_max_degree."""
    pivot_type: str
    value: str
    degree: int
    app_ids: tuple[str, ...]


@dataclass(frozen=True)
class CampaignCluster:
    """Connected component of applications linked by high-specificity pivots."""
    cluster_id: str
    app_ids: tuple[str, ...]
    distinct_candidates: tuple[str, ...]
    shared_pivots: tuple[str, ...]
    seed_matched_apps: tuple[str, ...]
    recommended_pivots: tuple[str, ...]


@dataclass(frozen=True)
class BatchGraphReport:
    """Per-application graph signals alongside batch-level clusters and suppressed supernodes."""
    per_app_signals: dict[str, list[SignalResult]]
    clusters: tuple[CampaignCluster, ...]
    suppressed_supernodes: tuple[SuppressedSupernode, ...]
    app_simhashes: dict[str, int]


def normalize_phone(phone: str) -> str:
    """Normalize phone strings into canonical E.164/NANP form for exact cross-batch matching."""
    cleaned = re.sub(r"[\s().-]+", "", phone.strip())
    if not re.fullmatch(r"\+?\d{7,15}", cleaned):
        return ""
    if cleaned.startswith("+"):
        return cleaned
    if len(cleaned) == 10:
        return f"+1{cleaned}"
    if len(cleaned) == 11 and cleaned.startswith("1"):
        return f"+{cleaned}"
    return ""


def normalize_email(email: str) -> str:
    cleaned = email.strip().lower()
    return cleaned if "@" in cleaned else ""


def normalize_linkedin(url_or_text: str) -> str:
    """Extract canonical lowercase linkedin.com/in/<slug> path without scheme or trailing slash."""
    match = _LINKEDIN_RE.search(url_or_text or "")
    if not match:
        return ""
    return re.sub(r"^(?:https?://)?(?:www\.)?", "", match.group(0).strip().rstrip("/").lower())


def extract_linkedin_pivot(app: ApplicationRecord) -> str:
    return normalize_linkedin(app.linkedin_url) or normalize_linkedin(app.resume_text)


def normalize_ip(ip: str) -> str:
    return ip.strip().lower()


def compute_resume_simhash(text: str, min_tokens: int = 25) -> int | None:
    """Compute a deterministic 64-bit bigram SimHash via blake2b (or None for short stubs)."""
    tokens = re.findall(r"[a-z0-9]+", text.lower())
    if len(tokens) < max(2, min_tokens):
        return None
    votes = [0] * 64
    for idx in range(len(tokens) - 1):
        shingle = f"{tokens[idx]} {tokens[idx + 1]}".encode("utf-8")
        # blake2b avoids Python's randomized per-process built-in hash() seed.
        digest = int.from_bytes(hashlib.blake2b(shingle, digest_size=8).digest(), "big")
        for bit in range(64):
            votes[bit] += 1 if (digest >> bit) & 1 else -1
    fingerprint = 0
    for bit, total in enumerate(votes):
        if total > 0:
            fingerprint |= 1 << bit
    return fingerprint


def hamming_distance(a: int, b: int) -> int:
    return (a ^ b).bit_count()


def _candidate_key(app: ApplicationRecord) -> str:
    return app.candidate_id.strip() or app.app_id


def _graph_hit(
    app_id: str,
    eid_suffix: str,
    check_name: str,
    specificity: Specificity,
    weight: int,
    summary: str,
    raw_details: dict[str, object] | None = None,
) -> SignalResult:
    return SignalResult(
        evidence_id=f"EV-{app_id}-{eid_suffix}",
        check_name=check_name,
        family=SignalFamily.CROSS_BATCH_GRAPH,
        status=SignalStatus.HIT,
        specificity=specificity,
        weight=weight,
        summary=summary,
        raw_details=raw_details or {},
    )


def analyze_batch_graph(
    apps: list[ApplicationRecord],
    policy: PolicyConfig,
    seed_iocs: SeedIOCs | None = None,
) -> BatchGraphReport:
    """Cluster coordinated multi-persona campaigns while suppressing low-specificity supernodes."""
    per_app_signals: dict[str, list[SignalResult]] = {app.app_id: [] for app in apps}
    if not apps:
        return BatchGraphReport(per_app_signals, (), (), {})

    graph_cfg = policy.graph
    weights = policy.weights
    supernode_cap = int(graph_cfg["supernode_max_degree"])
    max_hamming = int(graph_cfg["simhash_max_hamming"])
    min_tokens = int(graph_cfg["simhash_min_tokens"])
    mass_apply_min = int(graph_cfg["mass_apply_min_reqs"])

    app_by_id = {app.app_id: app for app in apps}
    phones = {app.app_id: normalize_phone(app.phone) for app in apps}
    emails = {app.app_id: normalize_email(app.email) for app in apps}
    linkedins = {app.app_id: extract_linkedin_pivot(app) for app in apps}
    ips = {app.app_id: normalize_ip(app.ip_address) for app in apps}
    app_simhashes: dict[str, int] = {}
    for app in apps:
        fp = compute_resume_simhash(app.resume_text, min_tokens=min_tokens)
        if fp is not None:
            app_simhashes[app.app_id] = fp

    seeds = seed_iocs or SeedIOCs()
    norm_seed_phones = {v for p in seeds.phones if (v := normalize_phone(p))}
    norm_seed_emails = {v for e in seeds.emails if (v := normalize_email(e))}
    norm_seed_linkedins = {v for li in seeds.linkedin_urls if (v := normalize_linkedin(li))}
    norm_seed_ips = {v for ip in seeds.ips if (v := normalize_ip(ip))}

    # Step 1: Option 4A same-candidate mass-apply check routes spam to TIME_WASTER, not campaigns.
    by_candidate: dict[str, list[ApplicationRecord]] = defaultdict(list)
    for app in apps:
        by_candidate[_candidate_key(app)].append(app)
    for cid, group in by_candidate.items():
        distinct_reqs = {a.req_id for a in group if a.req_id.strip()}
        if len(distinct_reqs) >= mass_apply_min:
            for app in group:
                per_app_signals[app.app_id].append(SignalResult(
                    evidence_id=f"EV-{app.app_id}-MASS-APPLY",
                    check_name="batch_mass_apply",
                    family=SignalFamily.IDENTITY_DOC,
                    status=SignalStatus.TIME_WASTER,
                    specificity=Specificity.HIGH,
                    weight=weights["mass_apply_time_waster"],
                    summary=f"Candidate {cid} applied across {len(distinct_reqs)} distinct requisitions.",
                    raw_details={"candidate_id": cid, "distinct_reqs": len(distinct_reqs)},
                ))

    adj: dict[str, set[str]] = defaultdict(set)
    edge_pivots: dict[tuple[str, str], set[str]] = defaultdict(set)

    def _add_edge(a_id: str, b_id: str, pivot_label: str) -> None:
        adj[a_id].add(b_id)
        adj[b_id].add(a_id)
        pair = (a_id, b_id) if a_id < b_id else (b_id, a_id)
        edge_pivots[pair].add(pivot_label)

    # Step 2: High-specificity multi-persona exact collisions (never supernode-suppressed).
    exact_maps = (("phone", phones), ("email", emails), ("linkedin_url", linkedins))
    for pivot_type, value_map in exact_maps:
        grouped: dict[str, list[ApplicationRecord]] = defaultdict(list)
        for app in apps:
            val = value_map[app.app_id]
            if val:
                grouped[val].append(app)
        for val, group in grouped.items():
            if len({_candidate_key(a) for a in group}) < 2:
                continue
            for idx, left in enumerate(group):
                for right in group[idx + 1:]:
                    if _candidate_key(left) != _candidate_key(right):
                        _add_edge(left.app_id, right.app_id, f"{pivot_type}:{val}")
            for app in group:
                peers = sorted(a.app_id for a in group if a.app_id != app.app_id)
                per_app_signals[app.app_id].append(_graph_hit(
                    app.app_id,
                    f"BATCH-{pivot_type.upper()}",
                    f"batch_shared_{pivot_type}",
                    Specificity.HIGH,
                    weights["batch_high_spec_overlap"],
                    f"Shared {pivot_type} across distinct candidates in batch.",
                    {"pivot": pivot_type, "value": val, "peer_app_ids": peers},
                ))

    # Step 3: High-specificity multi-persona near-duplicate resume SimHash collisions.
    sim_ids = [app.app_id for app in apps if app.app_id in app_simhashes]
    simhash_peers: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for idx, aid in enumerate(sim_ids):
        for bid in sim_ids[idx + 1:]:
            if _candidate_key(app_by_id[aid]) == _candidate_key(app_by_id[bid]):
                continue
            fp_a, fp_b = app_simhashes[aid], app_simhashes[bid]
            dist = hamming_distance(fp_a, fp_b)
            if dist <= max_hamming:
                _add_edge(aid, bid, f"resume_simhash:{min(fp_a, fp_b):016x}")
                simhash_peers[aid].append((bid, dist))
                simhash_peers[bid].append((aid, dist))

    for aid, peers in simhash_peers.items():
        per_app_signals[aid].append(_graph_hit(
            aid,
            "BATCH-SIMHASH",
            "batch_resume_simhash",
            Specificity.HIGH,
            weights["batch_simhash_overlap"],
            f"Resume SimHash matched {len(peers)} distinct candidate(s) within {max_hamming} bits.",
            {
                "simhash": f"{app_simhashes[aid]:016x}",
                "peer_app_ids": sorted(pid for pid, _ in peers),
                "min_hamming": min(dist for _, dist in peers),
            },
        ))

    # Step 4: Low-specificity IP overlaps with supernode suppression (never form campaign edges).
    suppressed_supernodes: list[SuppressedSupernode] = []
    suppressed_ips: set[str] = set()
    by_ip: dict[str, list[ApplicationRecord]] = defaultdict(list)
    for app in apps:
        ip = ips[app.app_id]
        if ip:
            by_ip[ip].append(app)
    for ip, group in sorted(by_ip.items()):
        degree = len({_candidate_key(a) for a in group})
        if degree > supernode_cap:
            suppressed_ips.add(ip)
            suppressed_supernodes.append(SuppressedSupernode(
                pivot_type="ip_address",
                value=ip,
                degree=degree,
                app_ids=tuple(sorted(a.app_id for a in group)),
            ))
        elif degree >= 2:
            for app in group:
                per_app_signals[app.app_id].append(_graph_hit(
                    app.app_id,
                    "BATCH-IP",
                    "batch_shared_ip",
                    Specificity.LOW,
                    weights["batch_ip_overlap"],
                    f"Low-specificity IP {ip} shared by {degree} candidates (non-dispositive).",
                    {"ip_address": ip, "degree": degree},
                ))

    # Step 5: Seed-IOC 1-hop direct hits (protecting against supernode seed IPs).
    seed_direct_apps: set[str] = set()
    seed_exact = (
        ("phone", phones, norm_seed_phones),
        ("email", emails, norm_seed_emails),
        ("linkedin_url", linkedins, norm_seed_linkedins),
    )
    for app in apps:
        aid = app.app_id
        for pivot_type, value_map, seed_set in seed_exact:
            val = value_map[aid]
            if val and val in seed_set:
                seed_direct_apps.add(aid)
                per_app_signals[aid].append(_graph_hit(
                    aid,
                    f"SEED-{pivot_type.upper()}",
                    f"seed_ioc_{pivot_type}",
                    Specificity.HIGH,
                    weights["seed_ioc_high_spec"],
                    f"Direct match against confirmed seed {pivot_type}.",
                    {"pivot": pivot_type, "value": val},
                ))
        if aid in app_simhashes and seeds.resume_simhashes:
            fp = app_simhashes[aid]
            matched_dists = [
                hamming_distance(fp, sfp)
                for sfp in seeds.resume_simhashes
                if hamming_distance(fp, sfp) <= max_hamming
            ]
            if matched_dists:
                seed_direct_apps.add(aid)
                per_app_signals[aid].append(_graph_hit(
                    aid,
                    "SEED-SIMHASH",
                    "seed_ioc_resume_simhash",
                    Specificity.HIGH,
                    weights["seed_ioc_high_spec"],
                    "Direct SimHash match against confirmed seed resume template.",
                    {"simhash": f"{fp:016x}", "min_hamming": min(matched_dists)},
                ))
        ip = ips[aid]
        if ip and ip in norm_seed_ips and ip not in suppressed_ips:
            per_app_signals[aid].append(_graph_hit(
                aid,
                "SEED-IP",
                "seed_ioc_ip",
                Specificity.LOW,
                weights["seed_ioc_ip_only"],
                f"Low-specificity match on non-supernode seed IP {ip}.",
                {"ip_address": ip},
            ))

    # Step 6: Extract connected high-specificity campaign clusters and expand 2-hop seed links.
    visited: set[str] = set()
    components: list[tuple[str, ...]] = []
    for aid in sorted(adj):
        if aid in visited:
            continue
        queue: deque[str] = deque([aid])
        visited.add(aid)
        comp: list[str] = []
        while queue:
            curr = queue.popleft()
            comp.append(curr)
            for nxt in adj[curr]:
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        if len(comp) >= 2:
            components.append(tuple(sorted(comp)))

    components.sort(key=lambda members: members[0])
    clusters: list[CampaignCluster] = []
    for idx, members in enumerate(components, start=1):
        cluster_id = f"CMP-{idx:03d}"
        member_set = set(members)
        shared_pivots = sorted({
            label
            for (u, v), labels in edge_pivots.items()
            if u in member_set and v in member_set
            for label in labels
        })
        seed_matched = tuple(sorted(aid for aid in members if aid in seed_direct_apps))
        if seed_matched:
            for aid in members:
                if aid not in seed_direct_apps:
                    per_app_signals[aid].append(_graph_hit(
                        aid,
                        "SEED-2HOP",
                        "seed_ioc_2hop_cluster",
                        Specificity.HIGH,
                        weights["seed_ioc_2hop"],
                        f"2-hop expansion via {cluster_id} from seed-matched app(s).",
                        {"cluster_id": cluster_id, "seed_matched_apps": list(seed_matched)},
                    ))
        rec_pivots: set[str] = set()
        for aid in members:
            if phones[aid] and phones[aid] not in norm_seed_phones:
                rec_pivots.add(f"phone:{phones[aid]}")
            if emails[aid] and emails[aid] not in norm_seed_emails:
                rec_pivots.add(f"email:{emails[aid]}")
            if linkedins[aid] and linkedins[aid] not in norm_seed_linkedins:
                rec_pivots.add(f"linkedin_url:{linkedins[aid]}")
        clusters.append(CampaignCluster(
            cluster_id=cluster_id,
            app_ids=members,
            distinct_candidates=tuple(sorted({_candidate_key(app_by_id[aid]) for aid in members})),
            shared_pivots=tuple(shared_pivots),
            seed_matched_apps=seed_matched,
            recommended_pivots=tuple(sorted(rec_pivots)),
        ))

    return BatchGraphReport(
        per_app_signals=per_app_signals,
        clusters=tuple(clusters),
        suppressed_supernodes=tuple(suppressed_supernodes),
        app_simhashes=app_simhashes,
    )
