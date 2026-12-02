"""Offline 100%-coverage baseline checks and Layer 1 upstream flag adapter."""

from __future__ import annotations

import re

from tools.applicant_triage.models import (
    ApplicationRecord,
    PolicyConfig,
    SignalFamily,
    SignalResult,
    SignalStatus,
    Specificity,
)

# NANP NPA allocations expand periodically; this offline set is a deterministic baseline heuristic
# rather than a live LRN/carrier database, so newly split non-US overlays require table updates.
NON_US_NANP_AREA_CODES: frozenset[str] = frozenset({
    # Canada
    "204", "226", "236", "249", "250", "263", "289", "306", "343", "354",
    "365", "367", "368", "382", "403", "416", "418", "428", "431", "437",
    "438", "450", "468", "474", "506", "514", "519", "548", "579", "581",
    "584", "587", "604", "613", "639", "647", "672", "683", "705", "709",
    "742", "753", "778", "780", "782", "807", "819", "825", "867", "873",
    "879", "902", "905", "942",
    # Caribbean & Atlantic non-US NANP territories
    "242", "246", "264", "268", "284", "345", "441", "473", "649", "658",
    "664", "721", "758", "767", "784", "809", "829", "849", "868", "869",
    "876",
})

# Non-geographic NANP codes cannot anchor a physical US subscriber identity.
TOLL_FREE_NPAS: frozenset[str] = frozenset({"800", "833", "844", "855", "866", "877", "888", "900"})

DISPOSABLE_EMAIL_DOMAINS: frozenset[str] = frozenset({
    "mailinator.com", "guerrillamail.com", "guerrillamail.org", "sharklasers.com",
    "tempmail.com", "temp-mail.org", "10minutemail.com", "yopmail.com",
    "trashmail.com", "dispostable.com", "maildrop.cc", "getnada.com",
    "fakeinbox.com", "throwawaymail.com", "burnermail.io", "mohmal.com",
})

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s.]+\.[^@\s]+$")
_LINKEDIN_RE = re.compile(r"(?:https?://)?(?:www\.)?linkedin\.com/in/[A-Za-z0-9_%\-]+", re.IGNORECASE)
_GITHUB_RE = re.compile(
    r"(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9](?:[A-Za-z0-9\-]{0,37}[A-Za-z0-9])?)(?:/|\b)",
    re.IGNORECASE,
)
_GITHUB_RESERVED = frozenset({
    "about", "features", "login", "orgs", "pricing", "settings", "signup", "topics", "trending",
})

_UPSTREAM_FLAG_SPEC: tuple[tuple[str, SignalFamily, Specificity, str | None], ...] = (
    ("known_bad_phone", SignalFamily.TELECOM, Specificity.HIGH, "known_bad_phone"),
    ("known_bad_email", SignalFamily.EMAIL_DOMAIN, Specificity.HIGH, "known_bad_email"),
    ("known_bad_ip", SignalFamily.NETWORK, Specificity.LOW, "known_bad_ip"),
    ("burner_carrier", SignalFamily.TELECOM, Specificity.HIGH, "burner_carrier"),
    ("landline_geo_mismatch", SignalFamily.TELECOM, Specificity.HIGH, "landline_geo_mismatch"),
    ("throwaway_domain", SignalFamily.EMAIL_DOMAIN, Specificity.HIGH, "throwaway_domain"),
    ("astrill_vpn", SignalFamily.NETWORK, Specificity.LOW, "astrill_vpn"),
    ("multi_vpn", SignalFamily.NETWORK, Specificity.LOW, "multi_vpn"),
    ("tor_exit", SignalFamily.NETWORK, Specificity.LOW, "tor_exit"),
    # Recorded for audit visibility; policy sets upstream_context cap=0 to prevent double-counting.
    ("multiple_suspicious_signals", SignalFamily.UPSTREAM_CONTEXT, Specificity.LOW, None),
)

_SHARED_30D_SPEC: tuple[tuple[str, Specificity, str], ...] = (
    ("phone", Specificity.HIGH, "shared_30d_high_spec"),
    ("email", Specificity.HIGH, "shared_30d_high_spec"),
    ("linkedin", Specificity.HIGH, "shared_30d_high_spec"),
    ("ip", Specificity.LOW, "shared_30d_ip_only"),
)


def check_phone_coverage(app: ApplicationRecord) -> SignalResult:
    """Verify phone belongs to covered US NANP space; route foreign/non-US NANP to COVERAGE_GAP."""
    eid = f"EV-{app.app_id}-PHONE-COV"
    normalized = re.sub(r"[\s().-]+", "", app.phone.strip())

    def _gap(reason: str, summary: str, area_code: str = "") -> SignalResult:
        details = {"reason": reason, "normalized": normalized}
        if area_code:
            details["area_code"] = area_code
        return SignalResult(
            evidence_id=eid,
            check_name="phone_coverage",
            family=SignalFamily.TELECOM,
            status=SignalStatus.COVERAGE_GAP,
            specificity=Specificity.HIGH,
            weight=0,
            summary=summary,
            raw_details=details,
        )

    if not re.fullmatch(r"\+?\d{7,15}", normalized):
        return _gap("missing_or_malformed", "Phone is missing or fails E.164/NANP baseline shape.")

    if normalized.startswith("+"):
        if not normalized.startswith("+1"):
            return _gap("non_nanp_international", "Non-+1 international number is outside US verification coverage.")
        nanp = normalized[2:]
        if len(nanp) != 10:
            return _gap("missing_or_malformed", "Malformed +1 NANP number length.")
    elif len(normalized) == 11 and normalized.startswith("1"):
        nanp = normalized[1:]
    elif len(normalized) == 10:
        nanp = normalized
    else:
        return _gap("missing_or_malformed", "Phone length without '+' does not match 10-digit NANP.")

    npa, nxx = nanp[:3], nanp[3:6]
    if npa[0] not in "23456789" or nxx[0] not in "23456789":
        return _gap("invalid_nanp_format", f"NANP area/exchange code ({npa}-{nxx}) fails NXX rules.", npa)
    if npa in NON_US_NANP_AREA_CODES:
        return _gap(
            "non_us_nanp",
            f"+1-{npa} belongs to Canadian/Caribbean NANP outside US carrier coverage.",
            npa,
        )
    if npa in TOLL_FREE_NPAS:
        return _gap("toll_free_non_geographic", f"+1-{npa} is toll-free/non-geographic.", npa)

    return SignalResult(
        evidence_id=eid,
        check_name="phone_coverage",
        family=SignalFamily.TELECOM,
        status=SignalStatus.CLEAR,
        specificity=Specificity.HIGH,
        weight=0,
        summary=f"US NANP area code +1-{npa} is within verification coverage.",
        raw_details={"reason": "us_nanp_covered", "area_code": npa, "normalized": f"+1{nanp}"},
    )


def check_email_baseline(app: ApplicationRecord, policy: PolicyConfig) -> SignalResult:
    """Validate email syntax and flag known disposable domains offline."""
    eid = f"EV-{app.app_id}-EMAIL-BASE"
    email = app.email.strip().lower()
    if not _EMAIL_RE.match(email):
        return SignalResult(
            evidence_id=eid,
            check_name="email_baseline",
            family=SignalFamily.EMAIL_DOMAIN,
            status=SignalStatus.COVERAGE_GAP,
            specificity=Specificity.HIGH,
            weight=0,
            summary="Email missing or syntactically invalid.",
            raw_details={"reason": "missing_or_malformed"},
        )

    domain = email.rsplit("@", 1)[1]
    if any(domain == d or domain.endswith(f".{d}") for d in DISPOSABLE_EMAIL_DOMAINS):
        return SignalResult(
            evidence_id=eid,
            check_name="offline_disposable_domain",
            family=SignalFamily.EMAIL_DOMAIN,
            status=SignalStatus.HIT,
            specificity=Specificity.HIGH,
            weight=policy.weights["throwaway_domain"],
            summary=f"Email domain {domain} matched offline disposable-mail list.",
            raw_details={"domain": domain},
        )

    return SignalResult(
        evidence_id=eid,
        check_name="email_baseline",
        family=SignalFamily.EMAIL_DOMAIN,
        status=SignalStatus.CLEAR,
        specificity=Specificity.HIGH,
        weight=0,
        summary=f"Email syntax valid and {domain} not in offline disposable list.",
        raw_details={"domain": domain},
    )


def _find_profile_url(
    form_value: str,
    resume_text: str,
    pattern: re.Pattern[str],
    reserved: frozenset[str] = frozenset(),
) -> tuple[str, str] | None:
    """Search structured form field first, falling back to resume_text for ATS extraction misses."""
    for source, text in (("form", form_value.strip()), ("resume_text", resume_text)):
        if not text:
            continue
        for match in pattern.finditer(text):
            if match.lastindex and match.group(1).lower() in reserved:
                continue
            return (text if source == "form" else match.group(0).rstrip("/")), source
    return None


def check_profile_links(app: ApplicationRecord) -> list[SignalResult]:
    """Extract LinkedIn (form + resume fallback) and opportunistic GitHub links cleanly."""
    results: list[SignalResult] = []
    linkedin_hit = _find_profile_url(app.linkedin_url, app.resume_text, _LINKEDIN_RE)
    if linkedin_hit:
        url, source = linkedin_hit
        results.append(SignalResult(
            evidence_id=f"EV-{app.app_id}-LINKEDIN",
            check_name="linkedin_presence",
            family=SignalFamily.IDENTITY_DOC,
            status=SignalStatus.CLEAR,
            specificity=Specificity.HIGH,
            weight=0,
            summary=f"LinkedIn profile present ({source}).",
            raw_details={"url": url, "source": source},
        ))
    else:
        # Option A: absence after resume scan is ABSENT_OK, never solo TIME_WASTER or COVERAGE_GAP.
        results.append(SignalResult(
            evidence_id=f"EV-{app.app_id}-LINKEDIN",
            check_name="linkedin_presence",
            family=SignalFamily.IDENTITY_DOC,
            status=SignalStatus.ABSENT_OK,
            specificity=Specificity.LOW,
            weight=0,
            summary="No LinkedIn URL in form or resume_text; recorded as ABSENT_OK.",
        ))

    github_hit = _find_profile_url(app.github_url, app.resume_text, _GITHUB_RE, _GITHUB_RESERVED)
    if github_hit:
        url, source = github_hit
        results.append(SignalResult(
            evidence_id=f"EV-{app.app_id}-GITHUB",
            check_name="github_presence",
            family=SignalFamily.OPPORTUNISTIC_OSINT,
            status=SignalStatus.CLEAR,
            specificity=Specificity.HIGH,
            weight=0,
            summary=f"Opportunistic GitHub profile present ({source}).",
            raw_details={"url": url, "source": source},
        ))
    else:
        results.append(SignalResult(
            evidence_id=f"EV-{app.app_id}-GITHUB",
            check_name="github_presence",
            family=SignalFamily.OPPORTUNISTIC_OSINT,
            status=SignalStatus.ABSENT_OK,
            specificity=Specificity.HIGH,
            weight=0,
            summary="No GitHub URL supplied (~1% prevalence); zero penalty.",
        ))
    return results


def check_upstream_flags(app: ApplicationRecord, policy: PolicyConfig) -> list[SignalResult]:
    """Adapt upstream enrichment and 30-day shared flags into bounded SignalResult entries."""
    results: list[SignalResult] = []
    for flag_name, family, specificity, weight_key in _UPSTREAM_FLAG_SPEC:
        if app.upstream_flags.get(flag_name):
            weight = 0 if weight_key is None else policy.weights[weight_key]
            results.append(SignalResult(
                evidence_id=f"EV-{app.app_id}-UP-{flag_name.upper()}",
                check_name=f"upstream_{flag_name}",
                family=family,
                status=SignalStatus.HIT,
                specificity=specificity,
                weight=weight,
                summary=f"Upstream flag active: {flag_name}.",
            ))

    for key, specificity, weight_key in _SHARED_30D_SPEC:
        if app.shared_30d_flags.get(key):
            results.append(SignalResult(
                evidence_id=f"EV-{app.app_id}-SH30-{key.upper()}",
                check_name=f"shared_30d_{key}",
                family=SignalFamily.CROSS_BATCH_GRAPH,
                status=SignalStatus.HIT,
                specificity=specificity,
                weight=policy.weights[weight_key],
                summary=f"30-day cross-application overlap on {key}.",
            ))
    return results


def run_baseline_checks(app: ApplicationRecord, policy: PolicyConfig) -> list[SignalResult]:
    """Run all 100%-coverage offline checks and upstream adapters for one application."""
    return [
        check_phone_coverage(app),
        check_email_baseline(app, policy),
        *check_profile_links(app),
        *check_upstream_flags(app, policy),
    ]
