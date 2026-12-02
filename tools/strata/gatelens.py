"""Module 2 (GateLens): Static Stages 2-3 anti-gate, WebCrypto, auth-flow & sink deconstructor."""

from __future__ import annotations

import base64
import re

from tools.strata.models import ArtifactRecord, EvidenceRecord, hash_secret

ATOB_RE = re.compile(r"atob\s*\(\s*['\"]([A-Za-z0-9+/=]{16,})['\"]\s*\)", re.IGNORECASE)
CHARCODE_RE = re.compile(r"String\.fromCharCode\s*\(\s*([0-9,\s]{10,})\s*\)", re.IGNORECASE)
XOR_CALL_RE = re.compile(
    r"(?:xor_?decode|decode_?xor)\s*\(\s*['\"]([0-9a-fA-F]{16,})['\"]\s*,\s*(0x[0-9a-fA-F]{1,2}|\d{1,3})\s*\)",
    re.IGNORECASE,
)
XOR_INLINE_RE = re.compile(
    r"['\"]([0-9a-fA-F]{20,})['\"][\s\S]{0,140}\^\s*(0x[0-9a-fA-F]{1,2}|\d{1,3})\b"
)

HP_TRAP_RE = re.compile(r"\.hp-trap\b|class\s*=\s*['\"][^'\"]*\bhp-trap\b", re.IGNORECASE)
ASN_GEO_RE = re.compile(r"\b(ipapi\.is|ipinfo\.io|ip-api\.com|ipregistry\.co)\b", re.IGNORECASE)
ISTRUSTED_RE = re.compile(r"\b(?:e|ev|evt|event)?\.isTrusted\b")
HMAC_RE = re.compile(r"\b(?:HMAC|crypto\.subtle\.sign)\b", re.IGNORECASE)
POW_RE = re.compile(
    r"\b(?:sha-?256|proof_?of_?work|nonce)\b[\s\S]{0,160}\b(?:startsWith\s*\(\s*['\"]0{2,}|pow)\b",
    re.IGNORECASE,
)
PAGE_VALIDATOR_RE = re.compile(r"\b(?:class\s+)?PageValidator\b")
PLATFORM_CONST_RE = re.compile(
    r"(?:(?:platform_id|kit_id|campaign_magic|gate_magic)\s*[:=]\s*['\"]?(\d{5,8})['\"]?|\b(780590)\b)"
)
BOT_FILTER_VER_RE = re.compile(r"\bbot[-_]?filter[-_\s]*v?(\d+\.\d+\.\d+)\b", re.IGNORECASE)
TURNSTILE_RE = re.compile(r"challenges\.cloudflare\.com/turnstile|\bcf-turnstile\b", re.IGNORECASE)

SUBTLE_DECRYPT_RE = re.compile(r"crypto\.subtle\.decrypt\b", re.IGNORECASE)
AES_GCM_RE = re.compile(r"AES-GCM", re.IGNORECASE)
ROTATING_WORKER_RE = re.compile(r"workers\.dev|/key|rotate", re.IGNORECASE)

HASH_ACTIVATION_RE = re.compile(
    r"(?:window\.)?location\.hash\s*(?:===|==|!==|!=|\.includes\s*\()\s*['\"]#([A-Za-z0-9_-]{3,40})['\"]",
    re.IGNORECASE,
)

DEVICE_CODE_RE = re.compile(
    r"/oauth2/v2\.0/devicecode|microsoft\.com/devicelogin|grant-type:device_code|\buser_code\b",
    re.IGNORECASE,
)
AITM_RELAY_RE = re.compile(r"\bESTSAUTH(?:PERSISTENT)?\b|\baitm_proxy\b", re.IGNORECASE)

TELEGRAM_BOT_RE = re.compile(r"api\.telegram\.org/bot(\d{6,12}:[A-Za-z0-9_-]{20,})")
DISCORD_WEBHOOK_RE = re.compile(
    r"https?://(?:discord|discordapp)\.com/api/webhooks/(\d{15,25}/[A-Za-z0-9_-]{20,})",
    re.IGNORECASE,
)
SUPABASE_RE = re.compile(r"https?://[a-z0-9-]{3,62}\.supabase\.co", re.IGNORECASE)
EMAILJS_RE = re.compile(r"api\.emailjs\.com|emailjs\.send", re.IGNORECASE)

MAILVAULT_RE = re.compile(r"\bMailVault\b", re.IGNORECASE)
VUE_RE = re.compile(r"\b(?:createApp|Vue\.createApp|__vue_app__|vue@)\b", re.IGNORECASE)
REFRESH_POLL_RE = re.compile(r"\brefresh_token_valid\b")
JWT_CROWN_RE = re.compile(r"['\"]crown['\"]\s*:\s*true|\brole\s*[:=]+\s*['\"]crown['\"]", re.IGNORECASE)


def _byte_offset_for_char(text: str, char_idx: int) -> int:
    """Convert a string character index into a UTF-8 byte offset."""
    return len(text[:char_idx].encode("utf-8", errors="replace"))


def _unpack_static_layers(raw_text: str) -> list[tuple[str, str, int, int]]:
    """Decode static obfuscation layers (atob, fromCharCode, single-byte XOR) without execution."""
    raw_bytes_len = len(raw_text.encode("utf-8", errors="replace"))
    layers: list[tuple[str, str, int, int]] = [("raw", raw_text, 0, raw_bytes_len)]
    seen_texts = {raw_text}

    def _scan_text(source: str, base_start: int | None, base_end: int | None) -> list[tuple[str, str, int, int]]:
        discovered: list[tuple[str, str, int, int]] = []

        for match in ATOB_RE.finditer(source):
            b64_blob = match.group(1)
            try:
                decoded = base64.b64decode(b64_blob).decode("utf-8", errors="replace")
            except Exception:
                continue
            if len(decoded.strip()) >= 8 and decoded not in seen_texts:
                seen_texts.add(decoded)
                b_start = base_start if base_start is not None else _byte_offset_for_char(source, match.start())
                b_end = base_end if base_end is not None else _byte_offset_for_char(source, match.end())
                discovered.append(("atob", decoded, b_start, b_end))

        for match in CHARCODE_RE.finditer(source):
            nums = [int(tok.strip()) for tok in match.group(1).split(",") if tok.strip().isdigit()]
            if not nums:
                continue
            decoded = "".join(chr(c) for c in nums if 0 < c < 0x110000)
            if len(decoded.strip()) >= 8 and decoded not in seen_texts:
                seen_texts.add(decoded)
                b_start = base_start if base_start is not None else _byte_offset_for_char(source, match.start())
                b_end = base_end if base_end is not None else _byte_offset_for_char(source, match.end())
                discovered.append(("fromCharCode", decoded, b_start, b_end))

        for rx in (XOR_CALL_RE, XOR_INLINE_RE):
            for match in rx.finditer(source):
                hex_payload, key_tok = match.group(1), match.group(2)
                if len(hex_payload) % 2 != 0:
                    continue
                try:
                    key_val = int(key_tok, 16) if key_tok.lower().startswith("0x") else int(key_tok)
                    decoded_bytes = bytes(b ^ (key_val & 0xFF) for b in bytes.fromhex(hex_payload))
                    decoded = decoded_bytes.decode("utf-8", errors="replace")
                except Exception:
                    continue
                if len(decoded.strip()) >= 8 and decoded not in seen_texts:
                    seen_texts.add(decoded)
                    b_start = base_start if base_start is not None else _byte_offset_for_char(source, match.start())
                    b_end = base_end if base_end is not None else _byte_offset_for_char(source, match.end())
                    discovered.append((f"xor_0x{key_val:02x}", decoded, b_start, b_end))

        return discovered

    pass1 = _scan_text(raw_text, None, None)
    layers.extend(pass1)
    for _, text_p1, b_start, b_end in pass1:
        layers.extend(_scan_text(text_p1, b_start, b_end))
    return layers


class GateLensExtractor:
    """Deterministic Stages 2-3 deconstructor for evasion gates, crypto workers, auth & sinks."""

    module_name = "gatelens"

    def extract(self, artifact: ArtifactRecord) -> list[EvidenceRecord]:
        """Extract Stage 2-3 invariants across raw and statically unpacked HTML/JS."""
        if not artifact.raw_html_js.strip():
            return []

        layers = _unpack_static_layers(artifact.raw_html_js)
        records: list[EvidenceRecord] = []
        seen: set[tuple[str, str]] = set()

        def _emit(
            *,
            stage: str,
            invariant_id: str,
            invariant_family: str,
            value_norm: str,
            layer_name: str,
            text: str,
            outer_start: int,
            outer_end: int,
            char_start: int,
            char_end: int,
            excerpt: str | None = None,
        ) -> None:
            key = (invariant_id, value_norm)
            if key in seen:
                return
            seen.add(key)
            if layer_name == "raw":
                b_start = _byte_offset_for_char(text, char_start)
                b_end = _byte_offset_for_char(text, char_end)
            else:
                b_start, b_end = outer_start, outer_end
            snip = excerpt if excerpt is not None else text[max(0, char_start - 20) : min(len(text), char_end + 40)]
            records.append(
                EvidenceRecord.build(
                    artifact_id=artifact.artifact_id,
                    module=self.module_name,
                    stage=stage,
                    invariant_id=invariant_id,
                    invariant_family=invariant_family,
                    value_norm=value_norm,
                    raw_locator=f"js:byte_{b_start}..{b_end}",
                    verbatim_excerpt=snip,
                )
            )

        for layer_name, text, outer_start, outer_end in layers:
            # 1. CSS Honeypot trap (.hp-trap)
            hp_m = HP_TRAP_RE.search(text)
            if hp_m:
                _emit(
                    stage="stage_2_gate_cloaking",
                    invariant_id="INV_GATE_CSS_HONEYPOT_TRAP",
                    invariant_family="gate_evasion",
                    value_norm="css_hp_trap",
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=hp_m.start(),
                    char_end=hp_m.end(),
                )

            # 2. ASN / Geo lookup gates (ipapi.is, ipinfo.io, etc.)
            for asn_m in ASN_GEO_RE.finditer(text):
                provider = asn_m.group(1).lower()
                _emit(
                    stage="stage_2_gate_cloaking",
                    invariant_id="INV_GATE_ASN_GEO_LOOKUP",
                    invariant_family="gate_evasion",
                    value_norm=f"asn_lookup:{provider}",
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=asn_m.start(),
                    char_end=asn_m.end(),
                )

            # 3. isTrusted + HMAC / Proof-of-Work challenge
            tr_m = ISTRUSTED_RE.search(text)
            hmac_m = HMAC_RE.search(text)
            pow_m = POW_RE.search(text)
            if tr_m and (hmac_m or pow_m):
                if hmac_m and pow_m:
                    val = "istrusted_hmac_pow"
                elif hmac_m:
                    val = "istrusted_hmac"
                else:
                    val = "istrusted_pow"
                end_pos = max(tr_m.end(), hmac_m.end() if hmac_m else 0, pow_m.end() if pow_m else 0)
                _emit(
                    stage="stage_2_gate_cloaking",
                    invariant_id="INV_GATE_ISTRUSTED_HMAC_POW",
                    invariant_family="gate_evasion",
                    value_norm=val,
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=tr_m.start(),
                    char_end=min(len(text), end_pos),
                )

            # 4. PageValidator behavioral telemetry class
            pv_m = PAGE_VALIDATOR_RE.search(text)
            if pv_m:
                _emit(
                    stage="stage_2_gate_cloaking",
                    invariant_id="INV_GATE_PAGEVALIDATOR_BEHAVIOR_CLASS",
                    invariant_family="gate_evasion",
                    value_norm="page_validator_behavioral_telemetry",
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=pv_m.start(),
                    char_end=pv_m.end(),
                )

            # 5. Platform magic constants, PHP bot-filter versions, Turnstile wrappers
            for pc_m in PLATFORM_CONST_RE.finditer(text):
                const_val = pc_m.group(1) or pc_m.group(2)
                _emit(
                    stage="stage_2_gate_cloaking",
                    invariant_id="INV_GATE_PLATFORM_MAGIC_CONSTANT",
                    invariant_family="gate_evasion",
                    value_norm=f"platform_constant:{const_val}",
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=pc_m.start(),
                    char_end=pc_m.end(),
                )

            for bf_m in BOT_FILTER_VER_RE.finditer(text):
                ver = bf_m.group(1).replace(".", "_")
                _emit(
                    stage="stage_2_gate_cloaking",
                    invariant_id="INV_GATE_PLATFORM_MAGIC_CONSTANT",
                    invariant_family="gate_evasion",
                    value_norm=f"bot_filter_v{ver}",
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=bf_m.start(),
                    char_end=bf_m.end(),
                )

            ts_m = TURNSTILE_RE.search(text)
            if ts_m:
                _emit(
                    stage="stage_2_gate_cloaking",
                    invariant_id="INV_GATE_PLATFORM_MAGIC_CONSTANT",
                    invariant_family="gate_evasion",
                    value_norm="turnstile_gate",
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=ts_m.start(),
                    char_end=ts_m.end(),
                )

            # 6. WebCrypto AES-GCM Worker payload decryption
            dec_m = SUBTLE_DECRYPT_RE.search(text)
            gcm_m = AES_GCM_RE.search(text)
            if dec_m and gcm_m:
                rot_m = ROTATING_WORKER_RE.search(text)
                val = "webcrypto_aes_gcm_rotating_worker" if rot_m else "webcrypto_aes_gcm"
                _emit(
                    stage="stage_2_gate_cloaking",
                    invariant_id="INV_GATE_WEBCRYPTO_AES_GCM_WORKER",
                    invariant_family="client_crypto",
                    value_norm=val,
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=dec_m.start(),
                    char_end=max(dec_m.end(), gcm_m.end()),
                )

            # 7. Fragment activation guard (#SandBox etc.)
            for frag_m in HASH_ACTIVATION_RE.finditer(text):
                frag_name = frag_m.group(1)
                _emit(
                    stage="stage_2_gate_cloaking",
                    invariant_id="INV_GATE_FRAGMENT_ACTIVATION_KEY",
                    invariant_family="url_fragment",
                    value_norm=f"activation_hash:#{frag_name}",
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=frag_m.start(),
                    char_end=frag_m.end(),
                )

            # 8. Auth-flow abuse mode (Device Code vs AiTM vs Dual-Mode)
            dc_m = DEVICE_CODE_RE.search(text)
            aitm_m = AITM_RELAY_RE.search(text)
            if dc_m or aitm_m:
                if dc_m and aitm_m:
                    auth_mode = "dual_mode_aitm_and_device_code"
                    c_start, c_end = min(dc_m.start(), aitm_m.start()), max(dc_m.end(), aitm_m.end())
                elif dc_m:
                    auth_mode = "device_code_oauth"
                    c_start, c_end = dc_m.start(), dc_m.end()
                else:
                    auth_mode = "aitm_cookie_relay"
                    c_start, c_end = aitm_m.start(), aitm_m.end()
                _emit(
                    stage="stage_3_harvester_sink",
                    invariant_id="INV_AUTH_FLOW_MODE",
                    invariant_family="auth_abuse",
                    value_norm=auth_mode,
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=c_start,
                    char_end=c_end,
                )

            # 9. Credential/Alert Sinks & Panel Architecture Signatures (hashed at match time)
            for tg_m in TELEGRAM_BOT_RE.finditer(text):
                hashed = hash_secret(tg_m.group(1))
                _emit(
                    stage="stage_3_harvester_sink",
                    invariant_id="INV_SINK_EXFIL_ENDPOINT",
                    invariant_family="exfil_sink",
                    value_norm=f"telegram_bot:{hashed}",
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=tg_m.start(),
                    char_end=tg_m.end(),
                    excerpt=f"https://api.telegram.org/bot<REDACTED:telegram_bot_token:{hashed}>",
                )

            for dw_m in DISCORD_WEBHOOK_RE.finditer(text):
                hashed = hash_secret(dw_m.group(1))
                _emit(
                    stage="stage_3_harvester_sink",
                    invariant_id="INV_SINK_EXFIL_ENDPOINT",
                    invariant_family="exfil_sink",
                    value_norm=f"discord_webhook:{hashed}",
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=dw_m.start(),
                    char_end=dw_m.end(),
                    excerpt=f"https://discord.com/api/webhooks/<REDACTED:discord_webhook:{hashed}>",
                )

            sb_m = SUPABASE_RE.search(text)
            if sb_m:
                _emit(
                    stage="stage_3_harvester_sink",
                    invariant_id="INV_SINK_EXFIL_ENDPOINT",
                    invariant_family="exfil_sink",
                    value_norm="supabase_exfil",
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=sb_m.start(),
                    char_end=sb_m.end(),
                )

            ej_m = EMAILJS_RE.search(text)
            if ej_m:
                _emit(
                    stage="stage_3_harvester_sink",
                    invariant_id="INV_SINK_EXFIL_ENDPOINT",
                    invariant_family="exfil_sink",
                    value_norm="emailjs_exfil",
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=ej_m.start(),
                    char_end=ej_m.end(),
                )

            mv_m = MAILVAULT_RE.search(text)
            vue_m = VUE_RE.search(text)
            if mv_m and vue_m:
                _emit(
                    stage="stage_3_harvester_sink",
                    invariant_id="INV_PANEL_ARCHITECTURE_SIGNATURE",
                    invariant_family="exfil_sink",
                    value_norm="mailvault_vue_outlook_clone",
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=mv_m.start(),
                    char_end=mv_m.end(),
                )

            rp_m = REFRESH_POLL_RE.search(text)
            if rp_m:
                _emit(
                    stage="stage_3_harvester_sink",
                    invariant_id="INV_PANEL_ARCHITECTURE_SIGNATURE",
                    invariant_family="exfil_sink",
                    value_norm="refresh_token_valid_polling",
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=rp_m.start(),
                    char_end=rp_m.end(),
                )

            jc_m = JWT_CROWN_RE.search(text)
            if jc_m:
                _emit(
                    stage="stage_3_harvester_sink",
                    invariant_id="INV_PANEL_ARCHITECTURE_SIGNATURE",
                    invariant_family="exfil_sink",
                    value_norm="jwt_crown_admin_flag",
                    layer_name=layer_name,
                    text=text,
                    outer_start=outer_start,
                    outer_end=outer_end,
                    char_start=jc_m.start(),
                    char_end=jc_m.end(),
                )

        return records
