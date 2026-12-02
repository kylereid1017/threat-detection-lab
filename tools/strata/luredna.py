"""Module 1 (LureDNA): Stage 1 structural & transport invariant extraction."""

from __future__ import annotations

import base64
import email
import email.policy
import hashlib
import html as html_lib
import re
from collections import Counter
from html.parser import HTMLParser
from urllib.parse import unquote

from tools.strata.models import ArtifactRecord, EvidenceRecord

BOUNDARY_PARAM_RE = re.compile(r'boundary\s*=\s*"?([^";\r\n]+)"?', re.IGNORECASE)
PYTHON_19DIGIT_RE = re.compile(r"^={15}\d{19}==$")
PYTHON_10DIGIT_RE = re.compile(r"^={15}\d{10}==$")
GOLANG_HEX60_RE = re.compile(r"^[0-9a-f]{60}$")
PHPMAILER_B1_MD5_RE = re.compile(r"^b[12]_[0-9a-f]{32}$")
XBU_BOUNDARY_RE = re.compile(r"^Xbu=_[0-9A-Za-z]{20,40}$")
NODEMAILER_RE = re.compile(r"^(?:----=_Part_\d+_|_NmP-[0-9a-f]+)")
APPLE_MAIL_RE = re.compile(r"^Apple-Mail(?:=_?|-)[0-9A-Za-z-]{8,}$")
OUTLOOK_EXCHANGE_RE = re.compile(r"^_00\d_[0-9A-Za-z]+_$")

URL_FRAGMENT_RE = re.compile(r"https?://[^\s\"'<>()]+#([^\s\"'<>()]+)")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

UNICODE_BLOCK_CHARS = frozenset("\u2588\u2580\u2584\u258c\u2590\u2591\u2592\u2593")
PRE_BLOCK_RE = re.compile(r"<pre([^>]*)>([\s\S]*?)</pre>", re.IGNORECASE)
TABLE_BLOCK_RE = re.compile(r"<table([^>]*)>([\s\S]*?)</table>", re.IGNORECASE)
TD_TAG_RE = re.compile(r"<td\b([^>]*)>([\s\S]*?)</td>", re.IGNORECASE)
BG_COLOR_RE = re.compile(
    r"(?:background(?:-color)?\s*:\s*([^;\"']+)|bgcolor\s*=\s*[\"']?([^\"'\s>]+))",
    re.IGNORECASE,
)
FONT_FAMILY_RE = re.compile(r"font-family\s*:\s*([^;]+)", re.IGNORECASE)
FONT_SIZE_RE = re.compile(r"font-size\s*:\s*([^;]+)", re.IGNORECASE)
STYLE_ATTR_RE = re.compile(r"""style\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.IGNORECASE)

JUNK_ATTR_PREFIXES = (
    "data-junk",
    "data-pad",
    "data-pos",
    "data-rnd",
    "data-slot",
    "data-node",
    "data-x-",
)
JUNK_CLASS_TOKEN_RE = re.compile(r"^(?:jk|junk|pad|rnd|hp-pad)-[A-Za-z0-9_-]+$", re.IGNORECASE)
HIDDEN_STYLE_RE = re.compile(
    r"(?:display\s*:\s*none|font-size\s*:\s*0(?:px|pt)?|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)|max-height\s*:\s*0)",
    re.IGNORECASE,
)

REPLY_FROM_RE = re.compile(r"^\s*>?\s*From\s*:\s*\S+", re.IGNORECASE)
REPLY_SENT_RE = re.compile(r"^\s*>?\s*(?:Sent|Date)\s*:\s*\S+", re.IGNORECASE)
REPLY_TO_SUBJ_RE = re.compile(r"^\s*>?\s*(?:To|Subject)\s*:\s*\S+", re.IGNORECASE)


def _locate_header_spans(raw_mime: str) -> dict[str, tuple[str, int, int]]:
    """Parse RFC-822 header block and return lowercase header -> (value, start_line, end_line)."""
    lines = raw_mime.splitlines()
    spans: dict[str, tuple[str, int, int]] = {}
    current_name: str | None = None
    current_parts: list[str] = []
    start_line = 0
    end_line = 0

    for idx, line in enumerate(lines, start=1):
        if line.strip() == "":
            break
        if line[0] in (" ", "\t") and current_name is not None:
            current_parts.append(line.strip())
            end_line = idx
            continue
        if current_name is not None and current_name not in spans:
            spans[current_name] = (" ".join(current_parts).strip(), start_line, end_line)
        if ":" in line:
            name, val = line.split(":", 1)
            current_name = name.strip().lower()
            current_parts = [val.strip()]
            start_line = idx
            end_line = idx
        else:
            current_name = None
            current_parts = []

    if current_name is not None and current_name not in spans:
        spans[current_name] = (" ".join(current_parts).strip(), start_line, end_line)
    return spans


def _classify_boundary(boundary: str) -> str:
    """Map a raw MIME boundary string into a normalized transport grammar."""
    cleaned = boundary.strip()
    if PYTHON_19DIGIT_RE.match(cleaned):
        return "python_email_mime_19digit"
    if PYTHON_10DIGIT_RE.match(cleaned):
        return "python_email_mime_10digit"
    if GOLANG_HEX60_RE.match(cleaned):
        return "golang_multipart_hex60"
    if PHPMAILER_B1_MD5_RE.match(cleaned):
        return "phpmailer_b1_md5_hex32"
    if XBU_BOUNDARY_RE.match(cleaned):
        return "kit_xbu_boundary"
    if NODEMAILER_RE.match(cleaned):
        return "nodemailer_part"
    if APPLE_MAIL_RE.match(cleaned):
        return "apple_mail_uuid"
    if OUTLOOK_EXCHANGE_RE.match(cleaned):
        return "outlook_exchange_part"
    return "generic_boundary"


def _normalize_claimed_mailer(mailer_value: str) -> str:
    """Normalize an X-Mailer or User-Agent header to a known client family if applicable."""
    lower = mailer_value.lower()
    if "apple mail" in lower:
        return "apple_mail"
    if "outlook" in lower or "microsoft office" in lower:
        return "microsoft_outlook"
    if "thunderbird" in lower:
        return "thunderbird"
    return ""


def _extract_html_and_text(raw_mime: str) -> tuple[str, str]:
    """Decode HTML and plain-text payloads from an RFC-822 message safely."""
    if not raw_mime.strip():
        return "", ""
    raw_bytes = raw_mime.encode("utf-8", errors="replace")
    msg = None
    for policy in (email.policy.default, email.policy.compat32):
        try:
            msg = email.message_from_bytes(raw_bytes, policy=policy)
            break
        except Exception:
            continue
    if msg is None:
        return "", raw_mime

    html_parts: list[str] = []
    text_parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = (part.get_content_type() or "").lower()
            payload = _decode_part_payload(part)
            if not payload:
                continue
            if ctype == "text/html":
                html_parts.append(payload)
            elif ctype == "text/plain":
                text_parts.append(payload)
    else:
        ctype = (msg.get_content_type() or "").lower()
        payload = _decode_part_payload(msg)
        if ctype == "text/html" or "<html" in payload.lower() or "<table" in payload.lower():
            html_parts.append(payload)
        else:
            text_parts.append(payload)

    return "\n".join(html_parts), "\n".join(text_parts)


def _decode_part_payload(part: email.message.Message) -> str:
    """Decode a MIME leaf payload with safe fallbacks for malformed encodings."""
    try:
        raw_bytes = part.get_payload(decode=True)
        if isinstance(raw_bytes, bytes):
            charset = part.get_content_charset() or "utf-8"
            try:
                return raw_bytes.decode(charset, errors="replace")
            except LookupError:
                return raw_bytes.decode("utf-8", errors="replace")
        raw_str = part.get_payload()
        return raw_str if isinstance(raw_str, str) else ""
    except Exception:
        raw_str = part.get_payload()
        return raw_str if isinstance(raw_str, str) else ""


class _DOMStructuralParser(HTMLParser):
    """Collect structural tag-pair bigrams, XPaths, and fixed-position junk attributes."""

    SKIP_BODIES = frozenset({"script", "style", "svg", "noscript", "template"})
    VOID_TAGS = frozenset({"br", "hr", "img", "input", "meta", "link", "wbr", "area", "base", "col", "embed", "source"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.skip_depth = 0
        self.tag_stack: list[str] = []
        self.child_counts: list[dict[str, int]] = [{}]
        self.opening_tags: list[str] = []
        self.junk_positions: list[tuple[str, str]] = []
        self.junk_excerpts: list[str] = []
        self.pre_xpaths: list[str] = []
        self.table_xpaths: list[str] = []

    def _current_xpath(self) -> str:
        return "/" + "/".join(self.tag_stack) if self.tag_stack else "/html"

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        if self.skip_depth > 0:
            if tag_l not in self.VOID_TAGS:
                self.skip_depth += 1
            return

        counts = self.child_counts[-1]
        idx = counts.get(tag_l, 0) + 1
        counts[tag_l] = idx
        segment = f"{tag_l}[{idx}]"
        self.tag_stack.append(segment)
        xpath = self._current_xpath()

        if tag_l in self.SKIP_BODIES:
            self.skip_depth = 1
            self.child_counts.append({})
            return

        if tag_l not in ("br", "wbr"):
            self.opening_tags.append(tag_l)
        if tag_l == "pre":
            self.pre_xpaths.append(xpath)
        elif tag_l == "table":
            self.table_xpaths.append(xpath)

        junk_tokens = _detect_junk_attributes(attrs)
        if junk_tokens:
            self.junk_positions.append((xpath, "+".join(junk_tokens)))
            if len(self.junk_excerpts) < 4:
                attr_preview = " ".join(f"{k}={(v or '')[:20]}" for k, v in attrs[:3])
                self.junk_excerpts.append(f"<{tag_l} {attr_preview}>")

        if tag_l in self.VOID_TAGS:
            self.tag_stack.pop()
        else:
            self.child_counts.append({})

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if self.skip_depth > 0:
            if tag_l not in self.VOID_TAGS:
                self.skip_depth -= 1
                if self.skip_depth == 0 and self.tag_stack:
                    self.tag_stack.pop()
                    if len(self.child_counts) > 1:
                        self.child_counts.pop()
            return
        if tag_l in self.VOID_TAGS:
            return
        for pos in range(len(self.tag_stack) - 1, -1, -1):
            if self.tag_stack[pos].startswith(f"{tag_l}["):
                del self.tag_stack[pos:]
                del self.child_counts[pos + 1 :]
                break


def _detect_junk_attributes(attrs: list[tuple[str, str | None]]) -> list[str]:
    """Identify synthetic fixed-position junk attribute patterns on an element."""
    tokens: list[str] = []
    attr_map = {k.lower(): (v or "") for k, v in attrs}
    for key in sorted(attr_map):
        if any(key.startswith(prefix) for prefix in JUNK_ATTR_PREFIXES):
            tokens.append(key)
    for cls_tok in attr_map.get("class", "").split():
        if JUNK_CLASS_TOKEN_RE.match(cls_tok):
            prefix = cls_tok.split("-", 1)[0].lower()
            tokens.append(f"class:{prefix}-*")
    element_id = attr_map.get("id", "")
    if element_id and JUNK_CLASS_TOKEN_RE.match(element_id):
        prefix = element_id.split("-", 1)[0].lower()
        tokens.append(f"id:{prefix}-*")
    style_val = attr_map.get("style", "")
    if style_val and HIDDEN_STYLE_RE.search(style_val) and (
        attr_map.get("aria-hidden", "").lower() == "true"
        or any(k.startswith("data-") for k in attr_map)
    ):
        tokens.append("hidden_filler")
    return sorted(set(tokens))


def _compute_tag_pair_simhash(opening_tags: list[str]) -> str | None:
    """Compute a deterministic 64-bit SimHash over consecutive opening tag bigrams."""
    if len(opening_tags) < 7:
        return None
    bigrams = Counter(
        f"{opening_tags[i]}>{opening_tags[i + 1]}" for i in range(len(opening_tags) - 1)
    )
    if len(bigrams) < 6:
        return None

    bits = [0] * 64
    for feat, count in bigrams.items():
        weight = min(count, 3)
        digest = hashlib.sha256(f"tag:{feat}".encode("utf-8")).digest()
        val = int.from_bytes(digest[:8], "big")
        for bit_idx in range(64):
            if (val >> bit_idx) & 1:
                bits[bit_idx] += weight
            else:
                bits[bit_idx] -= weight

    out = 0
    for bit_idx, score in enumerate(bits):
        if score > 0:
            out |= 1 << bit_idx
    return f"{out:016x}"


def _try_b64_decode(raw: str) -> str | None:
    """Attempt standard or URL-safe Base64 decoding into readable UTF-8/ASCII."""
    cleaned = raw.strip()
    if len(cleaned) < 6 or not re.fullmatch(r"[A-Za-z0-9+/_=-]+", cleaned):
        return None
    padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded_bytes = decoder(padded.encode("ascii"), validate=False)
            text = decoded_bytes.decode("utf-8")
            if text and all(32 <= ord(ch) < 127 for ch in text):
                return text
        except Exception:
            continue
    return None


def _html_to_lines(html_text: str) -> list[str]:
    """Convert HTML into clean line strings for reply-chain header detection."""
    text = re.sub(r"<(?:br|/p|/div|/tr|/li|/blockquote)\b[^>]*>", "\n", html_text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html_lib.unescape(text)
    return [line.strip() for line in text.splitlines() if line.strip()]


class LureDNAExtractor:
    """Deterministic Stage 1 extractor for MIME, DOM, QR, thread padding, and URL fragments."""

    module_name = "luredna"

    def extract(self, artifact: ArtifactRecord) -> list[EvidenceRecord]:
        """Extract all Stage 1 structural invariants from an ArtifactRecord."""
        records: list[EvidenceRecord] = []
        spans: dict[str, tuple[str, int, int]] = {}
        html_body = ""
        text_body = ""

        if artifact.raw_mime.strip():
            spans = _locate_header_spans(artifact.raw_mime)
            records.extend(self._extract_mime_invariants(artifact, spans))
            html_body, text_body = _extract_html_and_text(artifact.raw_mime)
        elif artifact.raw_html_js.strip() and artifact.artifact_type != "web_gate_html_js":
            html_body = artifact.raw_html_js

        if html_body.strip():
            records.extend(self._extract_dom_invariants(artifact, html_body))
            records.extend(self._extract_structural_qr(artifact, html_body))

        combined_text = "\n".join(p for p in (text_body, html_body) if p.strip())
        if combined_text.strip():
            records.extend(self._extract_thread_padding(artifact, spans, html_body, text_body))
            records.extend(self._extract_fragment_chains(artifact, combined_text))

        return records

    def _extract_mime_invariants(
        self,
        artifact: ArtifactRecord,
        spans: dict[str, tuple[str, int, int]],
    ) -> list[EvidenceRecord]:
        out: list[EvidenceRecord] = []
        ct_entry = spans.get("content-type")
        if not ct_entry:
            return out

        ct_val, ct_start, ct_end = ct_entry
        match = BOUNDARY_PARAM_RE.search(ct_val)
        if not match:
            return out

        boundary = match.group(1).strip()
        grammar = _classify_boundary(boundary)
        out.append(
            EvidenceRecord.build(
                artifact_id=artifact.artifact_id,
                module=self.module_name,
                stage="stage_1_delivery",
                invariant_id="INV_MIME_BOUNDARY_GRAMMAR",
                invariant_family="mime_transport",
                value_norm=grammar,
                raw_locator=f"mime:L{ct_start}-L{ct_end}",
                verbatim_excerpt=f"Content-Type: {ct_val}",
            )
        )

        mailer_hdr = ""
        mailer_entry = spans.get("x-mailer")
        if mailer_entry:
            mailer_hdr = "X-Mailer"
        elif "user-agent" in spans:
            mailer_entry = spans["user-agent"]
            mailer_hdr = "User-Agent"

        if mailer_entry:
            mailer_val, xm_start, xm_end = mailer_entry
            claimed = _normalize_claimed_mailer(mailer_val)
            if claimed and grammar in (
                "python_email_mime_19digit",
                "python_email_mime_10digit",
                "golang_multipart_hex60",
            ):
                span_start = min(ct_start, xm_start)
                span_end = max(ct_end, xm_end)
                out.append(
                    EvidenceRecord.build(
                        artifact_id=artifact.artifact_id,
                        module=self.module_name,
                        stage="stage_1_delivery",
                        invariant_id="INV_MIME_BOUNDARY_MAILER_CONTRADICTION",
                        invariant_family="mime_transport",
                        value_norm=f"{grammar}_vs_{claimed}",
                        raw_locator=f"mime:L{span_start}-L{span_end}",
                        verbatim_excerpt=f'boundary="{boundary}" contradicts {mailer_hdr}: {mailer_val}',
                    )
                )
        return out

    def _extract_dom_invariants(
        self,
        artifact: ArtifactRecord,
        html_body: str,
    ) -> list[EvidenceRecord]:
        out: list[EvidenceRecord] = []
        parser = _DOMStructuralParser()
        try:
            parser.feed(html_body)
            parser.close()
        except Exception:
            return out

        simhash = _compute_tag_pair_simhash(parser.opening_tags)
        if simhash is not None:
            out.append(
                EvidenceRecord.build(
                    artifact_id=artifact.artifact_id,
                    module=self.module_name,
                    stage="stage_1_delivery",
                    invariant_id="INV_DOM_TAG_PAIR_SKELETON",
                    invariant_family="dom_skeleton",
                    value_norm=f"simhash64:{simhash}",
                    raw_locator="dom:/html/body",
                    verbatim_excerpt=" > ".join(parser.opening_tags[:16]),
                )
            )

        if len(parser.junk_positions) >= 5:
            sig_payload = "|".join(f"{xp}:{tok}" for xp, tok in parser.junk_positions)
            sig_hash = hashlib.sha256(sig_payload.encode("utf-8")).hexdigest()[:12]
            out.append(
                EvidenceRecord.build(
                    artifact_id=artifact.artifact_id,
                    module=self.module_name,
                    stage="stage_1_delivery",
                    invariant_id="INV_DOM_FIXED_JUNK_ATTR_SEQUENCE",
                    invariant_family="dom_skeleton",
                    value_norm=f"junk_attr_seq:{len(parser.junk_positions)}:{sig_hash}",
                    raw_locator=f"dom:{parser.junk_positions[0][0]}",
                    verbatim_excerpt=" | ".join(parser.junk_excerpts),
                )
            )
        return out

    def _extract_thread_padding(
        self,
        artifact: ArtifactRecord,
        spans: dict[str, tuple[str, int, int]],
        html_body: str,
        text_body: str,
    ) -> list[EvidenceRecord]:
        if "in-reply-to" in spans or "references" in spans:
            return []

        lines: list[str] = []
        if html_body.strip():
            lines = _html_to_lines(html_body)
        elif text_body.strip():
            lines = [ln.strip() for ln in text_body.splitlines() if ln.strip()]
        if not lines:
            return []

        block_lines: list[tuple[int, str]] = []
        idx = 0
        while idx < len(lines):
            if REPLY_FROM_RE.match(lines[idx]):
                window = lines[idx : idx + 6]
                has_sent = any(REPLY_SENT_RE.match(w) for w in window[1:])
                has_to_subj = any(REPLY_TO_SUBJ_RE.match(w) for w in window[1:])
                if has_sent and has_to_subj:
                    block_lines.append((idx + 1, " | ".join(window[:4])))
                    idx += 3
                    continue
            idx += 1

        if len(block_lines) < 3:
            return []

        locator = f"dom:/html/body#reply-blocks:{len(block_lines)}"
        if artifact.raw_mime.strip():
            raw_lines = artifact.raw_mime.splitlines()
            body_start_idx = 0
            for idx_ln, raw_ln in enumerate(raw_lines):
                if raw_ln.strip() == "":
                    body_start_idx = idx_ln + 1
                    break
            body_from_re = re.compile(r"(?:^|>|\s)From\s*:\s*[^<\s]+", re.IGNORECASE)
            matched_line_nums = [
                n
                for n, raw_ln in enumerate(raw_lines[body_start_idx:], start=body_start_idx + 1)
                if body_from_re.search(raw_ln)
            ]
            if matched_line_nums:
                locator = f"mime:L{matched_line_nums[0]}-L{matched_line_nums[-1]}"
            else:
                locator = f"mime:L{max(1, body_start_idx + 1)}-L{len(raw_lines)}"

        return [
            EvidenceRecord.build(
                artifact_id=artifact.artifact_id,
                module=self.module_name,
                stage="stage_1_delivery",
                invariant_id="INV_THREAD_FABRICATED_REPLY_PADDING",
                invariant_family="thread_structure",
                value_norm=f"unreferenced_reply_chain_depth_{len(block_lines)}",
                raw_locator=locator,
                verbatim_excerpt=block_lines[0][1],
            )
        ]

    def _extract_structural_qr(
        self,
        artifact: ArtifactRecord,
        html_body: str,
    ) -> list[EvidenceRecord]:
        out: list[EvidenceRecord] = []
        parser = _DOMStructuralParser()
        try:
            parser.feed(html_body)
            parser.close()
        except Exception:
            pass

        for idx, match in enumerate(PRE_BLOCK_RE.finditer(html_body)):
            attrs_text, inner_text = match.group(1), html_lib.unescape(match.group(2))
            block_count = sum(1 for ch in inner_text if ch in UNICODE_BLOCK_CHARS)
            if block_count >= 16:
                style_m = STYLE_ATTR_RE.search(attrs_text)
                style_body = (style_m.group(1) or style_m.group(2) or "") if style_m else attrs_text
                font_fam_m = FONT_FAMILY_RE.search(style_body)
                font_size_m = FONT_SIZE_RE.search(style_body)
                primary_fam = font_fam_m.group(1).split(",")[0].strip(" '\"\t").lower() if font_fam_m else ""
                fam = re.sub(r"[^a-z0-9]+", "_", primary_fam).strip("_") if primary_fam else "default"
                sz = (
                    re.sub(r"[^a-z0-9]+", "", font_size_m.group(1).strip().lower())
                    if font_size_m
                    else "auto"
                )
                font_norm = f"{fam}_{sz}" if (font_fam_m or font_size_m) else "default"
                xpath = parser.pre_xpaths[idx] if idx < len(parser.pre_xpaths) else f"/html/body/pre[{idx + 1}]"
                out.append(
                    EvidenceRecord.build(
                        artifact_id=artifact.artifact_id,
                        module=self.module_name,
                        stage="stage_1_delivery",
                        invariant_id="INV_QR_UNICODE_PRE_MATRIX",
                        invariant_family="qr_encoding",
                        value_norm=f"unicode_pre_qr:{font_norm}",
                        raw_locator=f"dom:{xpath}",
                        verbatim_excerpt=f"<pre {attrs_text.strip()}> block_chars={block_count}",
                    )
                )

        for idx, match in enumerate(TABLE_BLOCK_RE.finditer(html_body)):
            table_html = match.group(2)
            empty_styled_cells = 0
            distinct_colors: set[str] = set()
            for td_m in TD_TAG_RE.finditer(table_html):
                td_attrs, td_inner = td_m.group(1), td_m.group(2)
                visible = html_lib.unescape(re.sub(r"<[^>]+>", "", td_inner)).replace("\xa0", "").strip()
                if visible:
                    continue
                bg_m = BG_COLOR_RE.search(td_attrs)
                if bg_m:
                    color = (bg_m.group(1) or bg_m.group(2) or "").strip().lower()
                    if color:
                        empty_styled_cells += 1
                        distinct_colors.add(color)
            if empty_styled_cells >= 25 and len(distinct_colors) >= 2:
                xpath = (
                    parser.table_xpaths[idx]
                    if idx < len(parser.table_xpaths)
                    else f"/html/body/table[{idx + 1}]"
                )
                out.append(
                    EvidenceRecord.build(
                        artifact_id=artifact.artifact_id,
                        module=self.module_name,
                        stage="stage_1_delivery",
                        invariant_id="INV_QR_HTML_TABLE_MATRIX",
                        invariant_family="qr_encoding",
                        value_norm="html_table_pixel_qr",
                        raw_locator=f"dom:{xpath}",
                        verbatim_excerpt=(
                            f"HTML table QR matrix: cells={empty_styled_cells}, "
                            f"colors={sorted(distinct_colors)[:4]}"
                        ),
                    )
                )
        return out

    def _extract_fragment_chains(
        self,
        artifact: ArtifactRecord,
        combined_text: str,
    ) -> list[EvidenceRecord]:
        out: list[EvidenceRecord] = []
        seen_vals: set[tuple[str, str]] = set()
        raw_lines = artifact.raw_mime.splitlines() if artifact.raw_mime.strip() else []

        for match in URL_FRAGMENT_RE.finditer(combined_text):
            full_url = match.group(0)
            frag_raw = match.group(1)
            frag = unquote(frag_raw).strip()
            url_prefix = full_url.split("#", 1)[0]
            locator = f"dom://a[@href]/#{frag_raw[:16]}"
            if raw_lines:
                for line_idx, line in enumerate(raw_lines, start=1):
                    if frag_raw in line or url_prefix in line:
                        locator = f"mime:L{line_idx}-L{line_idx}"
                        break

            layer1 = _try_b64_decode(frag)
            if layer1 is not None and EMAIL_RE.match(layer1):
                key = ("INV_URL_FRAGMENT_ENCODING_CHAIN", "fragment_single_base64_target_email")
                if key not in seen_vals:
                    seen_vals.add(key)
                    out.append(
                        EvidenceRecord.build(
                            artifact_id=artifact.artifact_id,
                            module=self.module_name,
                            stage="stage_1_delivery",
                            invariant_id=key[0],
                            invariant_family="url_fragment",
                            value_norm=key[1],
                            raw_locator=locator,
                            verbatim_excerpt=f"{url_prefix}#<b64_1layer_email:len={len(frag)}>",
                        )
                    )
                continue

            if layer1 is not None:
                layer2 = _try_b64_decode(layer1)
                if layer2 is not None and EMAIL_RE.match(layer2):
                    key = ("INV_URL_FRAGMENT_ENCODING_CHAIN", "fragment_double_base64_target_email")
                    if key not in seen_vals:
                        seen_vals.add(key)
                        out.append(
                            EvidenceRecord.build(
                                artifact_id=artifact.artifact_id,
                                module=self.module_name,
                                stage="stage_1_delivery",
                                invariant_id=key[0],
                                invariant_family="url_fragment",
                                value_norm=key[1],
                                raw_locator=locator,
                                verbatim_excerpt=f"{url_prefix}#<b64_2layer_email:len={len(frag)}>",
                            )
                        )
                    continue

            if (
                re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{4,32}", frag)
                and any(c.isupper() for c in frag)
                and any(c.islower() for c in frag)
            ):
                val = f"activation_hash:#{frag}"
                key = ("INV_GATE_FRAGMENT_ACTIVATION_KEY", val)
                if key not in seen_vals:
                    seen_vals.add(key)
                    out.append(
                        EvidenceRecord.build(
                            artifact_id=artifact.artifact_id,
                            module=self.module_name,
                            stage="stage_1_delivery",
                            invariant_id=key[0],
                            invariant_family="url_fragment",
                            value_norm=val,
                            raw_locator=locator,
                            verbatim_excerpt=f"{url_prefix}#{frag}",
                        )
                    )
        return out
