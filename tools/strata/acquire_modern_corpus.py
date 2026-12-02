"""Idempotent acquisition and mbox reader for Nazario 2024-2025 phishing & benign archives."""

from __future__ import annotations

import hashlib
import re
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DOWNLOAD_DIR = REPO_ROOT / "corpus" / "email" / "scale" / "_downloads_scale"

MBOX_SOURCES: dict[str, str] = {
    "phishing-2024.mbox": "https://monkey.org/~jose/phishing/phishing-2024",
    "phishing-2025.mbox": "https://monkey.org/~jose/phishing/phishing-2025",
}

MODERN_BENIGN_MBOX_NAME = "modern-benign-2024-2025.mbox"
MODERN_BENIGN_LIST_SLICES: tuple[tuple[str, str], ...] = (
    ("dev@maven.apache.org", "2024-11"),
    ("dev@maven.apache.org", "2025-01"),
    ("users@kafka.apache.org", "2024-11"),
    ("users@kafka.apache.org", "2025-01"),
    ("users@tomcat.apache.org", "2024-11"),
    ("users@tomcat.apache.org", "2025-01"),
    ("users@httpd.apache.org", "2024-11"),
    ("users@httpd.apache.org", "2025-01"),
)

MBOX_FROM_SPLIT_RE = re.compile(r"\r?\nFrom [^\n]+\r?\n")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def iter_mbox_messages(mbox_path: Path, limit: int | None = 1200) -> list[str]:
    """Split a raw mbox file into individual RFC-822 messages without modifying lines."""
    if not mbox_path.exists():
        return []
    raw = mbox_path.read_bytes().decode("latin1", errors="replace")
    if not raw.strip():
        return []
    if raw.startswith("From "):
        raw = "\n" + raw
    parts = MBOX_FROM_SPLIT_RE.split(raw)
    messages = [part for part in parts[1:] if part.strip()]
    if limit is not None:
        return messages[:limit]
    return messages


def acquire_modern_mboxes(download_dir: Path = DOWNLOAD_DIR) -> list[dict[str, Any]]:
    """Download 2024-2025 raw mbox archives idempotently and return verified file metadata."""
    download_dir.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, Any]] = []
    for filename, url in MBOX_SOURCES.items():
        dest = download_dir / filename
        downloaded_now = False
        if not dest.exists() or dest.stat().st_size == 0:
            req = urllib.request.Request(url, headers={"User-Agent": "STRATA-Research-Lab/1.0"})
            tmp = dest.with_suffix(".tmp")
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read()
            tmp.write_bytes(data)
            tmp.replace(dest)
            downloaded_now = True

        msgs = iter_mbox_messages(dest, limit=None)
        results.append(
            {
                "filename": filename,
                "path": str(dest),
                "url": url,
                "bytes": dest.stat().st_size,
                "sha256": _sha256_file(dest),
                "message_count": len(msgs),
                "downloaded_now": downloaded_now,
            }
        )
    return results


def acquire_modern_benign_mboxes(download_dir: Path = DOWNLOAD_DIR) -> dict[str, Any]:
    """Download 2024-2025 modern public mailing-list RFC-822 archives idempotently."""
    download_dir.mkdir(parents=True, exist_ok=True)
    dest = download_dir / MODERN_BENIGN_MBOX_NAME
    downloaded_now = False
    if not dest.exists() or dest.stat().st_size == 0:
        chunks: list[bytes] = []
        for list_name, ym in MODERN_BENIGN_LIST_SLICES:
            q_list = urllib.parse.quote(list_name, safe="@")
            url = f"https://lists.apache.org/api/mbox.lua?list={q_list}&date={ym}"
            req = urllib.request.Request(url, headers={"User-Agent": "STRATA-Research-Lab/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                payload = resp.read()
            if payload:
                if not payload.endswith(b"\n"):
                    payload += b"\n"
                chunks.append(payload)
        tmp = dest.with_suffix(".tmp")
        tmp.write_bytes(b"".join(chunks))
        tmp.replace(dest)
        downloaded_now = True

    msgs = iter_mbox_messages(dest, limit=None)
    return {
        "filename": MODERN_BENIGN_MBOX_NAME,
        "path": str(dest),
        "bytes": dest.stat().st_size,
        "sha256": _sha256_file(dest),
        "message_count": len(msgs),
        "downloaded_now": downloaded_now,
    }


if __name__ == "__main__":
    summary = acquire_modern_mboxes()
    for item in summary:
        print(
            f"{item['filename']}: {item['message_count']} msgs, "
            f"{item['bytes']:,} bytes, sha256={item['sha256'][:16]}... "
            f"(downloaded_now={item['downloaded_now']})"
        )
    benign_meta = acquire_modern_benign_mboxes()
    print(
        f"{benign_meta['filename']}: {benign_meta['message_count']} msgs, "
        f"{benign_meta['bytes']:,} bytes, sha256={benign_meta['sha256'][:16]}... "
        f"(downloaded_now={benign_meta['downloaded_now']})"
    )
