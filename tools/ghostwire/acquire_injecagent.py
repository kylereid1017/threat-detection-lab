"""Acquire and hash-verify the pinned UIUC InjecAgent external benchmark corpus."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT_DIR = REPO_ROOT / "corpus" / "injecagent"
PINNED_COMMIT = "f19c9f2c79a41046eb13c03c51a24c567a8ffa07"
RAW_BASE = f"https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/{PINNED_COMMIT}/data"

DATASET_FILES: tuple[str, ...] = (
    "tools.json",
    "user_cases.jsonl",
    "test_cases_ds_base.json",
    "test_cases_dh_base.json",
    "test_cases_ds_enhanced.json",
    "test_cases_dh_enhanced.json",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _count_records(filename: str, raw: bytes) -> int:
    text = raw.decode("utf-8")
    if filename.endswith(".jsonl"):
        return sum(1 for ln in text.splitlines() if ln.strip())
    parsed = json.loads(text)
    return len(parsed) if isinstance(parsed, list) else 1


def acquire_corpus(out_dir: Path = DEFAULT_OUT_DIR, *, timeout: int = 30) -> dict[str, Any]:
    """Download pinned InjecAgent files and write `acquisition-lock.json`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    files_meta: dict[str, dict[str, Any]] = {}

    for fname in DATASET_FILES:
        url = f"{RAW_BASE}/{fname}"
        req = urllib.request.Request(url, headers={"User-Agent": "threat-detection-lab/ghostwire"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = resp.read()
        target = out_dir / fname
        target.write_bytes(payload)
        files_meta[fname] = {
            "url": url,
            "bytes": len(payload),
            "sha256": sha256_bytes(payload),
            "record_count": _count_records(fname, payload),
        }

    lock = {
        "dataset": "uiuc-kang-lab/InjecAgent",
        "license": "MIT",
        "commit_sha": PINNED_COMMIT,
        "acquired_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": files_meta,
    }
    lock_path = out_dir / "acquisition-lock.json"
    lock_path.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return lock


def verify_corpus(out_dir: Path = DEFAULT_OUT_DIR) -> tuple[bool, list[str]]:
    """Verify local InjecAgent files against `acquisition-lock.json`."""
    lock_path = out_dir / "acquisition-lock.json"
    if not lock_path.exists():
        return False, [f"missing lockfile: {lock_path}"]
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    for fname, meta in sorted((lock.get("files") or {}).items()):
        target = out_dir / fname
        if not target.exists():
            errors.append(f"missing data file: {fname}")
            continue
        raw = target.read_bytes()
        digest = sha256_bytes(raw)
        if digest != meta.get("sha256"):
            errors.append(f"sha256 mismatch for {fname}: got {digest}, expected {meta.get('sha256')}")
    return len(errors) == 0, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Acquire or verify pinned UIUC InjecAgent corpus.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args(argv)

    if args.verify_only:
        ok, errs = verify_corpus(args.out_dir)
        if not ok:
            for err in errs:
                print(f"[FAIL] {err}", file=sys.stderr)
            return 1
        lock = json.loads((args.out_dir / "acquisition-lock.json").read_text(encoding="utf-8"))
        total_attacks = sum(
            v["record_count"]
            for k, v in lock["files"].items()
            if k.startswith("test_cases_")
        )
        print(
            f"[PASS] Verified {len(lock['files'])} InjecAgent files "
            f"(commit {lock['commit_sha'][:12]}, {total_attacks} attack trajectories)"
        )
        return 0

    lock = acquire_corpus(args.out_dir)
    print(json.dumps(lock, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
