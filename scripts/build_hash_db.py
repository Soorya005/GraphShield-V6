#!/usr/bin/env python3
"""Build the offline GraphShield hash-reputation SQLite database.

Sources:
  * Project manifests under data_v3/manifests (malware rows only, label == 1).
  * A MalwareBazaar export file (CSV or plain text hash list) placed at
    data_v3/hash_reputation/malwarebazaar_export.csv.

The ingester is deliberately tolerant of real-world exports: UTF-8 BOMs,
leading comment lines (``#`` or ``//``), comma/tab/semicolon delimiters,
alternate hash column names (sha256, sha256_hash, hash, ...), and flat
one-hash-per-line text lists. Malformed rows are skipped and counted.

The output database is gitignored and stores:
  * known_bad(sha256, family, first_seen, source, detections)
  * meta(key, value) including ``list_date``
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sqlite3
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.web.hash_reputation import DEFAULT_LOCAL_DB_PATH, ensure_schema  # noqa: E402

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_SHA_KEYS = (
    "sha256",
    "sha256_hash",
    "sha_256",
    "sha256hash",
    "hash",
    "file_hash",
    "sha256sum",
    "file_sha256",
)
_FAMILY_KEYS = (
    "family",
    "signature",
    "malware_family",
    "threat",
    "threat_name",
    "classification",
    "variant",
)
_FIRST_SEEN_KEYS = (
    "first_seen",
    "first_seen_utc",
    "firstseen",
    "first_seen_date",
    "first",
    "first_seen_timestamp",
)
_SOURCE_KEYS = ("source", "origin", "feed", "provider")
_DETECTIONS_KEYS = ("detections", "malicious", "positives", "detection_count")
_LABEL_KEYS = ("label", "is_malware", "malware", "class", "y")

_MALWARE_LABELS = {"1", "1.0", "malware", "malicious", "bad", "positive", "true", "yes"}
_BENIGN_LABELS = {"0", "0.0", "benign", "good", "clean", "negative", "false", "no"}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _today_utc() -> str:
    return datetime.now(timezone.utc).date().isoformat()


def _clean_field(value: Any) -> str:
    """Trim whitespace and surrounding single/double quotes from a CSV field."""
    text = str(value if value is not None else "").strip()
    while len(text) >= 2 and text[0] == text[-1] and text[0] in ('"', "'"):
        text = text[1:-1].strip()
    return text


def _norm_header(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", _clean_field(name).lower()).strip("_")


def _normalize_hash(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = _clean_field(value).lower()
    if text.startswith("0x"):
        text = text[2:]
    if SHA256_RE.match(text):
        return text
    return None


def _clean_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = _clean_field(value)
    if not text:
        return None
    return text


def _normalize_first_seen(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = _clean_field(value)
    if not text:
        return None
    # Store date/time strings untouched (minus a trailing Z) for traceability.
    if text.endswith("Z"):
        text = text[:-1]
    return text


def _parse_detections(value: Any) -> Optional[int]:
    if value is None or str(value).strip() == "":
        return None
    try:
        return max(0, int(float(str(value).strip())))
    except Exception:
        return None


def _label_is_malware(value: Any) -> Optional[bool]:
    """Return True/False for a recognized label, or None if absent/unknown."""
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text:
        return None
    if text in _MALWARE_LABELS:
        return True
    if text in _BENIGN_LABELS:
        return False
    try:
        num = float(text)
        if num == 1.0:
            return True
        if num == 0.0:
            return False
    except Exception:
        pass
    return None


def _pick_key(header_map: Dict[str, int], aliases: Sequence[str]) -> Optional[int]:
    for key in aliases:
        if key in header_map:
            return header_map[key]
    return None


def _find_delimiter(header_line: str) -> Optional[str]:
    best: Optional[Tuple[int, str]] = None
    for delim in (",", "\t", ";"):
        try:
            fields = next(csv.reader([header_line], delimiter=delim, skipinitialspace=True))
        except Exception:
            continue
        score = len(fields)
        if score > 1 and (best is None or score > best[0]):
            best = (score, delim)
    return best[1] if best else None


def _iter_source_lines(path: Path) -> Iterator[str]:
    """Stream lines from a plain text/CSV file or the first text/CSV entry inside a .zip."""
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path, "r") as zf:
            members = [m for m in zf.infolist() if not m.is_dir()]
            preferred = [m for m in members if m.filename.lower().endswith((".csv", ".txt"))] or members
            for m in preferred[:1]:
                with zf.open(m, "r") as raw_fh:
                    wrapper = io.TextIOWrapper(raw_fh, encoding="utf-8-sig", errors="replace")
                    for line in wrapper:
                        yield line
        return
    with path.open("r", encoding="utf-8-sig", errors="replace") as fh:
        for line in fh:
            yield line


def _stream_tolerant_records(path: Path) -> Iterator[Dict[str, Any]]:
    """Stream row dicts line-by-line in O(1) memory from CSV/TSV/semicolon/text/ZIP files."""
    header_line: Optional[str] = None
    header_delim: Optional[str] = None
    header_decided = False
    sha_idx: Optional[int] = None
    fam_idx: Optional[int] = None
    first_idx: Optional[int] = None
    src_idx: Optional[int] = None
    det_idx: Optional[int] = None
    label_idx: Optional[int] = None
    fallback_delim: Optional[str] = None

    for raw in _iter_source_lines(path):
        stripped = raw.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if stripped.startswith("#"):
            if not header_decided and header_line is None:
                candidate = stripped.lstrip("#").strip()
                delim = _find_delimiter(candidate) if candidate else None
                if delim is not None:
                    try:
                        fields = next(csv.reader([candidate], delimiter=delim, skipinitialspace=True))
                    except Exception:
                        fields = []
                    norm_fields = [_norm_header(_clean_field(f)) for f in fields]
                    if len(norm_fields) > 1 and any(k in norm_fields for k in _SHA_KEYS):
                        header_line = candidate
                        header_delim = delim
            continue

        if not header_decided:
            header_decided = True
            consumed_first_as_header = False
            if header_line is None:
                delim = _find_delimiter(raw)
                try:
                    first_fields = (
                        next(csv.reader([raw], delimiter=delim, skipinitialspace=True))
                        if delim is not None
                        else [raw]
                    )
                except Exception:
                    first_fields = [raw]
                first_norm = [_norm_header(_clean_field(f)) for f in first_fields]
                has_sha = any(k in first_norm for k in _SHA_KEYS)
                looks_like_header = has_sha or (
                    delim is not None
                    and any(
                        tok in " ".join(first_norm)
                        for tok in ("sha256", "signature", "family", "label", "first_seen", "hash")
                    )
                    and _normalize_hash(first_fields[0] if first_fields else "") is None
                )
                if looks_like_header:
                    header_line = raw
                    header_delim = delim
                    consumed_first_as_header = True

            if header_line is not None and header_delim is not None:
                header_fields = next(csv.reader([header_line], delimiter=header_delim, skipinitialspace=True))
                header_map: Dict[str, int] = {}
                for idx, name in enumerate(header_fields):
                    key = _norm_header(name)
                    if key and key not in header_map:
                        header_map[key] = idx
                sha_idx = _pick_key(header_map, _SHA_KEYS)
                fam_idx = _pick_key(header_map, _FAMILY_KEYS)
                first_idx = _pick_key(header_map, _FIRST_SEEN_KEYS)
                src_idx = _pick_key(header_map, _SOURCE_KEYS)
                det_idx = _pick_key(header_map, _DETECTIONS_KEYS)
                label_idx = _pick_key(header_map, _LABEL_KEYS)
                if sha_idx is None:
                    header_line = None
                    header_delim = None
            if consumed_first_as_header and header_line is not None:
                continue

        if header_line is not None and header_delim is not None and sha_idx is not None:
            try:
                fields = next(csv.reader([raw], delimiter=header_delim, skipinitialspace=True))
            except Exception:
                yield {"_malformed": True}
                continue
            fields = [_clean_field(f) for f in fields]
            if not fields or all(f == "" for f in fields):
                continue

            def _get(idx: Optional[int]) -> Any:
                return fields[idx] if (idx is not None and 0 <= idx < len(fields)) else None

            yield {
                "sha256": _get(sha_idx),
                "family": _get(fam_idx),
                "first_seen": _get(first_idx),
                "source": _get(src_idx),
                "detections": _get(det_idx),
                "label": _get(label_idx),
            }
        else:
            if fallback_delim is None:
                fallback_delim = _find_delimiter(raw) or ""
            row_delim = fallback_delim or _find_delimiter(raw)
            try:
                fields = (
                    next(csv.reader([raw], delimiter=row_delim, skipinitialspace=True))
                    if row_delim
                    else raw.split()
                )
            except Exception:
                yield {"_malformed": True}
                continue
            fields = [_clean_field(f) for f in fields]
            if not fields or all(f == "" for f in fields):
                continue
            yield {
                "sha256": fields[0] if len(fields) > 0 else None,
                "family": fields[1] if len(fields) > 1 else None,
                "first_seen": fields[2] if len(fields) > 2 else None,
                "source": fields[3] if len(fields) > 3 else None,
                "detections": fields[4] if len(fields) > 4 else None,
                "label": None,
            }


def _iter_tolerant_records(path: Path) -> Tuple[List[Dict[str, Any]], int]:
    """Compatibility helper returning materialized list of streamed records."""
    return list(_stream_tolerant_records(path)), 0


_BATCH_SIZE = 20_000


def _flush_batch(
    conn: sqlite3.Connection,
    batch: List[Tuple[str, Optional[str], Optional[str], str, Optional[int]]],
    file_stats: Dict[str, Any],
) -> None:
    if not batch:
        return
    before = conn.total_changes
    conn.executemany(
        """
        INSERT OR IGNORE INTO known_bad (sha256, family, first_seen, source, detections)
        VALUES (?, ?, ?, ?, ?)
        """,
        batch,
    )
    inserted = conn.total_changes - before
    dups = len(batch) - inserted
    file_stats["loaded"] += inserted
    if dups > 0:
        file_stats["duplicates"] += dups
        file_stats["skipped"] += dups
        file_stats["reasons"]["duplicate_sha256"] = file_stats["reasons"].get("duplicate_sha256", 0) + dups
    batch.clear()


def _ingest_file(
    conn: sqlite3.Connection,
    path: Path,
    *,
    kind: str,
    default_source: str,
) -> Dict[str, Any]:
    """Stream-ingest one manifest or export file into known_bad; return per-file stats."""
    file_stats: Dict[str, Any] = {
        "path": str(path),
        "kind": kind,
        "loaded": 0,
        "skipped": 0,
        "duplicates": 0,
        "reasons": {},
    }

    def _skip(reason: str) -> None:
        file_stats["skipped"] += 1
        file_stats["reasons"][reason] = file_stats["reasons"].get(reason, 0) + 1

    batch: List[Tuple[str, Optional[str], Optional[str], str, Optional[int]]] = []
    saw_any = False
    saw_label = False
    buffered_manifest_rows: List[Dict[str, Any]] = []
    checked_manifest_header = kind != "manifest"
    manifest_has_no_label = False

    try:
        for rec in _stream_tolerant_records(path):
            saw_any = True
            if rec.get("_malformed"):
                _skip("malformed_row")
                continue
            if manifest_has_no_label:
                _skip("no_label_column")
                continue

            if not checked_manifest_header:
                buffered_manifest_rows.append(rec)
                if "label" in rec and rec.get("label") is not None and str(rec.get("label", "")).strip() != "":
                    saw_label = True
                if len(buffered_manifest_rows) < 64 and not saw_label:
                    continue
                if not saw_label:
                    for _ in buffered_manifest_rows:
                        _skip("no_label_column")
                    buffered_manifest_rows.clear()
                    manifest_has_no_label = True
                    continue
                checked_manifest_header = True
                pending = buffered_manifest_rows
                buffered_manifest_rows = []
            else:
                pending = [rec]

            for item in pending:
                if kind == "manifest":
                    is_mal = _label_is_malware(item.get("label"))
                    if is_mal is False:
                        _skip("non_malware_label")
                        continue
                    if is_mal is None:
                        _skip("missing_or_unknown_label")
                        continue
                elif item.get("label") is not None and str(item.get("label")).strip() != "":
                    if _label_is_malware(item.get("label")) is False:
                        _skip("non_malware_label")
                        continue

                sha = _normalize_hash(item.get("sha256"))
                if sha is None:
                    _skip("invalid_sha256")
                    continue

                batch.append((
                    sha,
                    _clean_text(item.get("family")),
                    _normalize_first_seen(item.get("first_seen")),
                    _clean_text(item.get("source")) or default_source,
                    _parse_detections(item.get("detections")),
                ))
                if len(batch) >= _BATCH_SIZE:
                    _flush_batch(conn, batch, file_stats)

        if not saw_any:
            return file_stats
        if buffered_manifest_rows:
            if not saw_label:
                for _ in buffered_manifest_rows:
                    _skip("no_label_column")
            else:
                for item in buffered_manifest_rows:
                    is_mal = _label_is_malware(item.get("label"))
                    if is_mal is False:
                        _skip("non_malware_label")
                        continue
                    if is_mal is None:
                        _skip("missing_or_unknown_label")
                        continue
                    sha = _normalize_hash(item.get("sha256"))
                    if sha is None:
                        _skip("invalid_sha256")
                        continue
                    batch.append((
                        sha,
                        _clean_text(item.get("family")),
                        _normalize_first_seen(item.get("first_seen")),
                        _clean_text(item.get("source")) or default_source,
                        _parse_detections(item.get("detections")),
                    ))
        _flush_batch(conn, batch, file_stats)
    except Exception as exc:
        file_stats["error"] = str(exc)
    return file_stats


def _discover_manifests(
    manifests_dir: Optional[Path],
    manifest_files: Optional[Sequence[os.PathLike[str] | str]],
    root: Path = PROJECT_ROOT,
) -> List[Path]:
    files: List[Path] = []
    if manifest_files:
        for raw in manifest_files:
            p = Path(raw)
            if not p.is_absolute():
                p = root / p
            files.append(p)
    elif manifests_dir is not None and manifests_dir.exists():
        files.extend(sorted(p for p in manifests_dir.glob("*.csv") if p.is_file()))
    # Preserve order, drop duplicates.
    seen: set[str] = set()
    unique: List[Path] = []
    for p in files:
        key = str(p.resolve()) if p.exists() else str(p)
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def build_database(
    db_path: os.PathLike[str] | str = DEFAULT_LOCAL_DB_PATH,
    *,
    manifests_dir: Optional[os.PathLike[str] | str] = None,
    export_path: Optional[os.PathLike[str] | str] = None,
    manifest_files: Optional[Sequence[os.PathLike[str] | str]] = None,
    export_files: Optional[Sequence[os.PathLike[str] | str]] = None,
    list_date: Optional[str] = None,
    project_root: Optional[os.PathLike[str] | str] = None,
) -> Dict[str, Any]:
    """Build/update the hash reputation DB and return a JSON-serializable report."""
    root = Path(project_root) if project_root is not None else PROJECT_ROOT

    def _resolve(value: os.PathLike[str] | str) -> Path:
        p = Path(value)
        return p if p.is_absolute() else (root / p)

    db = _resolve(db_path)
    db.parent.mkdir(parents=True, exist_ok=True)

    if manifests_dir is None:
        manifests_dir_p = root / "data_v3" / "manifests"
    else:
        manifests_dir_p = _resolve(manifests_dir)

    exports: List[Path] = []
    if export_files:
        exports = [_resolve(p) for p in export_files]
    elif export_path is not None:
        exports = [_resolve(export_path)]
    else:
        exports = [root / "data_v3" / "hash_reputation" / "malwarebazaar_export.csv"]

    manifests = _discover_manifests(manifests_dir_p, manifest_files, root=root)
    ld = list_date or _today_utc()

    conn = sqlite3.connect(str(db), timeout=10.0)
    try:
        conn.execute("PRAGMA synchronous = OFF")
        conn.execute("PRAGMA temp_store = MEMORY")
        conn.execute("PRAGMA cache_size = -65536")
        ensure_schema(conn)
        conn.execute("DELETE FROM known_bad")
        conn.execute("DELETE FROM meta")

        manifest_reports: List[Dict[str, Any]] = []
        export_reports: List[Dict[str, Any]] = []
        warnings: List[str] = []

        for path in manifests:
            if not path.exists():
                warnings.append(f"manifest not found: {path}")
                continue
            manifest_reports.append(
                _ingest_file(conn, path, kind="manifest", default_source=f"manifest:{path.name}")
            )

        for path in exports:
            if not path.exists():
                warnings.append(f"export not found: {path}")
                continue
            export_reports.append(
                _ingest_file(conn, path, kind="export", default_source="malwarebazaar_export")
            )

        all_reports = manifest_reports + export_reports
        loaded = sum(int(r["loaded"]) for r in all_reports)
        skipped = sum(int(r["skipped"]) for r in all_reports)
        duplicates = sum(int(r["duplicates"]) for r in all_reports)

        meta = {
            "list_date": ld,
            "built_at_utc": _utc_now_iso(),
            "schema_version": "1",
            "loaded_rows": str(loaded),
            "skipped_rows": str(skipped),
            "duplicate_rows": str(duplicates),
            "manifest_rows_loaded": str(sum(int(r["loaded"]) for r in manifest_reports)),
            "export_rows_loaded": str(sum(int(r["loaded"]) for r in export_reports)),
        }
        conn.executemany(
            "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            sorted(meta.items()),
        )
        conn.commit()

        total_rows = int(conn.execute("SELECT COUNT(*) FROM known_bad").fetchone()[0])
    finally:
        conn.close()

    return {
        "db_path": str(db),
        "list_date": ld,
        "loaded": loaded,
        "skipped": skipped,
        "duplicates": duplicates,
        "total_in_db": total_rows,
        "manifests": manifest_reports,
        "exports": export_reports,
        "warnings": warnings,
    }


# Friendly alias for importers/tests that expect the script name as a callable.
build_hash_db = build_database


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build GraphShield offline hash-reputation SQLite database.")
    parser.add_argument("--db", default=DEFAULT_LOCAL_DB_PATH, help="Output SQLite DB path (gitignored).")
    parser.add_argument("--manifests-dir", default="data_v3/manifests", help="Directory of project manifest CSVs.")
    parser.add_argument(
        "--manifest",
        action="append",
        default=None,
        help="Explicit manifest CSV file to ingest (repeatable; overrides --manifests-dir).",
    )
    parser.add_argument(
        "--export",
        default="data_v3/hash_reputation/malwarebazaar_export.csv",
        help="MalwareBazaar export CSV/text file (optional).",
    )
    parser.add_argument("--list-date", default=None, help="List date stored in meta (default: today UTC YYYY-MM-DD).")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    report = build_database(
        args.db,
        manifests_dir=args.manifests_dir,
        export_path=args.export,
        manifest_files=args.manifest,
        list_date=args.list_date,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
