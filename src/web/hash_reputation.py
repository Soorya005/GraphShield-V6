"""Hash reputation add-on for GraphShield.

This module is intentionally independent of the core GraphShield model. It only
answers whether a SHA-256 is present in local known-malware data or (when
explicitly enabled) online reputation sources. A missing hash never implies
benign and a lookup error never blocks or fails a scan.

Environment variables used only for optional online lookups:
  - VT_API_KEY: VirusTotal v3 API key (sent only in the x-apikey header).
  - ABUSECH_AUTH_KEY: abuse.ch Auth-Key for the optional MalwareBazaar API.

Keys are never written to the DB, logs, or API responses. Only hashes are sent
to online services; uploaded files are never uploaded.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_LOCAL_DB_PATH = "data_v3/hash_reputation/known_bad.sqlite"
DEFAULT_CACHE_TTL_DAYS = 7
DEFAULT_VT_MIN_DETECTIONS = 5
DEFAULT_HTTP_TIMEOUT_S = 5.0
DEFAULT_VT_REQUESTS_PER_MINUTE = 4
DEFAULT_VT_REQUESTS_PER_DAY = 500

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS known_bad (
    sha256 TEXT PRIMARY KEY,
    family TEXT,
    first_seen TEXT,
    source TEXT,
    detections INTEGER
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS online_cache (
    sha256 TEXT NOT NULL,
    source TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    fetched_at REAL NOT NULL,
    PRIMARY KEY (sha256, source)
);
CREATE TABLE IF NOT EXISTS api_calls (
    source TEXT NOT NULL,
    ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_api_calls_source_ts ON api_calls(source, ts);
"""


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Create all hash-reputation tables if they do not already exist."""
    conn.executescript(_SCHEMA_SQL)


def _utc_date(ts: Optional[float] = None) -> str:
    dt = datetime.fromtimestamp(ts, tz=timezone.utc) if ts is not None else datetime.now(timezone.utc)
    return dt.date().isoformat()


def _timestamp_to_date(value: Any) -> Optional[str]:
    if value is None or value == "":
        return None
    try:
        if isinstance(value, (int, float)) or (isinstance(value, str) and value.strip().isdigit()):
            return _utc_date(float(value))
    except Exception:
        pass
    text = str(value).strip()
    if not text:
        return None
    # Keep ISO-like database strings as-is; just normalize a trailing Z if present.
    if text.endswith("Z"):
        text = text[:-1]
    return text


class HashReputation:
    """Local-first hash reputation lookup with optional cached online layers."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        local_db_path: str = DEFAULT_LOCAL_DB_PATH,
        online_enabled: bool = False,
        vt_min_detections: int = DEFAULT_VT_MIN_DETECTIONS,
        cache_ttl_days: float = DEFAULT_CACHE_TTL_DAYS,
        malwarebazaar_online_enabled: bool = False,
        project_root: Optional[Path] = None,
        clock: Optional[Callable[[], float]] = None,
        urlopen_fn: Optional[Callable[..., Any]] = None,
        http_timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
        vt_requests_per_minute: int = DEFAULT_VT_REQUESTS_PER_MINUTE,
        vt_requests_per_day: int = DEFAULT_VT_REQUESTS_PER_DAY,
    ) -> None:
        self.enabled = bool(enabled)
        self.online_enabled = bool(online_enabled)
        self.vt_min_detections = int(vt_min_detections)
        self.cache_ttl_days = float(cache_ttl_days)
        self.malwarebazaar_online_enabled = bool(malwarebazaar_online_enabled)
        self.http_timeout_s = float(http_timeout_s)
        self.vt_requests_per_minute = int(vt_requests_per_minute)
        self.vt_requests_per_day = int(vt_requests_per_day)
        self._clock = clock or time.time
        self._urlopen_fn = urlopen_fn

        root = Path(project_root) if project_root is not None else PROJECT_ROOT
        raw_path = Path(local_db_path)
        self.local_db_path = raw_path if raw_path.is_absolute() else (root / raw_path)

    @classmethod
    def from_config(cls, cfg: Any) -> "HashReputation":
        return cls(
            enabled=bool(getattr(cfg, "enabled", True)),
            local_db_path=str(getattr(cfg, "local_db_path", DEFAULT_LOCAL_DB_PATH)),
            online_enabled=bool(getattr(cfg, "online_enabled", False)),
            vt_min_detections=int(getattr(cfg, "vt_min_detections", DEFAULT_VT_MIN_DETECTIONS)),
            cache_ttl_days=float(getattr(cfg, "cache_ttl_days", DEFAULT_CACHE_TTL_DAYS)),
            malwarebazaar_online_enabled=bool(getattr(cfg, "malwarebazaar_online_enabled", False)),
        )

    def _connect(self) -> sqlite3.Connection:
        if not self.local_db_path.exists():
            raise FileNotFoundError(f"Hash reputation DB not found: {self.local_db_path}")
        conn = sqlite3.connect(str(self.local_db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _connect_online(self) -> sqlite3.Connection:
        """Connect for cache/limiter tables, creating the DB schema if needed."""
        self.local_db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.local_db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        ensure_schema(conn)
        return conn

    def get_list_date(self) -> Optional[str]:
        """Return the local DB list date from the meta table, or None if unavailable."""
        try:
            if not self.local_db_path.exists():
                return None
            conn = self._connect()
            try:
                row = conn.execute("SELECT value FROM meta WHERE key = 'list_date'").fetchone()
                return str(row["value"]) if row is not None and row["value"] is not None else None
            finally:
                conn.close()
        except Exception:
            return None

    def _read_local(self, sha256: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT sha256, family, first_seen, source, detections FROM known_bad WHERE sha256 = ?",
                (sha256,),
            ).fetchone()
            if row is None:
                return None
            list_date = None
            try:
                meta_row = conn.execute("SELECT value FROM meta WHERE key = 'list_date'").fetchone()
                if meta_row is not None:
                    list_date = str(meta_row["value"])
            except sqlite3.OperationalError:
                list_date = None
            return {
                "name": row["source"] or "local",
                "family": row["family"],
                "first_seen": row["first_seen"],
                "detections": row["detections"],
                "list_date": list_date,
            }
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Online cache / persisted rate limiting
    # ------------------------------------------------------------------
    def _cache_get(self, sha256: str, source: str) -> Optional[Dict[str, Any]]:
        try:
            conn = self._connect_online()
            try:
                row = conn.execute(
                    "SELECT payload_json, fetched_at FROM online_cache WHERE sha256 = ? AND source = ?",
                    (sha256, source),
                ).fetchone()
                if row is None:
                    return None
                ttl_s = max(0.0, self.cache_ttl_days) * 86400.0
                age = self._clock() - float(row["fetched_at"])
                if ttl_s <= 0.0 or age > ttl_s:
                    return None
                payload = json.loads(row["payload_json"])
                return payload if isinstance(payload, dict) else None
            finally:
                conn.close()
        except Exception:
            return None

    def _cache_set(self, sha256: str, source: str, payload: Dict[str, Any]) -> None:
        try:
            conn = self._connect_online()
            try:
                conn.execute(
                    """
                    INSERT INTO online_cache (sha256, source, payload_json, fetched_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(sha256, source) DO UPDATE SET
                        payload_json = excluded.payload_json,
                        fetched_at = excluded.fetched_at
                    """,
                    (sha256, source, json.dumps(payload, sort_keys=True), float(self._clock())),
                )
                conn.commit()
            finally:
                conn.close()
        except Exception:
            # Cache failures must never fail a scan.
            return

    def _acquire_rate_limit(
        self,
        source: str,
        *,
        max_per_minute: int,
        max_per_day: int,
    ) -> bool:
        """Atomically record one call if within rolling minute/day limits."""
        conn = None
        try:
            conn = self._connect_online()
            now = float(self._clock())
            conn.execute("BEGIN IMMEDIATE")
            minute_count = conn.execute(
                "SELECT COUNT(*) FROM api_calls WHERE source = ? AND ts > ?",
                (source, now - 60.0),
            ).fetchone()[0]
            if int(minute_count) >= int(max_per_minute):
                conn.rollback()
                return False
            day_count = conn.execute(
                "SELECT COUNT(*) FROM api_calls WHERE source = ? AND ts > ?",
                (source, now - 86400.0),
            ).fetchone()[0]
            if int(day_count) >= int(max_per_day):
                conn.rollback()
                return False
            conn.execute("INSERT INTO api_calls (source, ts) VALUES (?, ?)", (source, now))
            conn.commit()
            return True
        except Exception:
            if conn is not None:
                try:
                    conn.rollback()
                except Exception:
                    pass
            return False
        finally:
            if conn is not None:
                conn.close()

    def _http_json(self, req: urllib.request.Request) -> Tuple[int, Optional[Dict[str, Any]]]:
        """Perform one HTTP request and parse JSON. Raises on transport/HTTP errors."""
        urlopen_fn = self._urlopen_fn or urllib.request.urlopen
        resp = urlopen_fn(req, timeout=self.http_timeout_s)
        try:
            status = getattr(resp, "status", None)
            if status is None:
                getcode = getattr(resp, "getcode", None)
                status = getcode() if callable(getcode) else 200
            status = int(status if status is not None else 200)
            raw = resp.read()
        finally:
            close = getattr(resp, "close", None)
            if callable(close):
                close()
        if not raw:
            return status, {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            return status, None
        return status, parsed if isinstance(parsed, dict) else None

    @staticmethod
    def _http_error_code(exc: BaseException) -> int:
        code = getattr(exc, "code", 0)
        try:
            return int(code)
        except Exception:
            return 0

    def _lookup_virustotal(self, sha256: str) -> Tuple[str, Optional[Dict[str, Any]], bool]:
        """Return (source_status, source_entry, had_error).

        source_status is one of known_malware, no_match, error. Weak signal
        (1..min-1 detections) is returned as no_match with a populated source
        entry carrying the detections count; it is never a match.
        """
        cached = self._cache_get(sha256, "virustotal")
        if cached is not None:
            return (
                str(cached.get("status") or "no_match"),
                cached.get("source"),
                bool(cached.get("error", False)),
            )

        api_key = os.environ.get("VT_API_KEY", "").strip()
        if not api_key:
            return "error", None, True
        if not self._acquire_rate_limit(
            "virustotal",
            max_per_minute=self.vt_requests_per_minute,
            max_per_day=self.vt_requests_per_day,
        ):
            return "error", None, True

        url = f"https://www.virustotal.com/api/v3/files/{sha256}"
        req = urllib.request.Request(url, headers={"x-apikey": api_key}, method="GET")
        try:
            status, payload = self._http_json(req)
        except urllib.error.HTTPError as exc:
            code = self._http_error_code(exc)
            if code == 404:
                self._cache_set(sha256, "virustotal", {"status": "no_match", "source": None})
                return "no_match", None, False
            return "error", None, True
        except Exception:
            return "error", None, True

        if status == 404:
            self._cache_set(sha256, "virustotal", {"status": "no_match", "source": None})
            return "no_match", None, False
        if status == 429 or status >= 400 or payload is None:
            return "error", None, True
        if status < 200 or status >= 300:
            return "error", None, True

        data = payload.get("data") if isinstance(payload, dict) else None
        attrs = data.get("attributes") if isinstance(data, dict) else None
        stats = attrs.get("last_analysis_stats") if isinstance(attrs, dict) else None
        if not isinstance(attrs, dict) or not isinstance(stats, dict):
            return "error", None, True
        try:
            malicious = int(stats.get("malicious", 0) or 0)
        except Exception:
            malicious = 0
        malicious = max(0, malicious)

        family = attrs.get("suggested_threat_label")
        if not family:
            ptc = attrs.get("popular_threat_classification")
            if isinstance(ptc, dict):
                family = ptc.get("suggested_threat_label")
        first_seen = _timestamp_to_date(attrs.get("first_submission_date"))
        list_date = _utc_date()
        entry = {
            "name": "virustotal",
            "family": family,
            "first_seen": first_seen,
            "detections": malicious,
            "list_date": list_date,
        }

        if malicious >= self.vt_min_detections:
            self._cache_set(sha256, "virustotal", {"status": "known_malware", "source": entry})
            return "known_malware", entry, False
        if malicious > 0:
            # Weak signal: evidence only, explicitly NOT a match.
            self._cache_set(sha256, "virustotal", {"status": "no_match", "source": entry})
            return "no_match", entry, False
        self._cache_set(sha256, "virustotal", {"status": "no_match", "source": None})
        return "no_match", None, False

    def _lookup_malwarebazaar(self, sha256: str) -> Tuple[str, Optional[Dict[str, Any]], bool]:
        """Optional MalwareBazaar API lookup (default-off; review abuse.ch terms before enabling)."""
        cached = self._cache_get(sha256, "malwarebazaar")
        if cached is not None:
            return (
                str(cached.get("status") or "no_match"),
                cached.get("source"),
                bool(cached.get("error", False)),
            )

        auth_key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
        if not auth_key:
            return "error", None, True
        body = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode("utf-8")
        req = urllib.request.Request(
            "https://mb-api.abuse.ch/api/v1/",
            data=body,
            headers={
                "Auth-Key": auth_key,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            method="POST",
        )
        try:
            status, payload = self._http_json(req)
        except urllib.error.HTTPError as exc:
            code = self._http_error_code(exc)
            if code == 404:
                self._cache_set(sha256, "malwarebazaar", {"status": "no_match", "source": None})
                return "no_match", None, False
            return "error", None, True
        except Exception:
            return "error", None, True

        if status == 404:
            self._cache_set(sha256, "malwarebazaar", {"status": "no_match", "source": None})
            return "no_match", None, False
        if status != 200 or payload is None:
            return "error", None, True

        query_status = str(payload.get("query_status") or "").lower()
        if query_status == "ok" and isinstance(payload.get("data"), list) and payload["data"]:
            first = payload["data"][0] if isinstance(payload["data"][0], dict) else {}
            entry = {
                "name": "malwarebazaar",
                "family": first.get("signature") or None,
                "first_seen": _timestamp_to_date(first.get("first_seen")),
                "detections": None,
                "list_date": _utc_date(),
            }
            self._cache_set(sha256, "malwarebazaar", {"status": "known_malware", "source": entry})
            return "known_malware", entry, False
        if query_status in ("hash_not_found", "no_results", "not_found", "unknown_hash"):
            self._cache_set(sha256, "malwarebazaar", {"status": "no_match", "source": None})
            return "no_match", None, False
        return "error", None, True

    def lookup(self, sha256: str) -> Dict[str, Any]:
        """Look up a SHA-256 and return the add-on result.

        Shape: {"status": "known_malware" | "no_match" | "error" | "disabled",
                "sources": [{name, family, first_seen, detections, list_date}],
                "checked": [...]}
        Disabled mode intentionally returns only {"status": "disabled"}.
        """
        if not self.enabled:
            return {"status": "disabled"}

        sha = str(sha256 or "").strip().lower()
        if not _SHA256_RE.match(sha):
            return {"status": "error", "sources": [], "checked": []}

        sources: List[Dict[str, Any]] = []
        checked: List[str] = []
        had_error = False

        # Layer A: local SQLite (offline, default)
        checked.append("local")
        try:
            local_hit = self._read_local(sha)
            if local_hit is not None:
                sources.append(local_hit)
                return {"status": "known_malware", "sources": sources, "checked": checked}
        except Exception:
            had_error = True

        # Layer B: optional online sources (only called on a local SQLite miss)
        if self.online_enabled:
            has_vt = bool(os.environ.get("VT_API_KEY", "").strip())
            has_mb = bool(self.malwarebazaar_online_enabled and os.environ.get("ABUSECH_AUTH_KEY", "").strip())
            if has_vt or not has_mb:
                checked.append("virustotal")
                vt_status, vt_source, vt_error = self._lookup_virustotal(sha)
                if vt_source is not None:
                    sources.append(vt_source)
                if vt_status == "known_malware":
                    return {"status": "known_malware", "sources": sources, "checked": checked}
                if vt_error:
                    had_error = True

            if self.malwarebazaar_online_enabled and (has_mb or not has_vt):
                checked.append("malwarebazaar")
                mb_status, mb_source, mb_error = self._lookup_malwarebazaar(sha)
                if mb_source is not None:
                    sources.append(mb_source)
                if mb_status == "known_malware":
                    return {"status": "known_malware", "sources": sources, "checked": checked}
                if mb_error:
                    had_error = True

        status = "error" if had_error else "no_match"
        return {"status": status, "sources": sources, "checked": checked}
