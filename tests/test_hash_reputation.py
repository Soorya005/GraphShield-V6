"""Tests for the separate Hash Reputation add-on (Layer A offline + optional Layer B online)."""
from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import urllib.error
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.web.bundle import extract_and_featurize
from src.web.config import WebAppConfig
from src.web.hash_reputation import HashReputation, ensure_schema
from scripts.build_hash_db import build_database


PASS2 = Path(__file__).resolve().parent / "fixtures" / "pass_2.exe"
PASS2_SHA = hashlib.sha256(PASS2.read_bytes()).hexdigest().lower()


SAMPLE_CFG = {
    "file": "sample.exe",
    "entry_point": "0x401000",
    "nodes": [
        {"address": "0x401000", "size": 12, "instruction_count": 3, "mnemonics": ["push", "mov", "call"], "function_address": "0x401000", "function_name": "main", "is_hooked": False},
        {"address": "0x401010", "size": 8, "instruction_count": 2, "mnemonics": ["mov", "jmp"], "function_address": "0x401000", "function_name": "main", "is_hooked": False},
        {"address": "0x401020", "size": 8, "instruction_count": 2, "mnemonics": ["xor", "ret"], "function_address": "0x401000", "function_name": "main", "is_hooked": False},
        {"address": "0x500000", "size": 4, "instruction_count": 1, "mnemonics": [], "function_address": "0x500000", "function_name": "VirtualAlloc", "is_hooked": True},
    ],
    "edges": [
        {"source": "0x401000", "target": "0x401010", "jumpkind": "Ijk_Boring"},
        {"source": "0x401010", "target": "0x401020", "jumpkind": "Ijk_Boring"},
        {"source": "0x401000", "target": "0x500000", "jumpkind": "Ijk_Call"},
    ],
}


def _sha(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _empty_db(path: Path, list_date: str = "2026-12-27") -> Path:
    conn = sqlite3.connect(str(path))
    try:
        ensure_schema(conn)
        conn.execute("DELETE FROM known_bad")
        conn.execute("DELETE FROM meta")
        conn.execute("INSERT INTO meta (key, value) VALUES ('list_date', ?)", (list_date,))
        conn.commit()
    finally:
        conn.close()
    return path


def _seed_db(path: Path, rows: list[tuple[str, str | None, str | None, str]], list_date: str = "2026-12-27") -> Path:
    _empty_db(path, list_date=list_date)
    conn = sqlite3.connect(str(path))
    try:
        conn.executemany(
            "INSERT INTO known_bad (sha256, family, first_seen, source, detections) VALUES (?, ?, ?, ?, NULL)",
            rows,
        )
        conn.commit()
    finally:
        conn.close()
    return path


class _FakeResp:
    def __init__(self, status: int, payload: dict):
        self.status = status
        self._data = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def close(self) -> None:
        return None


def _vt_payload(malicious: int, *, label: str = "Trojan.Test", first_submission: int = 1700000000) -> dict:
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": malicious, "undetected": 60},
                "suggested_threat_label": label,
                "first_submission_date": first_submission,
            }
        }
    }


def _http_error(url: str, code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, code, f"HTTP {code}", hdrs=None, fp=None)


# ---------------------------------------------------------------------------
# Layer A / build_hash_db tests
# ---------------------------------------------------------------------------
def test_build_db_and_local_lookup_known_unknown_malformed_and_disabled(tmp_path: Path):
    manifests = tmp_path / "manifests"
    manifests.mkdir()
    known = _sha("known-manifest").lower()
    export_known = _sha("known-export").lower()
    (manifests / "manifest.csv").write_text(
        "\n".join([
            "sha256,label,family,first_seen,source",
            f"{known},1,TestFamily,2025-01-02,manifest_test",
            f"{_sha('benign-row')},0,BenignFam,2025-01-02,manifest_test",
            "not-a-valid-hash,1,BadFam,,manifest_test",
        ]),
        encoding="utf-8",
    )
    export = tmp_path / "malwarebazaar_export.csv"
    export.write_text(
        "\n".join([
            "################################################################",
            "# MalwareBazaar recent malware samples (CSV)                   #",
            "################################################################",
            "#",
            '# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"',
            f'"2025-02-03 04:05:06", "{export_known}", "md5", "sha1", "Reporter", "x.bin", "exe", "application/octet-stream", "ExportFamily", "", "", "", "", ""',
            '"short-hash", "MalformedFam", "2025-02-03"',
        ]),
        encoding="utf-8",
    )
    db = tmp_path / "known_bad.sqlite"
    stats = build_database(
        db_path=db,
        manifests_dir=manifests,
        export_path=export,
        list_date="2026-12-27",
    )
    assert stats["loaded"] == 2
    assert stats["skipped"] >= 3
    assert stats["manifests"][0]["loaded"] == 1
    assert stats["manifests"][0]["skipped"] >= 2
    assert stats["exports"][0]["loaded"] == 1
    assert stats["exports"][0]["skipped"] >= 1

    hr = HashReputation(enabled=True, local_db_path=str(db), online_enabled=False)
    assert hr.get_list_date() == "2026-12-27"

    hit = hr.lookup(known)
    assert hit["status"] == "known_malware"
    assert hit["checked"] == ["local"]
    assert len(hit["sources"]) == 1
    src = hit["sources"][0]
    assert set(src) == {"name", "family", "first_seen", "detections", "list_date"}
    assert src["name"] == "manifest_test"
    assert src["family"] == "TestFamily"
    assert src["first_seen"] == "2025-01-02"
    assert src["list_date"] == "2026-12-27"

    export_hit = hr.lookup(export_known)
    assert export_hit["status"] == "known_malware"
    assert export_hit["sources"][0]["name"] == "malwarebazaar_export"
    assert export_hit["sources"][0]["family"] == "ExportFamily"
    assert export_hit["sources"][0]["first_seen"] == "2025-02-03 04:05:06"

    miss = hr.lookup(_sha("never-seen"))
    assert miss == {"status": "no_match", "sources": [], "checked": ["local"]}

    disabled = HashReputation(enabled=False, local_db_path=str(db))
    assert disabled.lookup(known) == {"status": "disabled"}

    # Plain-text hash list with comments and a malformed line.
    plain_export = tmp_path / "export.txt"
    plain = _sha("plain-one")
    plain_export.write_text(f"# plain export\n{plain}\nnot-a-sha\n", encoding="utf-8")
    stats_plain = build_database(
        db_path=db,
        manifests_dir=tmp_path / "empty_manifests",
        export_path=plain_export,
        list_date="2026-12-28",
    )
    assert stats_plain["loaded"] == 1
    assert stats_plain["skipped"] == 1
    assert hr.lookup(plain)["status"] == "known_malware"
    assert hr.get_list_date() == "2026-12-28"


def test_config_hash_reputation_defaults():
    cfg = WebAppConfig.load()
    hr = cfg.hash_reputation
    assert hr.enabled is True
    assert hr.local_db_path == "data_v3/hash_reputation/known_bad.sqlite"
    assert hr.online_enabled is True
    assert hr.malwarebazaar_online_enabled is True
    assert hr.vt_min_detections == 5
    assert hr.cache_ttl_days == 7


# ---------------------------------------------------------------------------
# Layer B online tests (mocked HTTP)
# ---------------------------------------------------------------------------
def test_online_vt_200_malicious_12_match_and_malicious_2_weak_signal(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "super-secret-vt-key")
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    db = _empty_db(tmp_path / "online.sqlite")
    calls = []
    mode = {"malicious": 12}

    def fake_urlopen(req, timeout=None):
        calls.append({
            "url": req.full_url,
            "headers": {k.lower(): v for k, v in req.header_items()},
            "timeout": timeout,
            "method": req.get_method(),
        })
        label = "Trojan.Emotet" if mode["malicious"] >= 5 else "Suspicious.Weak"
        return _FakeResp(200, _vt_payload(mode["malicious"], label=label))

    hr = HashReputation(
        enabled=True,
        local_db_path=str(db),
        online_enabled=True,
        vt_min_detections=5,
        urlopen_fn=fake_urlopen,
    )
    sha1 = _sha("vt-malicious-12")
    res1 = hr.lookup(sha1)
    assert res1["status"] == "known_malware"
    assert res1["checked"] == ["local", "virustotal"]
    assert res1["sources"][0]["name"] == "virustotal"
    assert res1["sources"][0]["detections"] == 12
    assert res1["sources"][0]["family"] == "Trojan.Emotet"
    assert res1["sources"][0]["first_seen"]
    assert res1["sources"][0]["list_date"]
    assert calls[0]["method"] == "GET"
    assert sha1 in calls[0]["url"]
    assert calls[0]["headers"].get("x-apikey") == "super-secret-vt-key"
    assert calls[0]["timeout"] == 5.0
    assert "super-secret-vt-key" not in json.dumps(res1)

    # Cache hit within TTL should not make a second HTTP call.
    res1_cached = hr.lookup(sha1)
    assert res1_cached["status"] == "known_malware"
    assert len(calls) == 1

    # 1-4 detections are weak-signal evidence only, never known_malware.
    mode["malicious"] = 2
    sha2 = _sha("vt-malicious-2")
    res2 = hr.lookup(sha2)
    assert res2["status"] == "no_match"
    assert res2["sources"][0]["detections"] == 2
    assert res2["sources"][0]["name"] == "virustotal"

    # Key must not be persisted in cache payloads or DB file.
    conn = sqlite3.connect(str(db))
    try:
        payloads = [r[0] for r in conn.execute("SELECT payload_json FROM online_cache").fetchall()]
    finally:
        conn.close()
    assert payloads
    assert all("super-secret-vt-key" not in p for p in payloads)
    assert b"super-secret-vt-key" not in db.read_bytes()


def test_online_vt_404_429_timeout_errors_and_scan_continues(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "secret-for-error-test")
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    db = _empty_db(tmp_path / "errors.sqlite")
    modes = {}

    def fake_urlopen(req, timeout=None):
        sha = req.full_url.rsplit("/", 1)[-1]
        m = modes[sha]
        if m == 404:
            raise _http_error(req.full_url, 404)
        if m == 429:
            raise _http_error(req.full_url, 429)
        raise TimeoutError("timed out")

    hr = HashReputation(enabled=True, local_db_path=str(db), online_enabled=True, urlopen_fn=fake_urlopen)
    h404, h429, hto = _sha("v404"), _sha("v429"), _sha("vtimeout")
    modes[h404] = 404
    modes[h429] = 429
    modes[hto] = "timeout"

    r404 = hr.lookup(h404)
    assert r404["status"] == "no_match" and r404["sources"] == []
    r429 = hr.lookup(h429)
    assert r429["status"] == "error" and "sources" in r429 and "checked" in r429
    rto = hr.lookup(hto)
    assert rto["status"] == "error"

    # Verify a scan still completes when online reputation times out.
    import src.web.app as app_mod
    pipe = app_mod.pipeline
    sample_cfg = SAMPLE_CFG
    old_hr = getattr(pipe, "hash_reputation", None)
    old_cache = pipe._result_cache.copy()
    old_find = pipe._find_cached_cfg
    try:
        pipe._result_cache.clear()
        pipe._find_cached_cfg = lambda *a, **k: (sample_cfg, True)

        def always_timeout(req, timeout=None):
            raise TimeoutError("timed out")

        pipe.hash_reputation = HashReputation(
            enabled=True,
            local_db_path=str(db),
            online_enabled=True,
            urlopen_fn=always_timeout,
        )
        feat = extract_and_featurize(pipe.bundles["reduced_arm"], cfg_dict=sample_cfg, reduce_pcc=True)
        res = pipe.analyze_binary(str(PASS2), provided_graph=(feat["x"], feat["edge_index"]))
        assert res.decision in ("PREDICTED", "ABSTAINED")
        assert res.model_verdict == res.verdict
        assert res.overall_verdict == res.verdict
        assert res.hash_reputation["status"] == "error"
    finally:
        pipe._result_cache.clear()
        pipe._result_cache.update(old_cache)
        pipe._find_cached_cfg = old_find
        if old_hr is not None:
            pipe.hash_reputation = old_hr


def test_online_rate_limit_persisted_blocks_fifth_request_in_minute(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "rate-limit-secret")
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    db = _empty_db(tmp_path / "rate.sqlite")
    now = [1_000_000.0]
    calls = []

    def fake_urlopen(req, timeout=None):
        calls.append(req.full_url)
        return _FakeResp(200, _vt_payload(0))

    hr = HashReputation(
        enabled=True,
        local_db_path=str(db),
        online_enabled=True,
        clock=lambda: now[0],
        urlopen_fn=fake_urlopen,
    )
    for i in range(4):
        res = hr.lookup(_sha(f"rate-{i}"))
        assert res["status"] == "no_match"
    assert len(calls) == 4

    fifth = hr.lookup(_sha("rate-4"))
    assert fifth["status"] == "error"
    assert len(calls) == 4

    # Persisted limiter also blocks a fresh instance using the same SQLite DB.
    hr2 = HashReputation(
        enabled=True,
        local_db_path=str(db),
        online_enabled=True,
        clock=lambda: now[0],
        urlopen_fn=fake_urlopen,
    )
    sixth = hr2.lookup(_sha("rate-5"))
    assert sixth["status"] == "error"
    assert len(calls) == 4

    # After the rolling minute passes, requests are allowed again.
    now[0] += 61.0
    later = hr2.lookup(_sha("rate-6"))
    assert later["status"] == "no_match"
    assert len(calls) == 5


def test_online_malwarebazaar_optional_post(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "vt-secret")
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "mb-secret-auth-key")
    db = _empty_db(tmp_path / "mb.sqlite")
    calls = []

    def fake_urlopen(req, timeout=None):
        headers = {k.lower(): v for k, v in req.header_items()}
        calls.append({"url": req.full_url, "method": req.get_method(), "headers": headers, "data": req.data, "timeout": timeout})
        if "virustotal.com" in req.full_url:
            raise _http_error(req.full_url, 404)
        body = (req.data or b"").decode("utf-8")
        assert "query=get_info" in body
        return _FakeResp(200, {
            "query_status": "ok",
            "data": [{"signature": "MBFamily", "first_seen": "2025-05-05 12:00:00"}],
        })

    hr = HashReputation(
        enabled=True,
        local_db_path=str(db),
        online_enabled=True,
        malwarebazaar_online_enabled=True,
        urlopen_fn=fake_urlopen,
    )
    sha = _sha("mb-hit")
    res = hr.lookup(sha)
    assert res["status"] == "known_malware"
    assert res["checked"] == ["local", "virustotal", "malwarebazaar"]
    mb_src = [s for s in res["sources"] if s["name"] == "malwarebazaar"]
    assert mb_src and mb_src[0]["family"] == "MBFamily"
    assert mb_src[0]["first_seen"] == "2025-05-05 12:00:00"
    mb_call = [c for c in calls if "mb-api.abuse.ch" in c["url"]][0]
    assert mb_call["method"] == "POST"
    assert mb_call["headers"].get("auth-key") == "mb-secret-auth-key"
    assert mb_call["timeout"] == 5.0
    assert sha in (mb_call["data"] or b"").decode("utf-8")
    assert "mb-secret-auth-key" not in json.dumps(res)
    assert "vt-secret" not in json.dumps(res)


# ---------------------------------------------------------------------------
# Plumbing: local TEST-ONLY DB match, disabled, API response fields/logging
# ---------------------------------------------------------------------------
def test_pipeline_plumbing_local_match_and_disabled(tmp_path: Path, monkeypatch):
    import numpy as np
    import src.web.app as app_mod

    db = _seed_db(
        tmp_path / "test_only.sqlite",
        [(PASS2_SHA, "TestOnlyFamily", "2026-01-01", "test_only")],
        list_date="2026-12-27",
    )
    pipe = app_mod.pipeline
    old_hr = pipe.hash_reputation
    old_cache = pipe._result_cache.copy()
    try:
        pipe._result_cache.clear()
        feat_bundle = pipe.native_capstone.bundle if pipe.native_capstone is not None else pipe.bundles["reduced_arm"]
        feat = extract_and_featurize(feat_bundle, cfg_dict=SAMPLE_CFG, reduce_pcc=True)
        if pipe.native_capstone is not None:
            monkeypatch.setattr(
                pipe.native_capstone,
                "score_for_arch",
                lambda x, ei, ak: {
                    "mean_z0": 0.5,
                    "mean_z1": -0.5,
                    "mean_delta_z": -1.0,
                    "seed_delta_zs": [-1.0, -1.0, -1.0],
                    "mean_p_ben": 0.7311,
                    "mean_p_mal": 0.2689,
                    "mean_attention": np.full(int(x.shape[0]), 1.0 / max(1, int(x.shape[0])), dtype=np.float32),
                },
            )

        pipe.hash_reputation = HashReputation(enabled=True, local_db_path=str(db), online_enabled=False)
        matched = pipe.analyze_binary(str(PASS2), provided_graph=(feat["x"], feat["edge_index"]))
        assert matched.hash_reputation["status"] == "known_malware"
        assert matched.hash_reputation["sources"]
        assert matched.hash_reputation["sources"][0]["family"] == "TestOnlyFamily"
        assert matched.overall_verdict == "MALWARE"
        assert matched.model_verdict == matched.verdict
        assert matched.verdict == "REVIEW"  # model verdict is strictly preserved

        pipe._result_cache.clear()
        pipe.hash_reputation = HashReputation(enabled=False, local_db_path=str(db), online_enabled=False)
        disabled = pipe.analyze_binary(str(PASS2), provided_graph=(feat["x"], feat["edge_index"]))
        assert disabled.hash_reputation == {"status": "disabled"}
        assert disabled.overall_verdict == disabled.verdict
        assert disabled.model_verdict == disabled.verdict
        # Model fields/behavior unchanged by the add-on.
        assert disabled.verdict == matched.verdict
        assert disabled.confidence == matched.confidence
        assert disabled.probability_malware == matched.probability_malware
        assert disabled.probability_benign == matched.probability_benign
        assert disabled.delta_z == matched.delta_z
    finally:
        pipe._result_cache.clear()
        pipe._result_cache.update(old_cache)
        pipe.hash_reputation = old_hr


def test_api_hash_match_fields_logging_and_no_key_leaks(tmp_path: Path, monkeypatch, caplog):
    import src.web.app as app_mod

    monkeypatch.setenv("VT_API_KEY", "api-secret-key-123")
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    monkeypatch.setattr(app_mod.config.server, "isolate_analysis_subprocess", False)
    app_mod.rate_limiter.reset()

    db = _empty_db(tmp_path / "api_online.sqlite", list_date="2026-12-27")
    seen_requests = []

    def fake_urlopen(req, timeout=None):
        seen_requests.append(req.full_url)
        return _FakeResp(200, _vt_payload(12, label="API.Match"))

    pipe = app_mod.pipeline
    old_hr = pipe.hash_reputation
    old_find = pipe._find_cached_cfg
    old_cache = pipe._result_cache.copy()
    try:
        pipe._result_cache.clear()
        pipe._find_cached_cfg = lambda *a, **k: (SAMPLE_CFG, True)
        pipe.hash_reputation = HashReputation(
            enabled=True,
            local_db_path=str(db),
            online_enabled=True,
            urlopen_fn=fake_urlopen,
        )
        client = TestClient(app_mod.app)
        resp = client.post(
            "/api/analyze",
            files={"file": ("pass_2.exe", PASS2.read_bytes(), "application/octet-stream")},
            data={"arm": "reduced", "mode": "calibrated"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["hash_reputation"]["status"] == "known_malware"
        assert body["hash_reputation"]["sources"][0]["name"] == "virustotal"
        assert body["model_verdict"] == body["verdict"] == "REVIEW"
        assert body["overall_verdict"] == "MALWARE"
        assert body["hash_reputation"]["list_date"] == "2026-12-27"
        assert "api-secret-key-123" not in resp.text
        assert b"api-secret-key-123" not in db.read_bytes()

        health = client.get("/api/health")
        assert health.status_code == 200
        hb = health.json()
        assert hb["hash_reputation"]["list_date"] == "2026-12-27"

        with caplog.at_level(logging.INFO, logger="graphshield.web"):
            resp2 = client.post(
                "/api/analyze",
                files={"file": ("pass_2.exe", PASS2.read_bytes(), "application/octet-stream")},
                data={"arm": "reduced", "mode": "calibrated"},
            )
        assert resp2.status_code == 200
        assert "api-secret-key-123" not in resp2.text
        events = [json.loads(rec.message) for rec in caplog.records if rec.name == "graphshield.web"]
        miss_events = [e for e in events if e.get("event") == "model_miss_hash_match"]
        assert miss_events
        assert miss_events[0]["sha256"] == PASS2_SHA
        assert miss_events[0]["model_verdict"] == "REVIEW"
        assert all("api-secret-key-123" not in rec.message for rec in caplog.records)
        assert seen_requests
    finally:
        pipe._result_cache.clear()
        pipe._result_cache.update(old_cache)
        pipe._find_cached_cfg = old_find
        pipe.hash_reputation = old_hr


def test_hash_lookup_uses_original_bytes_not_upx_unpacked_bytes(tmp_path: Path, monkeypatch):
    """Hash lookup must match the SHA-256 of the ORIGINAL uploaded file, not UPX-unpacked bytes."""
    import numpy as np
    import src.web.pipeline as pipe_mod

    orig_bin = tmp_path / "packed_sample.exe"
    orig_bin.write_bytes(PASS2.read_bytes() + b"\x00UPX_ORIG_MARKER")
    unpacked_bin = tmp_path / "unpacked_sample.exe"
    unpacked_bin.write_bytes(PASS2.read_bytes())

    orig_sha = hashlib.sha256(orig_bin.read_bytes()).hexdigest().lower()
    unpacked_sha = hashlib.sha256(unpacked_bin.read_bytes()).hexdigest().lower()
    assert orig_sha != unpacked_sha

    cfg = WebAppConfig.load()
    cfg.screening.unpack_upx = True
    pipe = pipe_mod.WebAnalysisPipeline(cfg)

    def fake_prescreen(p: Path, arm: str, t0: float, sha256: str):
        if Path(p).resolve() == orig_bin.resolve():
            ab = pipe._abstain_result(
                filename=orig_bin.name,
                arm=arm,
                code="PACKED",
                reason="Packed stub",
                pe_info={"is_pe": True, "is_packed": True, "packed_reason": "UPX0"},
                t0=t0,
                sha256=sha256,
            )
            return {"is_pe": True, "is_packed": True, "packed_reason": "UPX0", "arch_key": "x86"}, ab
        return {"is_pe": True, "is_packed": False, "arch_key": "x86"}, None

    monkeypatch.setattr(pipe, "_prescreen_binary", fake_prescreen)
    monkeypatch.setattr(pipe_mod, "is_upx_candidate", lambda pe: True)
    monkeypatch.setattr(
        pipe_mod,
        "safe_upx_unpack",
        lambda src, td, max_unpacked_mb=15.0: type("UpxR", (), {"ok": True, "unpacked_path": str(unpacked_bin), "reason": "ok"})(),
    )
    if pipe.native_capstone is not None:
        monkeypatch.setattr(
            pipe.native_capstone,
            "extract_and_featurize_pe",
            lambda fp, max_nodes_abstain=150000: pipe_mod.extract_and_featurize(
                pipe.native_capstone.bundle, cfg_dict=SAMPLE_CFG, reduce_pcc=True, max_nodes_abstain=max_nodes_abstain
            ),
        )
        monkeypatch.setattr(
            pipe.native_capstone,
            "score_for_arch",
            lambda x, ei, ak: {
                "mean_z0": 0.5,
                "mean_z1": -0.5,
                "mean_delta_z": -1.0,
                "seed_delta_zs": [-1.0, -1.0, -1.0],
                "mean_p_ben": 0.7311,
                "mean_p_mal": 0.2689,
                "mean_attention": np.full(int(x.shape[0]), 1.0 / max(1, int(x.shape[0])), dtype=np.float32),
            },
        )

    # Case 1: Only original packed SHA is in DB -> known_malware hit & overall_verdict MALWARE
    db_orig = _seed_db(tmp_path / "orig.sqlite", [(orig_sha, "PackedOrig", "2026-12-28", "test_only")])
    pipe.hash_reputation = HashReputation(enabled=True, local_db_path=str(db_orig), online_enabled=False)
    pipe._result_cache.clear()
    res_orig = pipe.analyze_binary(str(orig_bin))
    assert res_orig.sha256 == orig_sha
    assert res_orig.hash_reputation["status"] == "known_malware"
    assert res_orig.overall_verdict == "MALWARE"
    assert res_orig.model_verdict == res_orig.verdict

    # Case 2: Only unpacked SHA is in DB -> must NOT match original upload hash
    db_unp = _seed_db(tmp_path / "unpacked.sqlite", [(unpacked_sha, "UnpackedOnly", "2026-12-28", "test_only")])
    pipe.hash_reputation = HashReputation(enabled=True, local_db_path=str(db_unp), online_enabled=False)
    pipe._result_cache.clear()
    res_unp = pipe.analyze_binary(str(orig_bin))
    assert res_unp.sha256 == orig_sha
    assert res_unp.hash_reputation["status"] == "no_match"
    assert res_unp.overall_verdict == res_unp.model_verdict


def test_eval_guard_forces_hash_lookup_off(tmp_path: Path):
    """WebAnalysisPipeline.for_evaluation() must force hash lookup OFF even if config enables it."""
    import numpy as np
    import src.web.pipeline as pipe_mod

    db = _seed_db(tmp_path / "eval_guard.sqlite", [(PASS2_SHA, "EvalLeakFam", "2026-12-28", "test_only")])
    cfg = WebAppConfig.load()
    cfg.hash_reputation.enabled = True
    cfg.hash_reputation.online_enabled = True
    cfg.hash_reputation.local_db_path = str(db)

    pipe = pipe_mod.WebAnalysisPipeline.for_evaluation(cfg)
    feat_b = pipe.native_capstone.bundle if pipe.native_capstone is not None else pipe.bundles["reduced_arm"]
    feat = extract_and_featurize(feat_b, cfg_dict=SAMPLE_CFG, reduce_pcc=True)
    res = pipe.analyze_binary(str(PASS2), provided_graph=(feat["x"], feat["edge_index"]))
    assert res.hash_reputation == {"status": "disabled"}
    assert res.overall_verdict == res.model_verdict
