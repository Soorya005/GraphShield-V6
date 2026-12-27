"""Step 1 deployment hardening tests: subprocess isolation, timeout/OOM fallback, upload cap, cleanup, rate limit, structured logs, health."""
from __future__ import annotations

import json
import logging
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import src.web.app as app_mod
from src.web.worker import run_scan_subprocess


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    app_mod.rate_limiter.reset()
    yield
    app_mod.rate_limiter.reset()


def test_health_reports_hardening_settings():
    client = TestClient(app_mod.app)
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "healthy"
    assert body["uptime_s"] >= 0.0
    h = body["hardening"]
    assert h["subprocess_isolation"] is True
    assert h["scan_timeout_s"] == 180
    assert h["worker_memory_cap_mb"] == 4096
    assert h["max_upload_size_mb"] == 50
    assert h["rate_limit_requests"] == 30
    assert h["rate_limit_window_s"] == 60
    assert h["native_benign_to_review"] is True
    assert h["log_format"] == "json"


def test_rate_limit_and_structured_logging(caplog, monkeypatch):
    monkeypatch.setattr(app_mod.config.server, "rate_limit_requests", 2)
    monkeypatch.setattr(app_mod.config.server, "rate_limit_window_s", 60)
    monkeypatch.setattr(app_mod.config.server, "isolate_analysis_subprocess", False)
    client = TestClient(app_mod.app)

    with caplog.at_level(logging.INFO, logger="graphshield.web"):
        # First 2 hit validation (400), 3rd must hit 429 rate limit with Retry-After
        r1 = client.post("/api/analyze", data={"arm": "reduced"})
        r2 = client.post("/api/analyze", data={"arm": "reduced"})
        r3 = client.post("/api/analyze", data={"arm": "reduced"})

    assert r1.status_code == 400
    assert r2.status_code == 400
    assert r3.status_code == 429
    assert int(r3.headers["Retry-After"]) >= 1

    events = [json.loads(rec.message) for rec in caplog.records if rec.name == "graphshield.web"]
    assert any(e.get("event") == "http_request" and e.get("status") == 429 for e in events)
    assert any(e.get("event") == "rate_limited" for e in events)


def test_upload_cleanup_on_success_and_oversize(tmp_path: Path, monkeypatch):
    tmp_root = Path(tempfile.gettempdir())
    before = {p.name for p in tmp_root.glob("graphshield_*")}

    client = TestClient(app_mod.app)
    r_ok = client.post(
        "/api/analyze",
        files={"file": ("not_a_pe.c", b"int main() { return 0; }", "text/plain")},
        data={"arm": "reduced"},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["is_abstention"] is True
    assert r_ok.json()["abstention_code"] == "UNSUPPORTED_FORMAT"

    monkeypatch.setattr(app_mod.config.server, "max_upload_size_mb", 0.001)
    r_big = client.post(
        "/api/analyze",
        files={"file": ("big.exe", b"MZ" + b"\x00" * 4096, "application/octet-stream")},
        data={"arm": "reduced"},
    )
    assert r_big.status_code == 413

    after = {p.name for p in tmp_root.glob("graphshield_*")}
    assert after - before == set()


def test_subprocess_timeout_and_crash_return_uncertain(monkeypatch):
    tmp_root = Path(tempfile.gettempdir())
    before = {p.name for p in tmp_root.glob("graphshield_*")}

    # Real child process that sleeps past timeout to prove hard process kill + cleanup
    real_popen = subprocess.Popen

    def _sleeping_popen(cmd, **kwargs):
        return real_popen([sys.executable, "-c", "import time; time.sleep(10)"], **kwargs)

    monkeypatch.setattr("src.web.worker.subprocess.Popen", _sleeping_popen)
    res_to = run_scan_subprocess("analyze", "dummy.exe", arm="reduced", timeout_s=1, mem_mb=512)
    assert res_to["status"] == "timeout" and res_to["error_code"] == "SCAN_TIMEOUT"

    # Simulated worker crash via FastAPI /api/analyze returns REVIEW (UNCERTAIN) + reason code
    monkeypatch.setattr(
        app_mod,
        "run_scan_subprocess",
        lambda *a, **kw: {"status": "error", "error_code": "WORKER_ERROR", "error_reason": "Worker killed by memory limit."},
    )
    client = TestClient(app_mod.app)
    resp = client.post(
        "/api/analyze",
        files={"file": ("crash_test.exe", b"MZ" + b"\x00" * 128, "application/octet-stream")},
        data={"arm": "reduced"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"] == "REVIEW"
    assert body["is_abstention"] is True
    assert body["abstention_code"] == "WORKER_ERROR"
    assert "memory limit" in body["abstention_reason"]

    after = {p.name for p in tmp_root.glob("graphshield_*")}
    assert after - before == set()
