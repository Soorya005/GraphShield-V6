"""Step 1 deployment hardening tests: warm/cold subprocess isolation, real timeout & OS memory kill, upload cap, cleanup, rate limit, structured logs, health."""
from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import src.web.app as app_mod
from src.web.worker import PROJECT_ROOT, WarmWorkerClient, run_scan_subprocess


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
    assert h["warm_worker"] is True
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


def test_upload_cleanup_on_success_and_oversize(monkeypatch):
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


def test_subprocess_crash_returns_uncertain(monkeypatch):
    monkeypatch.setattr(app_mod.config.server, "warm_worker", False)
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


def test_real_subprocess_timeout_and_os_memory_limit_kill_unmocked():
    """Real non-mocked verification on Windows/POSIX that timeout kills process tree and JobObject/RLIMIT enforces memory cap."""
    tmp_root = Path(tempfile.gettempdir())
    before = {p.name for p in tmp_root.glob("graphshield_*")}

    # 1. Real unmocked worker timeout against a real binary (cold Python + PyTorch load exceeds 1s hard timeout)
    target = Path(r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\AddInProcess.exe")
    if not target.exists():
        target = PROJECT_ROOT / "tests" / "fixtures" / "pass_2.exe"
    res_to = run_scan_subprocess("analyze", str(target), arm="reduced", timeout_s=1, mem_mb=4096)
    assert res_to["status"] == "timeout"
    assert res_to["error_code"] == "SCAN_TIMEOUT"
    killed_pid = int(res_to["killed_pid"])
    if sys.platform == "win32":
        chk = subprocess.run(["tasklist", "/FI", f"PID eq {killed_pid}"], capture_output=True, text=True)
        assert str(killed_pid) not in chk.stdout
    else:
        with pytest.raises(OSError):
            os.kill(killed_pid, 0)

    # 2. Real unmocked OS memory cap (64 MB JobObject/RLIMIT_AS) kills a runaway allocator child committing 128 MB
    mem_script = (
        "from src.web.worker import apply_os_memory_limit; "
        "h = apply_os_memory_limit(64); "
        "chunks = []; "
        "\nfor _ in range(128):\n"
        "    b = bytearray(1024 * 1024); b[0] = 1; b[-1] = 1; chunks.append(b)\n"
    )
    run_mem = subprocess.run(
        [sys.executable, "-c", mem_script],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert run_mem.returncode != 0

    after = {p.name for p in tmp_root.glob("graphshield_*")}
    assert after - before == set()


def test_warm_worker_reuses_process_across_scans(tmp_path: Path):
    f = tmp_path / "stub.txt"
    f.write_text("not a pe", encoding="utf-8")
    ww = WarmWorkerClient()
    try:
        r1 = ww.run("analyze", str(f), arm="reduced", timeout_s=60, mem_mb=4096)
        pid1 = ww._proc.pid if ww._proc else None
        r2 = ww.run("analyze", str(f), arm="reduced", timeout_s=60, mem_mb=4096)
        pid2 = ww._proc.pid if ww._proc else None
        assert r1["status"] == "ok" and r2["status"] == "ok"
        assert pid1 is not None and pid1 == pid2
    finally:
        ww.close()
