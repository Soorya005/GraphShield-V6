"""
GraphShield Web Application Server (FastAPI)
==============================================
Provides REST endpoints and interactive UI for malware classification,
calibrated abstention, isolated subprocess execution, rate limiting, and structured logging.
"""

from __future__ import annotations

import atexit
import json
import logging
import math
import os
import shutil
import tempfile
import threading
import time
import uuid
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Deque, Dict, Optional, Tuple

import numpy as np
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .bundle import sanitize_filename
from .config import WebAppConfig
from .pipeline import AnalysisResult, WebAnalysisPipeline
from .worker import WarmWorkerClient, run_scan_subprocess

_START_MONO = time.monotonic()

logger = logging.getLogger("graphshield.web")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(_handler)
logger.setLevel(logging.INFO)


def _log_event(event: str, level: int = logging.INFO, **fields: Any) -> None:
    record = {"ts": round(time.time(), 3), "event": event, **fields}
    logger.log(level, json.dumps(record, default=str))


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-client sliding-window rate limiter."""

    def __init__(self) -> None:
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, client_key: str, max_requests: int, window_s: int) -> Tuple[bool, int]:
        if max_requests <= 0 or window_s <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - float(window_s)
        with self._lock:
            q = self._hits[client_key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= max_requests:
                retry_after = max(1, int(math.ceil(q[0] + float(window_s) - now)))
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = SlidingWindowRateLimiter()
warm_worker = WarmWorkerClient()
atexit.register(warm_worker.close)

app = FastAPI(
    title="GraphShield Malware Analysis Service",
    description="Control-Flow Graph Neural Network + Specialist Detection with Calibrated 3-Zone Triage",
    version="6.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize configuration and inference pipeline
config = WebAppConfig.load()
pipeline = WebAnalysisPipeline(config)

# Mount static files
static_dir = Path(__file__).resolve().parent / "static"
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


@app.middleware("http")
async def structured_logging_middleware(request: Request, call_next):
    req_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:12]
    request.state.request_id = req_id
    t0 = time.perf_counter()
    client_ip = request.client.host if request.client else "unknown"
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        response.headers["X-Request-ID"] = req_id
        return response
    finally:
        _log_event(
            "http_request",
            request_id=req_id,
            method=request.method,
            path=request.url.path,
            status=status,
            client_ip=client_ip,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )


def _enforce_rate_limit(request: Request) -> None:
    client_ip = request.client.host if request.client else "unknown"
    allowed, retry_after = rate_limiter.check(
        client_ip,
        max_requests=int(config.server.rate_limit_requests),
        window_s=int(config.server.rate_limit_window_s),
    )
    if not allowed:
        _log_event(
            "rate_limited",
            level=logging.WARNING,
            request_id=getattr(request.state, "request_id", ""),
            client_ip=client_ip,
            path=request.url.path,
            retry_after_s=retry_after,
        )
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded; retry after {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )


@app.get("/")
def get_index():
    index_path = static_dir / "index.html"
    if index_path.exists():
        return FileResponse(index_path)
    return {"message": "GraphShield API Online. Please place static files in src/web/static."}


@app.get("/api/health")
def health_check():
    loaded_arms = list(pipeline.loaded_models.keys())
    hr = getattr(config, "hash_reputation", None)
    hr_list_date = pipeline.hash_reputation.get_list_date()
    return {
        "status": "healthy",
        "service": "GraphShield",
        "version": "6.0.0",
        "uptime_s": round(time.monotonic() - _START_MONO, 2),
        "loaded_models": loaded_arms,
        "ensemble_sizes": {k: len(b.ensemble_models) for k, b in pipeline.bundles.items()},
        "specialists": {
            "native_capstone": pipeline.native_capstone is not None,
            "dotnet": pipeline.dotnet_specialist is not None,
            "dll": pipeline.dll_specialist is not None,
            "unpack_upx": bool(config.screening.unpack_upx),
        },
        "hash_reputation": {
            "enabled": bool(getattr(hr, "enabled", True)),
            "online_enabled": bool(getattr(hr, "online_enabled", False)),
            "local_db_path": str(getattr(hr, "local_db_path", "")),
            "list_date": hr_list_date,
        },
        "list_date": hr_list_date,
        "hardening": {
            "subprocess_isolation": bool(config.server.isolate_analysis_subprocess),
            "warm_worker": bool(config.server.warm_worker),
            "scan_timeout_s": int(config.server.scan_timeout_s),
            "worker_memory_cap_mb": int(config.server.worker_memory_cap_mb),
            "max_upload_size_mb": float(config.server.max_upload_size_mb),
            "rate_limit_requests": int(config.server.rate_limit_requests),
            "rate_limit_window_s": int(config.server.rate_limit_window_s),
            "native_benign_to_review": bool(config.screening.native_benign_to_review),
            "native_engine": str(config.screening.native_engine),
            "log_format": str(config.server.log_format),
        },
        "device": config.inference.device,
        "tau_threshold": config.inference.decision_threshold_tau,
        "thresholds_by_arch": config.inference.thresholds_by_arch,
        "spread_cutoffs_by_arch": config.inference.spread_cutoffs_by_arch,
    }


@app.get("/api/config")
def get_config():
    return {
        "server": config.server.__dict__,
        "models": {k: v.__dict__ for k, v in config.models.items()},
        "inference": config.inference.__dict__,
        "screening": config.screening.__dict__,
        "hash_reputation": getattr(config, "hash_reputation", None).__dict__
        if getattr(config, "hash_reputation", None) is not None
        else {},
        "notices": config.notices,
    }


@app.get("/api/samples")
def list_demo_samples():
    """Returns a list of pre-configured demo binaries available for testing."""
    root = Path(__file__).resolve().parent.parent.parent
    demo_samples = [
        {
            "id": "addinprocess",
            "name": "AddInProcess.exe (Managed .NET)",
            "expected_type": "BENIGN",
            "cfg_source": "live_specialist",
            "path": r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\AddInProcess.exe",
            "category": "Live Specialist · Managed .NET (v7.1 CIL Hybrid)",
        },
        {
            "id": "version_dll",
            "name": "version.dll (Windows SysWOW64 x86 DLL)",
            "expected_type": "BENIGN",
            "cfg_source": "live_specialist",
            "path": r"C:\Windows\SysWOW64\version.dll",
            "category": "Live Specialist · Native x86 DLL (v7.1 Capstone Hybrid)",
        },
        {
            "id": "upx_packed_demo",
            "name": "UPX-Packed Holdout Benign (upx -9)",
            "expected_type": "ABSTAIN",
            "cfg_source": "live_static_gate",
            "path": str(root / "outputs_v2" / "demo_upx_samples" / "upx_packed_demo_1.exe"),
            "category": "Live UPX Unpack / PACKED Gate (upx_packed_demo_1)",
        },
        {
            "id": "procmon",
            "name": "Process Monitor (Sysinternals)",
            "expected_type": "BENIGN",
            "cfg_source": "cached",
            "path": str(root / "outputs" / "recent_malware_test" / "quarantine" / "procmon.exe"),
            "category": "Cached CFG · Native Clean Utility (65k nodes)",
        },
        {
            "id": "autoruns",
            "name": "Autoruns (Sysinternals)",
            "expected_type": "BENIGN",
            "cfg_source": "cached",
            "path": str(root / "outputs" / "recent_malware_test" / "quarantine" / "autoruns.exe"),
            "category": "Cached CFG · Native Clean Utility (26k nodes)",
        },
        {
            "id": "tcpview",
            "name": "TCPView (Sysinternals)",
            "expected_type": "BENIGN",
            "cfg_source": "cached",
            "path": str(root / "outputs" / "recent_malware_test" / "quarantine" / "tcpview.exe"),
            "category": "Cached CFG · Native Clean Utility (5k nodes)",
        },
        {
            "id": "runas_x64",
            "name": "runas.exe (Windows x64 Utility)",
            "expected_type": "BENIGN",
            "cfg_source": "live",
            "path": r"C:\Windows\System32\runas.exe",
            "category": "Live angr · Native Clean x64 Utility (BENIGN)",
        },
        {
            "id": "cmd_x86",
            "name": "cmd.exe (Windows SysWOW64 x86)",
            "expected_type": "BENIGN",
            "cfg_source": "live",
            "path": r"C:\Windows\SysWOW64\cmd.exe",
            "category": "Live angr · Native Clean x86 Utility (BENIGN)",
        },
        {
            "id": "fareit",
            "name": "Win32.Fareit (Sealed Unseen Malware)",
            "expected_type": "MALWARE",
            "cfg_source": "cached",
            "path": str(root / "data_v3" / "raw" / "malware" / "Win32.Fareit" / "a474534bf4185fc604b66396b69fb3a032c9f47b38bcf5ab4e9104d25cfe1054"),
            "category": "Cached/Live Uniform · Sealed Unseen x86 Malware (MALWARE)",
        },
        {
            "id": "csgo",
            "name": "CSGO Executable (2017 non_rich_other)",
            "expected_type": "BENIGN",
            "cfg_source": "cached",
            "path": str(root / "data" / "raw" / "benign" / "csgo.exe"),
            "category": "Cached CFG · Clean 2017 non_rich_other Binary (21.6k nodes, known FP)",
        },
        {
            "id": "cmd",
            "name": "Windows Command Processor (cmd.exe)",
            "expected_type": "BENIGN",
            "cfg_source": "cached",
            "path": r"C:\Windows\System32\cmd.exe",
            "category": "Cached CFG · Windows Native System Utility",
        },
        {
            "id": "notepad",
            "name": "Windows Notepad (notepad.exe)",
            "expected_type": "BENIGN",
            "cfg_source": "live",
            "path": r"C:\Windows\System32\notepad.exe",
            "category": "Live angr · Windows Native System Utility",
        },
        {
            "id": "wiper_sapp",
            "name": "Wiper.SAPP.IC (OOF Held-Out, Fold 0 Test)",
            "expected_type": "MALWARE",
            "cfg_source": "live",
            "selection_note": "selected because it stays MALWARE under live scoring; not representative",
            "path": str(root / "data_v3" / "raw" / "malware" / "Wiper.SAPP.IC" / "92cbccda50de3beb1626b0bf16ed0efd9c0c74c09fc4a39ed40726dce8311189"),
            "category": "Live angr · OOF Fold 0 Test Malware (selected because it stays MALWARE under live scoring; not representative)",
        },
    ]
    return [s for s in demo_samples if os.path.exists(s["path"])]


def _extract_uploaded_zip(zip_path: str, temp_dir: str, max_bytes: int) -> str:
    """Safely extract the first member from a MalwareBazaar (pwd 'infected') or plain ZIP inside temp_dir."""
    import pyzipper
    import zipfile

    try:
        zf = pyzipper.AESZipFile(zip_path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid ZIP archive: {exc}")

    out_path: Optional[str] = None
    try:
        with zf:
            members = [
                i for i in zf.infolist()
                if not i.is_dir() and not i.filename.replace("\\", "/").startswith("__MACOSX/")
            ]
            if not members:
                raise HTTPException(status_code=400, detail="ZIP archive contains no file to scan.")
            info = members[0]
            if info.file_size > max_bytes:
                raise HTTPException(
                    status_code=413,
                    detail=f"Extracted file exceeds {max_bytes / (1024 * 1024):.1f} MB limit.",
                )
            base_name = os.path.basename(info.filename.replace("\\", "/")) or "sample"
            safe_stem = Path(sanitize_filename(base_name)).stem or "sample"
            # Save with .bin suffix so raw extracted malware is never written as .exe on disk.
            out_path = os.path.join(temp_dir, f"{safe_stem}.bin")

            last_err: Optional[Exception] = None
            for pwd in (b"infected", None):
                try:
                    total = 0
                    with zf.open(info, "r", pwd=pwd) as src, open(out_path, "wb") as dst:
                        while True:
                            chunk = src.read(65536)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > max_bytes:
                                raise HTTPException(
                                    status_code=413,
                                    detail=f"Extracted file exceeds {max_bytes / (1024 * 1024):.1f} MB limit.",
                                )
                            dst.write(chunk)
                    last_err = None
                    break
                except HTTPException:
                    raise
                except (RuntimeError, zipfile.BadZipFile, NotImplementedError, OSError) as exc:
                    last_err = exc
                    if out_path and os.path.exists(out_path):
                        os.unlink(out_path)
            if last_err is not None:
                raise HTTPException(
                    status_code=400,
                    detail="Could not extract ZIP (expected unencrypted archive or password 'infected').",
                )
    except HTTPException:
        if out_path and os.path.exists(out_path):
            os.unlink(out_path)
        raise

    if os.path.exists(zip_path):
        os.unlink(zip_path)
    return out_path


def _resolve_upload_or_sample(
    file: Optional[UploadFile],
    sample_id: Optional[str],
    prefix: str,
    request: Optional[Request] = None,
) -> Tuple[str, Optional[str]]:
    """Stream an upload up to max_upload_size_mb or resolve a demo sample_id."""
    if file is not None and file.filename:
        max_bytes = int(config.server.max_upload_size_mb * 1024 * 1024)
        if request is not None:
            cl = request.headers.get("content-length")
            if cl and cl.isdigit() and int(cl) > max_bytes + 65536:
                raise HTTPException(
                    status_code=413,
                    detail=f"Uploaded payload exceeds {config.server.max_upload_size_mb} MB limit.",
                )
        raw_tmp = str(getattr(config.server, "upload_temp_dir", "") or "").strip()
        if raw_tmp:
            tmp_root = Path(raw_tmp)
            if not tmp_root.is_absolute():
                tmp_root = Path(__file__).resolve().parent.parent.parent / tmp_root
            tmp_root.mkdir(parents=True, exist_ok=True)
            temp_dir = tempfile.mkdtemp(prefix=prefix, dir=str(tmp_root))
        else:
            temp_dir = tempfile.mkdtemp(prefix=prefix)
        target_path = os.path.join(temp_dir, sanitize_filename(file.filename))
        total = 0
        try:
            with open(target_path, "wb") as buffer:
                while True:
                    chunk = file.file.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise HTTPException(
                            status_code=413,
                            detail=f"Uploaded file exceeds {config.server.max_upload_size_mb} MB limit.",
                        )
                    buffer.write(chunk)
            if target_path.lower().endswith(".zip"):
                target_path = _extract_uploaded_zip(target_path, temp_dir, max_bytes)
        except Exception:
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise
        return target_path, temp_dir
    if sample_id:
        samples = {s["id"]: s["path"] for s in list_demo_samples()}
        if sample_id not in samples:
            raise HTTPException(status_code=404, detail=f"Sample '{sample_id}' not found.")
        return samples[sample_id], None
    raise HTTPException(status_code=400, detail="Must provide either an uploaded file or a sample_id.")


def _validate_arm(arm: Optional[str]) -> str:
    chosen = arm or config.inference.default_arm
    arm_key = chosen if chosen.endswith("_arm") else f"{chosen}_arm"
    if arm_key not in pipeline.bundles:
        raise HTTPException(status_code=400, detail=f"Unsupported arm '{chosen}'.")
    return chosen


def _validate_triage_mode(mode: Optional[str]) -> str:
    chosen = mode or "calibrated"
    if chosen != "calibrated":
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported mode '{chosen}'; direct mode is closed — use 'calibrated'.",
        )
    return chosen


def _worker_uncertain_result(
    filename: str,
    arm: str,
    code: str,
    reason: str,
    elapsed_s: float,
) -> Dict[str, Any]:
    res = AnalysisResult(
        filename=filename,
        arm_used=arm,
        decision="ABSTAINED",
        verdict="REVIEW",
        confidence=None,
        probability_malware=None,
        probability_benign=None,
        raw_logit_malware=None,
        raw_logit_benign=None,
        delta_z=None,
        tau_threshold=config.inference.decision_threshold_tau,
        is_abstention=True,
        abstention_code=code,
        abstention_reason=reason,
        warnings=[code],
        graph_metrics={"num_nodes": 0, "num_edges": 0, "edge_node_ratio": 0.0, "density": 0.0},
        pe_info={},
        unseen_family_notice=None,
        elapsed_time_s=round(elapsed_s, 3),
        review_reasons=[reason],
        why_no_verdict=reason,
        model_verdict="REVIEW",
        overall_verdict="REVIEW",
        hash_reputation=(
            {"status": "disabled"}
            if not bool(getattr(getattr(config, "hash_reputation", None), "enabled", True))
            else {"status": "error", "sources": [], "checked": []}
        ),
    )
    return res.__dict__


def _store_worker_scan_cache(scan_id: str, cache_raw: Optional[Dict[str, Any]]) -> None:
    if not scan_id or not cache_raw:
        return
    pipeline._put_scan_cache(
        scan_id,
        {
            "n_nodes": int(cache_raw["n_nodes"]),
            "raw_nodes": cache_raw["raw_nodes"],
            "in_deg": np.asarray(cache_raw["in_deg"], dtype=np.int64),
            "out_deg": np.asarray(cache_raw["out_deg"], dtype=np.int64),
            "mean_attn": np.asarray(cache_raw["mean_attn"], dtype=np.float32),
            "norm_attn": np.asarray(cache_raw["norm_attn"], dtype=np.float32),
            "x_struct": np.asarray(cache_raw["x_struct"], dtype=np.float32),
        },
    )


def _dispatch_worker(action: str, target_path: str, *, arm: str, triage_mode: str = "calibrated") -> Dict[str, Any]:
    runner = warm_worker.run if config.server.warm_worker else run_scan_subprocess
    return runner(
        action,
        target_path,
        arm=arm,
        triage_mode=triage_mode,
        timeout_s=int(config.server.scan_timeout_s),
        mem_mb=int(config.server.worker_memory_cap_mb),
    )


@app.post("/api/analyze")
async def analyze_file(
    request: Request,
    file: Optional[UploadFile] = File(None),
    sample_id: Optional[str] = Form(None),
    arm: Optional[str] = Form("reduced"),
    mode: Optional[str] = Form("calibrated"),
):
    _enforce_rate_limit(request)
    temp_dir = None
    t0 = time.perf_counter()
    req_id = getattr(request.state, "request_id", "")
    try:
        chosen_arm = _validate_arm(arm)
        chosen_mode = _validate_triage_mode(mode)
        target_path, temp_dir = _resolve_upload_or_sample(file, sample_id, "graphshield_upload_", request=request)
        if config.server.isolate_analysis_subprocess:
            wp = _dispatch_worker("analyze", target_path, arm=chosen_arm, triage_mode=chosen_mode)
            if wp.get("status") == "ok":
                body = wp["result"]
                _store_worker_scan_cache(str(body.get("scan_id") or ""), wp.get("scan_cache"))
            else:
                body = _worker_uncertain_result(
                    Path(target_path).name,
                    chosen_arm,
                    str(wp.get("error_code") or "WORKER_ERROR"),
                    str(wp.get("error_reason") or "Isolated analysis worker failed."),
                    time.perf_counter() - t0,
                )
        else:
            body = pipeline.analyze_binary(target_path, arm=chosen_arm, triage_mode=chosen_mode).__dict__

        _log_event(
            "scan_complete",
            request_id=req_id,
            action="analyze",
            filename=body.get("filename"),
            sha256=body.get("sha256"),
            decision=body.get("decision"),
            verdict=body.get("verdict"),
            model_verdict=body.get("model_verdict"),
            overall_verdict=body.get("overall_verdict"),
            hash_reputation_status=(body.get("hash_reputation") or {}).get("status"),
            abstention_code=body.get("abstention_code"),
            bundle_version=body.get("bundle_version"),
            subprocess_isolated=bool(config.server.isolate_analysis_subprocess),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
        hr_body = body.get("hash_reputation") or {}
        model_verdict_for_log = body.get("model_verdict") or body.get("verdict")
        if hr_body.get("status") == "known_malware" and model_verdict_for_log in (
            "BENIGN",
            "REVIEW",
            "UNCERTAIN",
        ):
            _log_event(
                "model_miss_hash_match",
                request_id=req_id,
                sha256=body.get("sha256"),
                model_verdict=model_verdict_for_log,
                overall_verdict=body.get("overall_verdict"),
            )
        return body
    except HTTPException:
        raise
    except Exception as exc:
        _log_event("scan_error", level=logging.ERROR, request_id=req_id, action="analyze", error=str(exc))
        raise HTTPException(status_code=500, detail=str(exc))
    finally:
        if temp_dir and os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)


@app.post("/api/explain")
async def explain_file(
    request: Request,
    file: Optional[UploadFile] = File(None),
    sample_id: Optional[str] = Form(None),
    arm: Optional[str] = Form("reduced"),
):
    _enforce_rate_limit(request)
    temp_dir = None
    t0 = time.perf_counter()
    req_id = getattr(request.state, "request_id", "")
    try:
        chosen_arm = _validate_arm(arm)
        target_path, temp_dir = _resolve_upload_or_sample(file, sample_id, "graphshield_explain_", request=request)
        if config.server.isolate_analysis_subprocess:
            wp = _dispatch_worker("explain", target_path, arm=chosen_arm, triage_mode="calibrated")
            if wp.get("status") == "ok":
                body = wp["result"]
            else:
                body = {
                    "error": str(wp.get("error_reason") or "Isolated explain worker failed."),
                    "is_abstention": True,
                    "abstention_code": str(wp.get("error_code") or "WORKER_ERROR"),
                }
        else:
            body = pipeline.explain_binary(target_path, arm=chosen_arm)
        _log_event(
            "scan_complete",
            request_id=req_id,
            action="explain",
            prediction_label=body.get("prediction_label"),
            abstention_code=body.get("abstention_code"),
            subprocess_isolated=bool(config.server.isolate_analysis_subprocess),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
        return body
    except HTTPException:
        raise
    except Exception as exc:
        _log_event("scan_error", level=logging.ERROR, request_id=req_id, action="explain", error=str(exc))
        raise HTTPException(status_code=500, detail=str(exc))
    finally:
        if temp_dir and os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)


@app.get("/api/block/{scan_id}/{node_id}")
def get_block_detail(scan_id: str, node_id: int):
    """Lazy disassembly & structural feature lookup for any node in a scanned CFG."""
    detail = pipeline.get_block_detail(scan_id, node_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Block {node_id} for scan '{scan_id}' not found or expired.")
    return detail
