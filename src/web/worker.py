"""Isolated subprocess worker (one-shot or warm persistent) for GraphShield web scans with hard timeout and OS memory cap."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def apply_os_memory_limit(mem_mb: int) -> Any:
    """Enforce a process-tree/address-space memory limit (Windows JobObject or POSIX RLIMIT_AS)."""
    if mem_mb <= 0:
        return None
    if sys.platform == "win32":
        try:
            import ctypes
            import ctypes.wintypes as wt

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateJobObjectW.restype = wt.HANDLE
            k32.GetCurrentProcess.restype = wt.HANDLE
            k32.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
            k32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]

            class _JOB_BASIC(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_int64),
                    ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wt.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wt.DWORD),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wt.DWORD),
                    ("SchedulingClass", wt.DWORD),
                ]

            class _IO_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("r", ctypes.c_uint64),
                    ("w", ctypes.c_uint64),
                    ("o", ctypes.c_uint64),
                    ("rt", ctypes.c_uint64),
                    ("wt", ctypes.c_uint64),
                    ("ot", ctypes.c_uint64),
                ]

            class _JOB_EXT(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", _JOB_BASIC),
                    ("IoInfo", _IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            job = k32.CreateJobObjectW(None, None)
            if job:
                info = _JOB_EXT()
                # JOB_OBJECT_LIMIT_JOB_MEMORY (0x200) | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000)
                info.BasicLimitInformation.LimitFlags = 0x200 | 0x2000
                info.JobMemoryLimit = int(mem_mb) * 1024 * 1024
                if k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
                    if k32.AssignProcessToJobObject(job, k32.GetCurrentProcess()):
                        return job
        except Exception:
            return None
        return None
    try:
        import resource

        lim = int(mem_mb) * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (lim, lim))
    except Exception:
        pass
    return None


def _kill_process_tree(proc: subprocess.Popen[Any]) -> None:
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            capture_output=True,
            check=False,
        )
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=5)
    except Exception:
        pass


def _serialize_scan_cache(pipe: Any, scan_id: str) -> Optional[Dict[str, Any]]:
    if not scan_id:
        return None
    with pipe._scan_cache_lock:
        entry = pipe._scan_cache.get(scan_id)
        if entry is None:
            return None
        return {
            "n_nodes": int(entry["n_nodes"]),
            "raw_nodes": entry["raw_nodes"],
            "in_deg": [int(v) for v in entry["in_deg"]],
            "out_deg": [int(v) for v in entry["out_deg"]],
            "mean_attn": [float(v) for v in entry["mean_attn"]],
            "norm_attn": [float(v) for v in entry["norm_attn"]],
            "x_struct": entry["x_struct"].tolist(),
        }


def run_scan_subprocess(
    action: str,
    file_path: str,
    *,
    arm: str,
    triage_mode: str = "calibrated",
    config_path: Optional[str] = None,
    timeout_s: int = 180,
    mem_mb: int = 4096,
) -> Dict[str, Any]:
    """Execute one scan or explain request in a cold isolated subprocess with hard timeout and memory limit."""
    work_dir = tempfile.mkdtemp(prefix="graphshield_worker_")
    out_json = os.path.join(work_dir, "worker_out.json")
    cmd = [
        sys.executable,
        "-m",
        "src.web.worker",
        action,
        file_path,
        out_json,
        arm,
        triage_mode,
        str(int(mem_mb)),
    ]
    env = os.environ.copy()
    if config_path:
        env["GRAPHSHIELD_CONFIG"] = str(config_path)

    proc: Optional[subprocess.Popen[bytes]] = None
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(PROJECT_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            _, stderr_b = proc.communicate(timeout=max(1, int(timeout_s)))
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc)
            return {
                "status": "timeout",
                "killed_pid": int(proc.pid),
                "error_code": "SCAN_TIMEOUT",
                "error_reason": f"Isolated analysis worker exceeded hard timeout of {timeout_s}s.",
            }

        if proc.returncode != 0 or not os.path.exists(out_json):
            err_tail = (stderr_b or b"").decode("utf-8", errors="ignore").strip()[-400:]
            return {
                "status": "error",
                "returncode": int(proc.returncode or -1),
                "error_code": "WORKER_ERROR",
                "error_reason": err_tail or f"Isolated analysis worker exited with code {proc.returncode}.",
            }

        with open(out_json, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        payload.setdefault("status", "ok")
        return payload
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


class WarmWorkerClient:
    """Persistent isolated subprocess worker bounded by JobObject/RLIMIT_AS and killed/respawned on timeout."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen[str]] = None
        self._mem_mb: int = 4096
        self._cfg_path: Optional[str] = None

    def _ensure_started(self, mem_mb: int, config_path: Optional[str]) -> subprocess.Popen[str]:
        if (
            self._proc is not None
            and self._proc.poll() is None
            and self._mem_mb == mem_mb
            and self._cfg_path == config_path
        ):
            return self._proc
        self.close()
        env = os.environ.copy()
        if config_path:
            env["GRAPHSHIELD_CONFIG"] = str(config_path)
        self._proc = subprocess.Popen(
            [sys.executable, "-m", "src.web.worker", "--serve", str(int(mem_mb))],
            cwd=str(PROJECT_ROOT),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        self._mem_mb = mem_mb
        self._cfg_path = config_path
        return self._proc

    def close(self) -> None:
        if self._proc is not None:
            _kill_process_tree(self._proc)
            self._proc = None

    def run(
        self,
        action: str,
        file_path: str,
        *,
        arm: str,
        triage_mode: str = "calibrated",
        config_path: Optional[str] = None,
        timeout_s: int = 180,
        mem_mb: int = 4096,
    ) -> Dict[str, Any]:
        with self._lock:
            proc = self._ensure_started(mem_mb=int(mem_mb), config_path=config_path)
            work_dir = tempfile.mkdtemp(prefix="graphshield_worker_")
            out_json = os.path.join(work_dir, "worker_out.json")
            req_line = json.dumps({
                "action": action,
                "file_path": file_path,
                "out_json": out_json,
                "arm": arm,
                "triage_mode": triage_mode,
            })
            line_box: list[str] = []

            def _read_reply() -> None:
                assert proc.stdout is not None
                line_box.append(proc.stdout.readline())

            try:
                assert proc.stdin is not None
                proc.stdin.write(req_line + "\n")
                proc.stdin.flush()
                t = threading.Thread(target=_read_reply, daemon=True)
                t.start()
                t.join(timeout=max(1, int(timeout_s)))
                if t.is_alive():
                    killed_pid = int(proc.pid)
                    self.close()
                    return {
                        "status": "timeout",
                        "killed_pid": killed_pid,
                        "error_code": "SCAN_TIMEOUT",
                        "error_reason": f"Warm analysis worker exceeded hard timeout of {timeout_s}s.",
                    }
                reply = line_box[0].strip() if line_box else ""
                if not reply or not os.path.exists(out_json):
                    rc = proc.poll()
                    self.close()
                    return {
                        "status": "error",
                        "returncode": int(rc if rc is not None else -1),
                        "error_code": "WORKER_ERROR",
                        "error_reason": f"Warm analysis worker exited unexpectedly (rc={rc}).",
                    }
                with open(out_json, "r", encoding="utf-8") as fh:
                    payload = json.load(fh)
                payload.setdefault("status", "ok")
                return payload
            except OSError as exc:
                self.close()
                return {
                    "status": "error",
                    "error_code": "WORKER_ERROR",
                    "error_reason": f"Warm worker pipe failure: {exc}",
                }
            finally:
                shutil.rmtree(work_dir, ignore_errors=True)


def _execute_action(pipe: Any, action: str, file_path: str, arm: str, triage_mode: str) -> Dict[str, Any]:
    if action == "analyze":
        res = pipe.analyze_binary(file_path, arm=arm, triage_mode=triage_mode)
        return {"status": "ok", "result": res.__dict__, "scan_cache": _serialize_scan_cache(pipe, res.scan_id)}
    if action == "explain":
        return {"status": "ok", "result": pipe.explain_binary(file_path, arm=arm)}
    raise ValueError(f"Unknown worker action: {action}")


def _serve_loop(mem_mb: int) -> int:
    _job_handle = apply_os_memory_limit(mem_mb)
    ipc_in = sys.stdin
    ipc_out = sys.stdout
    # Redirect pipeline/library prints off stdout so IPC JSON lines never get corrupted.
    sys.stdout = sys.stderr

    from .config import WebAppConfig
    from .pipeline import WebAnalysisPipeline

    cfg = WebAppConfig.load()
    pipe = WebAnalysisPipeline(cfg)

    for raw in ipc_in:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            out_payload = _execute_action(
                pipe,
                str(req["action"]),
                str(req["file_path"]),
                str(req["arm"]),
                str(req.get("triage_mode", "calibrated")),
            )
            with open(req["out_json"], "w", encoding="utf-8") as fh:
                json.dump(out_payload, fh)
            ipc_out.write('{"ok":true}\n')
            ipc_out.flush()
        except Exception as exc:
            sys.stderr.write(f"[WarmWorkerError] {exc}\n")
            ipc_out.write(json.dumps({"ok": False, "error": str(exc)}) + "\n")
            ipc_out.flush()
    return 0


def _worker_main(argv: list[str]) -> int:
    if len(argv) >= 3 and argv[1] == "--serve":
        return _serve_loop(int(argv[2]))
    if len(argv) < 7:
        sys.stderr.write("Usage: python -m src.web.worker <analyze|explain> <file> <out_json> <arm> <mode> <mem_mb>\n")
        return 2
    action, file_path, out_json, arm, triage_mode, mem_mb_s = argv[1:7]
    _job_handle = apply_os_memory_limit(int(mem_mb_s))

    from .config import WebAppConfig
    from .pipeline import WebAnalysisPipeline

    cfg = WebAppConfig.load()
    pipe = WebAnalysisPipeline(cfg)
    out_payload = _execute_action(pipe, action, file_path, arm, triage_mode)
    with open(out_json, "w", encoding="utf-8") as fh:
        json.dump(out_payload, fh)
    return 0


if __name__ == "__main__":
    raise SystemExit(_worker_main(sys.argv))
