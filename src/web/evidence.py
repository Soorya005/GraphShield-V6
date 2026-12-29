"""Separate non-overriding evidence signals: Authenticode signature and local YARA rules."""
from __future__ import annotations

import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_YARA_RULES = PROJECT_ROOT / "config" / "yara" / "graphshield_basic.yar"
DEFAULT_PE_AUX_MODEL = PROJECT_ROOT / "models_v7_2_c2" / "pe_aux_gbdt.joblib"
_MAX_YARA_SCAN_BYTES = 50 * 1024 * 1024
_PE_AUX_MODEL: Any = None
_PE_AUX_LOAD_ATTEMPTED = False


def _load_pe_aux_model() -> Any:
    global _PE_AUX_MODEL, _PE_AUX_LOAD_ATTEMPTED
    if not _PE_AUX_LOAD_ATTEMPTED:
        _PE_AUX_LOAD_ATTEMPTED = True
        if DEFAULT_PE_AUX_MODEL.exists():
            try:
                import joblib

                _PE_AUX_MODEL = joblib.load(DEFAULT_PE_AUX_MODEL)
            except Exception:
                _PE_AUX_MODEL = None
    return _PE_AUX_MODEL


def score_pe_aux(file_path: str) -> Dict[str, Any]:
    """Score 24D auxiliary PE-header/import/entropy features as non-overriding evidence."""
    model = _load_pe_aux_model()
    if model is None:
        return {"status": "unavailable", "p_malware": None, "detail": "AuxPE model not loaded."}
    p = Path(file_path)
    if not p.exists():
        return {"status": "error", "p_malware": None, "detail": "File not found."}
    try:
        import numpy as np
        from src.features.pe_aux import extract_pe_aux_features

        res = extract_pe_aux_features(str(p))
        vec = res["features"]
        prob = float(model.predict_proba(np.asarray([vec], dtype=np.float32))[0, 1])
        return {
            "status": "ok",
            "model": "pe_aux_gbdt",
            "p_malware": round(prob, 4),
            "level": "high" if prob >= 0.8 else ("elevated" if prob >= 0.4 else "low"),
            "signals": {
                "max_entropy": round(float(vec[10]), 2),
                "rwx_sections": int(vec[16]),
                "suspicious_apis": int(vec[19]),
                "imports": int(round(math.expm1(float(vec[18])))),
                "signed": bool(vec[21] >= 0.5),
            },
        }
    except Exception as exc:
        return {"status": "error", "p_malware": None, "detail": str(exc)[:240]}


def check_authenticode(file_path: str, timeout_s: int = 5) -> Dict[str, Any]:
    """Verify Windows Authenticode signature without executing the file; never overrides model verdict."""
    p = Path(file_path)
    if not p.exists():
        return {"status": "error", "signer": None, "issuer": None, "thumbprint": None, "detail": "File not found."}

    if sys.platform == "win32":
        env = os.environ.copy()
        env["GS_AUTH_TARGET"] = str(p.resolve())
        ps = (
            "$s = Get-AuthenticodeSignature -LiteralPath $env:GS_AUTH_TARGET; "
            "$out = @{ status = [string]$s.Status; "
            "signer = $(if ($s.SignerCertificate) { [string]$s.SignerCertificate.Subject } else { $null }); "
            "issuer = $(if ($s.SignerCertificate) { [string]$s.SignerCertificate.Issuer } else { $null }); "
            "thumbprint = $(if ($s.SignerCertificate) { [string]$s.SignerCertificate.Thumbprint } else { $null }); "
            "detail = [string]$s.StatusMessage }; "
            "$out | ConvertTo-Json -Compress"
        )
        try:
            proc = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
                env=env,
                capture_output=True,
                text=True,
                timeout=max(1, int(timeout_s)),
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return {"status": "error", "signer": None, "issuer": None, "thumbprint": None, "detail": (proc.stderr or "").strip()[:240] or "PowerShell check failed."}
            data = json.loads(proc.stdout.strip())
            raw_status = str(data.get("status") or "")
            if raw_status == "Valid":
                status = "valid"
            elif raw_status == "NotSigned":
                status = "absent"
            else:
                status = "invalid"
            return {
                "status": status,
                "signer": data.get("signer") or None,
                "issuer": data.get("issuer") or None,
                "thumbprint": data.get("thumbprint") or None,
                "detail": str(data.get("detail") or raw_status),
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "signer": None, "issuer": None, "thumbprint": None, "detail": f"Timed out after {timeout_s}s."}
        except Exception as exc:
            return {"status": "error", "signer": None, "issuer": None, "thumbprint": None, "detail": str(exc)[:240]}

    # Non-Windows fallback: inspect PE Security Directory presence via pefile.
    try:
        import pefile

        pe = pefile.PE(str(p), fast_load=True)
        try:
            sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
            has_sig = bool(sec.VirtualAddress and sec.Size)
        finally:
            pe.close()
        return {
            "status": "invalid" if has_sig else "absent",
            "signer": None,
            "issuer": None,
            "thumbprint": None,
            "detail": "Signature table present (OS chain verification requires Windows)." if has_sig else "Not signed.",
        }
    except Exception as exc:
        return {"status": "error", "signer": None, "issuer": None, "thumbprint": None, "detail": str(exc)[:240]}


# shortcut: pure-Python literal/threshold .yar subset parser (no regex/hex patterns); upgrade to yara-python if complex community rules are added.
def _parse_simple_yara(rules_text: str) -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    for m in re.finditer(r"rule\s+([A-Za-z0-9_]+)\s*\{(.*?)\n\}", rules_text, flags=re.DOTALL):
        name, body = m.group(1), m.group(2)
        desc_m = re.search(r'description\s*=\s*"([^"]*)"', body)
        strings_m = re.search(r"strings\s*:(.*?)(?:condition\s*:)", body, flags=re.DOTALL)
        cond_m = re.search(r"condition\s*:(.*)", body, flags=re.DOTALL)
        if not strings_m or not cond_m:
            continue
        pats: List[Tuple[bytes, bool]] = []
        for sm in re.finditer(r'\$\w+\s*=\s*"((?:[^"\\]|\\.)*)"(\s+nocase)?', strings_m.group(1)):
            lit = bytes(sm.group(1), "utf-8").decode("unicode_escape").encode("latin-1", errors="ignore")
            pats.append((lit, bool(sm.group(2))))
        cond = cond_m.group(1).strip().lower()
        if not pats:
            continue
        if cond.startswith("all of them"):
            min_hits = len(pats)
        elif cond.startswith("any of them"):
            min_hits = 1
        else:
            nm = re.match(r"(\d+)\s+of\s+them", cond)
            min_hits = int(nm.group(1)) if nm else len(pats)
        rules.append({
            "name": name,
            "description": desc_m.group(1) if desc_m else name,
            "patterns": pats,
            "min_hits": max(1, min_hits),
        })
    return rules


def scan_yara(file_path: str, rules_path: Optional[Path] = None) -> Dict[str, Any]:
    """Scan file bytes against the local YARA ruleset; returns match evidence only."""
    p = Path(file_path)
    rp = Path(rules_path) if rules_path is not None else DEFAULT_YARA_RULES
    if not p.exists():
        return {"status": "error", "engine": "builtin_yar_subset", "matches": [], "rules_loaded": 0, "detail": "File not found."}
    if not rp.exists():
        return {"status": "error", "engine": "builtin_yar_subset", "matches": [], "rules_loaded": 0, "detail": f"Rules file missing: {rp.name}"}
    try:
        rules = _parse_simple_yara(rp.read_text(encoding="utf-8"))
        with p.open("rb") as fh:
            blob = fh.read(_MAX_YARA_SCAN_BYTES)
        blob_lower = blob.lower()
        # Also match UTF-16LE embedded API/registry strings cleanly for Windows PEs.
        matches: List[Dict[str, str]] = []
        for rule in rules:
            hits = 0
            for lit, nocase in rule["patterns"]:
                if nocase:
                    found = (lit.lower() in blob_lower) or (lit.lower().decode("latin-1").encode("utf-16le") in blob_lower)
                else:
                    found = lit in blob
                if found:
                    hits += 1
            if hits >= rule["min_hits"]:
                matches.append({"rule": rule["name"], "description": rule["description"]})
        return {
            "status": "matched" if matches else "clean",
            "engine": "builtin_yar_subset",
            "rules_file": rp.name,
            "rules_loaded": len(rules),
            "matches": matches,
        }
    except Exception as exc:
        return {"status": "error", "engine": "builtin_yar_subset", "matches": [], "rules_loaded": 0, "detail": str(exc)[:240]}


_AUTOIT_INDICATORS = (
    b"dllcall", b"dllstructcreate", b"binarytostring", b"execute(",
    b"shellexecute", b"run(", b"regwrite", b"filewrite", b"inetread",
    b"urldownloadtofile", b"powershell", b"virtualalloc", b"writeprocessmemory",
    b"createremotethread", b"http://", b"https://",
)


def inspect_autoit(file_path: str) -> Dict[str, Any]:
    """Statically extract AutoIt script/payload metadata in memory (never writes or executes)."""
    p = Path(file_path)
    if not p.exists():
        return {"status": "none", "files": [], "embedded_pe_count": 0, "indicators": []}
    try:
        with p.open("rb") as fh:
            blob = fh.read(_MAX_YARA_SCAN_BYTES)
        low = blob.lower()
        if b"au3!" not in low and b"autoit" not in low:
            return {"status": "none", "files": [], "embedded_pe_count": 0, "indicators": []}
        import autoit_ripper

        extracted = autoit_ripper.extract(blob)
        if not extracted:
            return {
                "status": "no_payload",
                "files": [],
                "embedded_pe_count": 0,
                "indicators": [],
                "detail": "AutoIt marker found, but no embedded AU3 script could be extracted (custom/modified header).",
            }
        files_meta: List[Dict[str, Any]] = []
        pe_count = 0
        hits: set[str] = set()
        for name, payload in extracted[:16]:
            is_pe = payload.startswith(b"MZ")
            if is_pe:
                pe_count += 1
            files_meta.append({"name": str(name), "size": len(payload), "is_pe": is_pe})
            p_low = payload.lower()
            for ind in _AUTOIT_INDICATORS:
                if ind in p_low:
                    hits.add(ind.decode("ascii"))
        return {
            "status": "extracted",
            "files": files_meta,
            "total_files": len(extracted),
            "embedded_pe_count": pe_count,
            "indicators": sorted(hits),
        }
    except Exception as exc:
        return {"status": "error", "files": [], "embedded_pe_count": 0, "indicators": [], "detail": str(exc)[:240]}


def collect_evidence(file_path: str) -> Dict[str, Any]:
    """Collect non-overriding Authenticode, YARA, AuxPE, and AutoIt evidence for a scanned PE."""
    return {
        "authenticode": check_authenticode(file_path),
        "yara": scan_yara(file_path),
        "pe_aux": score_pe_aux(file_path),
        "autoit": inspect_autoit(file_path),
    }
