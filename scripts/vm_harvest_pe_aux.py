"""Run INSIDE malware-lab VM: download native .exe samples from MalwareBazaar, extract pe_aux JSONs, delete raw PEs."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

import pefile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pe_aux import extract_pe_aux_features

API_URL = "https://mb-api.abuse.ch/api/v1/"


def _post(data: dict, auth_key: str) -> bytes:
    cmd = ["curl", "-4", "-s", "--max-time", "30", "-H", f"Auth-Key: {auth_key}"]
    for k, v in data.items():
        cmd.extend(["-d", f"{k}={v}"])
    cmd.append(API_URL)
    return subprocess.check_output(cmd)


def main() -> None:
    import urllib.parse  # noqa: F401
    auth_key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if not auth_key:
        raise SystemExit("ABUSECH_AUTH_KEY not set")
    out_dir = Path.home() / "pe_aux_out"
    out_dir.mkdir(parents=True, exist_ok=True)
    target_n = int(os.environ.get("TARGET_N", "120"))

    hash_file = Path.home() / "lab_code" / "mb_export_exe_hashes.txt"
    if hash_file.exists():
        rows = [{"sha256_hash": h.strip()} for h in hash_file.read_text(encoding="utf-8").splitlines() if h.strip()]
    else:
        meta_raw = _post({"query": "get_file_type", "file_type": "exe", "limit": "100"}, auth_key)
        meta = json.loads(meta_raw.decode("utf-8"))
        rows = meta.get("data") or []
    print(f"queried={len(rows)}")

    ok = 0
    skipped = 0
    errors = 0
    with tempfile.TemporaryDirectory(prefix="mb_raw_") as td:
        td_p = Path(td)
        for r in rows:
            if ok >= target_n:
                break
            sha = str(r.get("sha256_hash") or "").lower()
            if not sha or (out_dir / f"{sha}.json").exists():
                continue
            zip_p = td_p / f"{sha}.zip"
            try:
                blob = _post({"query": "get_file", "sha256_hash": sha}, auth_key)
                if not blob.startswith(b"PK"):
                    errors += 1
                    if errors <= 2:
                        print(f"NOT_PK {sha[:12]}: {blob[:150]}", flush=True)
                    continue
                zip_p.write_bytes(blob)
                try:
                    import pyzipper
                    with pyzipper.AESZipFile(zip_p) as zf:
                        zf.extractall(td_p, pwd=b"infected")
                except ImportError:
                    import zipfile
                    with zipfile.ZipFile(zip_p) as zf:
                        zf.extractall(td_p, pwd=b"infected")
                zip_p.unlink(missing_ok=True)
                exe_p = td_p / f"{sha}.exe"
                if not exe_p.exists():
                    cands = [p for p in td_p.iterdir() if p.is_file() and p.suffix.lower() != ".zip"]
                    if not cands:
                        errors += 1
                        continue
                    exe_p = cands[0]
                pe = pefile.PE(str(exe_p), fast_load=True)
                try:
                    is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
                    com = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
                    is_dotnet = bool(com.VirtualAddress and com.Size)
                    arch = "x64" if pe.FILE_HEADER.Machine == 0x8664 else "x86"
                finally:
                    pe.close()
                if is_dll or is_dotnet:
                    skipped += 1
                    exe_p.unlink(missing_ok=True)
                    continue
                aux = extract_pe_aux_features(str(exe_p))
                (out_dir / f"{sha}.json").write_text(
                    json.dumps({
                        "sha256": sha,
                        "label": 1,
                        "arch": arch,
                        "signature": r.get("signature"),
                        "first_seen": r.get("first_seen"),
                        "features": aux["features"],
                    }),
                    encoding="utf-8",
                )
                exe_p.unlink(missing_ok=True)
                ok += 1
                if ok % 20 == 0:
                    print(f"progress ok={ok} skipped={skipped} errors={errors}", flush=True)
            except Exception as exc:
                errors += 1
                if errors <= 3:
                    print(f"ERR {sha[:12]}: {type(exc).__name__}: {exc}", flush=True)
                for f in td_p.iterdir():
                    if f.is_file():
                        f.unlink(missing_ok=True)
    print(f"DONE ok={ok} skipped={skipped} errors={errors}")


if __name__ == "__main__":
    main()
