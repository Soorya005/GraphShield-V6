"""Collect ~150 fresh diverse non-Scoop benign native EXEs (Delphi + Go/Rust/MinGW/MSVC) for v7.2 Week 2-3 expansion."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import zipfile
from collections import Counter
from pathlib import Path
from typing import Dict, List, Set, Tuple

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.collect_3rd_source_benign_v7 import (  # noqa: E402
    NON_WIN_RE,
    SKIP_EXE_RE,
    _extract_exes,
    _http_get,
    _load_exclusions,
)
from scripts.collect_blind_3rd_source_malware_v7 import _imphash  # noqa: E402
from scripts.collect_v3_toolchain_benign import detect_actual_compiler  # noqa: E402
from src.cfg.capstone_cfg import extract_capstone_cfg  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402

OUT_MANIFEST = PROJECT_ROOT / "data_v3" / "manifests" / "v7_2_benign_expansion.csv"
WSL_ROOT = Path.home() / "graphshield_v7" / "week2_expansion"
WSL_CFG_DIR = WSL_ROOT / "cfgs_benign"
WSL_TMP_DIR = WSL_ROOT / "_tmp_ben_dl"

# Strictly reserve these repos untouched for the future Week 8 blind cohort.
RESERVED_FOR_WEEK8_BLIND = {
    "caddyserver/caddy", "rclone/rclone", "traefik/traefik", "go-gitea/gitea",
    "junegunn/fzf", "cli/cli", "filosottile/age", "mikefarah/yq",
    "ajeetdsouza/zoxide", "wagoodman/dive", "goreleaser/goreleaser", "ollama/ollama",
    "sxyazi/yazi", "casey/just", "dandavison/delta", "starship/starship",
    "astral-sh/uv", "alacritty/alacritty", "clementtsang/bottom", "nushell/nushell",
    "notepad-plus-plus/notepad-plus-plus", "winmerge/winmerge", "sumatrapdfreader/sumatrapdf",
    "ip7z/7zip", "jgm/pandoc", "curl/curl", "voidtools/everything", "jqlang/jq",
}

DIRECT_URLS: List[Tuple[str, str, str]] = [
    # Embarcadero Delphi / C++Builder / Win32 diverse portable apps
    ("rejetto/hfs2", "https://github.com/rejetto/hfs2/releases/download/v2.4-rc07/hfs.exe", "week2_benign_delphi_2026"),
    ("angusj/resourcehacker", "https://www.angusj.com/resourcehacker/resource_hacker.zip", "week2_benign_delphi_2026"),
    ("jam-software/treesizefree", "https://downloads.jam-software.de/treesize_free/TreeSizeFree-Portable.zip", "week2_benign_delphi_2026"),
    ("choco/winscp.portable", "https://community.chocolatey.org/api/v2/package/winscp.portable", "week2_benign_choco_2026"),
    ("choco/wiztree", "https://community.chocolatey.org/api/v2/package/wiztree", "week2_benign_delphi_2026"),
    ("choco/hxd", "https://community.chocolatey.org/api/v2/package/hxd", "week2_benign_delphi_2026"),
    ("choco/spacesniffer", "https://community.chocolatey.org/api/v2/package/spacesniffer", "week2_benign_choco_2026"),
    ("choco/rufus.portable", "https://community.chocolatey.org/api/v2/package/rufus.portable", "week2_benign_choco_2026"),
    ("choco/crystaldiskinfo.portable", "https://community.chocolatey.org/api/v2/package/crystaldiskinfo.portable", "week2_benign_choco_2026"),
    ("choco/hwmonitor.portable", "https://community.chocolatey.org/api/v2/package/hwmonitor.portable", "week2_benign_choco_2026"),
    ("choco/cpu-z.portable", "https://community.chocolatey.org/api/v2/package/cpu-z.portable", "week2_benign_choco_2026"),
    ("choco/gpu-z", "https://community.chocolatey.org/api/v2/package/gpu-z", "week2_benign_choco_2026"),
    ("choco/procexp", "https://community.chocolatey.org/api/v2/package/procexp", "week2_benign_choco_2026"),
    ("choco/autoruns", "https://community.chocolatey.org/api/v2/package/autoruns", "week2_benign_choco_2026"),
    ("choco/tcpview", "https://community.chocolatey.org/api/v2/package/tcpview", "week2_benign_choco_2026"),
    ("choco/conemu.portable", "https://community.chocolatey.org/api/v2/package/conemu.portable", "week2_benign_choco_2026"),
    ("choco/ditto.portable", "https://community.chocolatey.org/api/v2/package/ditto.portable", "week2_benign_choco_2026"),
    ("choco/bulkrenameutility.portable", "https://community.chocolatey.org/api/v2/package/bulkrenameutility.portable", "week2_benign_choco_2026"),
    ("choco/greenshot", "https://community.chocolatey.org/api/v2/package/greenshot", "week2_benign_choco_2026"),
    ("choco/lockhunter", "https://community.chocolatey.org/api/v2/package/lockhunter", "week2_benign_choco_2026"),
    ("choco/windirstat", "https://community.chocolatey.org/api/v2/package/windirstat", "week2_benign_choco_2026"),
    ("nirsoft/cports-x64", "https://www.nirsoft.net/utils/cports-x64.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/cports-x86", "https://www.nirsoft.net/utils/cports.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/currprocess", "https://www.nirsoft.net/utils/currprocess.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/ofview", "https://www.nirsoft.net/utils/ofview-x64.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/usbdeview-x64", "https://www.nirsoft.net/utils/usbdeview-x64.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/usbdeview-x86", "https://www.nirsoft.net/utils/usbdeview.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/regscanner-x64", "https://www.nirsoft.net/utils/regscanner-x64.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/regscanner-x86", "https://www.nirsoft.net/utils/regscanner.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/processactivityview", "https://www.nirsoft.net/utils/processactivityview-x64.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/winprefetchview", "https://www.nirsoft.net/utils/winprefetchview-x64.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/bluescreenview-x64", "https://www.nirsoft.net/utils/bluescreenview-x64.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/bluescreenview-x86", "https://www.nirsoft.net/utils/bluescreenview.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/driverview-x64", "https://www.nirsoft.net/utils/driverview-x64.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/driverview-x86", "https://www.nirsoft.net/utils/driverview.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/serviwin-x64", "https://www.nirsoft.net/utils/serviwin-x64.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/serviwin-x86", "https://www.nirsoft.net/utils/serviwin.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/netrouteview", "https://www.nirsoft.net/utils/netrouteview.zip", "week2_benign_nirsoft_2026"),
    ("nirsoft/shmnview-x64", "https://www.nirsoft.net/utils/shmnview-x64.zip", "week2_benign_nirsoft_2026"),
    # Pure MinGW/Win32 C/C++ OSS builds (GnuWin32 / independent mirrors)
    ("gnuwin32/sed", "https://downloads.sourceforge.net/project/gnuwin32/sed/4.2.1/sed-4.2.1-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/gawk", "https://downloads.sourceforge.net/project/gnuwin32/gawk/3.1.6-1/gawk-3.1.6-1-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/grep", "https://downloads.sourceforge.net/project/gnuwin32/grep/2.5.4/grep-2.5.4-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/diffutils", "https://downloads.sourceforge.net/project/gnuwin32/diffutils/2.8.7-1/diffutils-2.8.7-1-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/findutils", "https://downloads.sourceforge.net/project/gnuwin32/findutils/4.2.20-2/findutils-4.2.20-2-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/tar", "https://downloads.sourceforge.net/project/gnuwin32/tar/1.13-1/tar-1.13-1-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/make", "https://downloads.sourceforge.net/project/gnuwin32/make/3.81/make-3.81-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/patch", "https://downloads.sourceforge.net/project/gnuwin32/patch/2.5.9-7/patch-2.5.9-7-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/flex", "https://downloads.sourceforge.net/project/gnuwin32/flex/2.5.4a-1/flex-2.5.4a-1-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/bison", "https://downloads.sourceforge.net/project/gnuwin32/bison/2.4.1/bison-2.4.1-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/m4", "https://downloads.sourceforge.net/project/gnuwin32/m4/1.4.14-1/m4-1.4.14-1-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/indent", "https://downloads.sourceforge.net/project/gnuwin32/indent/2.2.10/indent-2.2.10-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/bc", "https://downloads.sourceforge.net/project/gnuwin32/bc/1.06-2/bc-1.06-2-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/less", "https://downloads.sourceforge.net/project/gnuwin32/less/394/less-394-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/tree", "https://downloads.sourceforge.net/project/gnuwin32/tree/1.5.2.2/tree-1.5.2.2-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/wget", "https://downloads.sourceforge.net/project/gnuwin32/wget/1.11.4-1/wget-1.11.4-1-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/coreutils", "https://downloads.sourceforge.net/project/gnuwin32/coreutils/5.3.0/coreutils-5.3.0-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/zlib-bin", "https://downloads.sourceforge.net/project/gnuwin32/zlib/1.2.3/zlib-1.2.3-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/openssl", "https://downloads.sourceforge.net/project/gnuwin32/openssl/0.9.8h-1/openssl-0.9.8h-1-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/pcre", "https://downloads.sourceforge.net/project/gnuwin32/pcre/7.0/pcre-7.0-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/grep2", "https://downloads.sourceforge.net/project/gnuwin32/bzip2/1.0.5/bzip2-1.0.5-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/zip", "https://downloads.sourceforge.net/project/gnuwin32/zip/3.0/zip-3.0-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/unzip", "https://downloads.sourceforge.net/project/gnuwin32/unzip/5.51-1/unzip-5.51-1-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/file", "https://downloads.sourceforge.net/project/gnuwin32/file/5.03/file-5.03-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/which", "https://downloads.sourceforge.net/project/gnuwin32/which/2.20/which-2.20-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/gperf", "https://downloads.sourceforge.net/project/gnuwin32/gperf/3.0.1/gperf-3.0.1-bin.zip", "week2_benign_mingw_2026"),
    ("gnuwin32/texinfo", "https://downloads.sourceforge.net/project/gnuwin32/texinfo/4.13a/texinfo-4.13a-bin.zip", "week2_benign_mingw_2026"),
    ("nssm/nssm", "https://nssm.cc/release/nssm-2.24.zip", "week2_benign_msvc_2026"),
    ("sf/notepad2-mod", "https://downloads.sourceforge.net/project/notepad2-mod/Notepad2-mod.4.2.25.r998/Notepad2-mod.4.2.25.r998_x64.zip", "week2_benign_msvc_2026"),
    ("sf/processhacker", "https://downloads.sourceforge.net/project/processhacker/processhacker2/processhacker-2.39-bin.zip", "week2_benign_msvc_2026"),
    ("sf/win32diskimager", "https://downloads.sourceforge.net/project/win32diskimager/Archive/win32diskimager-1.0.0-binary.zip", "week2_benign_mingw_2026"),
]

# Non-dev_test local directories (disjoint from blind_3rd_source_benign_local vendors).
LOCAL_WIN_DIRS: List[Tuple[str, Path, int]] = [
    ("local:git_mingw64", Path("/mnt/c/Program Files/Git/mingw64/bin"), 12),
    ("local:asus", Path("/mnt/c/Program Files/ASUS"), 6),
    ("local:appverifier", Path("/mnt/c/Program Files/Application Verifier"), 3),
    ("local:r_mingw", Path("/mnt/c/Program Files/R"), 6),
    ("local:java_jdk", Path("/mnt/c/Program Files/Java"), 5),
    ("local:win_kits", Path("/mnt/c/Program Files (x86)/Windows Kits/10/bin/10.0.22621.0/x64"), 6),
    ("local:win_kits_x86", Path("/mnt/c/Program Files (x86)/Windows Kits/10/bin/10.0.22621.0/x86"), 6),
    ("local:overwolf", Path("/mnt/c/Program Files (x86)/Overwolf"), 3),
]

WEEK2_CURATED_REPOS = [
    "chrisant996/clink", "skeeto/w64devkit", "mbuilov/gawk-windows", "brechtsanders/winlibs_mingw",
    "HeidiSQL/HeidiSQL", "DeveloppeurPascal/ExeBulkSigning", "Byron/dua-cli",
    "Canop/broot", "extrawurst/gitui", "gsamokovarov/jump", "jdx/mise", "typst/typst",
    "sharkdp/pastel", "sharkdp/vivid", "sharkdp/hexyl", "sharkdp/hyperfine",
    "watchexec/watchexec", "XAMPPRocky/tokei", "Wilfred/difftastic", "ouch-org/ouch",
    "chmln/sd", "ducaale/xh", "imsnif/bandwhich", "denisidoro/navi", "bootandy/dust",
    "BurntSushi/ripgrep", "sachaos/viddy", "direnv/direnv", "mvdan/sh", "zyedidia/micro",
    "jesseduffield/lazydocker", "schollz/croc", "cjbassi/gotop", "ffuf/ffuf",
    "pbatard/rufus", "aria2/aria2", "qpdf/qpdf", "upx/upx", "ccache/ccache",
    "ninja-build/ninja", "koalaman/shellcheck", "hadolint/hadolint", "cppcheck/cppcheck",
    "facebook/zstd", "lz4/lz4", "hluk/CopyQ", "rfjakob/gocryptfs", "tldr-pages/tlrc",
    "henrypp/memreduct", "henrypp/simplewall", "yt-dlp/yt-dlp",
]

WEEK2_SEARCH_QUERIES = [
    "windows cli language:go stars:400..2500",
    "windows tool language:go stars:300..1500",
    "windows cli language:rust stars:400..2500",
    "windows tool language:rust stars:300..1500",
    "windows mingw language:c stars:80..1200",
    "win32 windows language:c++ stars:350..2500",
]

WEEK2_WIN_RE = re.compile(
    r"(win(?:dows)?(?:32|64)?|mingw|msvc|-pc-windows|portable|amd64|x86_64|x64|x86|i686|386|64bit|32bit|\.exe$)",
    re.I,
)
EXTRA_NON_WIN_RE = re.compile(r"(illumos|solaris|plan9|dragonfly|aix|wasm|haiku)", re.I)


def _fetch_week2_assets(repo: str) -> Tuple[str, List[str]]:
    try:
        final_url, _ = _http_get(f"https://github.com/{repo}/releases/latest", timeout=8)
    except Exception:
        return repo, []
    if "/releases/tag/" not in final_url:
        return repo, []
    tag = final_url.split("/releases/tag/", 1)[1].split("?", 1)[0]
    try:
        _, html = _http_get(f"https://github.com/{repo}/releases/expanded_assets/{tag}", timeout=8)
    except Exception:
        return repo, []
    rels = re.findall(
        r'href="(/' + re.escape(repo) + r'/releases/download/[^"]+)"',
        html.decode("utf-8", errors="ignore"),
        flags=re.I,
    )
    urls = []
    for rel in rels:
        fn = rel.rsplit("/", 1)[-1]
        if NON_WIN_RE.search(fn) or EXTRA_NON_WIN_RE.search(fn) or SKIP_EXE_RE.search(fn):
            continue
        if not fn.lower().endswith((".zip", ".tar.gz", ".tgz", ".exe")):
            continue
        if WEEK2_WIN_RE.search(fn):
            urls.append("https://github.com" + rel)
    urls.sort(key=lambda u: (0 if re.search(r"(386|i686|win32|32bit|x86(?!_64))", u, re.I) else 1, len(u)))
    return repo, urls[:3]


def _download_one(task: Tuple[str, str, str, int]) -> Tuple[str, str, str, bytes]:
    vendor, url, source_tag, max_bytes = task
    ua = "Wget/1.21" if "sourceforge.net" in url else "Mozilla/5.0"
    r = subprocess.run(
        ["curl", "-4", "-sL", "--connect-timeout", "6", "--max-time", "18",
         "--max-filesize", str(max_bytes), "-A", ua, url],
        capture_output=True,
    )
    if r.returncode != 0 or not r.stdout or len(r.stdout) > max_bytes:
        return vendor, url, source_tag, b""
    return vendor, url, source_tag, r.stdout


def _unpack_any(archive_path: Path, out_dir: Path, max_exe_mb: float) -> List[Path]:
    low = archive_path.name.lower()
    if low.endswith(".nupkg"):
        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                for m in zf.infolist():
                    ml = m.filename.lower()
                    if ml.endswith(".exe") and m.file_size <= max_exe_mb * 1024 * 1024:
                        zf.extract(m, out_dir)
                    elif ml.endswith(".zip") and m.file_size <= 25 * 1024 * 1024:
                        sub = out_dir / "_nested.zip"
                        sub.parent.mkdir(parents=True, exist_ok=True)
                        sub.write_bytes(zf.read(m))
                        with zipfile.ZipFile(sub, "r") as zf2:
                            for m2 in zf2.infolist():
                                if m2.filename.lower().endswith(".exe") and m2.file_size <= max_exe_mb * 1024 * 1024:
                                    zf2.extract(m2, out_dir)
                        sub.unlink(missing_ok=True)
        except Exception:
            return []
        return sorted(p for p in out_dir.rglob("*.exe") if p.is_file())
    return _extract_exes(archive_path, out_dir)


def _discover_week2_repos(excluded_tokens: Set[str]) -> List[str]:
    repos: List[str] = []
    seen: Set[str] = set()

    def _add(slug: str) -> None:
        s = slug.strip()
        if "/" not in s:
            return
        low = s.lower()
        if low in RESERVED_FOR_WEEK8_BLIND or f"gh:{low}" in excluded_tokens:
            return
        name = low.split("/", 1)[1]
        base = re.sub(r"[-_]", "", name)
        if name in excluded_tokens or base in excluded_tokens:
            return
        if low not in seen:
            seen.add(low)
            repos.append(s)

    for r in WEEK2_CURATED_REPOS:
        _add(r)
    for idx, q in enumerate(WEEK2_SEARCH_QUERIES):
        if idx > 0 and idx % 5 == 0:
            time.sleep(32)
        url = (
            "https://api.github.com/search/repositories?q="
            + urllib.parse.quote(q)
            + "&sort=stars&order=desc&per_page=80&page=2"
        )
        try:
            _, raw = _http_get(url, timeout=10)
            for item in json.loads(raw.decode("utf-8", errors="replace")).get("items", []):
                _add(item.get("full_name", ""))
        except Exception:
            pass
        time.sleep(1.5)
    return repos


def _flush(rows: List[Dict[str, object]]) -> None:
    fields = [
        "sha256", "label", "architecture", "binary_type", "toolchain_tag", "linker_ver",
        "vendor", "source", "size_mb", "pcc_nodes", "pcc_edges", "imphash",
        "cfg_wsl_path", "source_path",
    ]
    OUT_MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    with OUT_MANIFEST.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def _try_ingest_exe(
    exe: Path, vendor: str, source_tag: str, src_path: str, max_exe_mb: float,
    inspector: StaticPEInspector, known_sha: Set[str], seen_imphashes: Set[str],
    rows: List[Dict[str, object]], arch_counts: Counter, tc_counts: Counter, target: int,
) -> bool:
    if len(rows) >= target or SKIP_EXE_RE.search(exe.name):
        return False
    try:
        raw = exe.read_bytes()
    except Exception:
        return False
    size_mb = len(raw) / (1024.0 * 1024.0)
    if size_mb < 0.02 or size_mb > max_exe_mb:
        return False
    sha = hashlib.sha256(raw).hexdigest().lower()
    if sha in known_sha:
        return False
    ih = _imphash(exe)
    if ih and ih in seen_imphashes:
        return False
    info = inspector.inspect_pe(exe, max_raw_pe_size_mb=max_exe_mb)
    if (
        not info.get("is_pe") or info.get("is_dll") or info.get("is_dotnet")
        or info.get("is_installer") or info.get("is_frozen_script")
        or info.get("is_packed") or info.get("arch_key") not in {"x86", "x64"}
    ):
        return False
    try:
        cfg = compress_cfg(extract_capstone_cfg(str(exe)))
    except Exception:
        return False
    n_nodes = int(cfg.get("num_nodes", len(cfg.get("nodes", []))))
    n_edges = int(cfg.get("num_edges", len(cfg.get("edges", []))))
    if n_nodes < 20 or n_edges < 10:
        return False

    tc_actual = detect_actual_compiler(exe, info, src_path)
    cfg_path = WSL_CFG_DIR / f"{sha}.json"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    known_sha.add(sha)
    if ih:
        seen_imphashes.add(ih)
    arch_counts[info["arch_key"]] += 1
    tc_counts[tc_actual] += 1
    rows.append({
        "sha256": sha, "label": 0, "architecture": info["arch_key"], "binary_type": "EXE",
        "toolchain_tag": tc_actual, "linker_ver": (info.get("toolchain") or {}).get("linker_ver", ""),
        "vendor": vendor, "source": source_tag, "size_mb": round(size_mb, 3),
        "pcc_nodes": n_nodes, "pcc_edges": n_edges, "imphash": ih,
        "cfg_wsl_path": str(cfg_path), "source_path": src_path,
    })
    print(f"[Ben] {len(rows):03d}/{target} {info['arch_key']} {tc_actual:14s} {size_mb:5.2f}MB {n_nodes:6d}n {vendor}::{exe.name}", flush=True)
    if len(rows) % 5 == 0:
        _flush(rows)
    return True


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", type=int, default=160)
    ap.add_argument("--max-per-repo", type=int, default=2)
    ap.add_argument("--max-archive-mb", type=float, default=15.0)
    ap.add_argument("--max-exe-mb", type=float, default=10.0)
    args = ap.parse_args()

    WSL_CFG_DIR.mkdir(parents=True, exist_ok=True)
    if WSL_TMP_DIR.exists():
        shutil.rmtree(WSL_TMP_DIR, ignore_errors=True)
    WSL_TMP_DIR.mkdir(parents=True, exist_ok=True)

    known_sha, excluded_tokens = _load_exclusions()
    rows: List[Dict[str, object]] = []
    if OUT_MANIFEST.exists():
        old_df = pd.read_csv(OUT_MANIFEST)
        rows = old_df.to_dict("records")
        known_sha.update(old_df["sha256"].dropna().astype(str).str.lower())

    seen_vendors = {str(r.get("vendor") or "").lower() for r in rows}
    seen_imphashes = {str(r.get("imphash") or "").lower() for r in rows if r.get("imphash")}
    arch_counts = Counter(r["architecture"] for r in rows)
    tc_counts = Counter(r["toolchain_tag"] for r in rows)
    inspector = StaticPEInspector()
    print(f"[Init] existing={len(rows)} target={args.target}", flush=True)

    # 1. Direct portable + Chocolatey packages (downloaded concurrently)
    dl_tasks: List[Tuple[str, str, str, int]] = []
    max_arch_bytes = int(args.max_archive_mb * 1024 * 1024)
    for vendor, url, stag in DIRECT_URLS:
        if vendor.lower() not in seen_vendors:
            dl_tasks.append((vendor, url, stag, max_arch_bytes))

    repo_taken: Counter = Counter()
    with ThreadPoolExecutor(max_workers=6) as pool:
        for vendor, url, stag, data in pool.map(_download_one, dl_tasks):
            if len(rows) >= args.target:
                break
            if not data:
                continue
            aname = url.rsplit("/", 1)[-1].split("?", 1)[0] or "pkg"
            if "chocolatey.org" in url:
                aname += ".nupkg"
            elif data[:2] == b"PK" and not aname.lower().endswith(".zip"):
                aname += ".zip"
            elif not aname.lower().endswith((".zip", ".exe", ".tar.gz", ".tgz", ".nupkg")):
                aname += ".exe"
            td = WSL_TMP_DIR / re.sub(r"[^a-zA-Z0-9._-]", "_", vendor)
            shutil.rmtree(td, ignore_errors=True)
            td.mkdir(parents=True, exist_ok=True)
            try:
                ap_file = td / aname
                ap_file.write_bytes(data)
                for exe in _unpack_any(ap_file, td / "out", args.max_exe_mb):
                    if repo_taken[vendor] >= args.max_per_repo or len(rows) >= args.target:
                        break
                    if _try_ingest_exe(
                        exe, vendor, stag, f"{vendor}/{aname}/{exe.name}",
                        args.max_exe_mb, inspector, known_sha, seen_imphashes,
                        rows, arch_counts, tc_counts, args.target,
                    ):
                        repo_taken[vendor] += 1
            finally:
                shutil.rmtree(td, ignore_errors=True)

    # 2. Skip slow full Windows Program Files walks (already in train/dev_test pools).

    # 3. GitHub Releases (resolve + download concurrently to finish fast)
    if len(rows) < args.target:
        repos = [r for r in _discover_week2_repos(excluded_tokens) if f"gh:{r.lower()}" not in seen_vendors]
        with ThreadPoolExecutor(max_workers=10) as pool:
            resolved = [(r, us) for r, us in pool.map(_fetch_week2_assets, repos) if us]
        print(f"[GH] {len(resolved)}/{len(repos)} repos with assets", flush=True)
        gh_tasks: List[Tuple[str, str, str, int]] = []
        for r, urls in resolved:
            for u in urls[:2]:
                gh_tasks.append((f"gh:{r.lower()}", u, "week2_benign_oss_2026", max_arch_bytes))
        with ThreadPoolExecutor(max_workers=8) as pool:
            for vendor, url, stag, data in pool.map(_download_one, gh_tasks):
                if len(rows) >= args.target:
                    break
                if not data or repo_taken[vendor] >= args.max_per_repo:
                    continue
                aname = url.rsplit("/", 1)[-1].split("?", 1)[0]
                td = WSL_TMP_DIR / re.sub(r"[^a-zA-Z0-9._-]", "_", vendor)
                shutil.rmtree(td, ignore_errors=True)
                td.mkdir(parents=True, exist_ok=True)
                try:
                    ap_file = td / aname
                    ap_file.write_bytes(data)
                    for exe in _unpack_any(ap_file, td / "out", args.max_exe_mb):
                        if repo_taken[vendor] >= args.max_per_repo or len(rows) >= args.target:
                            break
                        if _try_ingest_exe(
                            exe, vendor, stag, f"{vendor}/{aname}/{exe.name}",
                            args.max_exe_mb, inspector, known_sha, seen_imphashes,
                            rows, arch_counts, tc_counts, args.target,
                        ):
                            repo_taken[vendor] += 1
                finally:
                    shutil.rmtree(td, ignore_errors=True)

    _flush(rows)
    print(f"[Done] total={len(rows)} arch={dict(arch_counts)} tc={dict(tc_counts)} -> {OUT_MANIFEST}", flush=True)


if __name__ == "__main__":
    main()
