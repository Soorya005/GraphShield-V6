"""Compile 40 diverse benign C programs with MinGW (never executing them), freeze 20/20 split, and score v7.1 Capstone vs v6.0.0."""
from __future__ import annotations

import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

SRC_DIR = PROJECT_ROOT / "data_v3" / "mingw40_sources"
MANIFEST_CSV = PROJECT_ROOT / "data_v3" / "manifests" / "mingw40_baseline.csv"
OUT_JSON = PROJECT_ROOT / "outputs_v7" / "mingw40_v7_1_vs_v6_eval.json"
BIN_DIR = Path.home() / "graphshield_v7" / "mingw40_baseline" / "bins"

TEMPLATES: List[Dict[str, str]] = [
    {
        "name": "stdio_crc32",
        "variant": "stdio",
        "split": "train_step5",
        "code": r'''#include <stdio.h>
#include <stdint.h>
#include <string.h>
static uint32_t crc32_buf(const uint8_t *p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) {
        c ^= p[i];
        for (int b = 0; b < 8; ++b) c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return ~c;
}
int main(int argc, char **argv) {
    const char *msg = (argc > 1) ? argv[1] : "graphshield-crc";
    printf("%08x\n", crc32_buf((const uint8_t *)msg, strlen(msg)));
    return 0;
}
''',
    },
    {
        "name": "stdio_csv_stat",
        "variant": "stdio",
        "split": "heldout",
        "code": r'''#include <stdio.h>
#include <stdlib.h>
int main(void) {
    const char *rows[] = {"10,20,30", "15,25,35", "22,18,40", "9,14,19"};
    double sum = 0.0;
    int cnt = 0;
    for (int i = 0; i < 4; ++i) {
        const char *p = rows[i];
        while (*p) {
            char *end = NULL;
            sum += strtod(p, &end);
            cnt++;
            p = (*end == ',') ? end + 1 : end;
        }
    }
    printf("n=%d mean=%.2f\n", cnt, cnt ? sum / cnt : 0.0);
    return 0;
}
''',
    },
    {
        "name": "stdio_rle_codec",
        "variant": "stdio",
        "split": "train_step5",
        "code": r'''#include <stdio.h>
#include <string.h>
static int rle_encode(const char *src, char *dst, int cap) {
    int n = (int)strlen(src), out = 0;
    for (int i = 0; i < n && out + 3 < cap;) {
        char ch = src[i];
        int run = 1;
        while (i + run < n && src[i + run] == ch && run < 9) run++;
        dst[out++] = (char)('0' + run);
        dst[out++] = ch;
        i += run;
    }
    dst[out] = '\0';
    return out;
}
int main(void) {
    char buf[128];
    rle_encode("aaabbbbccdddddd", buf, sizeof(buf));
    printf("%s\n", buf);
    return 0;
}
''',
    },
    {
        "name": "stdio_bsearch_sort",
        "variant": "stdio",
        "split": "heldout",
        "code": r'''#include <stdio.h>
static void ins_sort(int *a, int n) {
    for (int i = 1; i < n; ++i) {
        int k = a[i], j = i - 1;
        while (j >= 0 && a[j] > k) { a[j + 1] = a[j]; j--; }
        a[j + 1] = k;
    }
}
static int bsearch_idx(const int *a, int n, int target) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (a[mid] == target) return mid;
        if (a[mid] < target) lo = mid + 1; else hi = mid - 1;
    }
    return -1;
}
int main(void) {
    int vals[] = {42, 7, 19, 3, 88, 15, 29, 1};
    ins_sort(vals, 8);
    printf("idx=%d\n", bsearch_idx(vals, 8, 19));
    return 0;
}
''',
    },
    {
        "name": "stdio_ini_parser",
        "variant": "stdio",
        "split": "train_step5",
        "code": r'''#include <stdio.h>
#include <string.h>
int main(void) {
    const char *lines[] = {"[core]", "threads=4", "timeout=180", "[web]", "port=8000"};
    char section[32] = "global";
    int keys = 0;
    for (int i = 0; i < 5; ++i) {
        const char *l = lines[i];
        if (l[0] == '[') {
            snprintf(section, sizeof(section), "%s", l + 1);
            char *r = strchr(section, ']');
            if (r) *r = '\0';
        } else if (strchr(l, '=')) {
            keys++;
            printf("%s:%s\n", section, l);
        }
    }
    return keys > 0 ? 0 : 1;
}
''',
    },
    {
        "name": "winapi_sysinfo",
        "variant": "winapi",
        "split": "heldout",
        "code": r'''#include <stdio.h>
#include <windows.h>
int main(void) {
    SYSTEM_INFO si;
    MEMORYSTATUSEX ms;
    GetSystemInfo(&si);
    ms.dwLength = sizeof(ms);
    GlobalMemoryStatusEx(&ms);
    printf("cpus=%lu mem_mb=%llu\n", (unsigned long)si.dwNumberOfProcessors,
           (unsigned long long)(ms.ullTotalPhys / (1024ULL * 1024ULL)));
    return 0;
}
''',
    },
    {
        "name": "winapi_env_paths",
        "variant": "winapi",
        "split": "train_step5",
        "code": r'''#include <stdio.h>
#include <windows.h>
int main(void) {
    char tmp[MAX_PATH], cur[MAX_PATH], env[128];
    DWORD t = GetTempPathA(MAX_PATH, tmp);
    DWORD c = GetCurrentDirectoryA(MAX_PATH, cur);
    DWORD e = GetEnvironmentVariableA("COMPUTERNAME", env, sizeof(env));
    printf("t=%lu c=%lu e=%lu\n", (unsigned long)t, (unsigned long)c, (unsigned long)e);
    return 0;
}
''',
    },
    {
        "name": "winapi_timing_bench",
        "variant": "winapi",
        "split": "heldout",
        "code": r'''#include <stdio.h>
#include <windows.h>
int main(void) {
    LARGE_INTEGER f, a, b;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&a);
    ULONGLONG ticks = GetTickCount64();
    volatile unsigned long acc = 0;
    for (unsigned long i = 0; i < 1000; ++i) acc += i * 3u;
    QueryPerformanceCounter(&b);
    printf("ticks=%llu dt=%lld acc=%lu\n", ticks, (long long)(b.QuadPart - a.QuadPart), acc);
    return 0;
}
''',
    },
    {
        "name": "winapi_fs_probe",
        "variant": "winapi",
        "split": "train_step5",
        "code": r'''#include <stdio.h>
#include <windows.h>
int main(void) {
    DWORD drives = GetLogicalDrives();
    DWORD attr = GetFileAttributesA(".");
    char vol[64] = {0};
    GetVolumeInformationA(NULL, vol, sizeof(vol), NULL, NULL, NULL, NULL, 0);
    printf("drives=%lx attr=%lx vol=%s\n", (unsigned long)drives, (unsigned long)attr, vol);
    return 0;
}
''',
    },
    {
        "name": "winapi_err_format",
        "variant": "winapi",
        "split": "heldout",
        "code": r'''#include <stdio.h>
#include <windows.h>
int main(void) {
    char cname[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD sz = sizeof(cname);
    GetComputerNameA(cname, &sz);
    char msg[256] = {0};
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   NULL, ERROR_SUCCESS, 0, msg, sizeof(msg), NULL);
    printf("host=%s msg=%s\n", cname, msg);
    return 0;
}
''',
    },
]


def _compiler_specs() -> List[Dict[str, Any]]:
    gcc_x86 = "/mnt/c/msys64/mingw32/bin/gcc.exe"
    gcc_x64 = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
    clang_x64 = "/mnt/c/msys64/clang64/bin/clang.exe"
    return [
        {"cfg_id": "x86_gcc_O0", "arch": "x86", "compiler": gcc_x86, "compiler_ver": "msys2-mingw32-gcc-16.1", "flags": ["-O0", "-Wall"]},
        {"cfg_id": "x86_gcc_O2_static", "arch": "x86", "compiler": gcc_x86, "compiler_ver": "msys2-mingw32-gcc-16.1", "flags": ["-O2", "-static", "-s"]},
        {"cfg_id": "x64_gcc_O0_static", "arch": "x64", "compiler": gcc_x64, "compiler_ver": "msys2-ucrt64-gcc-16.1", "flags": ["-O0", "-static"]},
        {"cfg_id": "x64_clang_O2", "arch": "x64", "compiler": clang_x64, "compiler_ver": "msys2-clang64-22.1", "flags": ["-O2", "-s"]},
    ]


def _compile_all() -> List[Dict[str, Any]]:
    SRC_DIR.mkdir(parents=True, exist_ok=True)
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    specs = _compiler_specs()
    rows: List[Dict[str, Any]] = []

    for t_idx, tmpl in enumerate(TEMPLATES):
        src_p = SRC_DIR / f"{tmpl['name']}.c"
        src_p.write_text(tmpl["code"], encoding="utf-8")
        for s_idx, sp in enumerate(specs):
            # Vary optimization/static/compiler flags cleanly across templates for diversity.
            compiler = sp["compiler"]
            cver = sp["compiler_ver"]
            flags = list(sp["flags"])
            if sp["cfg_id"] == "x86_gcc_O0" and t_idx % 2 == 1:
                flags = ["-O0", "-static"]
            elif sp["cfg_id"] == "x86_gcc_O2_static" and t_idx % 2 == 1:
                flags = ["-Os", "-s"]
            elif sp["cfg_id"] == "x64_gcc_O0_static" and t_idx % 2 == 1:
                flags = ["-O2", "-Wall"]
            elif sp["cfg_id"] == "x64_clang_O2" and t_idx % 2 == 1:
                compiler = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
                cver = "msys2-ucrt64-gcc-16.1"
                flags = ["-O2", "-static", "-s"]

            pid = f"{tmpl['name']}__{sp['cfg_id']}"
            out_exe = BIN_DIR / f"{pid}.exe"
            # Compile onto local C: temp path (MSYS2 ld rejects \\wsl.localhost UNC paths), then move to WSL2 ext4; NEVER execute out_exe.
            win_tmp_dir = Path("/mnt/c/Users/SOORYA/AppData/Local/Temp/gs_mingw40_build")
            win_tmp_dir.mkdir(parents=True, exist_ok=True)
            tmp_src = win_tmp_dir / f"{pid}.c"
            tmp_out = win_tmp_dir / f"{pid}.exe"
            tmp_src.write_text(tmpl["code"], encoding="utf-8")
            tmp_out.unlink(missing_ok=True)
            src_w = rf"C:\Users\SOORYA\AppData\Local\Temp\gs_mingw40_build\{pid}.c"
            out_w = rf"C:\Users\SOORYA\AppData\Local\Temp\gs_mingw40_build\{pid}.exe"
            comp_w = subprocess.check_output(["wslpath", "-w", compiler], text=True).strip()
            comp_bin_w = subprocess.check_output(["wslpath", "-w", str(Path(compiler).parent)], text=True).strip()
            env = os.environ.copy()
            env["MINGW_BIN"] = comp_bin_w
            env["WSLENV"] = "MINGW_BIN"
            flag_str = " ".join(flags)
            r = subprocess.run(
                ["/mnt/c/Windows/System32/cmd.exe", "/c", f"set PATH=%MINGW_BIN%;%PATH%&& {comp_w} {flag_str} {src_w} -o {out_w}"],
                env=env, capture_output=True, text=True,
            )
            if r.returncode != 0 or not tmp_out.exists():
                raise RuntimeError(f"Compile failed for {pid} ({compiler}): {r.stderr or r.stdout}")
            shutil.move(str(tmp_out), str(out_exe))
            tmp_src.unlink(missing_ok=True)

            sha = hashlib.sha256(out_exe.read_bytes()).hexdigest().lower()
            rows.append({
                "program_id": pid,
                "template": tmpl["name"],
                "variant": tmpl["variant"],
                "split": tmpl["split"],
                "architecture": sp["arch"],
                "compiler": cver,
                "flags": " ".join(flags),
                "sha256": sha,
                "size_bytes": out_exe.stat().st_size,
                "source_file": str(src_p.relative_to(PROJECT_ROOT)).replace("\\", "/"),
                "bin_wsl_path": str(out_exe),
            })
            print(f"[Compile] {len(rows):02d}/40 {sp['arch']} {tmpl['split']:11s} {cver:22s} {' '.join(flags):14s} {out_exe.stat().st_size:7d}B {pid}", flush=True)

    MANIFEST_CSV.parent.mkdir(parents=True, exist_ok=True)
    fields = ["program_id", "template", "variant", "split", "architecture", "compiler", "flags", "sha256", "size_bytes", "source_file", "bin_wsl_path"]
    with MANIFEST_CSV.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    return rows


def _score_engine(rows: List[Dict[str, Any]], engine: str) -> List[Dict[str, Any]]:
    from src.web.config import WebAppConfig
    from src.web.pipeline import WebAnalysisPipeline

    cfg = WebAppConfig.load()
    cfg.screening.native_engine = engine
    cfg.screening.enable_native_capstone = (engine == "capstone")
    # Evaluate raw engine calibration directly while also recording guarded verdict separately.
    cfg.screening.native_benign_to_review = False
    pipe = WebAnalysisPipeline.for_evaluation(cfg)

    results: List[Dict[str, Any]] = []
    for r in rows:
        res = pipe.analyze_binary(r["bin_wsl_path"], arm="reduced", triage_mode="calibrated")
        guarded_verdict = "REVIEW" if res.verdict == "BENIGN" else res.verdict
        rec = {
            "program_id": r["program_id"],
            "split": r["split"],
            "architecture": r["architecture"],
            "variant": r["variant"],
            "compiler": r["compiler"],
            "flags": r["flags"],
            "sha256": r["sha256"],
            "engine": engine,
            "bundle_version": res.bundle_version,
            "decision": res.decision,
            "raw_verdict": res.verdict,
            "guarded_verdict": guarded_verdict,
            "abstention_code": res.abstention_code,
            "delta_z": res.delta_z,
            "p_malware": res.probability_malware,
            "num_nodes": res.graph_metrics.get("num_nodes"),
            "num_edges": res.graph_metrics.get("num_edges"),
            "ext_s": res.angr_time_s,
            "elapsed_s": res.elapsed_time_s,
            "review_reasons": res.review_reasons,
        }
        results.append(rec)
    return results


def main() -> None:
    t0 = time.perf_counter()
    rows = _compile_all()
    print(f"[Manifest] {len(rows)} compiled (splits={Counter(r['split'] for r in rows)}, arch={Counter(r['architecture'] for r in rows)}) -> {MANIFEST_CSV}", flush=True)

    print("[Score] Scoring all 40 with v7.1 Capstone...", flush=True)
    res_v71 = _score_engine(rows, "capstone")
    print("[Score] Scoring all 40 with v6.0.0 angr...", flush=True)
    res_v60 = _score_engine(rows, "angr_v6")

    def _summarize(recs: List[Dict[str, Any]]) -> Dict[str, Any]:
        return {
            "total": len(recs),
            "raw_verdicts": dict(Counter(r["raw_verdict"] for r in recs)),
            "guarded_verdicts": dict(Counter(r["guarded_verdict"] for r in recs)),
            "decisions": dict(Counter(r["decision"] for r in recs)),
            "abstention_codes": dict(Counter(r["abstention_code"] for r in recs if r["abstention_code"])),
            "by_split": {
                sp: dict(Counter(r["raw_verdict"] for r in recs if r["split"] == sp))
                for sp in ("train_step5", "heldout")
            },
            "by_arch": {
                a: dict(Counter(r["raw_verdict"] for r in recs if r["architecture"] == a))
                for a in ("x86", "x64")
            },
        }

    out = {
        "elapsed_sec": round(time.perf_counter() - t0, 1),
        "n_programs": len(rows),
        "summary_v7_1_capstone": _summarize(res_v71),
        "summary_v6_0_0_angr": _summarize(res_v60),
        "records_v7_1_capstone": res_v71,
        "records_v6_0_0_angr": res_v60,
    }
    OUT_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("v7.1 Capstone summary:", out["summary_v7_1_capstone"], flush=True)
    print("v6.0.0 angr summary  :", out["summary_v6_0_0_angr"], flush=True)
    print(f"[Done] Saved -> {OUT_JSON}", flush=True)


if __name__ == "__main__":
    main()
