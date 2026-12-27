"""Step 2e benchmark (speed & size only): Capstone PCC off vs standard on vs stricter on 37 local dev EXEs + >3 MB EXEs."""
from __future__ import annotations

import copy
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.cfg.capstone_cfg import extract_capstone_cfg  # noqa: E402
from src.cfg.reducer import _parse_addr_internal, _tarjan_sccs, compress_cfg  # noqa: E402
from src.features.cfg_parser import parse_cfg_dict  # noqa: E402
from src.features.extractor import extract_features  # noqa: E402
from src.features.fit_svd import load_svd  # noqa: E402

OUT_JSON = PROJECT_ROOT / "outputs_v7" / "step2e_pcc_bench.json"


def _win_to_wsl(p: str) -> Path:
    s = str(p)
    if len(s) >= 2 and s[1] == ":" and not Path(s).exists():
        return Path("/mnt/" + s[0].lower() + s[2:].replace("\\", "/"))
    return Path(s)


def _compress_cfg_stricter(cfg_data: Dict[str, Any]) -> Dict[str, Any]:
    """Stricter cycle-safe PCC: allows intra-function Ijk_FakeRet + Ijk_Boring linear chains and iterative pass."""
    cfg = copy.deepcopy(cfg_data)
    for _ in range(2):
        nodes = cfg.get("nodes", [])
        edges = cfg.get("edges", [])
        if not nodes:
            break
        entry_point = cfg.get("entry_point")
        try:
            entry_addr = int(entry_point, 16) if isinstance(entry_point, str) else int(entry_point)
        except Exception:
            entry_addr = None

        node_by_int: Dict[Any, Dict[str, Any]] = {}
        func_entries = set()
        hooked_nodes = set()
        for n in nodes:
            addr = _parse_addr_internal(n["address"])
            node_by_int[addr] = n
            if n.get("function_address") is not None and _parse_addr_internal(n["function_address"]) == addr:
                func_entries.add(addr)
            if n.get("is_hooked", False):
                hooked_nodes.add(addr)

        in_e: Dict[Any, List[Dict[str, Any]]] = {a: [] for a in node_by_int}
        out_e: Dict[Any, List[Dict[str, Any]]] = {a: [] for a in node_by_int}
        for e in edges:
            s = _parse_addr_internal(e["source"])
            t = _parse_addr_internal(e["target"])
            if s in node_by_int and t in node_by_int:
                out_e[s].append(e)
                in_e[t].append(e)

        protected = set(func_entries) | set(hooked_nodes) | _tarjan_sccs(list(node_by_int.keys()), out_e)
        if entry_addr in node_by_int:
            protected.add(entry_addr)

        candidates = set()
        for a in node_by_int:
            if a in protected or len(in_e[a]) != 1 or len(out_e[a]) != 1:
                continue
            ei, eo = in_e[a][0], out_e[a][0]
            j_in, j_out = ei.get("jumpkind"), eo.get("jumpkind")
            if j_in not in ("Ijk_Boring", "Ijk_FakeRet") or j_out not in ("Ijk_Boring", "Ijk_FakeRet"):
                continue
            if _parse_addr_internal(ei["source"]) == a or _parse_addr_internal(eo["target"]) == a:
                continue
            # Keep distinct function boundaries unmerged when crossing Ijk_FakeRet
            fa = node_by_int[a].get("function_address")
            fs = node_by_int[_parse_addr_internal(ei["source"])].get("function_address")
            ft = node_by_int[_parse_addr_internal(eo["target"])].get("function_address")
            if (j_in == "Ijk_FakeRet" and fa != fs) or (j_out == "Ijk_FakeRet" and fa != ft):
                continue
            candidates.add(a)

        if not candidates:
            break

        heads = [a for a in sorted(candidates, key=lambda x: (isinstance(x, str), str(x))) if _parse_addr_internal(in_e[a][0]["source"]) not in candidates]
        removed = set()
        proc_edges = set()
        new_edges: List[Dict[str, Any]] = []
        for h in heads:
            if h in removed:
                continue
            chain, cur = [], h
            while cur in candidates:
                if cur in chain:
                    chain = []
                    break
                chain.append(cur)
                cur = _parse_addr_internal(out_e[cur][0]["target"])
            if not chain:
                continue
            s_node = _parse_addr_internal(in_e[h][0]["source"])
            proc_edges.add(id(in_e[h][0]))
            for c in chain:
                proc_edges.add(id(out_e[c][0]))
            new_edges.append({"source": s_node, "target": cur, "jumpkind": "Ijk_Boring", "is_compressed": True})
            removed.update(chain)

        if not removed:
            break
        cfg["nodes"] = [n for n in nodes if _parse_addr_internal(n["address"]) not in removed]
        final_edges = [e for e in edges if id(e) not in proc_edges]
        final_edges.extend(new_edges)
        cfg["edges"] = final_edges
        cfg["num_nodes"] = len(cfg["nodes"])
        cfg["num_edges"] = len(cfg["edges"])
    return cfg


def main() -> None:
    t_all = time.perf_counter()
    hasher, svd = load_svd(str(PROJECT_ROOT / "models_v7_native" / "native_svd_components.npz"))

    local_df = pd.read_csv(PROJECT_ROOT / "data_v3" / "manifests" / "blind_3rd_source_benign_local.csv")
    targets: List[Dict[str, Any]] = []
    for r in local_df.to_dict("records"):
        p = _win_to_wsl(str(r["source_path"]))
        if p.exists():
            targets.append({"bucket": "dev_local_37", "path": p})

    extra_gt3 = [
        r"C:\Program Files\Git\mingw64\bin\git-lfs.exe",
        r"C:\Program Files\Git\mingw64\bin\git.exe",
        r"C:\msys64\ucrt64\bin\gcc.exe",
        r"C:\msys64\ucrt64\bin\gdb.exe",
        r"C:\msys64\clang64\bin\clang.exe",
        r"C:\Program Files\Google\Chrome\Application\147.0.7727.56\chrome_pwa_launcher.exe",
        r"C:\Program Files\nodejs\node.exe",
        r"C:\Windows\System32\ntoskrnl.exe",
    ]
    seen_p = {t["path"].resolve() for t in targets}
    for raw in extra_gt3:
        p = _win_to_wsl(raw)
        if not p.exists() and "chrome_pwa_launcher.exe" in raw:
            matches = list(_win_to_wsl(r"C:\Program Files\Google\Chrome\Application").rglob("chrome_pwa_launcher.exe"))
            if matches:
                p = matches[0]
        if p.exists() and p.resolve() not in seen_p:
            seen_p.add(p.resolve())
            targets.append({"bucket": "extra_gt3mb", "path": p})

    rows: List[Dict[str, Any]] = []
    for idx, item in enumerate(targets, 1):
        p = item["path"]
        sz_mb = p.stat().st_size / (1024.0 * 1024.0)
        tc0 = time.perf_counter()
        raw_cfg = extract_capstone_cfg(str(p), seed_exports=True)
        t_cap = time.perf_counter() - tc0

        tf0 = time.perf_counter()
        extract_features(parse_cfg_dict(raw_cfg), hasher, svd)
        t_f_off = time.perf_counter() - tf0

        tp0 = time.perf_counter()
        cfg_on = compress_cfg(raw_cfg)
        t_pcc_on = time.perf_counter() - tp0
        tf1 = time.perf_counter()
        extract_features(parse_cfg_dict(cfg_on), hasher, svd)
        t_f_on = time.perf_counter() - tf1

        ts0 = time.perf_counter()
        cfg_st = _compress_cfg_stricter(raw_cfg)
        t_pcc_st = time.perf_counter() - ts0
        tf2 = time.perf_counter()
        extract_features(parse_cfg_dict(cfg_st), hasher, svd)
        t_f_st = time.perf_counter() - tf2

        n0, e0 = int(raw_cfg["num_nodes"]), int(raw_cfg["num_edges"])
        n1, e1 = int(cfg_on["num_nodes"]), int(cfg_on["num_edges"])
        n2, e2 = int(cfg_st["num_nodes"]), int(cfg_st["num_edges"])
        row = {
            "idx": idx,
            "name": p.name,
            "bucket": item["bucket"],
            "size_mb": round(sz_mb, 3),
            "gt_3mb": sz_mb > 3.0,
            "cap_s": round(t_cap, 3),
            "nodes_off": n0, "edges_off": e0, "feat_off_s": round(t_f_off, 3),
            "nodes_on": n1, "edges_on": e1, "pcc_on_s": round(t_pcc_on, 3), "feat_on_s": round(t_f_on, 3),
            "red_nodes_on_pct": round(100.0 * (n0 - n1) / max(1, n0), 2),
            "red_edges_on_pct": round(100.0 * (e0 - e1) / max(1, e0), 2),
            "nodes_strict": n2, "edges_strict": e2, "pcc_strict_s": round(t_pcc_st, 3), "feat_strict_s": round(t_f_st, 3),
            "red_nodes_strict_pct": round(100.0 * (n0 - n2) / max(1, n0), 2),
            "red_edges_strict_pct": round(100.0 * (e0 - e2) / max(1, e0), 2),
        }
        rows.append(row)
        print(
            f"[{idx:02d}/{len(targets)}] {p.name:28s} {sz_mb:5.2f}MB cap={t_cap:4.2f}s | "
            f"off={n0:6d}n({t_f_off:.2f}s) | on={n1:6d}n(-{row['red_nodes_on_pct']:4.1f}%, pcc={t_pcc_on:.2f}s+f={t_f_on:.2f}s) | "
            f"strict={n2:6d}n(-{row['red_nodes_strict_pct']:4.1f}%, pcc={t_pcc_st:.2f}s+f={t_f_st:.2f}s)",
            flush=True,
        )

    df = pd.DataFrame(rows)
    def _agg(sub: pd.DataFrame) -> Dict[str, Any]:
        if sub.empty:
            return {}
        return {
            "n": int(len(sub)),
            "mean_cap_s": round(float(sub["cap_s"].mean()), 3),
            "mean_total_off_s": round(float((sub["cap_s"] + sub["feat_off_s"]).mean()), 3),
            "mean_total_on_s": round(float((sub["cap_s"] + sub["pcc_on_s"] + sub["feat_on_s"]).mean()), 3),
            "mean_total_strict_s": round(float((sub["cap_s"] + sub["pcc_strict_s"] + sub["feat_strict_s"]).mean()), 3),
            "mean_nodes_off": round(float(sub["nodes_off"].mean()), 1),
            "mean_nodes_on": round(float(sub["nodes_on"].mean()), 1),
            "mean_nodes_strict": round(float(sub["nodes_strict"].mean()), 1),
            "mean_red_nodes_on_pct": round(float(sub["red_nodes_on_pct"].mean()), 2),
            "mean_red_edges_on_pct": round(float(sub["red_edges_on_pct"].mean()), 2),
            "mean_red_nodes_strict_pct": round(float(sub["red_nodes_strict_pct"].mean()), 2),
            "mean_red_edges_strict_pct": round(float(sub["red_edges_strict_pct"].mean()), 2),
        }

    out = {
        "elapsed_sec": round(time.perf_counter() - t_all, 1),
        "all": _agg(df),
        "le_3mb": _agg(df[~df["gt_3mb"]]),
        "gt_3mb": _agg(df[df["gt_3mb"]]),
        "rows": rows,
    }
    OUT_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("[Summary ALL]:", out["all"], flush=True)
    print("[Summary <=3MB]:", out["le_3mb"], flush=True)
    print("[Summary >3MB]:", out["gt_3mb"], flush=True)


if __name__ == "__main__":
    main()
