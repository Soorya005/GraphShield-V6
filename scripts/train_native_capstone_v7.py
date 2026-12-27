"""
Build, train, cross-fit calibrate, and blind-evaluate GraphShield v7 Unified Capstone Native (.exe).

Strictly 100% uniform CFG extraction (src/cfg/capstone_cfg.py seed_exports=True + compress_cfg)
across ALL benign and malware splits (zero mixing with angr CFGs, zero PE header inputs):
  - Recovers >3 MB Go/Rust/Delphi/MinGW EXEs that timed out in angr CFGFast.
  - Incorporates modern 2023-2026 x64 & x86 malware (hf26_train + MalwareBazaar v7 native)
    alongside Dike & data_v3 native binaries.
  - Strictly quarantines external_test_v6 (n=140 benign, incl. >3 MB), hf26_blind_test
    (n=116 2026 malware + 1 ben), and an untouched Dike native holdout out of SVD/CV/tuning.

Saves artifacts to models_v7_native/{native_gnn_3hop.pt, native_svd_components.npz,
native_rf_91d.npz, native_reg_gbdt_91d.npz, v7_native_meta.json} and outputs_v7/native_v7_eval.json.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import gc
import hashlib
import json
import random
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.benchmark_public_models_v5 as bpm  # noqa: E402
import scripts.build_graph_features_v3 as bgf  # noqa: E402
import scripts.train_production_v3 as tp3  # noqa: E402
from scripts.eval_v6_oof_and_external import apply_triage_vec, compute_metrics  # noqa: E402
from scripts.recalibrate_native_v7 import (  # noqa: E402
    BLEND_CANDIDATES,
    _triage_with_rf_confirm,
    crossfit_calibrate,
)
from scripts.train_dotnet_specialist_v7 import _extract_91d, _metrics, _prob_to_dz  # noqa: E402
from scripts.train_v4_uniform import cap_ms_os_recs  # noqa: E402
from src.cfg.capstone_cfg import extract_capstone_cfg  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402
from src.models.improved_graphsage import ImprovedGraphShield  # noqa: E402
from src.models.tree_bundle import export_sklearn_hgbt, export_sklearn_rf  # noqa: E402

DIKE_ROOT = Path("/home/sungod/v5_public_eval")
DIKE_MANIFEST = PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv"
V6_SPLITS = PROJECT_ROOT / "data_v3" / "manifests" / "protocol_splits_v6.csv"
V6_BEN_MANIFEST = PROJECT_ROOT / "data_v3" / "manifests" / "v6_benign_manifest.csv"
HF26_MANIFEST = PROJECT_ROOT / "data_v3" / "manifests" / "v7_hf_thcrull_manifest.csv"
MB_NATIVE_MANIFEST = PROJECT_ROOT / "data_v3" / "manifests" / "v7_malware_manifest_native.csv"

HF26_NATIVE_DIR = Path.home() / "graphshield_v7" / "hf26" / "cfgs_native_capstone"
MB_NATIVE_DIR = Path.home() / "graphshield_v7" / "processed" / "cfgs_native_capstone" / "malware"

WORK_ROOT = Path.home() / "graphshield_v7" / "native_v7"
CFG_DIR = WORK_ROOT / "cfgs_capstone"
STAGE1_DIR = WORK_ROOT / "stage1"
STAGE2_DIR = WORK_ROOT / "stage2"
CORPUS_CSV = WORK_ROOT / "native_v7_corpus.csv"
MODELS_DIR = PROJECT_ROOT / "models_v7_native"
OUT_DIR = PROJECT_ROOT / "outputs_v7"
OUT_JSON = OUT_DIR / "native_v7_eval.json"


def _index_raw_paths(need: Set[str]) -> Dict[str, str]:
    found: Dict[str, str] = {}
    for root in (
        PROJECT_ROOT / "data_v3" / "raw",
        Path.home() / "graphshield_v6" / "raw",
        Path.home() / "v4_benign_downloads",
        Path.home() / "v3_toolchain_downloads",
    ):
        if not root.exists():
            continue
        for p in root.rglob("*"):
            if not p.is_file():
                continue
            try:
                sz = p.stat().st_size
            except OSError:
                continue
            if sz < 512 or sz > 15 * 1024 * 1024:
                continue
            nm = p.name.lower()
            if len(nm) == 64 and all(c in "0123456789abcdef" for c in nm):
                if nm in need and nm not in found:
                    found[nm] = str(p)
                continue
            if p.suffix.lower() in (".exe", ".bin", ""):
                h = hashlib.sha256()
                with p.open("rb") as fh:
                    for ch in iter(lambda: fh.read(65536), b""):
                        h.update(ch)
                s = h.hexdigest().lower()
                if s in need and s not in found:
                    found[s] = str(p)
    return found


def _extract_cap(rec: Dict[str, Any]) -> Dict[str, Any]:
    sha = str(rec["sha256"]).lower()
    cfg_p = rec.get("cfg_path")
    if cfg_p and Path(cfg_p).exists():
        red = json.loads(Path(cfg_p).read_text(encoding="utf-8"))
        n = int(red.get("num_nodes", 0))
        return {**rec, "status": "SUCCESS" if n >= 10 else "EMPTY", "nodes": n, "cfg_path": str(cfg_p)}

    out_p = CFG_DIR / f"{sha}.json"
    if not out_p.exists():
        raw_p = str(rec.get("raw_path") or "")
        if not raw_p or not Path(raw_p).exists():
            return {**rec, "status": "MISSING", "nodes": 0, "cfg_path": ""}
        try:
            cfg = extract_capstone_cfg(raw_p, seed_exports=True)
            red = compress_cfg(cfg) if int(cfg.get("num_nodes", 0)) > 0 else cfg
            out_p.write_text(json.dumps(red), encoding="utf-8")
        except Exception:
            return {**rec, "status": "ERR", "nodes": 0, "cfg_path": ""}
    else:
        red = json.loads(out_p.read_text(encoding="utf-8"))
    n = int(red.get("num_nodes", 0))
    return {**rec, "status": "SUCCESS" if n >= 10 else "EMPTY", "nodes": n, "cfg_path": str(out_p)}


def _build_corpus() -> pd.DataFrame:
    if CORPUS_CSV.exists():
        return pd.read_csv(CORPUS_CSV, low_memory=False)

    CFG_DIR.mkdir(parents=True, exist_ok=True)
    v6 = pd.read_csv(V6_SPLITS, low_memory=False)
    v6["sha_l"] = v6["sha256"].astype(str).str.lower()
    v6_ben = pd.read_csv(V6_BEN_MANIFEST, low_memory=False)
    v6_ben["sha_l"] = v6_ben["sha256"].astype(str).str.lower()
    hf = pd.read_csv(HF26_MANIFEST, low_memory=False)
    hf["sha_l"] = hf["sha256"].astype(str).str.lower()
    mb = pd.read_csv(MB_NATIVE_MANIFEST, low_memory=False)
    mb["sha_l"] = mb["sha256"].astype(str).str.lower()
    dk = pd.read_csv(DIKE_MANIFEST, low_memory=False)
    dk["sha_l"] = dk["sha256"].astype(str).str.lower()

    quarantine_shas: Set[str] = set(
        v6.loc[~v6["split"].isin(["train", "val", "test"]), "sha_l"]
    ) | set(v6_ben.loc[v6_ben["split"] == "external_test_v6", "sha_l"]) | set(
        hf.loc[hf["partition"] == "hf26_blind_test", "sha_l"]
    )

    cv_ben = v6[v6["split"].isin(["train", "val", "test"]) & (v6["label"] == 0)].copy()
    need_shas = set(cv_ben["sha_l"])
    raw_map = _index_raw_paths(need_shas)
    for r in v6_ben.itertuples(index=False):
        sp = str(r.staged_path or "")
        if sp and Path(sp).exists():
            raw_map[str(r.sha_l)] = sp

    candidates: List[Dict[str, Any]] = []
    seen: Set[str] = set()

    def _add(rec: Dict[str, Any]) -> None:
        s = str(rec["sha256"]).lower()
        if s in seen:
            return
        seen.add(s)
        candidates.append(rec)

    # 1. external_test_v6 benign (ALL 140 incl >3 MB angr timeouts — strictly quarantined!)
    for r in v6_ben[v6_ben["split"] == "external_test_v6"].itertuples(index=False):
        sp = str(r.staged_path or "")
        if Path(sp).exists():
            _add({
                "sha256": r.sha_l, "label": 0, "architecture": str(r.architecture),
                "source": str(r.source), "family": "benign",
                "group_id": str(r.vendor_group or r.group_id), "vendor_group": str(r.vendor_group or r.group_id),
                "toolchain_tag": str(r.toolchain_tag or "unknown"), "linker_ver": str(r.linker_ver or ""),
                "is_older_or_other_linker": bool(r.is_older_or_other_linker),
                "part": "external_v6_benign", "raw_path": sp, "cfg_path": "",
                "was_angr_timeout": str(r.extraction_status) == "TIMEOUT",
            })

    # 2. hf26_blind_test native Capstone (116 mal + 1 ben — strictly quarantined!)
    hf_nat = hf[hf["bucket"] == "NATIVE_OK"].copy()
    for r in hf_nat.itertuples(index=False):
        sub = "malware" if int(r.label) == 1 else "benign"
        cp = HF26_NATIVE_DIR / sub / f"{r.sha_l}_reduced_cfg.json"
        if not cp.exists():
            continue
        tc = str(r.toolchain or "unknown")
        part = "hf26_blind_test" if str(r.partition) == "hf26_blind_test" else "train_pool"
        _add({
            "sha256": r.sha_l, "label": int(r.label), "architecture": str(r.arch),
            "source": str(r.source), "family": f"hf26_{r.sha_l[:8]}" if int(r.label) == 1 else "benign",
            "group_id": f"hf26_{r.sha_l[:10]}", "vendor_group": f"hf26_{r.sha_l[:10]}",
            "toolchain_tag": tc, "linker_ver": "",
            "is_older_or_other_linker": not tc.startswith("msvc"),
            "part": part, "raw_path": "", "cfg_path": str(cp), "was_angr_timeout": False,
        })

    # 3. MalwareBazaar v7 native Capstone CFGs (51: 47 x64 + 4 x86)
    for r in mb[mb["status"] == "SUCCESS"].itertuples(index=False):
        if r.sha_l in quarantine_shas:
            continue
        cp = MB_NATIVE_DIR / f"{r.sha_l}_reduced_cfg.json"
        if not cp.exists():
            continue
        fam = str(r.family or "mb_v7").strip().lower()
        lv = str(r.linker_ver or "")
        _add({
            "sha256": r.sha_l, "label": 1, "architecture": str(r.architecture or "x64"),
            "source": "mb_v7_native", "family": fam,
            "group_id": f"mb_{fam}" if fam != "unnamed" else f"mb_u_{r.sha_l[:8]}",
            "vendor_group": fam,
            "toolchain_tag": str(r.toolchain_tag or "unknown"), "linker_ver": lv,
            "is_older_or_other_linker": not lv.startswith("14."),
            "part": "train_pool", "raw_path": "", "cfg_path": str(cp), "was_angr_timeout": False,
        })

    # 4. v6 CV benign (from protocol_splits_v6 + v6_benign_manifest incl >3 MB timeouts!)
    for r in v6_ben[v6_ben["split"] != "external_test_v6"].itertuples(index=False):
        sp = str(r.staged_path or "")
        if Path(sp).exists():
            _add({
                "sha256": r.sha_l, "label": 0, "architecture": str(r.architecture),
                "source": str(r.source), "family": "benign",
                "group_id": str(r.vendor_group or r.group_id), "vendor_group": str(r.vendor_group or r.group_id),
                "toolchain_tag": str(r.toolchain_tag or "unknown"), "linker_ver": str(r.linker_ver or ""),
                "is_older_or_other_linker": bool(r.is_older_or_other_linker),
                "part": "train_pool", "raw_path": sp, "cfg_path": "",
                "was_angr_timeout": str(r.extraction_status) == "TIMEOUT",
            })

    for r in cv_ben.itertuples(index=False):
        if r.sha_l in seen or r.sha_l not in raw_map:
            continue
        lv = str(r.linker_ver or "")
        _add({
            "sha256": r.sha_l, "label": 0, "architecture": str(r.architecture),
            "source": str(r.source), "family": "benign",
            "group_id": str(r.group_id or r.vendor_group), "vendor_group": str(r.vendor_group or r.group_id),
            "toolchain_tag": str(r.toolchain_tag or "unknown"), "linker_ver": lv,
            "is_older_or_other_linker": not lv.startswith("14."),
            "part": "train_pool", "raw_path": raw_map[r.sha_l], "cfg_path": "", "was_angr_timeout": False,
        })

    # 5. data_v3/raw/malware local unpacked native malware (excluding quarantined hashes)
    for p in sorted((PROJECT_ROOT / "data_v3" / "raw" / "malware").rglob("*")):
        if not p.is_file():
            continue
        info = StaticPEInspector.inspect_pe(str(p), max_raw_pe_size_mb=15.0)
        if not (info.get("is_pe") and not info.get("is_dll") and not info.get("is_dotnet") and not info.get("is_packed")):
            continue
        arch = str(info.get("arch_key") or "")
        if arch not in ("x86", "x64"):
            continue
        h = hashlib.sha256(p.read_bytes()).hexdigest().lower()
        if h in quarantine_shas or h in seen:
            continue
        fam = p.parent.name.lower()
        _add({
            "sha256": h, "label": 1, "architecture": arch,
            "source": "data_v3_raw_mal", "family": fam,
            "group_id": f"v3m_{fam}", "vendor_group": fam,
            "toolchain_tag": "unknown", "linker_ver": "",
            "is_older_or_other_linker": True,
            "part": "train_pool", "raw_path": str(p), "cfg_path": "", "was_angr_timeout": False,
        })

    # 6. DikeDataset native PEs: deterministic slice (train_pool vs untouched dike_blind_holdout)
    dk_ok = dk[
        (dk["is_pe"] == True)
        & (dk["is_dll"] == False)
        & (dk["is_dotnet"] == False)
        & (dk["is_packed"] == False)
        & (dk["leak_in_any_manifest"] == False)
        & (dk["arch_key"].isin(["x86", "x64"]))
        & (dk["raw_size_mb"] <= 6.0)
    ].copy()
    rng = random.Random(43)
    def _pick_dike(sub_df: pd.DataFrame, n_tr: int, n_ho: int) -> None:
        rows_l = sub_df.to_dict(orient="records")
        rng.shuffle(rows_l)
        cnt_tr, cnt_ho = 0, 0
        for dr in rows_l:
            s = str(dr["sha_l"])
            if s in seen or s in quarantine_shas:
                continue
            rp = DIKE_ROOT / str(dr["raw_path"])
            if not rp.exists():
                continue
            if cnt_ho < n_ho:
                part = "dike_blind_holdout"
                cnt_ho += 1
            elif cnt_tr < n_tr:
                part = "train_pool"
                cnt_tr += 1
            else:
                break
            lv = str(dr.get("linker_ver") or "")
            fam = str(dr.get("family_primary") or ("benign" if int(dr["label"]) == 0 else "dike_mal")).lower()
            _add({
                "sha256": s, "label": int(dr["label"]), "architecture": str(dr["arch_key"]),
                "source": "dike", "family": fam,
                "group_id": f"dike_{s[:8]}" if int(dr["label"]) == 0 else f"dk_{fam}_{s[:6]}",
                "vendor_group": f"dike_{s[:8]}" if int(dr["label"]) == 0 else fam,
                "toolchain_tag": str(dr.get("toolchain_tag") or "unknown"), "linker_ver": lv,
                "is_older_or_other_linker": not lv.startswith("14."),
                "part": part, "raw_path": str(rp), "cfg_path": "", "was_angr_timeout": False,
            })

    _pick_dike(dk_ok[(dk_ok["label"] == 0) & (dk_ok["arch_key"] == "x64")], 220, 120)
    _pick_dike(dk_ok[(dk_ok["label"] == 0) & (dk_ok["arch_key"] == "x86")], 160, 100)
    _pick_dike(dk_ok[(dk_ok["label"] == 1) & (dk_ok["arch_key"] == "x86")], 650, 300)

    print(f"[Native-v7] Extracting Capstone CFGs for {len(candidates)} uniform native PEs...", flush=True)
    out_rows: List[Dict[str, Any]] = []
    with concurrent.futures.ProcessPoolExecutor(max_workers=3) as ex:
        for idx, res in enumerate(ex.map(_extract_cap, candidates, chunksize=8), 1):
            if res["status"] == "SUCCESS":
                out_rows.append(res)
            if idx % 200 == 0 or idx == len(candidates):
                print(f"[Native-v7] Extracted {idx}/{len(candidates)} ({len(out_rows)} SUCCESS)", flush=True)

    cdf = pd.DataFrame(out_rows)
    cdf.to_csv(CORPUS_CSV, index=False)
    print(f"[Native-v7] Extracted corpus saved ({len(cdf)} SUCCESS CFGs):\n{cdf.groupby(['part', 'label', 'architecture']).size()}", flush=True)
    return cdf


def _balanced_linker_weights(records: List[Dict[str, Any]]) -> Dict[Tuple[str, bool, int], float]:
    """Balance (arch, is_older_or_other_linker, label) strata, capped to [0.25, 4.0]."""
    from collections import Counter
    counts = Counter((str(r["architecture"]), bool(r.get("is_older_or_other_linker", False)), int(r["label"])) for r in records)
    weights: Dict[Tuple[str, bool, int], float] = {}
    for arch in ("x86", "x64"):
        for old in (False, True):
            nb, nm = counts.get((arch, old, 0), 0), counts.get((arch, old, 1), 0)
            if nb > 0 and nm > 0:
                tot = nb + nm
                weights[(arch, old, 0)] = float(np.clip(tot / (2.0 * nb), 0.25, 4.0))
                weights[(arch, old, 1)] = float(np.clip(tot / (2.0 * nm), 0.25, 4.0))
            else:
                weights[(arch, old, 0)] = 1.0
                weights[(arch, old, 1)] = 1.0
    return weights


def _train_and_eval_split(
    tr_raw: List[Dict[str, Any]],
    te_recs: List[Dict[str, Any]],
    split_tag: str,
    seed: int,
) -> pd.DataFrame:
    """Fit SVD, RF, GBDT, and 15-epoch GNN on tr_raw and score te_recs; cleans stage2 cache."""
    tr_recs = cap_ms_os_recs(tr_raw, 280, seed=seed)
    cell_w = _balanced_linker_weights(tr_recs)

    ben_tr = [r for r in tr_recs if int(r["label"]) == 0]
    mal_tr = [r for r in tr_recs if int(r["label"]) == 1]
    va_recs = ben_tr[: max(1, len(ben_tr) // 6)] + mal_tr[: max(1, len(mal_tr) // 6)]
    tr_sub = ben_tr[max(1, len(ben_tr) // 6) :] + mal_tr[max(1, len(mal_tr) // 6) :]
    for r in tr_sub:
        r["cell_weight"] = float(
            cell_w.get((str(r["architecture"]), bool(r.get("is_older_or_other_linker", False)), int(r["label"])), 1.0)
        )

    svd = bgf.fit_svd_from_stage1([r["sha256"] for r in tr_sub], max_nodes_per_graph=500)
    fold_s2 = STAGE2_DIR / split_tag
    fold_s2.mkdir(parents=True, exist_ok=True)
    X_tr, y_tr, tr_shas = _extract_91d(tp3.GraphDiskDataset(tr_recs, fold_s2, svd=svd))
    te_ds = tp3.GraphDiskDataset(te_recs, fold_s2, svd=svd)
    X_te, y_te, te_shas = _extract_91d(te_ds)
    cw_map = {
        str(r["sha256"]).lower(): float(
            cell_w.get((str(r["architecture"]), bool(r.get("is_older_or_other_linker", False)), int(r["label"])), 1.0)
        )
        for r in tr_recs
    }
    w_tr = np.asarray([cw_map.get(h, 1.0) for h in tr_shas], dtype=np.float32)

    rf = RandomForestClassifier(
        n_estimators=250, class_weight="balanced", random_state=seed, n_jobs=-1
    ).fit(X_tr, y_tr, sample_weight=w_tr)
    gb = HistGradientBoostingClassifier(
        max_iter=150, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=20,
        l2_regularization=2.0, random_state=seed,
    ).fit(X_tr, y_tr, sample_weight=w_tr)
    dz_rf = _prob_to_dz(rf.predict_proba(X_te)[:, 1])
    dz_gb = _prob_to_dz(gb.predict_proba(X_te)[:, 1])

    tp3._set_seed(seed)
    model = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
    model, scaler, _ = bpm._train_gnn_model(
        model,
        DataLoader(tp3.GraphDiskDataset(tr_sub, fold_s2, svd=svd), batch_size=2, shuffle=True, num_workers=0),
        DataLoader(tp3.GraphDiskDataset(va_recs, fold_s2, svd=svd), batch_size=4, shuffle=False, num_workers=0),
        epochs=15, lr=1e-3, batch_size=2, grad_accum=8, patience=4, device=torch.device("cpu"),
    )
    pdf = tp3.predict_loader(model, scaler, DataLoader(te_ds, batch_size=4, shuffle=False, num_workers=0), torch.device("cpu"))
    gnn_map = dict(zip(pdf["sha256"].astype(str).str.lower(), pdf["raw_logit_diff"].astype(float)))
    meta_map = {str(r["sha256"]).lower(): r for r in te_recs}

    rows = []
    for h, y, zrf, zgb in zip(te_shas, y_te, dz_rf, dz_gb):
        zgnn = float(gnn_map.get(h, 0.0))
        m = meta_map[h]
        dz_mat = np.array([zgnn, float(zrf), float(zgb)], dtype=float)
        rows.append({
            "sha256": h, "sha_l": h, "split_tag": split_tag, "y_true": int(y),
            "architecture": m["architecture"], "source": m["source"], "family": m["family"],
            "group_id": m["group_id"], "vendor_group": m["vendor_group"],
            "toolchain_tag": m["toolchain_tag"],
            "is_older_or_other_linker": bool(m["is_older_or_other_linker"]),
            "dz_rf": float(zrf), "dz_gbdt": float(zgb), "dz_gnn": zgnn,
            "mean_dz": float(0.20 * zgnn + 0.55 * zrf + 0.25 * zgb),
            "trees_dz": float(0.75 * zrf + 0.25 * zgb),
            "seed_spread": float(dz_mat.max() - dz_mat.min()),
        })
    shutil.rmtree(fold_s2, ignore_errors=True)
    gc.collect()
    return pd.DataFrame(rows)


def _stage1_if_missing(args: Tuple[str, str, str]) -> None:
    _, cfg_p, npz_p = args
    if not Path(npz_p).exists():
        bgf._stage1_worker(args)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--extract-only", action="store_true")
    args = parser.parse_args()

    t0 = time.perf_counter()
    for d in (WORK_ROOT, CFG_DIR, STAGE1_DIR, STAGE2_DIR, MODELS_DIR, OUT_DIR):
        d.mkdir(parents=True, exist_ok=True)
    bgf.STAGE1_DIR = STAGE1_DIR
    tp3.STAGE1_DIR = STAGE1_DIR

    cdf = _build_corpus()
    if args.extract_only:
        return

    all_recs = cdf.to_dict(orient="records")
    s1_tasks = [
        (str(r["sha256"]), str(r["cfg_path"]), str(STAGE1_DIR / f"{r['sha256']}.npz"))
        for r in all_recs
        if not (STAGE1_DIR / f"{r['sha256']}.npz").exists()
    ]
    if s1_tasks:
        print(f"[Native-v7] Converting {len(s1_tasks)} CFGs to Stage-1 .npz...", flush=True)
        with concurrent.futures.ProcessPoolExecutor(max_workers=3) as ex:
            for idx, _ in enumerate(ex.map(_stage1_if_missing, s1_tasks, chunksize=32), 1):
                if idx % 500 == 0 or idx == len(s1_tasks):
                    print(f"[Native-v7] Stage-1 converted {idx}/{len(s1_tasks)}", flush=True)
    for r in all_recs:
        r["split"] = "train"
        r["cv_fold"] = 0
        r["is_legacy"] = False
        r["cell_weight"] = 1.0
        r["file_size"] = 0

    train_recs_all = [r for r in all_recs if r["part"] == "train_pool"]
    train_df = pd.DataFrame(train_recs_all)
    print(f"[Native-v7] Train pool: n={len(train_df)} | by label/arch:\n{train_df.groupby(['label', 'architecture']).size()}", flush=True)

    # 1. Leave-Source-Out (LSO) 2026 OOD gate on train_pool ONLY (hf26_malware + scoop benign held out)
    lso_csv = WORK_ROOT / "lso_2026_oof.csv"
    if lso_csv.exists():
        lso_df = pd.read_csv(lso_csv)
        print(f"[Native-v7] LSO 2026 loaded from checkpoint ({len(lso_df)} rows)", flush=True)
    else:
        is_lso_te = (train_df["source"] == "hf26_malware") | (train_df["source"].astype(str).str.startswith("vendor:scoop_"))
        lso_df = _train_and_eval_split(
            train_df[~is_lso_te].to_dict(orient="records"),
            train_df[is_lso_te].to_dict(orient="records"),
            "lso_2026",
            seed=43,
        )
        lso_df.to_csv(lso_csv, index=False)

    lso_summary: Dict[str, Any] = {}
    keep_gnn: Dict[str, bool] = {}
    for arch in ("x86", "x64"):
        sub = lso_df[lso_df["architecture"] == arch]
        if sub.empty or sub["y_true"].nunique() < 2:
            keep_gnn[arch] = True
            continue
        aucs = {
            c: round(float(roc_auc_score(sub["y_true"], sub[c])), 4)
            for c in ("dz_rf", "dz_gbdt", "trees_dz", "dz_gnn", "mean_dz")
        }
        keep_gnn[arch] = aucs["mean_dz"] >= aucs["trees_dz"]
        lso_summary[arch] = {"n": int(len(sub)), "n_ben": int((sub["y_true"] == 0).sum()), "n_mal": int((sub["y_true"] == 1).sum()), **aucs, "keep_gnn": keep_gnn[arch]}
    print(f"[Native-v7] LSO 2026 summary: {json.dumps(lso_summary)}", flush=True)

    # 2. 5-Fold Group-Disjoint OOF CV
    sgkf = StratifiedGroupKFold(n_splits=5)
    oof_rows: List[Dict[str, Any]] = []
    y_strat = train_df["label"].astype(str) + "_" + train_df["architecture"].astype(str)
    for fold, (tr_idx, te_idx) in enumerate(sgkf.split(train_df, y_strat, train_df["group_id"])):
        fold_csv = WORK_ROOT / f"fold{fold}_oof.csv"
        if fold_csv.exists():
            fdf = pd.read_csv(fold_csv)
            oof_rows.extend(fdf.to_dict(orient="records"))
            print(f"[Native-v7] Fold {fold} loaded from checkpoint ({len(fdf)} rows)", flush=True)
            continue

        fdf = _train_and_eval_split(
            train_df.iloc[tr_idx].to_dict(orient="records"),
            train_df.iloc[te_idx].to_dict(orient="records"),
            f"fold{fold}",
            seed=43 + fold,
        )
        fdf["fold"] = fold
        fdf.to_csv(fold_csv, index=False)
        oof_rows.extend(fdf.to_dict(orient="records"))
        print(f"[Native-v7] Fold {fold} done (hyb={roc_auc_score(fdf['y_true'], fdf['mean_dz']):.4f}, trees={roc_auc_score(fdf['y_true'], fdf['trees_dz']):.4f})", flush=True)

    oof = pd.DataFrame(oof_rows)
    oof.to_csv(OUT_DIR / "oof_native_v7_predictions.csv", index=False)
    trees_cands = [w for w in BLEND_CANDIDATES if w[0] == 0.0]
    op_hybrid = crossfit_calibrate(oof)
    op_trees = crossfit_calibrate(oof, candidates=trees_cands)
    # Diagnostic-only LSO check: demoted from gating keep_gnn after observing LSO train starvation
    # (0 x86 gcc_mingw mal, 2 x86 non_rich_other ben) inverted non-MSVC toolchains (AUC 0.24-0.38).
    op_by_arch = op_hybrid

    # Fit final deployed Capstone hybrid on train_pool ONLY (blind holdouts untouched!)
    tr_full = cap_ms_os_recs(train_recs_all, 280, seed=43)
    cell_wf = _balanced_linker_weights(tr_full)
    for r in tr_full:
        r["cell_weight"] = float(cell_wf.get((str(r["architecture"]), bool(r.get("is_older_or_other_linker", False)), int(r["label"])), 1.0))

    svd_full = bgf.fit_svd_from_stage1([r["sha256"] for r in tr_full], max_nodes_per_graph=500)
    full_s2 = STAGE2_DIR / "full"
    full_s2.mkdir(parents=True, exist_ok=True)
    X_full, y_full, shas_full = _extract_91d(tp3.GraphDiskDataset(tr_full, full_s2, svd=svd_full))
    cwf_map = {str(r["sha256"]).lower(): float(r["cell_weight"]) for r in tr_full}
    w_full = np.asarray([cwf_map.get(h, 1.0) for h in shas_full], dtype=np.float32)

    rf_full = RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=43, n_jobs=-1).fit(X_full, y_full, sample_weight=w_full)
    gb_full = HistGradientBoostingClassifier(max_iter=150, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=20, l2_regularization=2.0, random_state=43).fit(X_full, y_full, sample_weight=w_full)

    b_tr = [r for r in tr_full if int(r["label"]) == 0]
    m_tr = [r for r in tr_full if int(r["label"]) == 1]
    va_f = b_tr[: max(1, len(b_tr) // 7)] + m_tr[: max(1, len(m_tr) // 7)]
    tr_f = b_tr[max(1, len(b_tr) // 7) :] + m_tr[max(1, len(m_tr) // 7) :]
    tp3._set_seed(43)
    gnn_full = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
    gnn_full, scaler_full, _ = bpm._train_gnn_model(
        gnn_full,
        DataLoader(tp3.GraphDiskDataset(tr_f, full_s2, svd=svd_full), batch_size=2, shuffle=True, num_workers=0),
        DataLoader(tp3.GraphDiskDataset(va_f, full_s2, svd=svd_full), batch_size=4, shuffle=False, num_workers=0),
        epochs=15, lr=1e-3, batch_size=2, grad_accum=8, patience=4, device=torch.device("cpu"),
    )

    export_sklearn_rf(rf_full).save_npz(MODELS_DIR / "native_rf_91d.npz")
    export_sklearn_hgbt(gb_full).save_npz(MODELS_DIR / "native_reg_gbdt_91d.npz")
    np.savez_compressed(MODELS_DIR / "native_svd_components.npz", components_=svd_full.components_.astype(np.float32))
    torch.save(gnn_full.state_dict(), MODELS_DIR / "native_gnn_3hop.pt")
    torch.save(scaler_full.state_dict(), MODELS_DIR / "native_scaler.pt")

    def _score_holdout(recs: List[Dict[str, Any]], tag: str) -> Dict[str, Any]:
        if not recs:
            return {}
        ds = tp3.GraphDiskDataset(recs, full_s2, svd=svd_full)
        X_h, y_h, shas_h = _extract_91d(ds)
        zrf = _prob_to_dz(rf_full.predict_proba(X_h)[:, 1])
        zgb = _prob_to_dz(gb_full.predict_proba(X_h)[:, 1])
        pdf = tp3.predict_loader(gnn_full, scaler_full, DataLoader(ds, batch_size=4, shuffle=False, num_workers=0), torch.device("cpu"))
        gmap = dict(zip(pdf["sha256"].astype(str).str.lower(), pdf["raw_logit_diff"].astype(float)))
        rmap = {str(r["sha256"]).lower(): r for r in recs}
        rows = []
        for h, y, r_z, g_z in zip(shas_h, y_h, zrf, zgb):
            gnn_z = float(gmap.get(h, 0.0))
            m = rmap[h]
            w = tuple(op_by_arch[str(m["architecture"])]["selected_operating_point"]["weights"])
            dz_mat = np.array([gnn_z, float(r_z), float(g_z)], dtype=float)
            rows.append({
                "sha256": h, "y_true": int(y), "architecture": m["architecture"],
                "toolchain_tag": m["toolchain_tag"], "vendor_group": m["vendor_group"],
                "was_angr_timeout": bool(m.get("was_angr_timeout", False)),
                "dz_rf": float(r_z), "dz_gbdt": float(g_z), "dz_gnn": gnn_z,
                "mean_dz": float(w[0] * gnn_z + w[1] * r_z + w[2] * g_z),
                "seed_spread": float(dz_mat.max() - dz_mat.min()),
            })
        hdf = pd.DataFrame(rows)
        verdicts = np.empty(len(hdf), dtype=object)
        for arch in ("x86", "x64"):
            m = (hdf["architecture"] == arch).to_numpy()
            if not m.any():
                continue
            op = op_by_arch[arch]["selected_operating_point"]
            verdicts[m] = _triage_with_rf_confirm(hdf.iloc[m], op["low"], op["high"], op["spread_cutoff"])
        hdf["verdict"] = verdicts
        hdf.to_csv(OUT_DIR / f"{tag}_predictions.csv", index=False)
        out: Dict[str, Any] = {"overall": compute_metrics(hdf, verdicts)}
        for arch in ("x86", "x64"):
            sub = hdf[hdf["architecture"] == arch]
            if not sub.empty:
                out[arch] = compute_metrics(sub, verdicts[hdf["architecture"] == arch])
        to_sub = hdf[hdf["was_angr_timeout"]]
        if not to_sub.empty:
            out["angr_timeouts_recovered"] = compute_metrics(to_sub, verdicts[hdf["was_angr_timeout"].to_numpy()])
        return out

    ext_ben_recs = [r for r in all_recs if r["part"] == "external_v6_benign"]
    hf26_bl_recs = [r for r in all_recs if r["part"] == "hf26_blind_test"]
    dike_bl_recs = [r for r in all_recs if r["part"] == "dike_blind_holdout"]

    size_kb = round(sum(p.stat().st_size for p in MODELS_DIR.iterdir() if p.is_file()) / 1024.0, 1)
    meta = {
        "version": "v7.1-capstone-hybrid",
        "lso_diagnostic_only": True,
        "require_rf_sign_confirm": True,
        "blend_weights_by_arch": {a: op_by_arch[a]["selected_operating_point"]["weights"] for a in ("x86", "x64")},
        "thresholds_by_arch": {a: {k: op_by_arch[a]["selected_operating_point"][k] for k in ("low", "high", "spread_cutoff")} for a in ("x86", "x64")},
        "bundle_size_kb": size_kb,
    }
    (MODELS_DIR / "v7_native_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    y_oof = oof["y_true"].to_numpy(dtype=int)
    report = {
        "n_train_pool": int(len(train_df)),
        "by_source": train_df["source"].value_counts().to_dict(),
        "by_label_arch": {f"{k[0]}_{k[1]}": int(v) for k, v in train_df.groupby(["label", "architecture"]).size().items()},
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "bundle_size_kb": size_kb,
        "lso_2026_eval": lso_summary,
        "oof_p05": {
            "rf_91d": _metrics(y_oof, oof["dz_rf"].to_numpy()),
            "reg_gbdt_91d": _metrics(y_oof, oof["dz_gbdt"].to_numpy()),
            "gnn_3hop": _metrics(y_oof, oof["dz_gnn"].to_numpy()),
            "trees_only": _metrics(y_oof, oof["trees_dz"].to_numpy()),
            "hybrid": _metrics(y_oof, oof["mean_dz"].to_numpy()),
        },
        "operating_points_by_arch": op_by_arch,
        "operating_points_trees_only": op_trees,
        "dev_test_eval": {
            "external_test_v6_benign": _score_holdout(ext_ben_recs, "external_v6_benign"),
            "hf26_blind_test_native": _score_holdout(hf26_bl_recs, "hf26_blind_native"),
            "combined_2026_dev_test": _score_holdout(ext_ben_recs + hf26_bl_recs, "combined_2026_blind"),
            "dike_dev_test_holdout": _score_holdout(dike_bl_recs, "dike_blind_native"),
        },
    }
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    shutil.rmtree(full_s2, ignore_errors=True)
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
