"""
Train & blind-test strictly x86-only GraphShield .DLL v7.1 specialist (GNN + RF + Reg-GBDT).

Fixes all three .DLL v7.0 risks identified in §20/§22/§25.4:
  1. Removes x64 benign DLLs from training entirely (eliminates the 89-benign/0-malware x64 shortcut).
  2. Expands code-bearing x86 benign DLLs across SysWOW64, v4_benign_downloads, Program Files (x86),
     and Dike benign, while quarantining an untouched code-bearing x86 benign holdout (disjoint by
     sha256 and vendor/stem prefix) to finally validate benign CFG-bearing DLL FPR.
  3. Trains a 3-hop ImprovedGraphShield GNN alongside pickle-free RF + regularized HGBT so both
     inference and /api/explain block attribution work on x86 DLLs.

Saves models_v7_proto/dll_v7_1/{dll_gnn_3hop.pt, dll_svd_components.npz, dll_rf_91d.npz, dll_reg_gbdt_91d.npz}
and outputs_v6/dll_v7_1_eval.json.
"""
from __future__ import annotations

import concurrent.futures
import json
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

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
from scripts.train_dotnet_specialist_v7 import _extract_91d, _metrics, _prob_to_dz, _three_zone_sweep  # noqa: E402
from src.cfg.capstone_cfg import extract_capstone_cfg  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402
from src.models.improved_graphsage import ImprovedGraphShield  # noqa: E402
from src.models.tree_bundle import export_sklearn_hgbt, export_sklearn_rf  # noqa: E402

DIKE_ROOT = Path("/home/sungod/v5_public_eval")
DIKE_MANIFEST = PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv"
MB_MANIFEST = PROJECT_ROOT / "data_v3" / "manifests" / "v7_malware_manifest_dll.csv"
MB_CFG_DIR = Path.home() / "graphshield_v7" / "processed" / "cfgs_dll_capstone" / "malware"
WORK_ROOT = Path.home() / "graphshield_v7" / "dll_v7_1"
CFG_DIR = WORK_ROOT / "cfgs_capstone"
STAGE1_DIR = WORK_ROOT / "stage1"
STAGE2_DIR = WORK_ROOT / "stage2"
MODELS_DIR = PROJECT_ROOT / "models_v7_proto" / "dll_v7_1"
OUT_JSON = PROJECT_ROOT / "outputs_v6" / "dll_v7_1_eval.json"


def _stem_group(p: Path, prefix: str) -> str:
    stem = p.stem.lower().split("-")[0].split("_")[0][:12]
    return f"{prefix}_{stem}"


def _scan_x86_benign_dir(root: Path, src_tag: str, limit: int, rng: random.Random, *, recursive: bool = True) -> List[Dict[str, Any]]:
    if not root.exists():
        return []
    files = []
    it = root.rglob("*.dll") if recursive else root.glob("*.dll")
    for p in it:
        files.append(p)
        if len(files) >= limit * 10:
            break
    rng.shuffle(files)
    picked: List[Dict[str, Any]] = []
    seen_stems: set[str] = set()
    for p in files:
        if len(picked) >= limit:
            break
        try:
            sz = p.stat().st_size
        except OSError:
            continue
        if sz < 16384 or sz > 3_000_000:
            continue
        st = p.name.lower()
        if st in seen_stems:
            continue
        info = StaticPEInspector.inspect_pe(str(p), max_raw_pe_size_mb=3.0)
        if (
            info.get("is_pe")
            and info.get("is_dll")
            and info.get("arch_key") == "x86"
            and not info.get("is_dotnet")
            and not info.get("is_packed")
        ):
            seen_stems.add(st)
            picked.append({
                "sha256": f"{src_tag}_{len(picked):04d}_{p.stem[:18].lower()}",
                "label": 0,
                "path": str(p),
                "architecture": "x86",
                "group_id": _stem_group(p, src_tag),
                "source": src_tag,
                "family": "benign",
            })
    return picked


def _extract_cap(rec: Dict[str, Any]) -> Dict[str, Any]:
    out_p = CFG_DIR / f"{rec['sha256']}.json"
    if not out_p.exists():
        try:
            cfg = extract_capstone_cfg(rec["path"], seed_exports=True)
            red = compress_cfg(cfg) if int(cfg.get("num_nodes", 0)) > 0 else cfg
            out_p.write_text(json.dumps(red), encoding="utf-8")
        except Exception as exc:
            return {**rec, "status": "ERR", "nodes": 0, "err": str(exc)[:80]}
    else:
        red = json.loads(out_p.read_text(encoding="utf-8"))
    n = int(red.get("num_nodes", 0))
    return {**rec, "status": "SUCCESS" if n >= 10 else "EMPTY", "nodes": n, "cfg_path": str(out_p)}


def main() -> None:
    t0 = time.perf_counter()
    for d in (CFG_DIR, STAGE1_DIR, STAGE2_DIR, MODELS_DIR):
        d.mkdir(parents=True, exist_ok=True)
    bgf.STAGE1_DIR = STAGE1_DIR
    tp3.STAGE1_DIR = STAGE1_DIR

    rng = random.Random(43)
    dike = pd.read_csv(DIKE_MANIFEST, low_memory=False)
    d_mal_all = dike[(dike["prescreen_abstention_code"] == "DLL") & (dike["arch_key"] == "x86") & (dike["raw_size_mb"] <= 3.0) & (dike["label"] == 1)].copy()
    d_mal_train = d_mal_all.sample(n=min(90, len(d_mal_all)), random_state=43)
    d_mal_train_shas = set(d_mal_train["sha256"].astype(str).str.lower())
    d_mal_hold = d_mal_all[~d_mal_all["sha256"].astype(str).str.lower().isin(d_mal_train_shas)].copy()

    # Collect x86 code-bearing benign candidates (fast capped glob/rglob)
    ben_win = _scan_x86_benign_dir(Path("/mnt/c/Windows/SysWOW64"), "win_syswow64", 120, rng, recursive=False)
    ben_oss = _scan_x86_benign_dir(Path.home() / "v4_benign_downloads", "v4_oss_dll", 90, rng, recursive=True)
    ben_pf = _scan_x86_benign_dir(Path("/mnt/c/Program Files (x86)"), "win_pfx86_dll", 70, rng, recursive=True)

    local_cands = ben_win + ben_oss + ben_pf
    for idx, r in enumerate(d_mal_train.itertuples(index=False)):
        p = DIKE_ROOT / str(r.raw_path)
        if p.exists():
            fam = str(r.family_primary or "dike_mal").strip().lower()
            local_cands.append({
                "sha256": str(r.sha256).lower(), "label": 1, "path": str(p),
                "architecture": "x86", "group_id": f"dike_m_{fam}_{idx % 6}",
                "source": "dike_malware", "family": fam,
            })

    print(f"[DLL-v7.1] Extracting Capstone CFGs for {len(local_cands)} x86 DLL candidates...", flush=True)
    extracted: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for res in ex.map(_extract_cap, local_cands):
            if res["status"] == "SUCCESS":
                extracted.append(res)

    # Split benign x86 cleanly by group_id: ~75% CV train, ~25% untouched code-bearing benign holdout
    ben_extracted = [r for r in extracted if r["label"] == 0]
    mal_extracted = [r for r in extracted if r["label"] == 1]
    ben_groups = sorted({r["group_id"] for r in ben_extracted})
    rng.shuffle(ben_groups)
    hold_groups = set(ben_groups[: max(1, len(ben_groups) // 4)])
    ben_train = [r for r in ben_extracted if r["group_id"] not in hold_groups]
    ben_hold = [r for r in ben_extracted if r["group_id"] in hold_groups]

    # Add 80 MalwareBazaar v7 x86 DLLs to malware train pool
    mb = pd.read_csv(MB_MANIFEST, low_memory=False)
    seen = {r["sha256"].lower() for r in mal_extracted}
    for r in mb[mb["status"] == "SUCCESS"].itertuples(index=False):
        if str(r.architecture or "x86").lower() != "x86":
            continue
        sha = str(r.sha256).lower()
        cfg_p = MB_CFG_DIR / f"{sha}_reduced_cfg.json"
        if sha in seen or not cfg_p.exists():
            continue
        fam = str(r.family or "unnamed").strip().lower()
        mal_extracted.append({
            "sha256": sha, "label": 1, "architecture": "x86",
            "group_id": f"mb_{fam}" if fam != "unnamed" else f"mb_u_{sha[:10]}",
            "source": "mb_v7_malware", "family": fam, "cfg_path": str(cfg_p),
            "nodes": int(r.primary_nodes or 0),
        })
        seen.add(sha)

    recs = ben_train + mal_extracted
    for r in recs + ben_hold:
        npz_p = STAGE1_DIR / f"{r['sha256']}.npz"
        if not npz_p.exists():
            bgf._stage1_worker((r["sha256"], r["cfg_path"], str(npz_p)))
        r["split"] = "train"
        r["cv_fold"] = 0
        r["is_legacy"] = False
        r["cell_weight"] = 1.0
        r["file_size"] = 0

    df = pd.DataFrame(recs)
    print(f"[DLL-v7.1] x86 Train Corpus: n={len(df)} (ben={(df['label']==0).sum()}, mal={(df['label']==1).sum()}) | Untouched benign holdout: n={len(ben_hold)}", flush=True)

    sgkf = StratifiedGroupKFold(n_splits=5)
    oof_rows = []
    for fold, (tr_idx, te_idx) in enumerate(sgkf.split(df, df["label"], df["group_id"])):
        fold_csv = WORK_ROOT / f"fold{fold}_oof.csv"
        if fold_csv.exists():
            fdf = pd.read_csv(fold_csv)
            oof_rows.extend(fdf.to_dict(orient="records"))
            print(f"[DLL-v7.1] Fold {fold} loaded from checkpoint ({len(fdf)} rows)", flush=True)
            continue
        tr_recs = df.iloc[tr_idx].to_dict(orient="records")
        te_recs = df.iloc[te_idx].to_dict(orient="records")
        n_b = max(1, sum(r["label"] == 0 for r in tr_recs))
        n_m = max(1, sum(r["label"] == 1 for r in tr_recs))
        ben_tr = [r for r in tr_recs if r["label"] == 0]
        mal_tr = [r for r in tr_recs if r["label"] == 1]
        va_recs = ben_tr[: max(1, len(ben_tr) // 6)] + mal_tr[: max(1, len(mal_tr) // 6)]
        tr_sub = ben_tr[max(1, len(ben_tr) // 6) :] + mal_tr[max(1, len(mal_tr) // 6) :]

        svd = bgf.fit_svd_from_stage1([r["sha256"] for r in tr_sub], max_nodes_per_graph=500)
        fold_s2 = STAGE2_DIR / f"fold{fold}"
        fold_s2.mkdir(parents=True, exist_ok=True)
        X_tr, y_tr, _ = _extract_91d(tp3.GraphDiskDataset(tr_recs, fold_s2, svd=svd))
        te_ds = tp3.GraphDiskDataset(te_recs, fold_s2, svd=svd)
        X_te, y_te, te_shas = _extract_91d(te_ds)
        w_tr = np.asarray([len(y_tr) / (2.0 * (n_m if y == 1 else n_b)) for y in y_tr], dtype=np.float32)

        rf = RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=43 + fold, n_jobs=-1).fit(X_tr, y_tr)
        gb = HistGradientBoostingClassifier(max_iter=150, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=15, l2_regularization=1.0, random_state=43 + fold).fit(X_tr, y_tr, sample_weight=w_tr)
        dz_rf = _prob_to_dz(rf.predict_proba(X_te)[:, 1])
        dz_gb = _prob_to_dz(gb.predict_proba(X_te)[:, 1])

        tp3._set_seed(43 + fold)
        model = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
        model, scaler, _ = bpm._train_gnn_model(
            model,
            DataLoader(tp3.GraphDiskDataset(tr_sub, fold_s2, svd=svd), batch_size=8, shuffle=True, num_workers=0),
            DataLoader(tp3.GraphDiskDataset(va_recs, fold_s2, svd=svd), batch_size=8, shuffle=False, num_workers=0),
            epochs=6, lr=1e-3, batch_size=8, grad_accum=2, patience=2, device=torch.device("cpu"),
        )
        pdf = tp3.predict_loader(model, scaler, DataLoader(te_ds, batch_size=8, shuffle=False, num_workers=0), torch.device("cpu"))
        gnn_map = dict(zip(pdf["sha256"].astype(str).str.lower(), pdf["raw_logit_diff"].astype(float)))
        src_map = {r["sha256"].lower(): r["source"] for r in te_recs}
        fold_rows = []
        for h, y, zrf, zgb in zip(te_shas, y_te, dz_rf, dz_gb):
            zgnn = float(gnn_map.get(h, 0.0))
            fold_rows.append({
                "sha256": h, "fold": fold, "y_true": int(y), "source": src_map[h],
                "dz_rf": float(zrf), "dz_gbdt": float(zgb),
                "dz_tree_ens": float(0.5 * zrf + 0.5 * zgb), "dz_gnn": zgnn,
                "dz_hybrid": float(0.5 * zgnn + 0.25 * zrf + 0.25 * zgb),
            })
        pd.DataFrame(fold_rows).to_csv(fold_csv, index=False)
        oof_rows.extend(fold_rows)
        print(f"[DLL-v7.1] Fold {fold} done (rf={roc_auc_score(y_te, dz_rf):.4f}, gnn={roc_auc_score(y_te, [gnn_map[h] for h in te_shas]):.4f})", flush=True)

    oof = pd.DataFrame(oof_rows)
    y_oof = oof["y_true"].to_numpy(dtype=int)
    thr_hyb = _three_zone_sweep(y_oof, oof["dz_hybrid"].to_numpy())

    # Fit final deployed x86-only DLL v7.1 hybrid on all training recs (holdout strictly untouched)
    n_bt, n_mt = max(1, sum(r["label"] == 0 for r in recs)), max(1, sum(r["label"] == 1 for r in recs))
    svd_full = bgf.fit_svd_from_stage1([r["sha256"] for r in recs], max_nodes_per_graph=500)
    full_s2 = STAGE2_DIR / "full"
    full_s2.mkdir(parents=True, exist_ok=True)
    X_full, y_full, _ = _extract_91d(tp3.GraphDiskDataset(recs, full_s2, svd=svd_full))
    w_full = np.asarray([len(y_full) / (2.0 * (n_mt if y == 1 else n_bt)) for y in y_full], dtype=np.float32)
    rf_full = RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=43, n_jobs=-1).fit(X_full, y_full)
    gb_full = HistGradientBoostingClassifier(max_iter=150, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=15, l2_regularization=1.0, random_state=43).fit(X_full, y_full, sample_weight=w_full)

    b_tr = [r for r in recs if r["label"] == 0]
    m_tr = [r for r in recs if r["label"] == 1]
    va_f = b_tr[: max(1, len(b_tr) // 7)] + m_tr[: max(1, len(m_tr) // 7)]
    tr_f = b_tr[max(1, len(b_tr) // 7) :] + m_tr[max(1, len(m_tr) // 7) :]
    tp3._set_seed(43)
    gnn_full = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
    gnn_full, scaler_full, _ = bpm._train_gnn_model(
        gnn_full,
        DataLoader(tp3.GraphDiskDataset(tr_f, full_s2, svd=svd_full), batch_size=8, shuffle=True, num_workers=0),
        DataLoader(tp3.GraphDiskDataset(va_f, full_s2, svd=svd_full), batch_size=8, shuffle=False, num_workers=0),
        epochs=6, lr=1e-3, batch_size=8, grad_accum=2, patience=2, device=torch.device("cpu"),
    )

    export_sklearn_rf(rf_full).save_npz(MODELS_DIR / "dll_rf_91d.npz")
    export_sklearn_hgbt(gb_full).save_npz(MODELS_DIR / "dll_reg_gbdt_91d.npz")
    np.savez_compressed(MODELS_DIR / "dll_svd_components.npz", components_=svd_full.components_.astype(np.float32))
    torch.save(gnn_full.state_dict(), MODELS_DIR / "dll_gnn_3hop.pt")
    torch.save(scaler_full.state_dict(), MODELS_DIR / "dll_scaler.pt")

    # Single-shot blind validation on (a) untouched code-bearing x86 benign holdout & (b) unseen Dike x86 malware
    lo, hi = float(thr_hyb["low"]), float(thr_hyb["high"])
    def _score_list(sample_recs: List[Dict[str, Any]]) -> Dict[str, Any]:
        ds = tp3.GraphDiskDataset(sample_recs, full_s2, svd=svd_full)
        X_s, y_s, shas_s = _extract_91d(ds)
        zrf = _prob_to_dz(rf_full.predict_proba(X_s)[:, 1])
        zgb = _prob_to_dz(gb_full.predict_proba(X_s)[:, 1])
        pdf = tp3.predict_loader(gnn_full, scaler_full, DataLoader(ds, batch_size=8, shuffle=False, num_workers=0), torch.device("cpu"))
        gmap = dict(zip(pdf["sha256"].astype(str).str.lower(), pdf["raw_logit_diff"].astype(float)))
        dz = np.asarray([0.5 * gmap.get(h, 0.0) + 0.25 * r + 0.25 * g for h, r, g in zip(shas_s, zrf, zgb)], dtype=float)
        v = np.where(dz >= hi, "MALWARE", np.where(dz < lo, "BENIGN", "REVIEW"))
        return {
            "n": len(dz),
            "fpr_at_0": round(float((dz >= 0.0).mean()), 4) if (y_s == 0).all() else None,
            "tpr_at_0": round(float((dz >= 0.0).mean()), 4) if (y_s == 1).all() else None,
            "verdicts": {k: int((v == k).sum()) for k in ("BENIGN", "REVIEW", "MALWARE")},
        }

    ben_hold_res = _score_list(ben_hold)

    # Extract & score blind Dike x86 malware sample (up to 150 random unseen x86 malware DLLs for fast single-shot eval)
    dike_mal_cands = []
    for r in d_mal_hold.sample(n=min(150, len(d_mal_hold)), random_state=43).itertuples(index=False):
        p = DIKE_ROOT / str(r.raw_path)
        if p.exists():
            dike_mal_cands.append({"sha256": str(r.sha256).lower(), "label": 1, "path": str(p), "architecture": "x86", "group_id": "dike_blind", "source": "dike_blind", "family": "mal", "split": "train", "cv_fold": 0, "is_legacy": False, "cell_weight": 1.0, "file_size": 0})
    dike_mal_ext = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for res in ex.map(_extract_cap, dike_mal_cands):
            if res["status"] == "SUCCESS":
                npz_p = STAGE1_DIR / f"{res['sha256']}.npz"
                if not npz_p.exists():
                    bgf._stage1_worker((res["sha256"], res["cfg_path"], str(npz_p)))
                dike_mal_ext.append(res)
    mal_hold_res = _score_list(dike_mal_ext) if dike_mal_ext else {}

    size_kb = round(sum(p.stat().st_size for p in MODELS_DIR.iterdir() if p.is_file()) / 1024.0, 1)
    rep = {
        "n_train": len(df),
        "by_source": df["source"].value_counts().to_dict(),
        "x64_excluded": True,
        "bundle_size_kb": size_kb,
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "cv_5fold_x86_only": {
            "rf_91d": _metrics(y_oof, oof["dz_rf"].to_numpy()),
            "reg_gbdt_91d": _metrics(y_oof, oof["dz_gbdt"].to_numpy()),
            "tree_ens_91d": _metrics(y_oof, oof["dz_tree_ens"].to_numpy()),
            "gnn_3hop": _metrics(y_oof, oof["dz_gnn"].to_numpy()),
            "hybrid_gnn_plus_trees": _metrics(y_oof, oof["dz_hybrid"].to_numpy()),
        },
        "source_fpr_hybrid_at_0": {
            src: round(float((g["dz_hybrid"] >= 0.0).mean()), 4)
            for src, g in oof[oof["y_true"] == 0].groupby("source")
        },
        "three_zone_hybrid": thr_hyb,
        "blind_code_bearing_x86_benign_holdout": ben_hold_res,
        "blind_dike_x86_malware_holdout": mal_hold_res,
    }
    OUT_JSON.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(json.dumps(rep, indent=2), flush=True)


if __name__ == "__main__":
    main()
