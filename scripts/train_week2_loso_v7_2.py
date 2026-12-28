"""
Step 2 (Item 2 & 3): Week2 Leave-Source-Out (LOSO) on n=3,218 train vs n=280 week2 held-out.

Holds out all 280 week2 binaries (142 benign, 138 malware), checks every
(architecture, toolchain_tag, label) training cell, trains 1-seed ImprovedGraphShield
(exact Step 2a settings: 15 epochs, patience=4, linker-balanced weights) + 91D RF_u/GBDT
on n=3,218, fits single-split stacker C3 strictly on the group-disjoint val split (no leakage),
evaluates frozen candidates C1/C2/C3 + standalone models on week2 and dev152, and saves
checkpoints + held-out predictions to outputs_v7/week2_loso_eval.json.
"""
from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import roc_auc_score
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.benchmark_public_models_v5 as bpm  # noqa: E402
import scripts.build_graph_features_v3 as bgf  # noqa: E402
import scripts.train_production_v3 as tp3  # noqa: E402
from scripts.eval_week2_trees_v7_2 import _at_max_fps  # noqa: E402
from scripts.train_dotnet_specialist_v7 import _extract_91d, _prob_to_dz  # noqa: E402
from scripts.train_step2_gnn_v7_2 import (  # noqa: E402
    CORPUS_CSV,
    STAGE1_LINK_DIR,
    WeightedGraphDiskDataset,
    _balanced_linker_weights,
    _ensure_stage1_links,
    _load_dev152,
    _load_or_build_corpus,
    _predict_gnn_with_emb,
    _split_train_val_group_disjoint,
)
from src.models.improved_graphsage import ImprovedGraphShield  # noqa: E402
from src.models.tree_bundle import export_sklearn_hgbt, export_sklearn_rf  # noqa: E402

WORK_DIR = Path.home() / "graphshield_v7" / "step2_week2_loso"
OUT_JSON = PROJECT_ROOT / "outputs_v7" / "week2_loso_eval.json"
OUT_W2_CSV = PROJECT_ROOT / "outputs_v7" / "week2_loso_heldout_preds.csv"
OUT_DEV_CSV = PROJECT_ROOT / "outputs_v7" / "week2_loso_dev152_preds.csv"

CANDIDATES_GNN_WEIGHT = {"C1_trees_dz": 0.0, "C2_gnn10_trees90": 0.10, "C3_stack_92d": 0.50}


def _auc_safe(y: np.ndarray, s: np.ndarray) -> float | None:
    if len(np.unique(y)) < 2:
        return None
    return round(float(roc_auc_score(y, s)), 4)


def _eval_at_fpr_caps(y: np.ndarray, archs: np.ndarray, scores: np.ndarray) -> Dict[str, Any]:
    n_ben = int((y == 0).sum())
    n_mal = int((y == 1).sum())
    max_fp_2pct = int(np.floor(0.02 * n_ben))
    max_fp_5pct = int(np.floor(0.05 * n_ben))
    m2 = _at_max_fps(y, archs, scores, max_fp=max_fp_2pct)
    m5 = _at_max_fps(y, archs, scores, max_fp=max_fp_5pct)

    # Thresholds for 3-zone triage on source-held-out week2 predictions:
    # high: <= 2% benign FP (m2['thr_at_4fp']), low: <= 3% malware false-BENIGN rate
    high_thr = float(m2["thr_at_4fp"])
    mal_scores = np.sort(scores[y == 1])
    low_thr = float(np.quantile(mal_scores, 0.03)) if len(mal_scores) else 0.0
    if low_thr > high_thr:
        low_thr = high_thr

    v_3way = np.where(scores >= high_thr, "MALWARE", np.where(scores < low_thr, "BENIGN", "REVIEW"))
    ben_m = y == 0
    mal_m = y == 1
    ben_cert = float((v_3way[ben_m] == "BENIGN").mean())
    false_mal_3way = float((v_3way[ben_m] == "MALWARE").mean())
    false_ben_3way = float((v_3way[mal_m] == "BENIGN").mean())
    mal_det_3way = float((v_3way[mal_m] == "MALWARE").mean())
    rev_rate = float((v_3way == "REVIEW").mean())

    # Forced two-way at optimal balanced midpoint / threshold 0 and high_thr
    p0 = (scores >= 0.0).astype(int)
    return {
        "auc_all": m2["auc_all"],
        "auc_x86": m2["auc_x86"],
        "auc_x64": m2["auc_x64"],
        "max_fp_2pct": max_fp_2pct,
        "tp_at_2pct_fpr": int(m2["tp_at_4fp"]),
        "fp_at_2pct_fpr": int(m2["fp_at_4fp"]),
        "tpr_at_2pct_fpr": float(m2["tpr_at_4fp"]),
        "tp_x86_at_2pct_fpr": int(m2["tp_x86_at_4fp"]),
        "tp_x64_at_2pct_fpr": int(m2["tp_x64_at_4fp"]),
        "thr_2pct_fpr": high_thr,
        "max_fp_5pct": max_fp_5pct,
        "tp_at_5pct_fpr": int(m5["tp_at_4fp"]),
        "fp_at_5pct_fpr": int(m5["fp_at_4fp"]),
        "tpr_at_5pct_fpr": float(m5["tpr_at_4fp"]),
        "three_way": {
            "low_thr": round(low_thr, 4),
            "high_thr": round(high_thr, 4),
            "false_mal_ben_pct": round(false_mal_3way, 4),
            "false_ben_mal_pct": round(false_ben_3way, 4),
            "ben_cert_pct": round(ben_cert, 4),
            "mal_det_pct": round(mal_det_3way, 4),
            "uncertain_pct": round(rev_rate, 4),
        },
        "forced_2way_at_0": {
            "fpr": round(float((p0[ben_m] == 1).mean()), 4),
            "fnr": round(float((p0[mal_m] == 0).mean()), 4),
            "tpr": round(float((p0[mal_m] == 1).mean()), 4),
        },
    }


def _cell_audit(tr_df: pd.DataFrame, te_df: pd.DataFrame) -> Dict[str, Any]:
    ct_tr = tr_df.groupby(["architecture", "toolchain_tag", "label"]).size().unstack(fill_value=0)
    ct_te = te_df.groupby(["architecture", "toolchain_tag", "label"]).size().unstack(fill_value=0)
    starved = []
    populated_both = []
    for (arch, tc), row in ct_tr.iterrows():
        n0, n1 = int(row.get(0, 0)), int(row.get(1, 0))
        te_n0 = int(ct_te.loc[(arch, tc)].get(0, 0)) if (arch, tc) in ct_te.index else 0
        te_n1 = int(ct_te.loc[(arch, tc)].get(1, 0)) if (arch, tc) in ct_te.index else 0
        entry = {"arch": arch, "toolchain": tc, "tr_ben": n0, "tr_mal": n1, "te_ben": te_n0, "te_mal": te_n1}
        if n0 == 0 or n1 == 0:
            starved.append(entry)
        else:
            populated_both.append(entry)
    return {"populated_both_classes": populated_both, "starved_in_train": starved}


def main(seed: int = 43) -> None:
    t0 = time.perf_counter()
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    s2_dir = WORK_DIR / "_tmp_stage2"
    shutil.rmtree(s2_dir, ignore_errors=True)
    s2_dir.mkdir(parents=True, exist_ok=True)

    dev_df = _load_dev152()
    corp_df = _load_or_build_corpus(set(dev_df["sha256"]))
    _ensure_stage1_links(list(corp_df["sha256"]) + list(dev_df["sha256"]))
    bgf.STAGE1_DIR = STAGE1_LINK_DIR
    tp3.STAGE1_DIR = STAGE1_LINK_DIR

    is_w2 = corp_df["source_bucket"].isin(["week2_benign", "week2_malware"])
    tr_df = corp_df[~is_w2].reset_index(drop=True)
    w2_df = corp_df[is_w2].reset_index(drop=True)
    assert len(tr_df) == 3218 and len(w2_df) == 280 and len(dev_df) == 152

    tr_recs = tr_df.to_dict(orient="records")
    w2_recs = w2_df.to_dict(orient="records")
    dev_recs = dev_df.to_dict(orient="records")
    assert not ({r["sha256"] for r in tr_recs} & {r["sha256"] for r in w2_recs})
    assert not ({r["sha256"] for r in tr_recs} & {r["sha256"] for r in dev_recs})

    cell_audit = _cell_audit(tr_df, w2_df)
    print(f"[LOSO] Train={len(tr_recs)}, Week2={len(w2_recs)}, Dev152={len(dev_recs)} | starved={len(cell_audit['starved_in_train'])}", flush=True)

    tr_sub, va_recs = _split_train_val_group_disjoint(tr_recs, fold=0)
    assert not ({r["group_id"] for r in tr_sub} & {r["group_id"] for r in va_recs}), "Val group leakage!"

    cell_w = _balanced_linker_weights(tr_recs)
    sha_weights = {
        str(r["sha256"]).lower(): float(
            cell_w.get((str(r["architecture"]), bool(r["is_older_or_other_linker"]), int(r["label"])), 1.0)
        )
        for r in tr_recs
    }

    svd = bgf.fit_svd_from_stage1([r["sha256"] for r in tr_sub], max_nodes_per_graph=500)
    np.savez_compressed(WORK_DIR / "loso_svd.npz", components_=svd.components_.astype(np.float32))

    tr_full_ds = WeightedGraphDiskDataset(tr_recs, s2_dir, svd=svd, sha_weights=sha_weights)
    tr_sub_ds = WeightedGraphDiskDataset(tr_sub, s2_dir, svd=svd, sha_weights=sha_weights)
    va_ds = WeightedGraphDiskDataset(va_recs, s2_dir, svd=svd, sha_weights=sha_weights)
    w2_ds = WeightedGraphDiskDataset(w2_recs, s2_dir, svd=svd, sha_weights=None)
    dev_ds = WeightedGraphDiskDataset(dev_recs, s2_dir, svd=svd, sha_weights=None)

    X_tr_91, y_tr_91, tr_shas_91 = _extract_91d(tr_full_ds)
    X_va_91, y_va_91, va_shas_91 = _extract_91d(va_ds)
    X_w2_91, y_w2_91, w2_shas_91 = _extract_91d(w2_ds)
    X_dev_91, y_dev_91, dev_shas_91 = _extract_91d(dev_ds)
    w_tr = np.asarray([sha_weights.get(h, 1.0) for h in tr_shas_91], dtype=np.float32)

    rf_u = RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=seed, n_jobs=-1).fit(X_tr_91, y_tr_91, sample_weight=w_tr)
    gb = HistGradientBoostingClassifier(
        max_iter=150, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=20,
        l2_regularization=2.0, random_state=seed,
    ).fit(X_tr_91, y_tr_91, sample_weight=w_tr)
    export_sklearn_rf(rf_u).save_npz(WORK_DIR / "loso_rf_u.npz")
    export_sklearn_hgbt(gb).save_npz(WORK_DIR / "loso_gbdt.npz")

    for i in range(len(va_ds)):
        _ = va_ds[i]

    tp3._set_seed(seed)
    model = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
    device = torch.device("cpu")
    print(f"[LOSO] Training GNN (tr_sub={len(tr_sub_ds)}, va={len(va_ds)})...", flush=True)
    model, scaler, train_stats = bpm._train_gnn_model(
        model,
        DataLoader(tr_sub_ds, batch_size=4, shuffle=True, num_workers=0),
        DataLoader(va_ds, batch_size=4, shuffle=False, num_workers=0),
        epochs=15, lr=1e-3, batch_size=4, grad_accum=4, patience=4, device=device,
    )
    torch.save(model.state_dict(), WORK_DIR / "loso_gnn.pt")
    torch.save(scaler.state_dict(), WORK_DIR / "loso_scaler.pt")

    v_shas, v_rdz, v_cdz, _, _ = _predict_gnn_with_emb(model, scaler, va_ds, device)
    w_shas, w_rdz, w_cdz, w_cprob, _ = _predict_gnn_with_emb(model, scaler, w2_ds, device)
    d_shas, d_rdz, d_cdz, d_cprob, _ = _predict_gnn_with_emb(model, scaler, dev_ds, device)
    assert v_shas == va_shas_91 and w_shas == w2_shas_91 and d_shas == dev_shas_91

    # Single-split C3 stacker fit strictly on group-disjoint val split (no GNN weight leakage)
    X_va_92 = np.hstack([X_va_91, v_cdz[:, None].astype(np.float32)])
    X_w2_92 = np.hstack([X_w2_91, w_cdz[:, None].astype(np.float32)])
    X_dev_92 = np.hstack([X_dev_91, d_cdz[:, None].astype(np.float32)])
    stk_rf = RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=seed, n_jobs=-1).fit(X_va_92, y_va_91)
    stk_gb = HistGradientBoostingClassifier(
        max_iter=150, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=20,
        l2_regularization=2.0, random_state=seed,
    ).fit(X_va_92, y_va_91)
    export_sklearn_rf(stk_rf).save_npz(WORK_DIR / "loso_stack_rf.npz")
    export_sklearn_hgbt(stk_gb).save_npz(WORK_DIR / "loso_stack_gbdt.npz")

    def _build_pred_df(recs: List[Dict[str, Any]], X91: np.ndarray, X92: np.ndarray, shas: List[str], ys: np.ndarray, rdz: np.ndarray, cdz: np.ndarray) -> pd.DataFrame:
        z_rf = _prob_to_dz(rf_u.predict_proba(X91)[:, 1])
        z_gb = _prob_to_dz(gb.predict_proba(X91)[:, 1])
        c1 = 0.5 * z_rf + 0.5 * z_gb
        c2 = 0.10 * cdz + 0.90 * c1
        s_rf = _prob_to_dz(stk_rf.predict_proba(X92)[:, 1])
        s_gb = _prob_to_dz(stk_gb.predict_proba(X92)[:, 1])
        c3 = 0.5 * s_rf + 0.5 * s_gb
        meta = {str(r["sha256"]).lower(): r for r in recs}
        rows = []
        for idx, sha in enumerate(shas):
            m = meta[sha]
            rows.append({
                "sha256": sha, "y_true": int(ys[idx]), "architecture": m["architecture"],
                "source": m["source"], "toolchain_tag": m["toolchain_tag"],
                "family": m.get("family", ""), "vendor_group": m.get("vendor_group", ""),
                "dz_gnn": float(rdz[idx]), "dz_gnn_cal": float(cdz[idx]),
                "dz_rf_u": float(z_rf[idx]), "dz_gbdt": float(z_gb[idx]),
                "C1_trees_dz": float(c1[idx]), "C2_gnn10_trees90": float(c2[idx]), "C3_stack_92d": float(c3[idx]),
            })
        return pd.DataFrame(rows)

    w2_pred = _build_pred_df(w2_recs, X_w2_91, X_w2_92, w_shas, y_w2_91, w_rdz, w_cdz)
    dev_pred = _build_pred_df(dev_recs, X_dev_91, X_dev_92, d_shas, y_dev_91, d_rdz, d_cdz)
    w2_pred.to_csv(OUT_W2_CSV, index=False)
    dev_pred.to_csv(OUT_DEV_CSV, index=False)

    models_cols = ["dz_gnn_cal", "dz_rf_u", "dz_gbdt", "C1_trees_dz", "C2_gnn10_trees90", "C3_stack_92d"]
    y_w2 = w2_pred["y_true"].to_numpy(int)
    a_w2 = w2_pred["architecture"].to_numpy()
    y_dv = dev_pred["y_true"].to_numpy(int)
    a_dv = dev_pred["architecture"].to_numpy()

    w2_metrics = {c: _eval_at_fpr_caps(y_w2, a_w2, w2_pred[c].to_numpy(float)) for c in models_cols}
    dev_metrics = {c: _eval_at_fpr_caps(y_dv, a_dv, dev_pred[c].to_numpy(float)) for c in models_cols}
    # Also record dev152 at <= 4/82 FPs (exact matched step2a cap)
    dev_at4 = {c: _at_max_fps(y_dv, a_dv, dev_pred[c].to_numpy(float), max_fp=4) for c in models_cols}

    # Frozen selection rule on week2 LOSO: max tp_at_2pct_fpr, ties -> larger GNN weight
    cands = ["C1_trees_dz", "C2_gnn10_trees90", "C3_stack_92d"]
    winner = max(cands, key=lambda c: (w2_metrics[c]["tp_at_2pct_fpr"], CANDIDATES_GNN_WEIGHT[c]))

    out = {
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "n_train": int(len(tr_df)),
        "n_tr_sub": int(len(tr_sub)),
        "n_va_stack": int(len(va_recs)),
        "n_week2": int(len(w2_df)),
        "n_dev152": int(len(dev_df)),
        "train_stats": train_stats,
        "cell_audit": cell_audit,
        "week2_heldout": w2_metrics,
        "dev152_confirmation": dev_metrics,
        "dev152_at_4fp": dev_at4,
        "frozen_selection_rule": "max tp_at_2pct_fpr on week2 LOSO; ties -> larger GNN weight",
        "selected_candidate": winner,
    }
    OUT_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
    shutil.rmtree(s2_dir, ignore_errors=True)
    print(f"[LOSO] DONE in {out['elapsed_s']}s | WINNER={winner}", flush=True)
    for c in models_cols:
        wm, dm4 = w2_metrics[c], dev_at4[c]
        print(
            f"  {c:18s} | week2 AUC={wm['auc_all']:.4f} (x86={wm['auc_x86']:.4f} x64={wm['auc_x64']:.4f}) "
            f"tp@2%={wm['tp_at_2pct_fpr']}/138 (fp={wm['fp_at_2pct_fpr']}/142) tp@5%={wm['tp_at_5pct_fpr']}/138 | "
            f"dev152 AUC={dm4['auc_all']:.4f} tp@4fp={dm4['tp_at_4fp']}/70",
            flush=True,
        )


if __name__ == "__main__":
    main()
