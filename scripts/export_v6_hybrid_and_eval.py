"""
Export Fold-0 3-seed 91D HGBT models (pickle-free .npz) for v6 Hybrid and evaluate on external_test_v6.

Strictly reproduces Fold-0 HGBT training from scripts/eval_v6_hybrid_5fold_oof.py (external_test_v6
quarantined out of training/val/weight-selection), saves models_v6/v6_gbdt_91d_seed{43,44,45}.npz +
models_v6/v6_hybrid_meta.json, and scores external_test_v6 using the OOF operating points from
outputs_v6/v6_hybrid_5fold_oof_eval.json.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.train_production_v3 as tp3  # noqa: E402
from scripts.benchmark_v6_stronger_gnn import _pure_graph_features  # noqa: E402
from scripts.eval_v6_hybrid_5fold_oof import _select_blend_weight  # noqa: E402
from scripts.eval_v6_oof_and_external import eval_with_op, score_split_ensemble  # noqa: E402
from scripts.train_v4_uniform import _install_v4_training_cap, cap_ms_os_recs  # noqa: E402
from scripts.train_v6_uniform import (  # noqa: E402
    MODELS_V6_DIR,
    OUTPUTS_V6_DIR,
    SPLITS_V6,
    SVD_V6_PATH,
    VALID_STATUSES,
    _assert_v6_protocol_and_quarantine,
    _bind_v6_stage1_dir,
)
from src.models.tree_bundle import export_sklearn_hgbt  # noqa: E402

SEEDS = [43, 44, 45]
OUT_JSON = OUTPUTS_V6_DIR / "v6_hybrid_external_eval.json"


def _apply_hybrid_blend(df: pd.DataFrame, X_feat: np.ndarray, gbdts: Dict[int, Any], weights: Dict[int, float]) -> pd.DataFrame:
    out = df.copy()
    dz_seeds = []
    for s in SEEDS:
        p = np.clip(gbdts[s].predict_proba_pos(X_feat), 1e-6, 1.0 - 1e-6)
        dz_gb = np.log(p / (1.0 - p))
        dz_gnn = out[f"dz_{s}"].to_numpy(dtype=np.float64)
        w = weights[s]
        dz_h = w * dz_gnn + (1.0 - w) * dz_gb
        out[f"hyb_dz_{s}"] = dz_h
        dz_seeds.append(dz_h)
    mat = np.column_stack(dz_seeds)
    out["mean_dz"] = mat.mean(axis=1)
    out["seed_spread"] = mat.max(axis=1) - mat.min(axis=1)
    return out


def main() -> None:
    _bind_v6_stage1_dir()
    splits_df = pd.read_csv(SPLITS_V6, low_memory=False)
    splits_df["sha256"] = splits_df["sha256"].astype(str).str.lower()
    valid = _assert_v6_protocol_and_quarantine(splits_df)
    _install_v4_training_cap(valid, 280)

    cv_df = valid[valid["split"].isin(["train", "val", "test"])].copy()
    cv_recs = cv_df.to_dict(orient="records")
    quar_shas = set(splits_df.loc[~splits_df["split"].isin(["train", "val", "test"]), "sha256"])
    rec_by_sha = {str(r["sha256"]).lower(): r for r in cv_recs}
    all_cv_shas = set(rec_by_sha.keys())

    val_seed_dfs, te_seed_dfs = {}, {}
    for s in SEEDS:
        vdf = pd.read_csv(OUTPUTS_V6_DIR / f"oof_val_fold_0_seed{s}.csv")
        tdf = pd.read_csv(OUTPUTS_V6_DIR / f"oof_test_fold_0_seed{s}.csv")
        vdf["sha_l"] = vdf["sha256"].astype(str).str.lower()
        tdf["sha_l"] = tdf["sha256"].astype(str).str.lower()
        val_seed_dfs[s], te_seed_dfs[s] = vdf, tdf

    val_shas = set(val_seed_dfs[43]["sha_l"])
    test_shas = set(te_seed_dfs[43]["sha_l"])
    assert not ((val_shas | test_shas) & quar_shas)
    tr_base_shas = sorted(all_cv_shas - val_shas - test_shas)

    svd = joblib.load(SVD_V6_PATH)
    X_cv, _ = _pure_graph_features(cv_recs, svd)
    sha_to_idx = {str(r["sha256"]).lower(): i for i, r in enumerate(cv_recs)}
    val_shas_list = list(val_seed_dfs[43]["sha_l"])
    X_va = X_cv[[sha_to_idx[h] for h in val_shas_list]]

    portable_gbdts: Dict[int, Any] = {}
    val_weights: Dict[int, float] = {}
    MODELS_V6_DIR.mkdir(parents=True, exist_ok=True)
    for s in SEEDS:
        tr_recs = cap_ms_os_recs(tp3._cap_cobaltstrike_recs([rec_by_sha[h] for h in tr_base_shas], 60, seed=s), 280, seed=s)
        X_tr = X_cv[[sha_to_idx[str(r["sha256"]).lower()] for r in tr_recs]]
        y_tr = np.asarray([int(r["label"]) for r in tr_recs], dtype=int)
        cell_w = tp3._compute_cell_weights_recs(tr_recs)
        w_tr = np.asarray([cell_w.get((str(r["architecture"]), int(r["label"])), 1.0) for r in tr_recs], dtype=np.float32)

        gbdt = HistGradientBoostingClassifier(
            max_iter=250, learning_rate=0.05, max_leaf_nodes=31, min_samples_leaf=20, random_state=s
        ).fit(X_tr, y_tr, sample_weight=w_tr)
        port = export_sklearn_hgbt(gbdt)
        out_npz = MODELS_V6_DIR / f"v6_gbdt_91d_seed{s}.npz"
        port.save_npz(out_npz)
        max_diff = float(np.max(np.abs(gbdt.predict_proba(X_va)[:, 1] - port.predict_proba_pos(X_va))))
        assert max_diff < 1e-5, f"Bit-parity error: {max_diff}"

        p_va = np.clip(port.predict_proba_pos(X_va), 1e-6, 1.0 - 1e-6)
        va_g_map = dict(zip(val_shas_list, np.log(p_va / (1.0 - p_va))))
        vdf = val_seed_dfs[s]
        va_g_aligned = np.asarray([va_g_map[h] for h in vdf["sha_l"]], dtype=np.float64)
        va_gnn = vdf["raw_logit_diff"].to_numpy(dtype=np.float64)
        w_gnn = _select_blend_weight(vdf["y_true"].to_numpy(dtype=int), va_gnn, va_g_aligned)
        portable_gbdts[s] = port
        val_weights[s] = w_gnn

    # Load OOF operating points already selected strictly on v6_cv
    hyb_oof = json.loads((OUTPUTS_V6_DIR / "v6_hybrid_5fold_oof_eval.json").read_text(encoding="utf-8"))
    op_hyb = {
        arch: {"selected_operating_point": hyb_oof["crossfit_3zone_comparison"]["hybrid_v6_3hop_plus_gbdt"][arch]["selected_operating_point"]}
        for arch in ("x86", "x64")
    }

    ext_gnn = score_split_ensemble(splits_df, "external_test_v6", svd)
    ext_recs = [r for r in splits_df.to_dict(orient="records") if r["split"] == "external_test_v6" and r["extraction_status"] in VALID_STATUSES]
    ext_shas = [str(r["sha256"]).lower() for r in ext_recs]
    X_ext_raw, _ = _pure_graph_features(ext_recs, svd)
    ext_map = {h: i for i, h in enumerate(ext_shas)}
    X_ext = X_ext_raw[[ext_map[h] for h in ext_gnn["sha_l"]]]
    ext_hyb = _apply_hybrid_blend(ext_gnn, X_ext, portable_gbdts, val_weights)

    hyb_eval = eval_with_op(ext_hyb, op_hyb, bootstrap=True)
    y_ext = ext_hyb["y_true"].to_numpy(dtype=int)
    direct_gnn_auc = round(float(roc_auc_score(y_ext, ext_gnn["mean_dz"])), 4)
    direct_hyb_auc = round(float(roc_auc_score(y_ext, ext_hyb["mean_dz"])), 4)

    mean_w = round(float(np.mean(list(val_weights.values()))), 4)
    meta = {
        "fold": 0,
        "val_gnn_weights": val_weights,
        "mean_val_gnn_weight": mean_w,
        "thresholds_by_arch": {a: {"low": op_hyb[a]["selected_operating_point"]["low"], "high": op_hyb[a]["selected_operating_point"]["high"]} for a in ("x86", "x64")},
        "spread_cutoffs_by_arch": {a: op_hyb[a]["selected_operating_point"]["spread_cutoff"] for a in ("x86", "x64")},
    }
    (MODELS_V6_DIR / "v6_hybrid_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    rep = {
        "meta": meta,
        "external_test_v6_gnn_auc": direct_gnn_auc,
        "external_test_v6_hybrid_auc": direct_hyb_auc,
        "external_test_v6_hybrid": hyb_eval,
    }
    OUT_JSON.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(json.dumps(rep, indent=2), flush=True)


if __name__ == "__main__":
    main()
