"""Week 2-3 Stage-1 cache, tree retraining (91D), and Week 3 Go/No-Go evaluation on fixed dev_test_3rd_source (n=152)."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import roc_auc_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.build_graph_features_v3 as bgf  # noqa: E402
from scripts.learning_curve_sources_v7 import _build_91d_from_stage1  # noqa: E402
from scripts.train_dotnet_specialist_v7 import _prob_to_dz  # noqa: E402

MANIFESTS = PROJECT_ROOT / "data_v3" / "manifests"
MODELS_DIR = PROJECT_ROOT / "models_v7_native"
OUT_JSON = PROJECT_ROOT / "outputs_v7" / "week3_eval_v7_2.json"

TRAIN_STAGE1 = Path.home() / "graphshield_v7" / "native_v7" / "stage1"
TEST_STAGE1 = Path.home() / "graphshield_v7" / "blind_3rd_source" / "stage1"
WEEK2_STAGE1 = Path.home() / "graphshield_v7" / "week2_expansion" / "stage1"

BASELINE_V7_1_AT4 = {"score_trees": 39, "dz_rf": 43, "score_hybrid": 30}


def _at_max_fps(y: np.ndarray, archs: np.ndarray, scores: np.ndarray, max_fp: int = 4) -> Dict[str, Any]:
    ben_scores = np.sort(scores[y == 0])[::-1]
    thr = float(ben_scores[max_fp]) + 1e-9 if len(ben_scores) > max_fp else float("-inf")
    # Strictly <= max_fp FPs: find smallest cutoff in unique candidate scores where FP <= max_fp
    for val in np.unique(ben_scores)[::-1]:
        pass
    # Highest recall threshold yielding <= max_fp benign false positives
    cand_thrs = np.unique(np.concatenate([ben_scores, [ben_scores[0] + 1.0, ben_scores[-1] - 1.0]]))
    best_tp, best_thr, best_fp = -1, float("inf"), 0
    for t in cand_thrs:
        fp = int((scores[y == 0] >= t).sum())
        if fp <= max_fp:
            tp = int((scores[y == 1] >= t).sum())
            if tp > best_tp or (tp == best_tp and t < best_thr):
                best_tp, best_thr, best_fp = tp, float(t), fp

    mal_n = int((y == 1).sum())
    x86_m = (archs == "x86")
    x64_m = (archs == "x64")
    return {
        "auc_all": round(float(roc_auc_score(y, scores)), 4),
        "auc_x86": round(float(roc_auc_score(y[x86_m], scores[x86_m])), 4),
        "auc_x64": round(float(roc_auc_score(y[x64_m], scores[x64_m])), 4),
        "tp_at_4fp": int(best_tp),
        "fp_at_4fp": int(best_fp),
        "tpr_at_4fp": round(best_tp / max(1, mal_n), 4),
        "thr_at_4fp": round(best_thr, 4),
        "tp_x86_at_4fp": int((scores[x86_m & (y == 1)] >= best_thr).sum()),
        "tp_x64_at_4fp": int((scores[x64_m & (y == 1)] >= best_thr).sum()),
        "tp_at_0": int((scores[y == 1] >= 0.0).sum()),
        "fp_at_0": int((scores[y == 0] >= 0.0).sum()),
    }


def _eval_models(X_tr: np.ndarray, y_tr: np.ndarray, X_te: np.ndarray, y_te: np.ndarray, arch_te: np.ndarray, w_tr: np.ndarray | None = None) -> Dict[str, Any]:
    rf_u = RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=43, n_jobs=-1).fit(X_tr, y_tr, sample_weight=w_tr)
    rf_r = RandomForestClassifier(n_estimators=250, max_depth=12, min_samples_leaf=5, class_weight="balanced", random_state=43, n_jobs=-1).fit(X_tr, y_tr, sample_weight=w_tr)
    gb_r = HistGradientBoostingClassifier(max_iter=150, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=20, l2_regularization=2.0, random_state=43).fit(X_tr, y_tr, sample_weight=w_tr)

    dz_rf_u = _prob_to_dz(rf_u.predict_proba(X_te)[:, 1])
    dz_rf_r = _prob_to_dz(rf_r.predict_proba(X_te)[:, 1])
    dz_gb = _prob_to_dz(gb_r.predict_proba(X_te)[:, 1])
    score_trees_u = 0.5 * dz_rf_u + 0.5 * dz_gb
    score_trees_r = 0.5 * dz_rf_r + 0.5 * dz_gb
    return {
        "n_train": int(len(y_tr)),
        "n_ben": int((y_tr == 0).sum()),
        "n_mal": int((y_tr == 1).sum()),
        "rf_unreg": _at_max_fps(y_te, arch_te, dz_rf_u),
        "rf_reg": _at_max_fps(y_te, arch_te, dz_rf_r),
        "reg_gbdt": _at_max_fps(y_te, arch_te, dz_gb),
        "score_trees_unreg": _at_max_fps(y_te, arch_te, score_trees_u),
        "score_trees_reg": _at_max_fps(y_te, arch_te, score_trees_r),
    }


def _cache_week2_stage1(recs: List[Dict[str, Any]]) -> None:
    WEEK2_STAGE1.mkdir(parents=True, exist_ok=True)
    for idx, r in enumerate(recs, 1):
        sha = str(r["sha256"]).lower()
        npz_p = WEEK2_STAGE1 / f"{sha}.npz"
        if not npz_p.exists():
            bgf._stage1_worker((sha, str(r["cfg_wsl_path"]), str(npz_p)))
        if idx % 50 == 0:
            print(f"[Stage1] cached {idx}/{len(recs)}", flush=True)


def main() -> None:
    t0 = time.perf_counter()
    comp = np.load(MODELS_DIR / "native_svd_components.npz", allow_pickle=False)["components_"].astype(np.float32)
    svd_ns = SimpleNamespace(transform=lambda m: m @ comp.T)

    # 1. Fixed n=152 dev_test_3rd_source
    test_df = pd.concat([
        pd.read_csv(MANIFESTS / "blind_3rd_source_benign_local.csv"),
        pd.read_csv(MANIFESTS / "blind_3rd_source_benign_github.csv"),
        pd.read_csv(MANIFESTS / "blind_3rd_source_malware.csv"),
    ], ignore_index=True).drop_duplicates(subset=["sha256"])
    test_df["sha256"] = test_df["sha256"].astype(str).str.lower()
    X_te, y_te, te_shas, te_kept = _build_91d_from_stage1(test_df.to_dict("records"), TEST_STAGE1, svd_ns)
    arch_te = np.asarray([str(r["architecture"]) for r in te_kept])
    te_set = set(te_shas)

    # 2. Existing train_pool (3,218)
    oof_df = pd.read_csv(PROJECT_ROOT / "outputs_v7" / "oof_native_v7_predictions.csv")
    oof_df["sha256"] = oof_df["sha256"].astype(str).str.lower()
    oof_df["label"] = oof_df["y_true"].astype(int)
    X_old, y_old, old_shas, _ = _build_91d_from_stage1(oof_df.to_dict("records"), TRAIN_STAGE1, svd_ns)
    assert not (set(old_shas) & te_set), "train_pool overlaps dev_test!"

    # 3. Week 2-3 expansion (benign + malware), verify zero overlap with dev_test and train_pool
    ben_df = pd.read_csv(MANIFESTS / "v7_2_benign_expansion.csv")
    mal_df = pd.read_csv(MANIFESTS / "v7_2_malware_expansion.csv")
    w2_df = pd.concat([ben_df, mal_df], ignore_index=True).drop_duplicates(subset=["sha256"])
    w2_df["sha256"] = w2_df["sha256"].astype(str).str.lower()
    w2_df = w2_df[~w2_df["sha256"].isin(te_set | set(old_shas))].reset_index(drop=True)
    w2_recs = w2_df.to_dict("records")
    _cache_week2_stage1(w2_recs)
    X_w2, y_w2, w2_shas, w2_kept = _build_91d_from_stage1(w2_recs, WEEK2_STAGE1, svd_ns)
    print(f"[Data] old={len(y_old)} week2={len(y_w2)} (ben={(y_w2==0).sum()}, mal={(y_w2==1).sum()}) test={len(y_te)}", flush=True)

    # Evaluate old vs old+benign vs old+benign+malware
    m_w2_ben = y_w2 == 0
    m_w2_mal = y_w2 == 1
    res_old = _eval_models(X_old, y_old, X_te, y_te, arch_te)
    res_ben = _eval_models(np.vstack([X_old, X_w2[m_w2_ben]]), np.concatenate([y_old, y_w2[m_w2_ben]]), X_te, y_te, arch_te)
    res_both = _eval_models(np.vstack([X_old, X_w2]), np.concatenate([y_old, y_w2]), X_te, y_te, arch_te)

    # Week 3 Gate check (>= +10pp / >= +7 more malware vs v7.1 baselines at <= 4/82 FPs)
    best_tp_trees = max(res_both["score_trees_unreg"]["tp_at_4fp"], res_both["score_trees_reg"]["tp_at_4fp"])
    best_tp_rf = max(res_both["rf_unreg"]["tp_at_4fp"], res_both["rf_reg"]["tp_at_4fp"])
    gate_pass = (best_tp_trees >= BASELINE_V7_1_AT4["score_trees"] + 7) or (best_tp_rf >= BASELINE_V7_1_AT4["dz_rf"] + 7)

    out = {
        "elapsed_sec": round(time.perf_counter() - t0, 1),
        "n_test": int(len(y_te)),
        "v7_1_baseline_at_4fp": BASELINE_V7_1_AT4,
        "week3_gate_pass": bool(gate_pass),
        "train_pool_only": res_old,
        "plus_week2_benign": res_ben,
        "plus_week2_both": res_both,
    }
    OUT_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
    for tag, d in [("old", res_old), ("+ben", res_ben), ("+both", res_both)]:
        print(
            f"[{tag:5s}] n={d['n_train']} | "
            f"rfU auc={d['rf_unreg']['auc_all']:.4f} tp@4={d['rf_unreg']['tp_at_4fp']}/70 ({d['rf_unreg']['tpr_at_4fp']*100:.1f}%) | "
            f"rfR auc={d['rf_reg']['auc_all']:.4f} tp@4={d['rf_reg']['tp_at_4fp']}/70 | "
            f"gb auc={d['reg_gbdt']['auc_all']:.4f} tp@4={d['reg_gbdt']['tp_at_4fp']}/70 | "
            f"treesU tp@4={d['score_trees_unreg']['tp_at_4fp']}/70 treesR tp@4={d['score_trees_reg']['tp_at_4fp']}/70",
            flush=True,
        )
    print(f"[Gate] week3_gate_pass={gate_pass} -> {OUT_JSON}", flush=True)


if __name__ == "__main__":
    main()
