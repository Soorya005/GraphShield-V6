"""
Step 2c (OOF GNN-embedding + 91D stacking) & Step 2d (5-fold GNN ensemble + spread abstention).

Reads checkpoints/embeddings saved by scripts/train_step2_gnn_v7_2.py without retraining GNNs:
  - 2c: Tests 3 minimal feature-fusion sets inside the exact same 5-fold CV (zero leakage into
        dev152 or across folds during PCA/tree fit), with unweighted and linker-weighted variants.
  - 2d: Aggregates 5-fold GNN predictions on the 152 dev files (mean logit, cross-fold spread/std)
        and measures spread-based abstention curves + hybrid GNN+trees combinations.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd
from sklearn.decomposition import PCA
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import balanced_accuracy_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.eval_week2_trees_v7_2 import _at_max_fps  # noqa: E402
from scripts.train_dotnet_specialist_v7 import _prob_to_dz  # noqa: E402
from scripts.train_step2_gnn_v7_2 import _balanced_linker_weights  # noqa: E402

WORK_ROOT = Path.home() / "graphshield_v7" / "step2_2a_1seed"
OOF_2A_CSV = PROJECT_ROOT / "outputs_v7" / "step2a_1seed_oof.csv"
DEV_PF_CSV = PROJECT_ROOT / "outputs_v7" / "step2a_1seed_dev152_perfold.csv"
OUT_JSON = PROJECT_ROOT / "outputs_v7" / "step2c_2d_eval.json"


def _auc_safe(y: np.ndarray, s: np.ndarray) -> float | None:
    if len(np.unique(y)) < 2:
        return None
    return round(float(roc_auc_score(y, s)), 4)


def _oof_summary(oof_df: pd.DataFrame, scores: np.ndarray) -> Dict[str, Any]:
    y = oof_df["y_true"].to_numpy(dtype=int)
    a = oof_df["architecture"].to_numpy()
    sb = oof_df["source_bucket"].to_numpy()
    pred = (scores >= 0.0).astype(int)
    ben, mal = y == 0, y == 1
    w2_mask = np.isin(sb, ["week2_benign", "week2_malware"])
    return {
        "auc_all": _auc_safe(y, scores),
        "auc_x86": _auc_safe(y[a == "x86"], scores[a == "x86"]),
        "auc_x64": _auc_safe(y[a == "x64"], scores[a == "x64"]),
        "auc_week2_280": _auc_safe(y[w2_mask], scores[w2_mask]),
        "auc_week2_x86": _auc_safe(y[w2_mask & (a == "x86")], scores[w2_mask & (a == "x86")]),
        "auc_week2_x64": _auc_safe(y[w2_mask & (a == "x64")], scores[w2_mask & (a == "x64")]),
        "bacc_at_0": round(float(balanced_accuracy_score(y, pred)), 4),
        "fpr_at_0": round(float(((pred == 1) & ben).sum() / max(1, int(ben.sum()))), 4),
        "tpr_at_0": round(float(((pred == 1) & mal).sum() / max(1, int(mal.sum()))), 4),
    }


def _eval_stack_variant(
    fold_data: List[Dict[str, Any]],
    oof_meta: pd.DataFrame,
    dev_meta: pd.DataFrame,
    feature_mode: str,
    use_weights: bool,
) -> Dict[str, Any]:
    oof_scores_rf = np.zeros(len(oof_meta), dtype=np.float64)
    oof_scores_gb = np.zeros(len(oof_meta), dtype=np.float64)
    dev_scores_rf = np.zeros((5, len(dev_meta)), dtype=np.float64)
    dev_scores_gb = np.zeros((5, len(dev_meta)), dtype=np.float64)

    for k in range(5):
        tr_idx = np.concatenate([fold_data[j]["oof_idx"] for j in range(5) if j != k])
        va_idx = fold_data[k]["oof_idx"]

        X91_tr = np.vstack([fold_data[j]["X_oof_91d"] for j in range(5) if j != k])
        Emb_tr = np.vstack([fold_data[j]["oof_emb"] for j in range(5) if j != k])
        Dz_tr = np.concatenate([fold_data[j]["dz_gnn_cal"] for j in range(5) if j != k])[:, None]
        y_tr = np.concatenate([fold_data[j]["y_oof"] for j in range(5) if j != k])

        X91_va = fold_data[k]["X_oof_91d"]
        Emb_va = fold_data[k]["oof_emb"]
        Dz_va = fold_data[k]["dz_gnn_cal"][:, None]

        X91_dev = fold_data[k]["X_dev_91d"]
        Emb_dev = fold_data[k]["dev_emb"]
        Dz_dev = fold_data[k]["dz_dev_cal"][:, None]

        if feature_mode == "raw_283d":
            X_tr = np.hstack([X91_tr, Emb_tr])
            X_va = np.hstack([X91_va, Emb_va])
            X_dev = np.hstack([X91_dev, Emb_dev])
        elif feature_mode == "pca32_123d":
            sc = StandardScaler().fit(Emb_tr)
            pca = PCA(n_components=32, random_state=43).fit(sc.transform(Emb_tr))
            X_tr = np.hstack([X91_tr, pca.transform(sc.transform(Emb_tr)).astype(np.float32)])
            X_va = np.hstack([X91_va, pca.transform(sc.transform(Emb_va)).astype(np.float32)])
            X_dev = np.hstack([X91_dev, pca.transform(sc.transform(Emb_dev)).astype(np.float32)])
        elif feature_mode == "logit_92d":
            X_tr = np.hstack([X91_tr, Dz_tr.astype(np.float32)])
            X_va = np.hstack([X91_va, Dz_va.astype(np.float32)])
            X_dev = np.hstack([X91_dev, Dz_dev.astype(np.float32)])
        else:
            raise ValueError(f"Unknown feature_mode={feature_mode}")

        sw = None
        if use_weights:
            tr_recs = oof_meta.iloc[tr_idx].to_dict("records")
            cw = _balanced_linker_weights(tr_recs)
            sw = np.asarray(
                [cw[(str(r["architecture"]), bool(r["is_older_or_other_linker"]), int(r["y_true"]))] for r in tr_recs],
                dtype=np.float32,
            )

        rf = RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=43 + k, n_jobs=-1)
        gb = HistGradientBoostingClassifier(
            max_iter=150, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=20,
            l2_regularization=2.0, random_state=43 + k,
        )
        rf.fit(X_tr, y_tr, sample_weight=sw)
        gb.fit(X_tr, y_tr, sample_weight=sw)

        oof_scores_rf[va_idx] = _prob_to_dz(rf.predict_proba(X_va)[:, 1])
        oof_scores_gb[va_idx] = _prob_to_dz(gb.predict_proba(X_va)[:, 1])
        dev_scores_rf[k] = _prob_to_dz(rf.predict_proba(X_dev)[:, 1])
        dev_scores_gb[k] = _prob_to_dz(gb.predict_proba(X_dev)[:, 1])

    oof_mix = 0.5 * oof_scores_rf + 0.5 * oof_scores_gb
    dev_rf_ens = dev_scores_rf.mean(axis=0)
    dev_gb_ens = dev_scores_gb.mean(axis=0)
    dev_mix_ens = 0.5 * dev_rf_ens + 0.5 * dev_gb_ens
    # Also ensure explicit core GNN blend with stacked trees
    oof_gnn_cal = oof_meta["dz_gnn_cal"].to_numpy(dtype=np.float64)
    dev_gnn_cal = np.vstack([fd["dz_dev_cal"] for fd in fold_data]).mean(axis=0)
    oof_core_blend = 0.25 * oof_gnn_cal + 0.75 * oof_mix
    dev_core_blend = 0.25 * dev_gnn_cal + 0.75 * dev_mix_ens

    y_d = dev_meta["y_true"].to_numpy(dtype=int)
    a_d = dev_meta["architecture"].to_numpy()
    return {
        "oof": {
            "stack_rf": _oof_summary(oof_meta, oof_scores_rf),
            "stack_gbdt": _oof_summary(oof_meta, oof_scores_gb),
            "stack_50_50": _oof_summary(oof_meta, oof_mix),
            "core_gnn25_stack75": _oof_summary(oof_meta, oof_core_blend),
        },
        "dev152_confirmation": {
            "stack_rf": _at_max_fps(y_d, a_d, dev_rf_ens, max_fp=4),
            "stack_gbdt": _at_max_fps(y_d, a_d, dev_gb_ens, max_fp=4),
            "stack_50_50": _at_max_fps(y_d, a_d, dev_mix_ens, max_fp=4),
            "core_gnn25_stack75": _at_max_fps(y_d, a_d, dev_core_blend, max_fp=4),
        },
    }


def _eval_step2d_ensemble_and_spread(dev_pf: pd.DataFrame) -> Dict[str, Any]:
    """Evaluate per-fold GNNs vs 5-fold GNN ensemble and cross-fold spread abstention."""
    per_fold = {}
    for k in range(5):
        sub = dev_pf[dev_pf["fold"] == k].sort_values("sha256")
        y = sub["y_true"].to_numpy(dtype=int)
        a = sub["architecture"].to_numpy()
        per_fold[f"fold{k}"] = _at_max_fps(y, a, sub["dz_gnn_cal"].to_numpy(dtype=np.float64), max_fp=4)

    piv_cal = dev_pf.pivot(index="sha256", columns="fold", values="dz_gnn_cal").sort_index()
    piv_raw = dev_pf.pivot(index="sha256", columns="fold", values="dz_gnn").sort_index()
    piv_rf = dev_pf.pivot(index="sha256", columns="fold", values="dz_rf_u").sort_index()
    piv_gb = dev_pf.pivot(index="sha256", columns="fold", values="dz_gbdt").sort_index()
    meta = dev_pf.drop_duplicates("sha256").set_index("sha256").loc[piv_cal.index]

    y = meta["y_true"].to_numpy(dtype=int)
    a = meta["architecture"].to_numpy()
    mean_cal = piv_cal.mean(axis=1).to_numpy(dtype=np.float64)
    mean_raw = piv_raw.mean(axis=1).to_numpy(dtype=np.float64)
    spread_cal = (piv_cal.max(axis=1) - piv_cal.min(axis=1)).to_numpy(dtype=np.float64)
    std_cal = piv_cal.std(axis=1).to_numpy(dtype=np.float64)
    trees_mean = (0.5 * piv_rf.mean(axis=1) + 0.5 * piv_gb.mean(axis=1)).to_numpy(dtype=np.float64)

    spread_abstain_curve = []
    for cutoff in (1.0, 1.5, 2.0, 2.5, 3.0, 4.0, None):
        if cutoff is None:
            keep = np.ones(len(y), dtype=bool)
        else:
            keep = spread_cal < cutoff
        ben_k = keep & (y == 0)
        mal_k = keep & (y == 1)
        # Check AUC on non-abstained slice & accepted rates @ threshold 0 and best <=4 FP
        sub_auc = _auc_safe(y[keep], mean_cal[keep]) if keep.any() else None
        # Accepted errors at fixed threshold 0
        acc_fp0 = int(((mean_cal >= 0.0) & ben_k).sum())
        acc_fn0 = int(((mean_cal < 0.0) & mal_k).sum())
        spread_abstain_curve.append({
            "spread_cutoff": cutoff,
            "coverage": round(float(keep.mean()), 4),
            "n_kept": int(keep.sum()),
            "n_kept_ben": int(ben_k.sum()),
            "n_kept_mal": int(mal_k.sum()),
            "auc_kept_gnn": sub_auc,
            "acc_fp_at_0": acc_fp0,
            "acc_fpr_at_0": round(acc_fp0 / max(1, int(ben_k.sum())), 4),
            "acc_tp_at_0": int(mal_k.sum()) - acc_fn0,
            "acc_fn_at_0": acc_fn0,
            "acc_tpr_at_0": round((int(mal_k.sum()) - acc_fn0) / max(1, int(mal_k.sum())), 4),
        })

    hybrid_sweeps = {}
    for w_g in (0.10, 0.20, 0.25, 0.35, 0.50, 1.0):
        score = w_g * mean_cal + (1.0 - w_g) * trees_mean
        hybrid_sweeps[f"w_gnn_{w_g:.2f}"] = _at_max_fps(y, a, score, max_fp=4)

    return {
        "per_fold_gnn": per_fold,
        "ens5_gnn_raw": _at_max_fps(y, a, mean_raw, max_fp=4),
        "ens5_gnn_cal": _at_max_fps(y, a, mean_cal, max_fp=4),
        "spread_stats": {
            "benign_median": round(float(np.median(spread_cal[y == 0])), 4),
            "benign_p90": round(float(np.quantile(spread_cal[y == 0], 0.90)), 4),
            "malware_median": round(float(np.median(spread_cal[y == 1])), 4),
            "malware_p90": round(float(np.quantile(spread_cal[y == 1], 0.90)), 4),
            "std_benign_median": round(float(np.median(std_cal[y == 0])), 4),
            "std_malware_median": round(float(np.median(std_cal[y == 1])), 4),
        },
        "spread_abstention_curve_at_0": spread_abstain_curve,
        "hybrid_weight_sweep": hybrid_sweeps,
    }


def main() -> None:
    t0 = time.perf_counter()
    oof_meta = pd.read_csv(OOF_2A_CSV)
    oof_meta["sha256"] = oof_meta["sha256"].astype(str).str.lower()
    oof_meta["label"] = oof_meta["y_true"].astype(int)
    dev_pf = pd.read_csv(DEV_PF_CSV)
    dev_pf["sha256"] = dev_pf["sha256"].astype(str).str.lower()

    # Map oof_meta row positions aligned to fold{k}_stack.npz
    pos_map = {s: i for i, s in enumerate(oof_meta["sha256"])}
    dev_meta = dev_pf[dev_pf["fold"] == 0].sort_values("sha256").reset_index(drop=True)
    dev_order = {s: i for i, s in enumerate(dev_meta["sha256"])}

    fold_data: List[Dict[str, Any]] = []
    for k in range(5):
        fdir = WORK_ROOT / f"fold{k}"
        st = np.load(fdir / f"fold{k}_stack.npz", allow_pickle=False)
        f_oof = pd.read_csv(fdir / f"fold{k}_oof.csv")
        f_oof["sha256"] = f_oof["sha256"].astype(str).str.lower()
        f_dev = pd.read_csv(fdir / f"fold{k}_dev152.csv")
        f_dev["sha256"] = f_dev["sha256"].astype(str).str.lower()

        o_shas = [str(s).lower() for s in st["oof_shas"]]
        d_shas = [str(s).lower() for s in st["dev_shas"]]
        # Reorder dev to canonical sorted sha256 order
        d_perm = np.argsort(d_shas)
        assert [d_shas[i] for i in d_perm] == list(dev_meta["sha256"]), f"Dev SHA mismatch fold {k}"

        f_oof_idx = f_oof.set_index("sha256").loc[o_shas]
        f_dev_idx = f_dev.set_index("sha256").loc[[d_shas[i] for i in d_perm]]

        fold_data.append({
            "oof_idx": np.asarray([pos_map[s] for s in o_shas], dtype=np.int64),
            "X_oof_91d": st["X_oof_91d"].astype(np.float32),
            "oof_emb": st["oof_emb"].astype(np.float32),
            "y_oof": st["y_oof"].astype(int),
            "dz_gnn_cal": f_oof_idx["dz_gnn_cal"].to_numpy(dtype=np.float64),
            "X_dev_91d": st["X_dev_91d"][d_perm].astype(np.float32),
            "dev_emb": st["dev_emb"][d_perm].astype(np.float32),
            "dz_dev_cal": f_dev_idx["dz_gnn_cal"].to_numpy(dtype=np.float64),
        })

    step2c = {}
    variants = [
        ("pca32_123d", False),
        ("pca32_123d", True),
        ("raw_283d", False),
        ("raw_283d", True),
        ("logit_92d", False),
        ("logit_92d", True),
    ]
    for mode, use_w in variants:
        tag = f"{mode}_{'weighted' if use_w else 'unweighted'}"
        print(f"[2c] Running {tag}...", flush=True)
        step2c[tag] = _eval_stack_variant(fold_data, oof_meta, dev_meta, mode, use_w)

    print("[2d] Evaluating 5-fold GNN ensemble and spread abstention...", flush=True)
    step2d = _eval_step2d_ensemble_and_spread(dev_pf)

    out = {
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "variants_tried_2c": len(variants),
        "step2c_stacking": step2c,
        "step2d_ensemble_spread": step2d,
    }
    OUT_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("[2c/2d] DONE ->", OUT_JSON, flush=True)
    for tag, res in step2c.items():
        print(
            f"[2c {tag:22s}] OOF AUC rf={res['oof']['stack_rf']['auc_all']:.4f} "
            f"gb={res['oof']['stack_gbdt']['auc_all']:.4f} mix={res['oof']['stack_50_50']['auc_all']:.4f} | "
            f"dev152 tp@4fp: rf={res['dev152_confirmation']['stack_rf']['tp_at_4fp']}/70 "
            f"gb={res['dev152_confirmation']['stack_gbdt']['tp_at_4fp']}/70 "
            f"mix={res['dev152_confirmation']['stack_50_50']['tp_at_4fp']}/70 "
            f"core25={res['dev152_confirmation']['core_gnn25_stack75']['tp_at_4fp']}/70",
            flush=True,
        )
    print(
        f"[2d] GNN ens5_cal AUC={step2d['ens5_gnn_cal']['auc_all']:.4f} "
        f"tp@4fp={step2d['ens5_gnn_cal']['tp_at_4fp']}/70 | best hybrid={max((k, v['tp_at_4fp'], v['auc_all']) for k, v in step2d['hybrid_weight_sweep'].items())}",
        flush=True,
    )


if __name__ == "__main__":
    main()
