"""
Step 2a (1-seed 5-fold Group-Disjoint CV on n=3,498 uniform Capstone pool).

Trains ImprovedGraphShield (3-hop, hidden=64, epochs=15, patience=4, linker-balanced
weights properly wired via sha256 sample_weight) alongside 91D RF & GBDT baselines
for apples-to-apples OOF, per-source-bucket, and 152-file dev confirmation.
Resumes cleanly at fold granularity via per-fold DONE markers and saves fold checkpoints,
OOF + dev penultimate 192D embeddings (for Step 2c stacking), and per-fold 152-dev
predictions (for Step 2d 5-fold ensemble & spread abstention).
"""
from __future__ import annotations

import argparse
from collections import Counter
import gc
import json
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd
import torch
import torch.nn.functional as F
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import balanced_accuracy_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.benchmark_public_models_v5 as bpm  # noqa: E402
import scripts.build_graph_features_v3 as bgf  # noqa: E402
import scripts.train_production_v3 as tp3  # noqa: E402
from scripts.eval_week2_trees_v7_2 import _at_max_fps  # noqa: E402
from scripts.train_dotnet_specialist_v7 import _extract_91d, _prob_to_dz  # noqa: E402
from src.models.improved_graphsage import ImprovedGraphShield  # noqa: E402

MANIFESTS = PROJECT_ROOT / "data_v3" / "manifests"
BASE_OOF_CSV = PROJECT_ROOT / "outputs_v7" / "oof_native_v7_predictions.csv"

STAGE1_SOURCES = (
    Path.home() / "graphshield_v7" / "native_v7" / "stage1",
    Path.home() / "graphshield_v7" / "week2_expansion" / "stage1",
    Path.home() / "graphshield_v7" / "blind_3rd_source" / "stage1",
)
WORK_ROOT = Path.home() / "graphshield_v7" / "step2_2a_1seed"
STAGE1_LINK_DIR = Path.home() / "graphshield_v7" / "step2_stage1"
CORPUS_CSV = WORK_ROOT / "corpus_3498_5fold.csv"

OUT_OOF = PROJECT_ROOT / "outputs_v7" / "step2a_1seed_oof.csv"
OUT_DEV_PERFOLD = PROJECT_ROOT / "outputs_v7" / "step2a_1seed_dev152_perfold.csv"
OUT_JSON = PROJECT_ROOT / "outputs_v7" / "step2a_1seed_eval.json"


class WeightedGraphDiskDataset(tp3.GraphDiskDataset):
    """GraphDiskDataset that attaches per-SHA linker-balanced sample weights."""

    def __init__(
        self,
        records: List[Dict[str, Any]],
        cache_dir: Path,
        svd: Any = None,
        sha_weights: Dict[str, float] | None = None,
    ):
        super().__init__(records, cache_dir, svd=svd, weights_map=None)
        self.sha_weights = sha_weights or {}

    def __getitem__(self, idx: int):
        data = super().__getitem__(idx)
        sha = str(self.records[idx]["sha256"]).lower()
        w = float(self.sha_weights.get(sha, 1.0))
        data.sample_weight = torch.tensor([w], dtype=torch.float32)
        return data


def _source_bucket(src: str) -> str:
    s = str(src)
    if s.startswith("vendor:scoop_"):
        return "scoop"
    if s in ("dike", "hf26_malware", "mb_v7_native", "data_v3_raw_mal"):
        return s
    if s.startswith("week2_benign"):
        return "week2_benign"
    if s.startswith("week2_malware"):
        return "week2_malware"
    return "win_os_local"


def _balanced_linker_weights(records: List[Dict[str, Any]]) -> Dict[Tuple[str, bool, int], float]:
    counts = Counter(
        (str(r["architecture"]), bool(r.get("is_older_or_other_linker", False)), int(r["label"]))
        for r in records
    )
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


def _ensure_stage1_links(shas: List[str]) -> None:
    STAGE1_LINK_DIR.mkdir(parents=True, exist_ok=True)
    for sha in shas:
        dst = STAGE1_LINK_DIR / f"{sha}.npz"
        if dst.exists():
            continue
        for src_dir in STAGE1_SOURCES:
            cand = src_dir / f"{sha}.npz"
            if cand.exists():
                os.symlink(cand, dst)
                break
        if not dst.exists():
            raise FileNotFoundError(f"Missing Stage-1 .npz for {sha} across {STAGE1_SOURCES}")


def _load_dev152() -> pd.DataFrame:
    df = pd.concat(
        [
            pd.read_csv(MANIFESTS / "blind_3rd_source_benign_local.csv"),
            pd.read_csv(MANIFESTS / "blind_3rd_source_benign_github.csv"),
            pd.read_csv(MANIFESTS / "blind_3rd_source_malware.csv"),
        ],
        ignore_index=True,
    ).drop_duplicates(subset=["sha256"])
    df["sha256"] = df["sha256"].astype(str).str.lower()
    df["label"] = df["label"].astype(int)
    df["family"] = df.get("family", pd.Series(["dev"] * len(df))).fillna("dev").astype(str)
    df["group_id"] = df["sha256"].str[:12]
    df["split"] = "test"
    df["cv_fold"] = 0
    df["is_legacy"] = False
    df["cell_weight"] = 1.0
    df["file_size"] = 0
    df["toolchain_tag"] = df["toolchain_tag"].fillna("unknown").astype(str)
    return df.reset_index(drop=True)


def _load_or_build_corpus(dev_shas: set[str]) -> pd.DataFrame:
    if CORPUS_CSV.exists():
        df = pd.read_csv(CORPUS_CSV, low_memory=False)
        assert len(df) == 3498, f"Expected 3498 corpus rows, got {len(df)}"
        assert not (set(df["sha256"].str.lower()) & dev_shas), "Train corpus overlaps 152 dev!"
        return df

    base = pd.read_csv(BASE_OOF_CSV, low_memory=False)
    base["sha256"] = base["sha256"].astype(str).str.lower()
    base["label"] = base["y_true"].astype(int)
    base["is_older_or_other_linker"] = base["is_older_or_other_linker"].astype(bool)
    base["source_bucket"] = base["source"].map(_source_bucket)
    base_cols = [
        "sha256", "label", "architecture", "source", "source_bucket", "family",
        "group_id", "vendor_group", "toolchain_tag", "is_older_or_other_linker",
    ]
    rows: List[Dict[str, Any]] = base[base_cols].to_dict(orient="records")
    seen = {r["sha256"] for r in rows} | dev_shas

    ben_w2 = pd.read_csv(MANIFESTS / "v7_2_benign_expansion.csv", low_memory=False)
    for r in ben_w2.to_dict(orient="records"):
        s = str(r["sha256"]).lower()
        if s in seen:
            continue
        seen.add(s)
        vnd = str(r.get("vendor") or f"w2b_{s[:8]}")
        lv = str(r.get("linker_ver") or "")
        rows.append({
            "sha256": s, "label": 0, "architecture": str(r["architecture"]),
            "source": str(r["source"]), "source_bucket": "week2_benign",
            "family": "benign", "group_id": vnd, "vendor_group": vnd,
            "toolchain_tag": str(r.get("toolchain_tag") or "unknown"),
            "is_older_or_other_linker": not lv.startswith("14."),
        })

    mal_w2 = pd.read_csv(MANIFESTS / "v7_2_malware_expansion.csv", low_memory=False)
    for r in mal_w2.to_dict(orient="records"):
        s = str(r["sha256"]).lower()
        if s in seen:
            continue
        seen.add(s)
        fam = str(r.get("family") or "unnamed").strip().lower()
        gid = f"w2m_{fam}" if fam not in ("", "unnamed", "nan") else f"w2m_{s[:8]}"
        lv = str(r.get("linker_ver") or "")
        rows.append({
            "sha256": s, "label": 1, "architecture": str(r["architecture"]),
            "source": str(r["source"]), "source_bucket": "week2_malware",
            "family": fam, "group_id": gid, "vendor_group": fam,
            "toolchain_tag": str(r.get("toolchain_tag") or "unknown"),
            "is_older_or_other_linker": not lv.startswith("14."),
        })

    df = pd.DataFrame(rows)
    assert len(df) == 3498, f"Expected 3498 pool records, got {len(df)}"
    sgkf = StratifiedGroupKFold(n_splits=5)
    y_strat = df["label"].astype(str) + "_" + df["architecture"].astype(str)
    df["fold"] = -1
    for fold, (_, te_idx) in enumerate(sgkf.split(df, y_strat, df["group_id"])):
        df.loc[te_idx, "fold"] = fold
    assert (df["fold"] >= 0).all()
    df["split"] = "train"
    df["cv_fold"] = 0
    df["is_legacy"] = False
    df["cell_weight"] = 1.0
    df["file_size"] = 0
    df.to_csv(CORPUS_CSV, index=False)
    return df


def _predict_gnn_with_emb(
    model: ImprovedGraphShield,
    scaler: tp3.TemperatureScaler,
    ds: tp3.GraphDiskDataset,
    device: torch.device,
) -> Tuple[List[str], np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Return (shas, raw_dz, cal_dz, cal_prob, emb_192) aligned cleanly with loader iteration."""
    model.eval()
    scaler.eval()
    loader = DataLoader(ds, batch_size=4, shuffle=False, num_workers=0)
    shas, raw_dz, cal_dz, cal_prob, embs = [], [], [], [], []
    with torch.no_grad():
        for b in loader:
            b = b.to(device)
            logits, h_graph = model(b.x, b.edge_index, b.batch, return_embeddings=True)
            s_logits = scaler(logits)
            probs = F.softmax(s_logits, dim=1)[:, 1].cpu().numpy()
            rl = logits.cpu().numpy()
            sl = s_logits.cpu().numpy()
            shas.extend(str(s).lower() for s in getattr(b, "sha256", []))
            raw_dz.append(rl[:, 1] - rl[:, 0])
            cal_dz.append(sl[:, 1] - sl[:, 0])
            cal_prob.append(probs)
            embs.append(h_graph.cpu().numpy().astype(np.float32))
    return (
        shas,
        np.concatenate(raw_dz).astype(np.float64),
        np.concatenate(cal_dz).astype(np.float64),
        np.concatenate(cal_prob).astype(np.float64),
        np.vstack(embs).astype(np.float32),
    )


def _split_train_val_group_disjoint(tr_recs: List[Dict[str, Any]], fold: int) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    df = pd.DataFrame(tr_recs)
    sgkf = StratifiedGroupKFold(n_splits=6)
    y_strat = df["label"].astype(str) + "_" + df["architecture"].astype(str)
    splits = list(sgkf.split(df, y_strat, df["group_id"]))
    sub_idx, val_idx = splits[fold % len(splits)]
    return [tr_recs[i] for i in sub_idx], [tr_recs[i] for i in val_idx]


def _run_fold(
    fold: int,
    tr_recs: List[Dict[str, Any]],
    oof_recs: List[Dict[str, Any]],
    dev_recs: List[Dict[str, Any]],
    seed: int = 43,
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    fdir = WORK_ROOT / f"fold{fold}"
    oof_csv = fdir / f"fold{fold}_oof.csv"
    dev_csv = fdir / f"fold{fold}_dev152.csv"
    done_flag = fdir / "DONE"
    if done_flag.exists() and oof_csv.exists() and dev_csv.exists():
        print(f"[2a Fold {fold}] Resumed from checkpoint", flush=True)
        return pd.read_csv(oof_csv), pd.read_csv(dev_csv)

    t_f = time.perf_counter()
    fdir.mkdir(parents=True, exist_ok=True)
    s2_dir = WORK_ROOT / f"_tmp_stage2_fold{fold}"
    shutil.rmtree(s2_dir, ignore_errors=True)
    s2_dir.mkdir(parents=True, exist_ok=True)

    tr_sub, va_recs = _split_train_val_group_disjoint(tr_recs, fold)
    assert not ({r["group_id"] for r in tr_sub} & {r["group_id"] for r in va_recs}), "Val group leakage!"
    assert not ({r["group_id"] for r in tr_recs} & {r["group_id"] for r in oof_recs}), "OOF group leakage!"

    cell_w = _balanced_linker_weights(tr_recs)
    sha_weights = {
        str(r["sha256"]).lower(): float(
            cell_w.get((str(r["architecture"]), bool(r["is_older_or_other_linker"]), int(r["label"])), 1.0)
        )
        for r in tr_recs
    }

    svd = bgf.fit_svd_from_stage1([r["sha256"] for r in tr_sub], max_nodes_per_graph=500)
    np.savez_compressed(fdir / f"fold{fold}_svd.npz", components_=svd.components_.astype(np.float32))

    # Build PyG disk cache ONCE for tr_recs, oof_recs, dev_recs
    tr_full_ds = WeightedGraphDiskDataset(tr_recs, s2_dir, svd=svd, sha_weights=sha_weights)
    tr_sub_ds = WeightedGraphDiskDataset(tr_sub, s2_dir, svd=svd, sha_weights=sha_weights)
    va_ds = WeightedGraphDiskDataset(va_recs, s2_dir, svd=svd, sha_weights=sha_weights)
    oof_ds = WeightedGraphDiskDataset(oof_recs, s2_dir, svd=svd, sha_weights=None)
    dev_ds = WeightedGraphDiskDataset(dev_recs, s2_dir, svd=svd, sha_weights=None)

    X_tr_91, y_tr_91, tr_shas_91 = _extract_91d(tr_full_ds)
    X_oof_91, y_oof_91, oof_shas_91 = _extract_91d(oof_ds)
    X_dev_91, y_dev_91, dev_shas_91 = _extract_91d(dev_ds)
    w_tr = np.asarray([sha_weights.get(h, 1.0) for h in tr_shas_91], dtype=np.float32)

    rf_u = RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=seed, n_jobs=-1).fit(X_tr_91, y_tr_91, sample_weight=w_tr)
    rf_r = RandomForestClassifier(n_estimators=250, max_depth=12, min_samples_leaf=5, class_weight="balanced", random_state=seed, n_jobs=-1).fit(X_tr_91, y_tr_91, sample_weight=w_tr)
    gb = HistGradientBoostingClassifier(
        max_iter=150, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=20,
        l2_regularization=2.0, random_state=seed,
    ).fit(X_tr_91, y_tr_91, sample_weight=w_tr)

    oof_rf_u = dict(zip(oof_shas_91, _prob_to_dz(rf_u.predict_proba(X_oof_91)[:, 1])))
    oof_rf_r = dict(zip(oof_shas_91, _prob_to_dz(rf_r.predict_proba(X_oof_91)[:, 1])))
    oof_gb = dict(zip(oof_shas_91, _prob_to_dz(gb.predict_proba(X_oof_91)[:, 1])))
    dev_rf_u = dict(zip(dev_shas_91, _prob_to_dz(rf_u.predict_proba(X_dev_91)[:, 1])))
    dev_rf_r = dict(zip(dev_shas_91, _prob_to_dz(rf_r.predict_proba(X_dev_91)[:, 1])))
    dev_gb = dict(zip(dev_shas_91, _prob_to_dz(gb.predict_proba(X_dev_91)[:, 1])))

    # Warm va_ds before GNN loop
    for i in range(len(va_ds)):
        _ = va_ds[i]

    tp3._set_seed(seed)
    model = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
    device = torch.device("cpu")
    print(f"[2a Fold {fold}] Training GNN (tr_sub={len(tr_sub_ds)}, va={len(va_ds)}, oof={len(oof_ds)})...", flush=True)
    model, scaler, train_stats = bpm._train_gnn_model(
        model,
        DataLoader(tr_sub_ds, batch_size=4, shuffle=True, num_workers=0),
        DataLoader(va_ds, batch_size=4, shuffle=False, num_workers=0),
        epochs=15, lr=1e-3, batch_size=4, grad_accum=4, patience=4, device=device,
    )
    torch.save(model.state_dict(), fdir / f"fold{fold}_gnn.pt")
    torch.save(scaler.state_dict(), fdir / f"fold{fold}_scaler.pt")

    o_shas, o_rdz, o_cdz, o_cprob, o_emb = _predict_gnn_with_emb(model, scaler, oof_ds, device)
    d_shas, d_rdz, d_cdz, d_cprob, d_emb = _predict_gnn_with_emb(model, scaler, dev_ds, device)
    assert o_shas == oof_shas_91 and d_shas == dev_shas_91, "Dataset SHA ordering mismatch!"

    np.savez_compressed(
        fdir / f"fold{fold}_stack.npz",
        oof_shas=np.asarray(o_shas), X_oof_91d=X_oof_91, oof_emb=o_emb, y_oof=y_oof_91,
        dev_shas=np.asarray(d_shas), X_dev_91d=X_dev_91, dev_emb=d_emb, y_dev=y_dev_91,
    )

    oof_meta = {str(r["sha256"]).lower(): r for r in oof_recs}
    oof_rows = []
    for sha, y, rdz, cdz, cp in zip(o_shas, y_oof_91, o_rdz, o_cdz, o_cprob):
        m = oof_meta[sha]
        z_ru, z_rr, z_gb = float(oof_rf_u[sha]), float(oof_rf_r[sha]), float(oof_gb[sha])
        t_dz = 0.5 * z_ru + 0.5 * z_gb
        oof_rows.append({
            "sha256": sha, "fold": fold, "y_true": int(y),
            "architecture": m["architecture"], "source": m["source"], "source_bucket": m["source_bucket"],
            "family": m["family"], "group_id": m["group_id"], "toolchain_tag": m["toolchain_tag"],
            "is_older_or_other_linker": bool(m["is_older_or_other_linker"]),
            "dz_gnn": float(rdz), "dz_gnn_cal": float(cdz), "prob_gnn_cal": float(cp),
            "dz_rf_u": z_ru, "dz_rf_r": z_rr, "dz_gbdt": z_gb,
            "trees_dz": float(t_dz), "hybrid_dz": float(0.25 * cdz + 0.75 * t_dz),
        })
    oof_df = pd.DataFrame(oof_rows)
    oof_df.to_csv(oof_csv, index=False)

    dev_meta = {str(r["sha256"]).lower(): r for r in dev_recs}
    dev_rows = []
    for sha, y, rdz, cdz, cp in zip(d_shas, y_dev_91, d_rdz, d_cdz, d_cprob):
        m = dev_meta[sha]
        z_ru, z_rr, z_gb = float(dev_rf_u[sha]), float(dev_rf_r[sha]), float(dev_gb[sha])
        dev_rows.append({
            "sha256": sha, "fold": fold, "y_true": int(y),
            "architecture": m["architecture"], "source": m["source"], "toolchain_tag": m["toolchain_tag"],
            "dz_gnn": float(rdz), "dz_gnn_cal": float(cdz), "prob_gnn_cal": float(cp),
            "dz_rf_u": z_ru, "dz_rf_r": z_rr, "dz_gbdt": z_gb,
        })
    dev_df = pd.DataFrame(dev_rows)
    dev_df.to_csv(dev_csv, index=False)

    fmeta = {
        "fold": fold, "seed": seed, "elapsed_s": round(time.perf_counter() - t_f, 1),
        **train_stats,
        "oof_auc_gnn": round(float(roc_auc_score(oof_df["y_true"], oof_df["dz_gnn"])), 4),
        "oof_auc_rf_u": round(float(roc_auc_score(oof_df["y_true"], oof_df["dz_rf_u"])), 4),
        "oof_auc_gbdt": round(float(roc_auc_score(oof_df["y_true"], oof_df["dz_gbdt"])), 4),
        "dev_auc_gnn": round(float(roc_auc_score(dev_df["y_true"], dev_df["dz_gnn"])), 4),
    }
    (fdir / f"fold{fold}_meta.json").write_text(json.dumps(fmeta, indent=2), encoding="utf-8")
    done_flag.write_text("ok\n", encoding="utf-8")
    shutil.rmtree(s2_dir, ignore_errors=True)
    gc.collect()
    print(f"[2a Fold {fold}] Done in {fmeta['elapsed_s']}s | {fmeta}", flush=True)
    return oof_df, dev_df


def _auc_safe(y: np.ndarray, s: np.ndarray) -> float | None:
    if len(np.unique(y)) < 2:
        return None
    return round(float(roc_auc_score(y, s)), 4)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=43)
    args = parser.parse_args()

    t0 = time.perf_counter()
    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    dev_df = _load_dev152()
    dev_shas = set(dev_df["sha256"])
    corpus_df = _load_or_build_corpus(dev_shas)
    _ensure_stage1_links(list(corpus_df["sha256"]) + list(dev_df["sha256"]))
    bgf.STAGE1_DIR = STAGE1_LINK_DIR
    tp3.STAGE1_DIR = STAGE1_LINK_DIR

    all_recs = corpus_df.to_dict(orient="records")
    dev_recs = dev_df.to_dict(orient="records")
    print(f"[2a] Corpus n={len(corpus_df)}, dev={len(dev_df)}, start seed={args.seed}", flush=True)

    oof_parts, dev_parts = [], []
    for fold in range(5):
        tr_recs = [r for r in all_recs if int(r["fold"]) != fold]
        oof_recs = [r for r in all_recs if int(r["fold"]) == fold]
        f_oof, f_dev = _run_fold(fold, tr_recs, oof_recs, dev_recs, seed=args.seed + fold)
        oof_parts.append(f_oof)
        dev_parts.append(f_dev)

    oof = pd.concat(oof_parts, ignore_index=True)
    dev_pf = pd.concat(dev_parts, ignore_index=True)
    oof.to_csv(OUT_OOF, index=False)
    dev_pf.to_csv(OUT_DEV_PERFOLD, index=False)

    # Ensemble of 5 folds on 152 dev files (confirmation)
    dev_ens = (
        dev_pf.groupby(["sha256", "y_true", "architecture", "source", "toolchain_tag"], as_index=False)[
            ["dz_gnn", "dz_gnn_cal", "prob_gnn_cal", "dz_rf_u", "dz_rf_r", "dz_gbdt"]
        ].mean()
    )
    dev_ens["trees_dz"] = 0.5 * dev_ens["dz_rf_u"] + 0.5 * dev_ens["dz_gbdt"]
    dev_ens["hybrid_25_75"] = 0.25 * dev_ens["dz_gnn_cal"] + 0.75 * dev_ens["trees_dz"]

    y_o = oof["y_true"].to_numpy(dtype=int)
    a_o = oof["architecture"].to_numpy()
    y_d = dev_ens["y_true"].to_numpy(dtype=int)
    a_d = dev_ens["architecture"].to_numpy()

    def _oof_stats(col: str) -> Dict[str, Any]:
        s = oof[col].to_numpy(dtype=np.float64)
        pred = (s >= 0.0).astype(int)
        ben, mal = y_o == 0, y_o == 1
        return {
            "auc_all": _auc_safe(y_o, s),
            "auc_x86": _auc_safe(y_o[a_o == "x86"], s[a_o == "x86"]),
            "auc_x64": _auc_safe(y_o[a_o == "x64"], s[a_o == "x64"]),
            "bacc_at_0": round(float(balanced_accuracy_score(y_o, pred)), 4),
            "fpr_at_0": round(float(((pred == 1) & ben).sum() / max(1, int(ben.sum()))), 4),
            "tpr_at_0": round(float(((pred == 1) & mal).sum() / max(1, int(mal.sum()))), 4),
            "by_source_bucket": {
                b: {
                    "n": int((oof["source_bucket"] == b).sum()),
                    "auc": _auc_safe(y_o[oof["source_bucket"] == b], s[oof["source_bucket"] == b]),
                    "tpr_at_0": round(float((pred[(oof["source_bucket"] == b) & mal] == 1).mean()), 4) if ((oof["source_bucket"] == b) & mal).any() else None,
                    "fpr_at_0": round(float((pred[(oof["source_bucket"] == b) & ben] == 1).mean()), 4) if ((oof["source_bucket"] == b) & ben).any() else None,
                }
                for b in sorted(oof["source_bucket"].unique())
            },
        }

    report = {
        "step": "2a_1seed",
        "variants_tried": 1,
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "n_pool": int(len(oof)),
        "n_dev": int(len(dev_ens)),
        "oof": {c: _oof_stats(c) for c in ("dz_gnn", "dz_gnn_cal", "dz_rf_u", "dz_rf_r", "dz_gbdt", "trees_dz", "hybrid_dz")},
        "dev152_confirmation": {
            c: _at_max_fps(y_d, a_d, dev_ens[c].to_numpy(dtype=np.float64), max_fp=4)
            for c in ("dz_gnn", "dz_gnn_cal", "dz_rf_u", "dz_rf_r", "dz_gbdt", "trees_dz", "hybrid_25_75")
        },
        "fold_metas": [
            json.loads((WORK_ROOT / f"fold{k}" / f"fold{k}_meta.json").read_text(encoding="utf-8"))
            for k in range(5)
        ],
    }
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("[2a] DONE ->", OUT_JSON, flush=True)
    print(json.dumps({"oof_auc": {k: v["auc_all"] for k, v in report["oof"].items()}, "dev152": {k: {"auc": v["auc_all"], "tp@4fp": v["tp_at_4fp"]} for k, v in report["dev152_confirmation"].items()}}, indent=2), flush=True)


if __name__ == "__main__":
    main()
