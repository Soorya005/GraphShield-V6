"""
Pickle-free NumPy RandomForest & HistGradientBoosting inference bundle.

Exports fitted scikit-learn RandomForestClassifier and HistGradientBoostingClassifier
models to version-independent ``.npz`` arrays so saved models load identically across
Python / scikit-learn versions without ``InconsistentVersionWarning`` or ``_loss`` errors.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

import numpy as np


@dataclass
class PortableTreeEnsemble:
    """Pure-NumPy predictor for exported RandomForestClassifier / HistGradientBoostingClassifier."""

    kind: str  # "rf" or "hgbt"
    offsets: np.ndarray
    left: np.ndarray
    right: np.ndarray
    feature: np.ndarray
    threshold: np.ndarray
    value: np.ndarray
    is_leaf: np.ndarray
    missing_left: np.ndarray
    baseline: float = 0.0

    def predict_proba_pos(self, X: np.ndarray) -> np.ndarray:
        """Return positive-class probability vector ``[N]`` matching sklearn ``predict_proba(X)[:, 1]``."""
        x = np.asarray(X, dtype=np.float64)
        if x.ndim == 1:
            x = x.reshape(1, -1)
        n = x.shape[0]
        if n == 0:
            return np.zeros((0,), dtype=np.float64)

        n_trees = len(self.offsets) - 1
        acc = np.full(n, float(self.baseline) if self.kind == "hgbt" else 0.0, dtype=np.float64)

        for t in range(n_trees):
            base = int(self.offsets[t])
            idx = np.zeros(n, dtype=np.int64)
            active = ~self.is_leaf[base + idx]
            while active.any():
                act_i = np.flatnonzero(active)
                nodes = base + idx[act_i]
                fidx = self.feature[nodes]
                vals = x[act_i, fidx]
                thr = self.threshold[nodes]
                nan_mask = np.isnan(vals)
                if self.kind == "hgbt":
                    go_left = np.where(nan_mask, self.missing_left[nodes], vals <= thr)
                else:
                    go_left = vals <= thr
                nxt = np.where(go_left, self.left[nodes], self.right[nodes])
                idx[act_i] = nxt
                active = ~self.is_leaf[base + idx]
            acc += self.value[base + idx]

        if self.kind == "hgbt":
            acc = np.clip(acc, -60.0, 60.0)
            return 1.0 / (1.0 + np.exp(-acc))
        return acc / max(1, n_trees)

    def predict_logit(self, X: np.ndarray) -> np.ndarray:
        p = np.clip(self.predict_proba_pos(X), 1e-6, 1.0 - 1e-6)
        return np.log(p / (1.0 - p))

    def save_npz(self, path: str | Path) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        np.savez_compressed(
            out,
            kind=np.array(self.kind),
            offsets=self.offsets,
            left=self.left,
            right=self.right,
            feature=self.feature,
            threshold=self.threshold,
            value=self.value,
            is_leaf=self.is_leaf,
            missing_left=self.missing_left,
            baseline=np.array(self.baseline, dtype=np.float64),
        )
        return out

    @classmethod
    def load_npz(cls, path: str | Path) -> PortableTreeEnsemble:
        with np.load(path, allow_pickle=False) as z:
            return cls(
                kind=str(z["kind"].item()),
                offsets=z["offsets"],
                left=z["left"],
                right=z["right"],
                feature=z["feature"],
                threshold=z["threshold"],
                value=z["value"],
                is_leaf=z["is_leaf"],
                missing_left=z["missing_left"],
                baseline=float(z["baseline"].item()),
            )


def _concat_trees(trees: List[Dict[str, np.ndarray]], kind: str, baseline: float = 0.0) -> PortableTreeEnsemble:
    offsets = [0]
    for t in trees:
        offsets.append(offsets[-1] + len(t["left"]))
    return PortableTreeEnsemble(
        kind=kind,
        offsets=np.asarray(offsets, dtype=np.int64),
        left=np.concatenate([t["left"] for t in trees]).astype(np.int32),
        right=np.concatenate([t["right"] for t in trees]).astype(np.int32),
        feature=np.concatenate([t["feature"] for t in trees]).astype(np.int32),
        threshold=np.concatenate([t["threshold"] for t in trees]).astype(np.float64),
        value=np.concatenate([t["value"] for t in trees]).astype(np.float64),
        is_leaf=np.concatenate([t["is_leaf"] for t in trees]).astype(bool),
        missing_left=np.concatenate([t["missing_left"] for t in trees]).astype(bool),
        baseline=float(baseline),
    )


def export_sklearn_rf(rf: Any) -> PortableTreeEnsemble:
    trees: List[Dict[str, np.ndarray]] = []
    for est in rf.estimators_:
        tr = est.tree_
        v = tr.value[:, 0, :]
        denom = np.maximum(1.0, v.sum(axis=1))
        pos = v[:, 1] / denom if v.shape[1] > 1 else v[:, 0]
        is_leaf = tr.children_left < 0
        trees.append({
            "left": tr.children_left,
            "right": tr.children_right,
            "feature": np.maximum(0, tr.feature),
            "threshold": tr.threshold,
            "value": pos,
            "is_leaf": is_leaf,
            "missing_left": np.ones(len(is_leaf), dtype=bool),
        })
    return _concat_trees(trees, kind="rf", baseline=0.0)


def export_sklearn_hgbt(hgbt: Any) -> PortableTreeEnsemble:
    trees: List[Dict[str, np.ndarray]] = []
    for stage in hgbt._predictors:
        nodes = stage[0].nodes
        is_leaf = nodes["is_leaf"].astype(bool)
        trees.append({
            "left": nodes["left"],
            "right": nodes["right"],
            "feature": np.maximum(0, nodes["feature_idx"]),
            "threshold": nodes["num_threshold"],
            "value": nodes["value"],
            "is_leaf": is_leaf,
            "missing_left": nodes["missing_go_to_left"].astype(bool),
        })
    baseline = float(np.asarray(hgbt._baseline_prediction).ravel()[0])
    return _concat_trees(trees, kind="hgbt", baseline=baseline)
