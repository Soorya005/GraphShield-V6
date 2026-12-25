"""
v7.1 / v7 Specialist Wrappers (.NET CIL Hybrid & x86 .DLL Capstone RF) for Web Pipeline.

Reuses VersionedBundle, extract_and_featurize(), predict_ensemble_with_attention(),
and pickle-free PortableTreeEnsemble so zero featurization or GNN code is duplicated.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import time
from typing import Any, Dict, Optional, Tuple

import numpy as np
import torch

from src.cfg.capstone_cfg import extract_capstone_cfg
from src.cfg.dotnet_cil import extract_dotnet_cil_cfg
from src.features.fit_svd import load_svd
from src.models.improved_graphsage import ImprovedGraphShield
from src.models.tree_bundle import PortableTreeEnsemble
from src.web.bundle import VersionedBundle, extract_and_featurize, predict_ensemble_with_attention


def _pool_91d(x44: np.ndarray, edge_index: np.ndarray) -> np.ndarray:
    n_v = int(x44.shape[0])
    e_v = int(edge_index.shape[1]) if edge_index.ndim == 2 else 0
    pool88 = np.concatenate([x44.mean(axis=0), x44.max(axis=0)], axis=0) if n_v > 0 else np.zeros(88, dtype=np.float32)
    stat3 = np.array([np.log1p(n_v), np.log1p(e_v), float(e_v) / max(1, n_v)], dtype=np.float32)
    return np.concatenate([stat3, pool88], axis=0).reshape(1, -1).astype(np.float32)


@dataclass
class DotNetSpecialist:
    """Pure-Python ECMA-335 CIL + v7.1 hybrid (3-hop GNN + RF + regularized HGBT)."""

    bundle: VersionedBundle
    rf: PortableTreeEnsemble
    gbdt: PortableTreeEnsemble
    thresholds: Dict[str, float]
    version: str = "v7.1-dotnet-hybrid"

    @classmethod
    def load(cls, model_dir: Path, thresholds: Dict[str, float], device: str = "cpu") -> Optional[DotNetSpecialist]:
        req = [
            model_dir / "dotnet_gnn_3hop.pt",
            model_dir / "dotnet_svd_components.npz",
            model_dir / "dotnet_rf_91d.npz",
            model_dir / "dotnet_reg_gbdt_91d.npz",
        ]
        if not all(p.exists() for p in req):
            return None
        model = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5).to(device)
        model.load_state_dict(torch.load(req[0], map_location=device, weights_only=True))
        model.eval()
        hasher, svd = load_svd(str(req[1]))
        bundle = VersionedBundle(
            version="v7.1-dotnet-hybrid",
            model=model,
            scaler=None,
            svd=svd,
            hasher=hasher,
            thresholds_by_arch={"x86": thresholds, "x64": thresholds},
            spread_cutoffs_by_arch={"x86": None, "x64": None},
            device=device,
            ensemble_models=[model],
            ensemble_scalers=[None],
        )
        return cls(
            bundle=bundle,
            rf=PortableTreeEnsemble.load_npz(req[2]),
            gbdt=PortableTreeEnsemble.load_npz(req[3]),
            thresholds=dict(thresholds),
        )

    def extract_and_featurize_pe(self, file_path: str, max_nodes_abstain: int) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            cfg = extract_dotnet_cil_cfg(file_path)
        except Exception as exc:
            return {
                "error_code": "DOTNET_PARSE_ERROR",
                "error_reason": f".NET CIL parser failed: {exc}",
                "angr_time_s": round(time.perf_counter() - t0, 3),
                "featurize_time_s": 0.0,
            }
        ext_s = round(time.perf_counter() - t0, 3)
        res = extract_and_featurize(
            self.bundle,
            cfg_dict=cfg,
            file_path=file_path,
            reduce_pcc=True,
            is_already_reduced=False,
            max_nodes_abstain=max_nodes_abstain,
        )
        res["angr_time_s"] = ext_s
        return res

    def score(self, x: np.ndarray, edge_index: np.ndarray) -> Dict[str, Any]:
        pred = predict_ensemble_with_attention(self.bundle, x, edge_index)
        dz_gnn = float(pred["mean_delta_z"])
        x91 = _pool_91d(x, edge_index)
        dz_rf = float(self.rf.predict_logit(x91)[0])
        dz_gb = float(self.gbdt.predict_logit(x91)[0])
        delta_z = 0.5 * dz_gnn + 0.25 * dz_rf + 0.25 * dz_gb
        p_mal = float(1.0 / (1.0 + np.exp(-np.clip(delta_z, -60.0, 60.0))))
        return {
            "mean_z0": round(-0.5 * delta_z, 4),
            "mean_z1": round(0.5 * delta_z, 4),
            "mean_delta_z": delta_z,
            "seed_delta_zs": [round(dz_gnn, 4), round(dz_rf, 4), round(dz_gb, 4)],
            "mean_p_mal": p_mal,
            "mean_p_ben": 1.0 - p_mal,
            "mean_attention": pred["mean_attention"],
        }


@dataclass
class DllSpecialist:
    """Export-seeded Capstone CFG + pure-graph 91D RandomForest for x86 DLLs."""

    bundle: VersionedBundle
    rf: PortableTreeEnsemble
    thresholds: Dict[str, float]
    version: str = "v7.0-dll-x86"

    @classmethod
    def load(cls, model_dir: Path, thresholds: Dict[str, float], device: str = "cpu") -> Optional[DllSpecialist]:
        svd_p = model_dir / "dll_svd_components.npz"
        rf_p = model_dir / "dll_rf_91d.npz"
        if not svd_p.exists() or not rf_p.exists():
            return None
        hasher, svd = load_svd(str(svd_p))
        bundle = VersionedBundle(
            version="v7.0-dll-x86",
            model=torch.nn.Identity(),
            scaler=None,
            svd=svd,
            hasher=hasher,
            thresholds_by_arch={"x86": thresholds, "x64": thresholds},
            spread_cutoffs_by_arch={"x86": None, "x64": None},
            device=device,
        )
        return cls(
            bundle=bundle,
            rf=PortableTreeEnsemble.load_npz(rf_p),
            thresholds=dict(thresholds),
        )

    def extract_and_featurize_pe(self, file_path: str, max_nodes_abstain: int) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            cfg = extract_capstone_cfg(file_path, seed_exports=True)
        except Exception as exc:
            return {
                "error_code": "CAPSTONE_ERROR",
                "error_reason": f"Capstone DLL CFG extraction failed: {exc}",
                "angr_time_s": round(time.perf_counter() - t0, 3),
                "featurize_time_s": 0.0,
            }
        ext_s = round(time.perf_counter() - t0, 3)
        res = extract_and_featurize(
            self.bundle,
            cfg_dict=cfg,
            file_path=file_path,
            reduce_pcc=True,
            is_already_reduced=False,
            max_nodes_abstain=max_nodes_abstain,
        )
        res["angr_time_s"] = ext_s
        return res

    def score(self, x: np.ndarray, edge_index: np.ndarray) -> Dict[str, Any]:
        x91 = _pool_91d(x, edge_index)
        p_mal = float(self.rf.predict_proba_pos(x91)[0])
        delta_z = float(self.rf.predict_logit(x91)[0])
        n_nodes = max(1, int(x.shape[0]))
        return {
            "mean_z0": round(-0.5 * delta_z, 4),
            "mean_z1": round(0.5 * delta_z, 4),
            "mean_delta_z": delta_z,
            "seed_delta_zs": [round(delta_z, 4)],
            "mean_p_mal": p_mal,
            "mean_p_ben": 1.0 - p_mal,
            "mean_attention": np.full(int(x.shape[0]), 1.0 / n_nodes, dtype=np.float32),
        }
