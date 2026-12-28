"""
v7.1 Specialist Wrappers (.NET CIL Hybrid & x86 .DLL Capstone Hybrid) for Web Pipeline.

Reuses VersionedBundle, extract_and_featurize(), predict_ensemble_with_attention(),
and pickle-free PortableTreeEnsemble so zero featurization or GNN code is duplicated.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import time
from typing import Any, Callable, Dict, Optional

import numpy as np
import torch

from src.cfg.capstone_cfg import extract_capstone_cfg
from src.cfg.dotnet_cil import extract_dotnet_cil_cfg
from src.features.fit_svd import load_svd
from src.models.improved_graphsage import ImprovedGraphShield
from src.models.tree_bundle import PortableTreeEnsemble
from src.web.bundle import TemperatureScaler, VersionedBundle, extract_and_featurize, predict_ensemble_with_attention


def _pool_91d(x44: np.ndarray, edge_index: np.ndarray) -> np.ndarray:
    n_v = int(x44.shape[0])
    e_v = int(edge_index.shape[1]) if edge_index.ndim == 2 else 0
    pool88 = np.concatenate([x44.mean(axis=0), x44.max(axis=0)], axis=0) if n_v > 0 else np.zeros(88, dtype=np.float32)
    stat3 = np.array([np.log1p(n_v), np.log1p(e_v), float(e_v) / max(1, n_v)], dtype=np.float32)
    return np.concatenate([stat3, pool88], axis=0).reshape(1, -1).astype(np.float32)


@dataclass
class _HybridSpecialist:
    """Shared GNN + RF + regularized HGBT specialist wrapper with pure-RF fallback."""

    bundle: VersionedBundle
    rf: PortableTreeEnsemble
    gbdt: Optional[PortableTreeEnsemble]
    thresholds: Dict[str, float]
    version: str
    _extract_fn: Callable[[str], Dict[str, Any]]
    _err_code: str
    _err_label: str

    @classmethod
    def _load_hybrid(
        cls,
        *,
        model_dir: Path,
        prefix: str,
        version: str,
        thresholds: Dict[str, float],
        extract_fn: Callable[[str], Dict[str, Any]],
        err_code: str,
        err_label: str,
        device: str = "cpu",
        use_scaler: bool = False,
    ) -> Optional[_HybridSpecialist]:
        svd_p = model_dir / f"{prefix}_svd_components.npz"
        rf_p = model_dir / f"{prefix}_rf_91d.npz"
        if not svd_p.exists() or not rf_p.exists():
            return None

        gnn_p = model_dir / f"{prefix}_gnn_3hop.pt"
        gbdt_p = model_dir / f"{prefix}_reg_gbdt_91d.npz"
        scaler_p = model_dir / f"{prefix}_scaler.pt"
        hasher, svd = load_svd(str(svd_p))

        if gnn_p.exists() and gbdt_p.exists():
            model = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5).to(device)
            model.load_state_dict(torch.load(gnn_p, map_location=device, weights_only=True))
            model.eval()
            scaler: Optional[TemperatureScaler] = None
            if use_scaler and scaler_p.exists():
                scaler = TemperatureScaler().to(device)
                scaler.load_state_dict(torch.load(scaler_p, map_location=device, weights_only=True))
                scaler.eval()
            bundle = VersionedBundle(
                version=version,
                model=model,
                scaler=scaler,
                svd=svd,
                hasher=hasher,
                thresholds_by_arch={"x86": thresholds, "x64": thresholds},
                spread_cutoffs_by_arch={"x86": None, "x64": None},
                device=device,
                ensemble_models=[model],
                ensemble_scalers=[scaler],
            )
            return cls(
                bundle=bundle,
                rf=PortableTreeEnsemble.load_npz(rf_p),
                gbdt=PortableTreeEnsemble.load_npz(gbdt_p),
                thresholds=dict(thresholds),
                version=version,
                _extract_fn=extract_fn,
                _err_code=err_code,
                _err_label=err_label,
            )

        # Fallback for tree-only bundles (e.g., legacy v7.0 DLL RF)
        bundle = VersionedBundle(
            version=version,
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
            gbdt=None,
            thresholds=dict(thresholds),
            version=version,
            _extract_fn=extract_fn,
            _err_code=err_code,
            _err_label=err_label,
        )

    def extract_and_featurize_pe(self, file_path: str, max_nodes_abstain: int) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            cfg = self._extract_fn(file_path)
        except Exception as exc:
            return {
                "error_code": self._err_code,
                "error_reason": f"{self._err_label} failed: {exc}",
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
        if self.gbdt is None:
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

        pred = predict_ensemble_with_attention(self.bundle, x, edge_index)
        dz_gnn = float(pred["mean_delta_z"])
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


class DotNetSpecialist(_HybridSpecialist):
    """Pure-Python ECMA-335 CIL + v7.1 hybrid (3-hop GNN + RF + regularized HGBT)."""

    @classmethod
    def load(cls, model_dir: Path, thresholds: Dict[str, float], device: str = "cpu") -> Optional[DotNetSpecialist]:
        return cls._load_hybrid(
            model_dir=model_dir,
            prefix="dotnet",
            version="v7.1-dotnet-hybrid",
            thresholds=thresholds,
            extract_fn=extract_dotnet_cil_cfg,
            err_code="DOTNET_PARSE_ERROR",
            err_label=".NET CIL parser",
            device=device,
        )


class DllSpecialist(_HybridSpecialist):
    """Export-seeded Capstone CFG + v7.1 x86-only hybrid (3-hop GNN + RF + regularized HGBT)."""

    @classmethod
    def load(cls, model_dir: Path, thresholds: Dict[str, float], device: str = "cpu") -> Optional[DllSpecialist]:
        has_hybrid = (model_dir / "dll_gnn_3hop.pt").exists()
        return cls._load_hybrid(
            model_dir=model_dir,
            prefix="dll",
            version="v7.1-dll-x86-hybrid" if has_hybrid else "v7.0-dll-x86",
            thresholds=thresholds,
            extract_fn=lambda fp: extract_capstone_cfg(fp, seed_exports=True),
            err_code="CAPSTONE_ERROR",
            err_label="Capstone DLL CFG extraction",
            device=device,
        )


class NativeCapstoneSpecialist(_HybridSpecialist):
    """Unified Capstone CFG + v7.1 native hybrid (3-hop GNN + RF + regularized HGBT)."""

    blend_weights_by_arch: Dict[str, Tuple[float, float, float]] = {
        "x86": (0.5, 0.25, 0.25),
        "x64": (0.0, 0.75, 0.25),
    }

    @classmethod
    def load(cls, model_dir: Path, device: str = "cpu") -> Optional[NativeCapstoneSpecialist]:
        meta_p = model_dir / "v7_native_meta.json"
        if not meta_p.exists():
            return None
        import json
        meta = json.loads(meta_p.read_text(encoding="utf-8"))
        thr_by_arch = meta.get("thresholds_by_arch", {})
        inst = cls._load_hybrid(
            model_dir=model_dir,
            prefix="native",
            version=str(meta.get("version", "v7.1-capstone-hybrid")),
            thresholds=thr_by_arch.get("x86", {"low": -3.4036, "high": 3.188}),
            extract_fn=lambda fp: extract_capstone_cfg(fp, seed_exports=True),
            err_code="CAPSTONE_ERROR",
            err_label="Capstone native CFG extraction",
            device=device,
            use_scaler=True,
        )
        if inst is None:
            return None
        inst.bundle.thresholds_by_arch = {
            "x86": {"low": float(thr_by_arch["x86"]["low"]), "high": float(thr_by_arch["x86"]["high"])},
            "x64": {"low": float(thr_by_arch["x64"]["low"]), "high": float(thr_by_arch["x64"]["high"])},
        }
        inst.bundle.spread_cutoffs_by_arch = {
            "x86": thr_by_arch["x86"].get("spread_cutoff"),
            "x64": thr_by_arch["x64"].get("spread_cutoff"),
        }
        bw = meta.get("blend_weights_by_arch") or {}
        inst.blend_weights_by_arch = {
            k: (float(v[0]), float(v[1]), float(v[2])) for k, v in bw.items() if len(v) == 3
        } or {"x86": (0.5, 0.25, 0.25), "x64": (0.0, 0.75, 0.25)}
        return inst

    def score_for_arch(self, x: np.ndarray, edge_index: np.ndarray, arch_key: str) -> Dict[str, Any]:
        pred = predict_ensemble_with_attention(self.bundle, x, edge_index)
        dz_gnn = float(pred["mean_delta_z"])
        if self.bundle.scaler is not None:
            temp = float(torch.clamp(self.bundle.scaler.temperature, min=0.05, max=10.0).item())
            dz_gnn /= temp
        x91 = _pool_91d(x, edge_index)
        dz_rf = float(self.rf.predict_logit(x91)[0])
        dz_gb = float(self.gbdt.predict_logit(x91)[0]) if self.gbdt is not None else dz_rf
        w_gnn, w_rf, w_gb = self.blend_weights_by_arch.get(arch_key, (0.10, 0.45, 0.45))
        delta_z = w_gnn * dz_gnn + w_rf * dz_rf + w_gb * dz_gb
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
