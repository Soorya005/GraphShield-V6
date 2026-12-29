"""
Configuration Loader & Schema Validation for GraphShield Web Application
==========================================================================
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class ModelConfig:
    name: str
    checkpoint_path: str
    scaler_path: Optional[str] = None
    svd_path: Optional[str] = "models_v5/fitted_svd_32_v5.joblib"
    checkpoint_paths: List[str] = field(default_factory=list)
    scaler_paths: List[str] = field(default_factory=list)
    in_channels: int = 44
    hidden_dim: int = 64
    num_classes: int = 2
    bundle_version: str = "v6.0.0"


@dataclass
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 8000
    max_upload_size_mb: float = 50
    debug: bool = False
    isolate_analysis_subprocess: bool = True
    warm_worker: bool = True
    scan_timeout_s: int = 180
    worker_memory_cap_mb: int = 4096
    rate_limit_requests: int = 30
    rate_limit_window_s: int = 60
    log_format: str = "json"
    upload_temp_dir: str = ""


@dataclass
class InferenceConfig:
    decision_threshold_tau: float = 0.50
    raw_logit_threshold: float = 0.00
    default_arm: str = "reduced"
    device: str = "cpu"
    angr_timeout_x86_s: int = 60
    angr_timeout_x64_s: int = 120
    memory_cap_mb: int = 4096
    thresholds_by_arch: Dict[str, Dict[str, float]] = field(
        default_factory=lambda: {
            "x86": {"low": -1.5940, "high": 2.8736},
            "x64": {"low": -4.5818, "high": 3.8334},
        }
    )
    spread_cutoffs_by_arch: Dict[str, Optional[float]] = field(
        default_factory=lambda: {"x86": None, "x64": 4.0}
    )


@dataclass
class ScreeningConfig:
    abstain_on_managed_dotnet: bool = False
    abstain_on_mixed_mode_cli: bool = True
    abstain_on_dll: bool = False
    abstain_on_installer: bool = True
    abstain_on_frozen_script: bool = True
    abstain_on_packed: bool = True
    unpack_upx: bool = True
    enable_dotnet_specialist: bool = True
    enable_dll_specialist: bool = True
    native_engine: str = "capstone"
    enable_native_capstone: bool = True
    native_benign_to_review: bool = True
    dotnet_model_dir: str = "models_v7_proto/dotnet_v7_1"
    dll_model_dir: str = "models_v7_proto/dll_v7_1"
    native_capstone_dir: str = "models_v7_2_c2"
    dotnet_thresholds: Dict[str, float] = field(
        default_factory=lambda: {"low": -1.5304, "high": 0.8776}
    )
    dll_thresholds: Dict[str, float] = field(
        default_factory=lambda: {"low": -1.1805, "high": 1.8358}
    )
    abstain_on_unsupported_arch: bool = True
    abstain_on_empty_cfg: bool = True
    abstain_on_degenerate_stub: bool = True
    max_raw_pe_size_mb: float = 50.0
    warning_extreme_ood_node_count: int = 20000
    max_nodes_abstain: int = 500000
    warning_extreme_ood_edge_ratio: float = 5.0
    show_unseen_family_notice: bool = True


@dataclass
class HashReputationConfig:
    enabled: bool = True
    local_db_path: str = "data_v3/hash_reputation/known_bad.sqlite"
    online_enabled: bool = False
    vt_min_detections: int = 5
    cache_ttl_days: int = 7
    # Optional MalwareBazaar online query; off by default and subject to abuse.ch terms.
    malwarebazaar_online_enabled: bool = False


@dataclass
class WebAppConfig:
    server: ServerConfig
    models: Dict[str, ModelConfig]
    inference: InferenceConfig
    screening: ScreeningConfig
    notices: Dict[str, str]
    hash_reputation: HashReputationConfig = field(default_factory=HashReputationConfig)

    @classmethod
    def load(cls, config_path: Optional[str] = None) -> WebAppConfig:
        if config_path is None:
            config_path = os.environ.get(
                "GRAPHSHIELD_CONFIG",
                str(Path(__file__).resolve().parent.parent.parent / "config" / "webapp_config.json"),
            )
        p = Path(config_path)
        if not p.exists():
            raise FileNotFoundError(f"Configuration file not found: {p}")

        with open(p, "r", encoding="utf-8") as fh:
            data = json.load(fh)

        models = {}
        for arm, m_data in data.get("models", {}).items():
            models[arm] = ModelConfig(**m_data)

        scr = ScreeningConfig(**data.get("screening", {}))
        if scr.native_engine not in ("capstone", "angr_v6"):
            raise ValueError(f"Unsupported screening.native_engine '{scr.native_engine}'; expected 'capstone' or 'angr_v6'.")
        hash_rep = HashReputationConfig(**data.get("hash_reputation", {}))
        return cls(
            server=ServerConfig(**data.get("server", {})),
            models=models,
            inference=InferenceConfig(**data.get("inference", {})),
            screening=scr,
            notices=data.get("notices", {}),
            hash_reputation=hash_rep,
        )
