"""Lightweight unit tests for Phase 3 v2 bundle, triage routing, and shared featurization."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct

import numpy as np
import pytest

from src.models.abstention import StaticPEInspector
from src.models.explainer import ExplanationResult
from src.web.bundle import REVIEW_TOOLCHAIN_TAGS, VersionedBundle, extract_and_featurize, sanitize_filename
from src.web.config import WebAppConfig
from src.web.pipeline import WebAnalysisPipeline


def _make_minimal_pe(tmp_path: Path, *, machine: int = 0x8664, is_dll: bool = False, name: str = "") -> Path:
    """Construct a minimal syntactically valid PE header for unit testing PE gates."""
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)  # e_lfanew = 0x80
    buf[0x80:0x84] = b"PE\x00\x00"
    chars = 0x0002 | (0x2000 if is_dll else 0)
    struct.pack_into("<HHIIIHH", buf, 0x84, machine, 0, 0, 0, 0, 0xF0, chars)
    magic = 0x020B if machine == 0x8664 else 0x010B
    struct.pack_into("<HBB", buf, 0x98, magic, 14, 0)
    fname = name or f"sample_{machine:x}_{'dll' if is_dll else 'exe'}.bin"
    p = tmp_path / fname
    p.write_bytes(bytes(buf))
    return p


def _sample_cfg() -> dict:
    return {
        "file": "sample.exe",
        "entry_point": "0x401000",
        "nodes": [
            {"address": "0x401000", "size": 12, "instruction_count": 3, "mnemonics": ["push", "mov", "call"], "function_address": "0x401000", "function_name": "main", "is_hooked": False},
            {"address": "0x401010", "size": 8, "instruction_count": 2, "mnemonics": ["mov", "jmp"], "function_address": "0x401000", "function_name": "main", "is_hooked": False},
            {"address": "0x401020", "size": 8, "instruction_count": 2, "mnemonics": ["xor", "ret"], "function_address": "0x401000", "function_name": "main", "is_hooked": False},
            {"address": "0x500000", "size": 4, "instruction_count": 1, "mnemonics": [], "function_address": "0x500000", "function_name": "VirtualAlloc", "is_hooked": True},
        ],
        "edges": [
            {"source": "0x401000", "target": "0x401010", "jumpkind": "Ijk_Boring"},
            {"source": "0x401010", "target": "0x401020", "jumpkind": "Ijk_Boring"},
            {"source": "0x401000", "target": "0x500000", "jumpkind": "Ijk_Call"},
        ],
    }


def test_bundle_load_and_extract_and_featurize():
    cfg = WebAppConfig.load()
    pipe = WebAnalysisPipeline(cfg)
    assert "reduced_arm" in pipe.bundles
    bundle = pipe.bundles["reduced_arm"]
    res = extract_and_featurize(bundle, cfg_dict=_sample_cfg(), reduce_pcc=True)
    assert res["error_code"] is None
    x = res["x"]
    ei = res["edge_index"]
    assert x.shape[1] == 44
    assert x.dtype == np.float32
    assert ei.shape[0] == 2
    assert x.shape[0] == 3  # chain node 0x401010 compressed by PCC


def test_three_way_triage_and_toolchain_routing():
    cfg = WebAppConfig.load()
    pipe = WebAnalysisPipeline(cfg)
    bundle = pipe.bundles["reduced_arm"]
    assert bundle.version == "v6.0.0"
    assert len(bundle.ensemble_models) == 3

    v, r = bundle.triage_from_logits(-2.0, "x86", "msvc_rich")
    assert v == "BENIGN" and r == []

    v, r = bundle.triage_from_logits(-2.0, "x86", "gcc_mingw")
    assert v == "REVIEW" and len(r) == 1

    assert "nsis_inno" not in REVIEW_TOOLCHAIN_TAGS
    v, r = bundle.triage_from_logits(-5.0, "x64", "nsis_inno")
    assert v == "BENIGN" and r == []

    v, r = bundle.triage_from_logits(-5.0, "x64", "go_buildinfo")
    assert v == "REVIEW" and len(r) == 1

    v, r = bundle.triage_from_logits(0.2, "x64", "msvc_rich")
    assert v == "REVIEW"

    # v6.0 x86 high = +2.8736 (no spread gate for x86)
    v, r = bundle.triage_from_logits(2.0, "x86", "msvc_rich", seed_delta_zs=[0.0, 2.0, 4.0])
    assert v == "REVIEW"
    v, r = bundle.triage_from_logits(3.0, "x86", "msvc_rich", seed_delta_zs=[1.0, 3.0, 5.0])
    assert v == "MALWARE"

    # v6.0 x64 spread gate (< 4.0 required for accepted BENIGN/MALWARE; [-4.5818, +3.8334])
    v, r = bundle.triage_from_logits(-5.0, "x64", "msvc_rich", seed_delta_zs=[-5.2, -5.0, -4.8])
    assert v == "BENIGN" and r == []
    v, r = bundle.triage_from_logits(-5.0, "x64", "msvc_rich", seed_delta_zs=[-7.5, -5.0, -2.5])
    assert v == "REVIEW" and any("Cross-seed logit spread" in msg for msg in r)
    v, r = bundle.triage_from_logits(4.2, "x64", "msvc_rich", seed_delta_zs=[3.5, 4.2, 4.9])
    assert v == "MALWARE" and r == []
    v, r = bundle.triage_from_logits(4.2, "x64", "msvc_rich", seed_delta_zs=[2.0, 4.2, 6.5])
    assert v == "REVIEW" and any("Cross-seed logit spread" in msg for msg in r)


def test_abstention_gates(tmp_path: Path):
    cfg = WebAppConfig.load()
    pipe = WebAnalysisPipeline(cfg)

    dll_pe = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=True)
    r_dll = pipe.analyze_binary(str(dll_pe))
    assert r_dll.is_abstention and r_dll.abstention_code == "DLL"

    arm_pe = _make_minimal_pe(tmp_path, machine=0xAA64, is_dll=False)
    r_arm = pipe.analyze_binary(str(arm_pe))
    assert r_arm.is_abstention and r_arm.abstention_code == "UNSUPPORTED_ARCH"

    # Zero-node check via extract_and_featurize
    bundle = pipe.bundles["reduced_arm"]
    zres = extract_and_featurize(bundle, cfg_dict={"nodes": [], "edges": []})
    assert zres["error_code"] == "ZERO_NODES"

    # Too-large check via extract_and_featurize
    lres = extract_and_featurize(bundle, cfg_dict=_sample_cfg(), reduce_pcc=False, max_nodes_abstain=2)
    assert lres["error_code"] == "TOO_LARGE"

    # Installer / Frozen Script wrapper pre-rejects before angr
    inst_pe = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=False, name="inst.bin")
    inst_pe.write_bytes(inst_pe.read_bytes() + b"NullsoftInst NSIS installer")
    r_inst = pipe.analyze_binary(str(inst_pe))
    assert r_inst.is_abstention and r_inst.abstention_code == "INSTALLER"

    py_pe = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=False, name="frozen.bin")
    py_pe.write_bytes(py_pe.read_bytes() + b"PYZ-00.pyz pyi-windows-manifest-file")
    r_py = pipe.analyze_binary(str(py_pe))
    assert r_py.is_abstention and r_py.abstention_code == "FROZEN_SCRIPT"

    # Filename sanitization + SHA-256 repeatability & cached CFG cache hit
    assert sanitize_filename("../../evil<script>.exe") == "evil_script_.exe"
    r1 = pipe.analyze_binary(str(inst_pe))
    assert r1.sha256 == r_inst.sha256

    cfg_pe = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=False, name="cached_demo.bin")
    sha = hashlib.sha256(cfg_pe.read_bytes()).hexdigest().lower()
    sha_cfg_dir = Path("data_v3/reduced/benign")
    sha_cfg_dir.mkdir(parents=True, exist_ok=True)
    sha_cfg_path = sha_cfg_dir / f"{sha}_cfg_reduced.json"
    try:
        sha_cfg_path.write_text(json.dumps(_sample_cfg()), encoding="utf-8")
        first = pipe.analyze_binary(str(cfg_pe))
        second = pipe.analyze_binary(str(cfg_pe))
        assert not first.cache_hit and second.cache_hit
        assert first.verdict in ("BENIGN", "REVIEW", "MALWARE")
        assert first.thresholds == {"arch": "x64", "low": -4.5818, "high": 3.8334}
        assert len(first.seed_delta_zs) == 3
        assert first.scan_id and len(first.top_attended_blocks) == 4
        assert len(first.cfg_graph["hotspot"]["nodes"]) == 4
        assert len(first.cfg_graph["full"]["nodes"]) == 4
        blk = pipe.get_block_detail(first.scan_id, 0)
        assert blk is not None and blk["address"] == "0x401000" and blk["mnemonics"] == ["push", "mov", "call"]
        assert pipe.get_block_detail("missing_scan", 0) is None
    finally:
        sha_cfg_path.unlink(missing_ok=True)


def test_fastapi_endpoints_in_process(tmp_path: Path):
    from fastapi.testclient import TestClient
    from src.web.app import app

    client = TestClient(app)
    h = client.get("/api/health").json()
    assert h["status"] == "healthy" and h["version"] == "6.0.0"
    assert h["ensemble_sizes"]["reduced_arm"] == 3
    assert h["spread_cutoffs_by_arch"] == {"x86": None, "x64": 4.0}
    assert h["specialists"] == {"native_capstone": True, "dotnet": True, "dll": True, "unpack_upx": True}
    assert h["hardening"]["native_engine"] == "capstone"
    assert h["hardening"]["native_benign_to_review"] is True
    assert "original_arm" not in h["loaded_models"]

    # Client validation errors must return 400/404, not 500
    assert client.post("/api/analyze", data={"arm": "reduced"}).status_code == 400
    assert client.post("/api/analyze", data={"sample_id": "nonexistent_id", "arm": "reduced"}).status_code == 404
    assert client.post("/api/explain", data={"sample_id": "nonexistent_id", "arm": "reduced"}).status_code == 404
    assert client.post("/api/analyze", data={"arm": "original"}).status_code == 400

    cfg_pe = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=False, name="api_demo.bin")
    sha = hashlib.sha256(cfg_pe.read_bytes()).hexdigest().lower()
    sha_cfg_dir = Path("data_v3/reduced/benign")
    sha_cfg_dir.mkdir(parents=True, exist_ok=True)
    sha_cfg_path = sha_cfg_dir / f"{sha}_cfg_reduced.json"
    try:
        sha_cfg_path.write_text(json.dumps(_sample_cfg()), encoding="utf-8")
        r = client.post(
            "/api/analyze",
            files={"file": ("api_demo.bin", cfg_pe.read_bytes(), "application/octet-stream")},
            data={"arm": "reduced"},
        )
        assert r.status_code == 200
        body = r.json()
        assert body["decision"] == "PREDICTED" and body["bundle_version"] == "v6.0.0"
        assert any("cross-seed spread < 4.0" in w for w in body["warnings"])
        nid = body["top_attended_blocks"][0]["node_id"]
        b = client.get(f"/api/block/{body['scan_id']}/{nid}")
        assert b.status_code == 200 and b.json()["node_id"] == nid
        assert client.get(f"/api/block/{body['scan_id']}/99999").status_code == 404

        exp = client.post(
            "/api/explain",
            files={"file": ("api_demo.bin", cfg_pe.read_bytes(), "application/octet-stream")},
            data={"arm": "reduced"},
        )
        assert exp.status_code == 200
        assert exp.json()["prediction_label"] in ("BENIGN", "MALWARE")
    finally:
        sha_cfg_path.unlink(missing_ok=True)


def test_security_regressions_cache_oversize_and_explain(tmp_path: Path, monkeypatch):
    from fastapi.testclient import TestClient
    import src.web.app as app_mod

    pipe = app_mod.pipeline

    # 1. Filename spoof matching demo stem (cmd.exe / putty.exe) must NOT hit cached CFGs
    spoof = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=False, name="cmd.exe")
    spoof.write_bytes(spoof.read_bytes() + b"unseen_spoof_bytes_12345")
    cached_cfg, _ = pipe._find_cached_cfg(spoof)
    assert cached_cfg is None

    # 2. Oversized PE short-circuits before reading raw bytes and abstains as TOO_LARGE
    big_pe = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=False, name="huge.exe")
    with open(big_pe, "r+b") as fh:
        fh.truncate(51 * 1024 * 1024)
    with monkeypatch.context() as m:
        m.setattr(big_pe.__class__, "read_bytes", lambda self: (_ for _ in ()).throw(AssertionError("read_bytes called")))
        pe_info = StaticPEInspector.inspect_pe(str(big_pe), max_raw_pe_size_mb=50.0)
        assert pe_info["is_pe"] and pe_info["too_large"]
        ab_an = pipe.analyze_binary(str(big_pe))
        assert ab_an.is_abstention and ab_an.abstention_code == "TOO_LARGE"
        ab_ex = pipe.explain_binary(str(big_pe))
        assert ab_ex["is_abstention"] and ab_ex["abstention_code"] == "TOO_LARGE"

    # Upload stream cap returns 413
    monkeypatch.setattr(app_mod.config.server, "max_upload_size_mb", 0.001)
    client = TestClient(app_mod.app)
    resp = client.post(
        "/api/analyze",
        files={"file": ("over.exe", b"MZ" + b"\x00" * 4096, "application/octet-stream")},
        data={"arm": "reduced"},
    )
    assert resp.status_code == 413

    # 3. ExplanationResult.to_dict() emits MALWARE when predicted_class == "MALWARE",
    #    and explain_binary enforces DLL/.NET gates before angr
    er = ExplanationResult(
        sample_name="m.exe", predicted_class="MALWARE", target_confidence=0.9,
        structural_importance_pct=50.0, token_importance_pct=50.0,
        top_features=[], subgraph_nodes=[], subgraph_edges=[],
        fidelity_score=0.1, explanation_summary="test", elapsed_time_s=0.1,
        total_nodes_in_full_cfg=4, total_edges_in_full_cfg=3,
    )
    assert er.to_dict()["prediction_label"] == "MALWARE"
    dll_pe = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=True)
    exp_dll = pipe.explain_binary(str(dll_pe))
    assert exp_dll["is_abstention"] and exp_dll["abstention_code"] == "DLL"

    # 4. _result_cache caps at SCAN_CACHE_MAX (32) and evicts LRU entries
    pipe._result_cache.clear()
    for idx in range(35):
        pipe._put_result_cache((f"sha_{idx}", "reduced_arm", "v5.1.0", "calibrated"), ab_an)
    assert len(pipe._result_cache) == 32
    assert ("sha_0", "reduced_arm", "v5.1.0", "calibrated") not in pipe._result_cache
    assert ("sha_34", "reduced_arm", "v5.1.0", "calibrated") in pipe._result_cache


def test_direct_mode_closed_and_calibrated_enforced(tmp_path: Path):
    from fastapi.testclient import TestClient
    from src.web.app import app, pipeline

    client = TestClient(app)
    assert client.post("/api/analyze", data={"sample_id": "addinprocess", "arm": "reduced", "mode": "bogus"}).status_code == 400
    assert client.post("/api/analyze", data={"sample_id": "addinprocess", "arm": "reduced", "mode": "direct"}).status_code == 400

    cfg_pe = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=False, name="mode_demo.bin")
    with pytest.raises(ValueError, match="direct mode is closed"):
        pipeline.analyze_binary(
            str(cfg_pe),
            provided_graph=(np.zeros((3, 44), dtype=np.float32), np.array([[0, 1], [1, 2]], dtype=np.int64)),
            triage_mode="direct",
        )

    sha = hashlib.sha256(cfg_pe.read_bytes()).hexdigest().lower()
    sha_cfg_dir = Path("data_v3/reduced/benign")
    sha_cfg_dir.mkdir(parents=True, exist_ok=True)
    sha_cfg_path = sha_cfg_dir / f"{sha}_cfg_reduced.json"
    try:
        sha_cfg_path.write_text(json.dumps(_sample_cfg()), encoding="utf-8")
        r_cal = client.post(
            "/api/analyze",
            files={"file": ("mode_demo.bin", cfg_pe.read_bytes(), "application/octet-stream")},
            data={"arm": "reduced", "mode": "calibrated"},
        )
        assert r_cal.status_code == 200
        assert r_cal.json()["thresholds"] == {"arch": "x64", "low": -4.5818, "high": 3.8334}
    finally:
        sha_cfg_path.unlink(missing_ok=True)


def test_v7_specialists_and_portable_tree_parity(tmp_path: Path):
    from fastapi.testclient import TestClient
    from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
    from src.models.tree_bundle import export_sklearn_hgbt, export_sklearn_rf
    from src.web.app import app

    rng = np.random.default_rng(7)
    x_synth = rng.normal(size=(80, 12)).astype(np.float32)
    y_synth = (x_synth[:, 0] + 0.5 * x_synth[:, 1] > 0).astype(np.int64)

    rf = RandomForestClassifier(n_estimators=8, max_depth=4, random_state=7).fit(x_synth, y_synth)
    rf_npz = tmp_path / "rf.npz"
    export_sklearn_rf(rf).save_npz(rf_npz)
    from src.models.tree_bundle import PortableTreeEnsemble
    rf_port = PortableTreeEnsemble.load_npz(rf_npz)
    assert np.max(np.abs(rf.predict_proba(x_synth)[:, 1] - rf_port.predict_proba_pos(x_synth))) < 1e-5

    gb = HistGradientBoostingClassifier(max_iter=8, max_depth=3, random_state=7).fit(x_synth, y_synth)
    gb_npz = tmp_path / "gb.npz"
    export_sklearn_hgbt(gb).save_npz(gb_npz)
    gb_port = PortableTreeEnsemble.load_npz(gb_npz)
    assert np.max(np.abs(gb.predict_proba(x_synth)[:, 1] - gb_port.predict_proba_pos(x_synth))) < 1e-5

    cfg = WebAppConfig.load()
    pipe = WebAnalysisPipeline(cfg)
    assert pipe.dotnet_specialist is not None
    assert pipe.dll_specialist is not None

    # x64 DLL stays ABSTAINED; x86 DLL & .NET invoke specialists cleanly
    dll64 = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=True, name="mod64.dll")
    r_dll64 = pipe.analyze_binary(str(dll64))
    assert r_dll64.is_abstention and r_dll64.abstention_code == "DLL"

    client = TestClient(app)
    dotnet_demo = Path(r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\AddInProcess.exe")
    if dotnet_demo.exists():
        r_net = client.post("/api/analyze", data={"sample_id": "addinprocess", "arm": "reduced"})
        assert r_net.status_code == 200
        j_net = r_net.json()
        assert j_net["decision"] == "PREDICTED"
        assert j_net["bundle_version"] == "v7.1-dotnet-hybrid"
        assert j_net["verdict"] in ("BENIGN", "REVIEW", "MALWARE")
        exp_net = client.post("/api/explain", data={"sample_id": "addinprocess", "arm": "reduced"})
        assert exp_net.status_code == 200
        assert exp_net.json()["prediction_label"] in ("BENIGN", "MALWARE")
        assert len(exp_net.json()["subgraph_nodes"]) > 0

    dll86_demo = Path(r"C:\Windows\SysWOW64\version.dll")
    if dll86_demo.exists():
        r_dll86 = client.post("/api/analyze", data={"sample_id": "version_dll", "arm": "reduced"})
        assert r_dll86.status_code == 200
        j_dll = r_dll86.json()
        assert j_dll["decision"] == "PREDICTED"
        assert j_dll["bundle_version"] == "v7.1-dll-x86-hybrid"
        assert j_dll["verdict"] in ("BENIGN", "REVIEW", "MALWARE")
        exp_dll = client.post("/api/explain", data={"sample_id": "version_dll", "arm": "reduced"})
        assert exp_dll.status_code == 200
        assert exp_dll.json()["prediction_label"] in ("BENIGN", "MALWARE")
        assert len(exp_dll.json()["subgraph_nodes"]) > 0


def test_native_benign_to_review_safeguard(tmp_path: Path, monkeypatch):
    from src.web.pipeline import WebAnalysisPipeline
    import src.web.pipeline as pipe_mod

    pe = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=False, name="native_safe.exe")
    fake_graph = (np.zeros((3, 44), dtype=np.float32), np.array([[0, 1], [1, 2]], dtype=np.int64))
    fake_pred = {
        "mean_z0": 3.0,
        "mean_z1": -2.5,
        "mean_delta_z": -5.5,
        "seed_delta_zs": [-5.4, -5.5, -5.6],
        "mean_p_ben": 0.99,
        "mean_p_mal": 0.01,
        "mean_attention": np.full(3, 1.0 / 3.0, dtype=np.float32),
    }

    # 1. Default native_engine == "capstone" routes through v7.2-loso-c2 with BENIGN -> REVIEW
    cfg_cap = WebAppConfig.load()
    assert cfg_cap.screening.native_engine == "capstone" and cfg_cap.screening.native_benign_to_review is True
    pipe_cap = WebAnalysisPipeline(cfg_cap)
    assert pipe_cap.native_capstone is not None
    assert pipe_cap.native_capstone.blend_weights_by_arch["x86"] == (0.1, 0.45, 0.45)
    assert pipe_cap.native_capstone.blend_weights_by_arch["x64"] == (0.1, 0.45, 0.45)
    assert pipe_cap.native_capstone.bundle.scaler is not None
    monkeypatch.setattr(pipe_cap.native_capstone, "score_for_arch", lambda x, ei, ak: fake_pred)
    res_cap = pipe_cap.analyze_binary(str(pe), provided_graph=fake_graph, triage_mode="calibrated")
    assert res_cap.bundle_version == "v7.2-loso-c2"
    assert res_cap.verdict == "REVIEW"
    assert any("safeguard" in r for r in res_cap.review_reasons)

    # 2. Fallback native_engine == "angr_v6" disables native_capstone and keeps v6.0.0 BENIGN -> REVIEW
    cfg_v6 = WebAppConfig.load()
    cfg_v6.screening.native_engine = "angr_v6"
    cfg_v6.screening.enable_native_capstone = False
    pipe_v6 = WebAnalysisPipeline(cfg_v6)
    assert pipe_v6.native_capstone is None
    monkeypatch.setattr(pipe_mod, "predict_ensemble_with_attention", lambda b, x, ei: fake_pred)
    res_cal = pipe_v6.analyze_binary(str(pe), provided_graph=fake_graph, triage_mode="calibrated")
    assert res_cal.bundle_version == "v6.0.0"
    assert res_cal.verdict == "REVIEW"
    assert any("safeguard" in r for r in res_cal.review_reasons)
