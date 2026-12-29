"""Tests for Step 4 evidence signals (Authenticode + YARA) and D6 REVIEW leaning."""
from __future__ import annotations

import hashlib
from pathlib import Path

import numpy as np

from src.web.bundle import extract_and_featurize
from src.web.config import WebAppConfig
from src.web.evidence import check_authenticode, inspect_autoit, scan_yara, score_pe_aux
from src.web.pipeline import WebAnalysisPipeline

PASS2 = Path(__file__).resolve().parent / "fixtures" / "pass_2.exe"

SAMPLE_CFG = {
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


def test_authenticode_signed_and_unsigned(tmp_path: Path):
    signed = Path(r"C:\Windows\System32\hostname.exe")
    if signed.exists():
        res_ok = check_authenticode(str(signed))
        assert res_ok["status"] == "valid"
        assert res_ok["signer"]

    unsigned = tmp_path / "unsigned.bin"
    unsigned.write_bytes(PASS2.read_bytes())
    res_abs = check_authenticode(str(unsigned))
    assert res_abs["status"] == "absent"
    assert res_abs["signer"] is None


def test_yara_basic_ruleset_matches_and_clean(tmp_path: Path):
    clean = tmp_path / "clean.bin"
    clean.write_bytes(b"hello harmless bytes")
    rc = scan_yara(str(clean))
    assert rc["status"] == "clean"
    assert rc["rules_loaded"] == 8
    assert rc["matches"] == []

    inj = tmp_path / "inj.bin"
    inj.write_bytes(b"VirtualAlloc\x00WriteProcessMemory\x00CreateRemoteThread\x00")
    ri = scan_yara(str(inj))
    assert ri["status"] == "matched"
    names = {m["rule"] for m in ri["matches"]}
    assert "Process_Injection_APIs" in names


def test_pipeline_evidence_and_d6_leaning_never_override(tmp_path: Path, monkeypatch):
    cfg = WebAppConfig.load()
    pipe = WebAnalysisPipeline.for_evaluation(cfg)
    assert pipe.native_capstone is not None

    sample = tmp_path / "yara_flagged.exe"
    sample.write_bytes(PASS2.read_bytes() + b"\x00VirtualAlloc\x00WriteProcessMemory\x00CreateRemoteThread\x00")

    feat = extract_and_featurize(pipe.native_capstone.bundle, cfg_dict=SAMPLE_CFG, reduce_pcc=True)

    # Below x86 midpoint (-1.2032) -> REVIEW + likely_benign even though YARA matches!
    monkeypatch.setattr(
        pipe.native_capstone,
        "score_for_arch",
        lambda x, ei, ak: {
            "mean_z0": 1.0,
            "mean_z1": -1.0,
            "mean_delta_z": -2.0,
            "seed_delta_zs": [-2.0, -2.0, -2.0],
            "mean_p_ben": 0.8808,
            "mean_p_mal": 0.1192,
            "mean_attention": np.full(int(x.shape[0]), 1.0 / max(1, int(x.shape[0])), dtype=np.float32),
        },
    )
    pipe._result_cache.clear()
    res_ben = pipe.analyze_binary(str(sample), provided_graph=(feat["x"], feat["edge_index"]))
    assert res_ben.verdict == "REVIEW"
    assert res_ben.overall_verdict == "REVIEW"
    assert res_ben.review_leaning == "likely_benign"
    assert res_ben.review_leaning_confidence is not None and res_ben.review_leaning_confidence > 0.5
    assert res_ben.evidence["yara"]["status"] == "matched"
    assert res_ben.evidence["authenticode"]["status"] in ("absent", "invalid")

    # Above x86 midpoint (-1.2032) but below high (0.2521) -> REVIEW + likely_malware
    monkeypatch.setattr(
        pipe.native_capstone,
        "score_for_arch",
        lambda x, ei, ak: {
            "mean_z0": 0.25,
            "mean_z1": -0.25,
            "mean_delta_z": -0.5,
            "seed_delta_zs": [-0.5, -0.5, -0.5],
            "mean_p_ben": 0.6225,
            "mean_p_mal": 0.3775,
            "mean_attention": np.full(int(x.shape[0]), 1.0 / max(1, int(x.shape[0])), dtype=np.float32),
        },
    )
    pipe._result_cache.clear()
    res_mal = pipe.analyze_binary(str(sample), provided_graph=(feat["x"], feat["edge_index"]))
    assert res_mal.verdict == "REVIEW"
    assert res_mal.overall_verdict == "REVIEW"
    assert res_mal.review_leaning == "likely_malware"
    assert res_mal.review_leaning_confidence is not None and res_mal.review_leaning_confidence > 0.5
    assert res_mal.evidence["pe_aux"]["status"] == "ok"


def test_pe_aux_evidence_signal():
    res = score_pe_aux(str(PASS2))
    assert res["status"] == "ok"
    assert 0.0 <= float(res["p_malware"]) <= 1.0
    assert res["level"] in ("low", "elevated", "high")
    assert "max_entropy" in res["signals"]


def test_inspect_autoit_skips_and_extracts(tmp_path: Path, monkeypatch):
    # Non-AutoIt PE fast-skips cleanly
    assert inspect_autoit(str(PASS2))["status"] == "none"

    import autoit_ripper

    fake = tmp_path / "au3_marker.bin"
    fake.write_bytes(b"MZ" + b"\x00" * 32 + b"AU3!EA06")
    monkeypatch.setattr(
        autoit_ripper,
        "extract",
        lambda data: [("script.au3", b'DllCall("kernel32.dll", "ptr", "VirtualAlloc")'), ("drop.bin", b"MZ\x90\x00")],
    )
    res = inspect_autoit(str(fake))
    assert res["status"] == "extracted"
    assert res["total_files"] == 2
    assert res["embedded_pe_count"] == 1
    assert "dllcall" in res["indicators"] and "virtualalloc" in res["indicators"]
