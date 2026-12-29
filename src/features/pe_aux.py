"""Auxiliary static PE header, import, and section-entropy feature extractor.

Ground Rule 4 exception: used ONLY as an auxiliary branch around the core
graph-only GNN (Capstone CFG -> PCC -> ImprovedGraphShield), never replacing it.
"""
from __future__ import annotations

import math
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

import pefile

PE_AUX_DIM = 24

_SUSPICIOUS_APIS = frozenset({
    "virtualalloc", "virtualallocex", "virtualprotect", "virtualprotectex",
    "writeprocessmemory", "readprocessmemory", "createremotethread",
    "ntallocatevirtualmemory", "ntwritevirtualmemory", "ntcreatethreadex",
    "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw",
    "getprocaddress", "winexec", "shellexecutea", "shellexecutew",
    "createprocessa", "createprocessw", "urldownloadtofilea", "urldownloadtofilew",
    "internetopena", "internetopenw", "internetopenurla", "internetopenurlw",
    "regsetvalueexa", "regsetvalueexw", "isdebuggerpresent",
    "checkremotedebuggerpresent", "ntqueryinformationprocess", "cryptdecrypt",
})


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values() if c > 0)


def extract_pe_aux_features(file_path: str) -> Dict[str, Any]:
    """Extract a fixed 24D PE-header/import/section-entropy vector without executing the binary."""
    p = Path(file_path)
    raw = p.read_bytes()
    file_size = len(raw)
    pe = pefile.PE(data=raw, fast_load=False)
    try:
        fh = pe.FILE_HEADER
        oh = pe.OPTIONAL_HEADER
        is_64 = 1.0 if fh.Machine == 0x8664 else 0.0
        n_sections = float(fh.NumberOfSections)
        is_dll = 1.0 if (fh.Characteristics & 0x2000) else 0.0
        subsystem = float(getattr(oh, "Subsystem", 0))
        size_code = float(getattr(oh, "SizeOfCode", 0))
        size_init = float(getattr(oh, "SizeOfInitializedData", 0))
        size_uninit = float(getattr(oh, "SizeOfUninitializedData", 0))
        code_ratio = size_code / max(1.0, float(file_size))

        entropies: List[float] = []
        rwx_secs = 0.0
        exec_secs = 0.0
        high_ent_65 = 0.0
        high_ent_70 = 0.0
        ep_rva = int(getattr(oh, "AddressOfEntryPoint", 0))
        ep_ent = 0.0

        for sec in pe.sections:
            s_data = sec.get_data() or b""
            ent = _shannon_entropy(s_data)
            entropies.append(ent)
            if ent > 6.5:
                high_ent_65 += 1.0
            if ent > 7.0:
                high_ent_70 += 1.0
            ch = int(sec.Characteristics)
            is_exec = bool(ch & 0x20000000)
            is_write = bool(ch & 0x80000000)
            if is_exec:
                exec_secs += 1.0
            if is_exec and is_write:
                rwx_secs += 1.0
            va = int(sec.VirtualAddress)
            vsz = int(sec.Misc_VirtualSize) or int(sec.SizeOfRawData)
            if va <= ep_rva < va + max(1, vsz):
                ep_ent = ent

        mean_ent = sum(entropies) / len(entropies) if entropies else 0.0
        max_ent = max(entropies) if entropies else 0.0
        min_ent = min(entropies) if entropies else 0.0

        n_dlls = 0.0
        n_imports = 0.0
        n_suspicious = 0.0
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            n_dlls = float(len(pe.DIRECTORY_ENTRY_IMPORT))
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    n_imports += 1.0
                    if imp.name:
                        nm = imp.name.decode("latin-1", errors="ignore").lower()
                        if nm in _SUSPICIOUS_APIS:
                            n_suspicious += 1.0

        n_exports = 0.0
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and getattr(pe.DIRECTORY_ENTRY_EXPORT, "symbols", None):
            n_exports = float(len(pe.DIRECTORY_ENTRY_EXPORT.symbols))

        sec_dir = oh.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        has_sig = 1.0 if (sec_dir.VirtualAddress and sec_dir.Size) else 0.0
        tls_dir = oh.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"]]
        has_tls = 1.0 if (tls_dir.VirtualAddress and tls_dir.Size) else 0.0
        dbg_dir = oh.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"]]
        has_dbg = 1.0 if (dbg_dir.VirtualAddress and dbg_dir.Size) else 0.0
        res_dir = oh.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
        has_res = 1.0 if (res_dir.VirtualAddress and res_dir.Size) else 0.0

        vec = [
            math.log1p(file_size),
            is_64,
            n_sections,
            is_dll,
            subsystem,
            math.log1p(size_code),
            math.log1p(size_init),
            math.log1p(size_uninit),
            code_ratio,
            mean_ent,
            max_ent,
            min_ent,
            ep_ent,
            high_ent_65,
            high_ent_70,
            exec_secs,
            rwx_secs,
            n_dlls,
            math.log1p(n_imports),
            n_suspicious,
            math.log1p(n_exports),
            has_sig,
            has_tls,
            has_dbg + 0.5 * has_res,
        ]
        return {"features": vec, "dim": len(vec)}
    finally:
        pe.close()
