"""Tests for safe password-protected ZIP upload handling in src/web/app.py."""
from __future__ import annotations

import hashlib
import shutil
import zipfile
from pathlib import Path

import pytest
import pyzipper
from fastapi import HTTPException

from src.web.app import _extract_uploaded_zip

PASS2 = Path(__file__).resolve().parent / "fixtures" / "pass_2.exe"
PASS2_BYTES = PASS2.read_bytes()
PASS2_SHA = hashlib.sha256(PASS2_BYTES).hexdigest().lower()


def test_extract_aes_zip_infected_password(tmp_path: Path):
    zp = tmp_path / "sample.zip"
    work = tmp_path / "work"
    work.mkdir()
    with pyzipper.AESZipFile(zp, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"infected")
        zf.writestr("abc123.exe", PASS2_BYTES)

    out = Path(_extract_uploaded_zip(str(zp), str(work), 10 * 1024 * 1024))
    try:
        assert out.parent == work
        assert out.name == "abc123.bin"
        assert hashlib.sha256(out.read_bytes()).hexdigest().lower() == PASS2_SHA
        assert not zp.exists()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def test_extract_plain_zip(tmp_path: Path):
    zp = tmp_path / "plain.zip"
    work = tmp_path / "work"
    work.mkdir()
    with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("harmless.exe", PASS2_BYTES)

    out = Path(_extract_uploaded_zip(str(zp), str(work), 10 * 1024 * 1024))
    assert out.parent == work
    assert out.name == "harmless.bin"
    assert out.read_bytes() == PASS2_BYTES


def test_extract_wrong_password_returns_400(tmp_path: Path):
    zp = tmp_path / "badpwd.zip"
    work = tmp_path / "work"
    work.mkdir()
    with pyzipper.AESZipFile(zp, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"wrongpwd")
        zf.writestr("locked.exe", PASS2_BYTES)

    with pytest.raises(HTTPException) as exc:
        _extract_uploaded_zip(str(zp), str(work), 10 * 1024 * 1024)
    assert exc.value.status_code == 400
    assert list(work.iterdir()) == []


def test_extract_zip_slip_contained_to_temp_dir(tmp_path: Path):
    zp = tmp_path / "slip.zip"
    work = tmp_path / "work"
    work.mkdir()
    with zipfile.ZipFile(zp, "w") as zf:
        zf.writestr("../../escaped.exe", PASS2_BYTES)

    out = Path(_extract_uploaded_zip(str(zp), str(work), 10 * 1024 * 1024))
    assert out.parent == work
    assert out.name == "escaped.bin"
    assert not (tmp_path / "escaped.bin").exists()


def test_extract_oversized_member_returns_413(tmp_path: Path):
    zp = tmp_path / "bomb.zip"
    work = tmp_path / "work"
    work.mkdir()
    with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.exe", b"A" * 2048)

    with pytest.raises(HTTPException) as exc:
        _extract_uploaded_zip(str(zp), str(work), 1024)
    assert exc.value.status_code == 413
    assert list(work.iterdir()) == []


def test_extract_empty_or_dir_only_zip_returns_400(tmp_path: Path):
    zp = tmp_path / "empty.zip"
    work = tmp_path / "work"
    work.mkdir()
    with zipfile.ZipFile(zp, "w") as zf:
        zf.writestr("folder/", b"")

    with pytest.raises(HTTPException) as exc:
        _extract_uploaded_zip(str(zp), str(work), 10 * 1024 * 1024)
    assert exc.value.status_code == 400
