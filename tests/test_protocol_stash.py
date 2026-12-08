"""Pobierz PDF w szczegolach meczu: gotowy PDF odkladany pod linkiem do pobrania."""

import io
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException, UploadFile

import app.judge_documents as documents


def _request():
    return SimpleNamespace(
        url_for=lambda _name, token: f"https://backend.test/temp/document/{token}.pdf",
    )


def test_stash_pdf_returns_attachment_link(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(documents, "TMP_DIR", str(tmp_path))
    out = documents.stash_pdf(b"%PDF-1.7\nscan", "protokol_S_M_1_2026-12-08.pdf", _request())
    assert out["filename"] == "protokol_S_M_1_2026-12-08.pdf"
    assert out["download_url"].startswith("https://backend.test/temp/document/")
    assert out["download_url"].endswith("?name=protokol_S_M_1_2026-12-08.pdf")
    files = list(tmp_path.iterdir())
    assert len(files) == 1 and files[0].read_bytes().startswith(b"%PDF-")


def test_stash_pdf_rejects_non_pdf(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(documents, "TMP_DIR", str(tmp_path))
    with pytest.raises(HTTPException) as e:
        documents.stash_pdf(b"<html>", "x.pdf", _request())
    assert e.value.status_code == 400
    assert not list(tmp_path.iterdir())


async def test_stash_endpoint_caps_size(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(documents, "TMP_DIR", str(tmp_path))
    monkeypatch.setattr(documents, "STASH_MAX_BYTES", 10)
    upload = UploadFile(file=io.BytesIO(b"%PDF-" + b"x" * 20), filename="a.pdf")
    with pytest.raises(HTTPException) as e:
        await documents.stash_protocol_pdf(_request(), upload, None)
    assert e.value.status_code == 413


async def test_stash_endpoint_uses_upload_name(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(documents, "TMP_DIR", str(tmp_path))
    upload = UploadFile(file=io.BytesIO(b"%PDF-1.4 ok"), filename="protokol.pdf")
    out = await documents.stash_protocol_pdf(_request(), upload, None)
    assert out["filename"] == "protokol.pdf"
