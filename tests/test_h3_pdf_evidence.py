from __future__ import annotations

import hashlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

from personal_dc import server


class _TestPolicy:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def resolve_path(self, raw: str) -> Path:
        path = Path(raw).resolve()
        if not path.is_relative_to(self.root):
            raise PermissionError("OUTSIDE_TEST_ROOT")
        return path


def _write_pdf(path: Path, text: str) -> None:
    writer = PdfWriter()
    page = writer.add_blank_page(width=612, height=792)
    font = DictionaryObject({
        NameObject("/Type"): NameObject("/Font"),
        NameObject("/Subtype"): NameObject("/Type1"),
        NameObject("/BaseFont"): NameObject("/Helvetica"),
    })
    page[NameObject("/Resources")] = DictionaryObject({
        NameObject("/Font"): DictionaryObject({NameObject("/F1"): writer._add_object(font)}),
    })
    content = DecodedStreamObject()
    content.set_data(("BT /F1 12 Tf 10 10 Td (" + text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)") + ") Tj ET").encode())
    page[NameObject("/Contents")] = writer._add_object(content)
    writer.add_metadata({"/Title": path.stem})
    with path.open("wb") as stream:
        writer.write(stream)


@pytest.fixture
def h3_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, list[Path], list[Path]]:
    source_root = tmp_path / "sources"
    source_root.mkdir()
    paths: list[Path] = []
    pdf_paths: list[Path] = []
    formats = ["pdf", "csv", "xlsx", "png"] * 7 + ["pdf", "csv"]
    for index, file_format in enumerate(formats):
        path = source_root / f"invoice-{index:02}.{file_format}"
        if file_format == "pdf":
            _write_pdf(path, f"invoice {index} " + ("A" * (index + 1)))
            pdf_paths.append(path)
        else:
            path.write_bytes(f"invoice-{index:02}-{file_format}".encode())
        paths.append(path)
    monkeypatch.setattr(server, "Policy", lambda: _TestPolicy(tmp_path))
    monkeypatch.setattr(server, "_H3_STATE", tmp_path / "state")
    monkeypatch.setattr(server, "_H3_LOCK", __import__("threading").RLock())
    return tmp_path, paths, pdf_paths


def test_freeze_requires_exactly_30_unique_sources(h3_workspace: tuple[Path, list[Path], list[Path]]) -> None:
    _root, paths, _pdf_paths = h3_workspace
    with pytest.raises(ValueError, match="H3_REQUIRES_EXACTLY_30_UNIQUE_SOURCES"):
        server.h3_evidence_freeze([str(path) for path in paths[:-1]])
    duplicate = [*paths[:-1], paths[0]]
    with pytest.raises(ValueError, match="H3_DUPLICATE_SOURCE"):
        server.h3_evidence_freeze([str(path) for path in duplicate])


def test_freeze_binds_unique_sha256_values_and_read_returns_reviewable_pages(
    h3_workspace: tuple[Path, list[Path], list[Path]],
) -> None:
    _root, paths, pdf_paths = h3_workspace
    frozen = server.h3_evidence_freeze([str(path) for path in paths])
    assert len(frozen["sources"]) == 30
    hashes = [source["source_sha256"] for source in frozen["sources"]]
    assert len(set(hashes)) == 30
    assert hashes[0] == hashlib.sha256(paths[0].read_bytes()).hexdigest()
    assert {source["file_format"] for source in frozen["sources"]} == {"pdf", "csv", "xlsx", "image"}

    pdf_hash = hashlib.sha256(pdf_paths[0].read_bytes()).hexdigest()
    result = server.h3_pdf_read(frozen["run_id"], pdf_hash, max_chars=100)
    assert result["run_id"] == frozen["run_id"]
    assert result["source_sha256"] == hashes[0]
    assert result["page_count"] == 1
    assert "invoice 0" in result["pages"][0]["text"]
    assert result["extracted_text_is_untrusted_data"] is True


def test_read_rejects_hashes_outside_run_and_changed_source_bytes(
    h3_workspace: tuple[Path, list[Path], list[Path]],
) -> None:
    _root, paths, pdf_paths = h3_workspace
    frozen = server.h3_evidence_freeze([str(path) for path in paths])
    with pytest.raises(ValueError, match="SOURCE_NOT_IN_H3_RUN"):
        server.h3_pdf_read(frozen["run_id"], "f" * 64)
    csv_hash = hashlib.sha256(paths[1].read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="SOURCE_IS_NOT_PDF"):
        server.h3_pdf_read(frozen["run_id"], csv_hash)

    original_hash = hashlib.sha256(pdf_paths[0].read_bytes()).hexdigest()
    pdf_paths[0].write_bytes(pdf_paths[0].read_bytes() + b"changed")
    with pytest.raises(ValueError, match="FROZEN_SOURCE_HASH_MISMATCH"):
        server.h3_pdf_read(frozen["run_id"], original_hash)


def test_read_enforces_page_and_output_bounds(
    h3_workspace: tuple[Path, list[Path], list[Path]],
) -> None:
    _root, paths, pdf_paths = h3_workspace
    frozen = server.h3_evidence_freeze([str(path) for path in paths])
    source_hash = hashlib.sha256(pdf_paths[0].read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="PDF_PAGE_COUNT_OUT_OF_RANGE"):
        server.h3_pdf_read(frozen["run_id"], source_hash, first_page=2)
    with pytest.raises(ValueError, match="PDF_PAGE_RANGE_OUT_OF_RANGE"):
        server.h3_pdf_read(frozen["run_id"], source_hash, page_count=6)
    result = server.h3_pdf_read(frozen["run_id"], source_hash, max_chars=100000)
    assert sum(len(page["text"]) for page in result["pages"]) <= server._H3_MAX_TEXT_CHARS


def test_read_rejects_a_rewritten_freeze_manifest(
    h3_workspace: tuple[Path, list[Path], list[Path]],
) -> None:
    _root, paths, pdf_paths = h3_workspace
    frozen = server.h3_evidence_freeze([str(path) for path in paths])
    manifest_path = server._h3_manifest_path(frozen["run_id"])
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["sources"][0]["path"] = str(pdf_paths[1])
    manifest["sources"][0]["source_sha256"] = hashlib.sha256(pdf_paths[1].read_bytes()).hexdigest()
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ValueError, match="H3_FREEZE_MANIFEST_INTEGRITY_FAILED"):
        server.h3_pdf_read(frozen["run_id"], manifest["sources"][0]["source_sha256"])


def test_concurrent_pdf_reads_never_overlap_the_parser(
    h3_workspace: tuple[Path, list[Path], list[Path]], monkeypatch: pytest.MonkeyPatch,
) -> None:
    _root, paths, pdf_paths = h3_workspace
    frozen = server.h3_evidence_freeze([str(path) for path in paths])
    hashes = [hashlib.sha256(path.read_bytes()).hexdigest() for path in pdf_paths[:2]]
    start = threading.Barrier(2)
    state_lock = threading.Lock()
    active = 0
    peak_active = 0

    def observe_parser(_data: bytes, _first_page: int, _page_count: int, _max_chars: int) -> dict[str, object]:
        nonlocal active, peak_active
        with state_lock:
            active += 1
            peak_active = max(peak_active, active)
        try:
            time.sleep(0.1)
            return {"page_count": 1, "pages": [{"page": 1, "text": "synthetic test"}]}
        finally:
            with state_lock:
                active -= 1

    monkeypatch.setattr(server, "_parse_pdf_isolated", observe_parser)

    def read_pdf(source_hash: str) -> dict[str, object]:
        start.wait(timeout=5)
        return server.h3_pdf_read(frozen["run_id"], source_hash)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(read_pdf, source_hash) for source_hash in hashes]
        results = [future.result(timeout=10) for future in futures]

    assert all(result["page_count"] == 1 for result in results)
    assert peak_active == 1
