from __future__ import annotations

import base64
import hashlib
import json
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from personal_dc import server
from test_h3_pdf_evidence import _TestPolicy, _write_pdf


@pytest.fixture
def receipt_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[list[Path], list[Path]]:
    sources = tmp_path / "sources"
    sources.mkdir()
    paths: list[Path] = []
    csv_paths: list[Path] = []
    for index in range(30):
        suffix = ".csv" if index % 2 else ".pdf"
        path = sources / f"source-{index:02d}{suffix}"
        if suffix == ".csv":
            path.write_text(f"invoice_id,amount\nINV-{index:02d},{index + 0.25}\n", encoding="utf-8")
            csv_paths.append(path)
        else:
            _write_pdf(path, f"synthetic receipt fixture {index}")
        paths.append(path)
    # Receipt issue is disabled by default (owner decision 2026-12-03): opt in through an isolated config only.
    (tmp_path / "home" / "config").mkdir(parents=True)
    (tmp_path / "home" / "config" / "policy.json").write_text(
        json.dumps({"h3_receipt_issue_enabled": True}), encoding="utf-8")
    monkeypatch.setenv("PERSONAL_DC_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(server, "Policy", lambda: _TestPolicy(tmp_path))
    monkeypatch.setattr(server, "_H3_STATE", tmp_path / "state")
    monkeypatch.setattr(server, "_H3_LOCK", threading.RLock())
    monkeypatch.setattr(server, "_h3_manifest_key", lambda: b"m" * 32)
    signing_key = Ed25519PrivateKey.generate()
    monkeypatch.setattr(server, "_h3_signing_key", lambda: signing_key)
    return paths, csv_paths


def _source_runs(frozen: dict[str, object]) -> list[list[str]]:
    return [
        [row["source_sha256"], f"actual-lane-run-{index:02d}"]
        for index, row in enumerate(frozen["sources"], start=1)  # type: ignore[union-attr]
    ]


def test_receipt_signature_binds_exact_30_frozen_hashes_and_actual_lane_run_ids(
    receipt_workspace: tuple[list[Path], list[Path]],
) -> None:
    paths, _csv_paths = receipt_workspace
    frozen = server.h3_evidence_freeze([str(path) for path in paths])
    runs = _source_runs(frozen)
    receipt = server.h3_receipt_issue(frozen["run_id"], runs, "e" * 64, "ACCEPTED")
    public = server.h3_receipt_signer_public_key()
    payload = {key: value for key, value in receipt.items() if key != "signature_ed25519_base64"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    public_bytes = base64.b64decode(public["public_key_base64"], validate=True)

    assert len({row[0] for row in runs}) == 30
    assert {row[0] for row in runs} == {row["source_sha256"] for row in frozen["sources"]}
    assert receipt["source_runs"] == runs
    assert len({row[1] for row in runs}) == 30
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    Ed25519PublicKey.from_public_bytes(public_bytes).verify(
        base64.b64decode(receipt["signature_ed25519_base64"], validate=True), canonical,
    )


def test_receipt_refuses_non_accepted_review_and_mutated_frozen_source(
    receipt_workspace: tuple[list[Path], list[Path]],
) -> None:
    paths, _csv_paths = receipt_workspace
    frozen = server.h3_evidence_freeze([str(path) for path in paths])
    runs = _source_runs(frozen)

    with pytest.raises(ValueError, match="H3_RECEIPT_REQUIRES_ACCEPTED_REVIEW"):
        server.h3_receipt_issue(frozen["run_id"], runs, "e" * 64, "REJECTED")

    paths[0].write_bytes(paths[0].read_bytes() + b"changed")
    with pytest.raises(ValueError, match="FROZEN_SOURCE_HASH_MISMATCH"):
        server.h3_receipt_issue(frozen["run_id"], runs, "e" * 64, "ACCEPTED")


def test_frozen_csv_read_returns_text_and_rejects_source_mutation(
    receipt_workspace: tuple[list[Path], list[Path]],
) -> None:
    paths, csv_paths = receipt_workspace
    frozen = server.h3_evidence_freeze([str(path) for path in paths])
    csv_hash = hashlib.sha256(csv_paths[0].read_bytes()).hexdigest()

    result = server.h3_csv_read(frozen["run_id"], csv_hash)
    assert result["run_id"] == frozen["run_id"]
    assert result["source_sha256"] == csv_hash
    assert "invoice_id,amount" in result["content"]
    assert result["extracted_text_is_untrusted_data"] is True

    csv_paths[0].write_text("invoice_id,amount\nMUTATED,999\n", encoding="utf-8")
    with pytest.raises(ValueError, match="FROZEN_SOURCE_HASH_MISMATCH"):
        server.h3_csv_read(frozen["run_id"], csv_hash)


def test_receipt_exact_retry_returns_same_signed_bytes_and_conflicting_retry_fails(
    receipt_workspace: tuple[list[Path], list[Path]],
) -> None:
    paths, _csv_paths = receipt_workspace
    frozen = server.h3_evidence_freeze([str(path) for path in paths])
    runs = _source_runs(frozen)
    first = server.h3_receipt_issue(frozen["run_id"], runs, "e" * 64, "ACCEPTED")
    target = server._H3_STATE / "receipts" / f"{frozen['run_id']}-{'e' * 64}.json"
    first_bytes = target.read_bytes()

    paths[0].write_bytes(paths[0].read_bytes() + b"changed after receipt issuance")
    retry = server.h3_receipt_issue(frozen["run_id"], runs, "e" * 64, "ACCEPTED")
    assert retry == first
    assert target.read_bytes() == first_bytes

    conflicting_runs = [*runs]
    conflicting_runs[0] = [runs[0][0], "different-lane-run"]
    with pytest.raises(ValueError, match="H3_RECEIPT_REPLAY_CONFLICT"):
        server.h3_receipt_issue(frozen["run_id"], conflicting_runs, "e" * 64, "ACCEPTED")
