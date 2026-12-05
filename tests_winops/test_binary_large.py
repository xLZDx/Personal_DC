"""Large-file upload boundaries and disk-capacity fail-closed tests.

No gigabyte allocation: boundary acceptance checks metadata only.
"""
from __future__ import annotations

import base64
import hashlib
from collections import namedtuple

import pytest
from personal_dc.policy import PolicyError

from dc_v2 import binary_transfer as bt


Usage = namedtuple("Usage", "total used free")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_one_gib_upload_is_accepted_without_allocating_payload(work):
    dest = work / "large.zip"
    begin = bt.binary_upload_begin(str(dest), 1024 ** 3, "0" * 64)
    status = bt.binary_upload_status(begin["upload_id"])
    assert status["total_bytes"] == 1024 ** 3
    assert status["remaining_bytes"] == 1024 ** 3
    assert status["max_chunk_bytes"] == 65536
    assert not dest.exists()
    assert bt.binary_upload_abort(begin["upload_id"])["aborted"] is True


def test_larger_than_one_gib_is_rejected(work):
    with pytest.raises(PolicyError, match="INVALID_UPLOAD_SIZE"):
        bt.binary_upload_begin(str(work / "too_large.zip"), 1024 ** 3 + 1, "0" * 64)


def test_begin_reserves_staging_capacity(work, monkeypatch):
    real = bt.shutil.disk_usage
    monkeypatch.setattr(bt.shutil, "disk_usage", lambda path: Usage(1024 ** 3, 0, 260 * 1024 ** 2))
    with pytest.raises(PolicyError, match="INSUFFICIENT_STAGING_SPACE"):
        bt.binary_upload_begin(str(work / "no_space.zip"), 10 * 1024 ** 2, "0" * 64)
    monkeypatch.setattr(bt.shutil, "disk_usage", real)


def test_pending_uploads_count_against_staging_capacity(work, monkeypatch):
    begin = bt.binary_upload_begin(str(work / "first.zip"), 10 * 1024 ** 2, "0" * 64)
    monkeypatch.setattr(bt.shutil, "disk_usage", lambda path: Usage(1024 ** 3, 0, 270 * 1024 ** 2))
    with pytest.raises(PolicyError, match="INSUFFICIENT_STAGING_SPACE"):
        bt.binary_upload_begin(str(work / "second.zip"), 10 * 1024 ** 2, "0" * 64)
    assert bt.binary_upload_abort(begin["upload_id"])["aborted"] is True


def test_chunk_refuses_low_space_without_advancing_offset(work, monkeypatch):
    data = b"0123456789"
    begin = bt.binary_upload_begin(str(work / "chunk.zip"), len(data), _sha(data))
    monkeypatch.setattr(bt.shutil, "disk_usage", lambda path: Usage(1024 ** 3, 0, bt._MIN_FREE_AFTER_UPLOAD))
    with pytest.raises(PolicyError, match="INSUFFICIENT_STAGING_SPACE"):
        bt.binary_upload_chunk(begin["upload_id"], 0, base64.b64encode(data).decode())
    assert bt.binary_upload_status(begin["upload_id"])["next_offset"] == 0


def test_finish_refuses_low_destination_space_and_keeps_staging(work, monkeypatch):
    data = b"publish"
    dest = work / "publish.zip"
    begin = bt.binary_upload_begin(str(dest), len(data), _sha(data))
    uid = begin["upload_id"]
    bt.binary_upload_chunk(uid, 0, base64.b64encode(data).decode())
    monkeypatch.setattr(bt.shutil, "disk_usage", lambda path: Usage(1024 ** 3, 0, bt._MIN_FREE_AFTER_UPLOAD))
    with pytest.raises(PolicyError, match="INSUFFICIENT_DESTINATION_SPACE"):
        bt.binary_upload_finish(uid)
    assert not dest.exists()
    assert bt.binary_upload_status(uid)["next_offset"] == len(data)
