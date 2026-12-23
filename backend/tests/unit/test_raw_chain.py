"""اختبارات سلسلة بصمات السجل الخام — ``prev_hash``."""

from __future__ import annotations

import hashlib
from types import SimpleNamespace

from app.modules.quality.service import verify_raw_chain


def _row(raw_id: str, payload: str, prev_hash: str | None) -> SimpleNamespace:
    return SimpleNamespace(
        raw_id=raw_id,
        raw_payload=payload,
        payload_hash=hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        prev_hash=prev_hash,
    )


def test_a_contiguous_chain_is_complete() -> None:
    first = _row("raw-1", "one", None)
    second = _row("raw-2", "two", first.payload_hash)
    third = _row("raw-3", "three", second.payload_hash)

    result = verify_raw_chain([first, second, third])

    assert result["chain_checked"] == 3
    assert result["chain_broken"] == 0
    assert result["invalid"] == 0
    assert result["missing_hash"] == 0
    assert result["chain_complete"] is True


def test_a_tampered_prev_hash_breaks_the_chain() -> None:
    first = _row("raw-1", "one", None)
    second = _row("raw-2", "two", first.payload_hash)
    third = _row("raw-3", "three", "f" * 64)

    result = verify_raw_chain([first, second, third])

    assert result["chain_broken"] == 1
    assert result["chain_break_samples"][0]["raw_id"] == "raw-3"
    assert result["chain_complete"] is False


def test_a_tampered_payload_is_detected_even_when_the_links_match() -> None:
    first = _row("raw-1", "one", None)
    second = _row("raw-2", "two", first.payload_hash)
    second.raw_payload = "two-tampered"

    result = verify_raw_chain([first, second])

    assert result["invalid"] == 1
    assert result["invalid_samples"][0]["raw_id"] == "raw-2"
    assert result["chain_complete"] is False


def test_the_boundary_hash_proves_the_first_row_was_not_cut_off() -> None:
    predecessor_hash = hashlib.sha256(b"before-window").hexdigest()
    first = _row("raw-2", "two", predecessor_hash)

    ok = verify_raw_chain([first], previous_payload_hash=predecessor_hash)
    bad = verify_raw_chain([first], previous_payload_hash="0" * 64)

    assert ok["chain_complete"] is True
    assert bad["chain_broken"] == 1
