"""Cross-language ISO 8601 timestamp parsing (defends against Go's nanos)."""
from __future__ import annotations

from datetime import datetime

from otex.api import _normalize_iso8601


def test_nanosecond_precision_gets_clamped():
    s = _normalize_iso8601("2026-05-17T00:00:00.123456789Z")
    # Should parse cleanly under Python 3.9's fromisoformat.
    parsed = datetime.fromisoformat(s)
    assert parsed.year == 2026
    # Microsecond precision preserved.
    assert parsed.microsecond == 123456


def test_microsecond_precision_preserved():
    s = _normalize_iso8601("2026-05-17T00:00:00.123456Z")
    parsed = datetime.fromisoformat(s)
    assert parsed.microsecond == 123456


def test_no_fractional_passes_through():
    s = _normalize_iso8601("2026-05-17T00:00:00Z")
    parsed = datetime.fromisoformat(s)
    assert parsed.microsecond == 0


def test_offset_preserved():
    s = _normalize_iso8601("2026-05-17T00:00:00.123Z")
    parsed = datetime.fromisoformat(s)
    assert parsed.utcoffset() is not None
    assert parsed.utcoffset().total_seconds() == 0


def test_truncates_not_rounds():
    """Clamping to 6 digits should truncate, not round (deterministic)."""
    s = _normalize_iso8601("2026-05-17T00:00:00.9999999Z")
    parsed = datetime.fromisoformat(s)
    # First 6 digits: 999999, padded to 6 already.
    assert parsed.microsecond == 999999
