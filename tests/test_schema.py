from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from src.schema import (
    CustodyRecord,
    FindingKind,
    ForensicEvent,
    GapFinding,
    Phase,
    ReconstructedClaim,
    Severity,
    SourceType,
    decode_usn_reasons,
    format_windows_time,
    normalize_host,
    parse_timestamp,
)

UTC = timezone.utc


def _event(**kw):
    base = dict(
        event_key="WS01|Security|1",
        source_tool="plaso",
        source_type=SourceType.ENDPOINT_EVTX,
        host="WS01",
        channel="Security",
        raw_timestamp="2026-03-14T01:00:00Z",
    )
    base.update(kw)
    return ForensicEvent(**base)


def test_phase_metadata_and_order():
    assert [p.order for p in Phase] == list(range(6))
    assert Phase.INITIAL_ACCESS.tactic_id == "TA0001"
    assert Phase.IMPACT.tactic_id == "TA0040"
    assert Phase.LATERAL_MOVEMENT.label == "Lateral Movement"


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("2026-03-14T01:02:03.1234567Z", datetime(2026, 3, 14, 1, 2, 3, 123456, UTC)),
        ("2026-03-14 01:02:03.123 +00:00", datetime(2026, 3, 14, 1, 2, 3, 123000, UTC)),
        ("2026-03-14T03:02:03+02:00", datetime(2026, 3, 14, 1, 2, 3, tzinfo=UTC)),
        ("2026-03-14T01:02:03", datetime(2026, 3, 14, 1, 2, 3, tzinfo=UTC)),
    ],
)
def test_parse_timestamp_dialects(raw, expected):
    assert parse_timestamp(raw) == expected


def test_windows_time_roundtrip():
    dt = datetime(2026, 3, 14, 1, 2, 3, 456789, UTC)
    assert format_windows_time(dt) == "2026-03-14T01:02:03.4567890Z"
    assert parse_timestamp(format_windows_time(dt)) == dt


def test_normalize_host():
    assert normalize_host("ws01.corp.local") == "WS01"
    assert normalize_host(None) == "UNKNOWN"


def test_usn_reason_decoding():
    assert decode_usn_reasons(0x100 | 0x80000000) == ["USN_REASON_FILE_CREATE", "USN_REASON_CLOSE"]


def test_event_defaults_corrected_to_raw_and_utc():
    ev = _event()
    assert ev.corrected_timestamp == ev.raw_timestamp
    assert ev.raw_timestamp.tzinfo is not None
    assert ev.C_event == 1.0


def test_event_trust_scores_are_bounded_on_assignment():
    ev = _event()
    with pytest.raises(ValidationError):
        ev.K_clock = 1.5
    with pytest.raises(ValidationError):
        ev.R_source = -0.1


def test_add_flag_is_idempotent():
    ev = _event()
    ev.add_flag("X")
    ev.add_flag("X")
    assert ev.flags == ["X"]


def test_gap_finding_rejects_inverted_window():
    t = datetime(2026, 3, 14, tzinfo=UTC)
    with pytest.raises(ValidationError):
        GapFinding(kind=FindingKind.SILENT_GAP, host="WS01", start=t, end=t - timedelta(1),
                   severity=Severity.HIGH, description="x")


def test_claim_validates_lengths_and_bounds():
    t = datetime(2026, 3, 14, tzinfo=UTC)
    with pytest.raises(ValidationError):
        ReconstructedClaim(claim_id="a", phase=Phase.IMPACT, host="WS01", start=t, end=t,
                           supporting_events=["a"], event_confidences=[], C_claim=0.5)
    with pytest.raises(ValidationError):
        ReconstructedClaim(claim_id="a", phase=Phase.IMPACT, host="WS01", start=t, end=t,
                           supporting_events=[], event_confidences=[], C_claim=1.2)


def test_custody_verified_property():
    h = "a" * 64
    assert CustodyRecord(path="x", size_bytes=1, sha256_before=h, sha256_after=h).verified
    assert not CustodyRecord(path="x", size_bytes=1, sha256_before=h, sha256_after="b" * 64).verified
