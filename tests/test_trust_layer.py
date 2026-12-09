from datetime import timedelta

import pytest

from src.schema import FindingKind, SourceType
from src.trust_layer import (
    SOURCE_RELIABILITY,
    apply_trust,
    clock_confidence,
    correct_clock_skew,
    detect_clock_changes,
    event_confidence,
)
from tests.helpers import at, evtx, mft


def test_reliability_ordering_reflects_tamper_resistance():
    r = SOURCE_RELIABILITY
    assert r[SourceType.DC_EVTX] > r[SourceType.ENDPOINT_EVTX] > r[SourceType.USN] \
        > r[SourceType.MFT_FN] > r[SourceType.MFT_SI]


@pytest.mark.parametrize("offset, expected", [
    (timedelta(0), 1.0),
    (timedelta(seconds=0.35), 1.0),                 # routine w32time sync
    (timedelta(seconds=59), 1.0),
    (timedelta(hours=2), 2 / 3),                    # 1 / (1 + 0.25 * 2)
    (timedelta(hours=-2), 2 / 3),                   # symmetric
    (timedelta(hours=4), 0.5),
    (timedelta(minutes=30), 1 / 1.125),
])
def test_clock_confidence_formula(offset, expected):
    assert clock_confidence(offset) == pytest.approx(expected)


def test_clock_confidence_is_monotone_decreasing():
    ks = [clock_confidence(timedelta(hours=h)) for h in (0.5, 1, 2, 6, 24)]
    assert ks == sorted(ks, reverse=True) and all(0 < k <= 1 for k in ks)


@pytest.mark.parametrize("r,k,t", [(0.95, 1.0, 1.0), (0.85, 2 / 3, 1.0), (0.55, 1.0, 0.3), (0.55, 2 / 3, 0.2)])
def test_event_confidence_is_product(r, k, t):
    assert event_confidence(r, k, t) == pytest.approx(r * k * t)


@pytest.mark.parametrize("bad", [(-0.1, 1, 1), (1, 1.01, 1), (1, 1, 2)])
def test_event_confidence_rejects_out_of_range(bad):
    with pytest.raises(ValueError):
        event_confidence(*bad)


def _change(host="WS02", t=None, hours=2.0, rid=50):
    t = t or at(56)
    return evtx(host, "Security", 4616, rid=rid, t=t + timedelta(hours=hours),
                PreviousTime=t.isoformat(), NewTime=(t + timedelta(hours=hours)).isoformat(),
                SubjectUserName="da_admin", ProcessName="powershell.exe")


def test_detect_clock_change_ignores_small_sync():
    sync = evtx("DC01", "Security", 4616, rid=9, t=at(30), dc=True,
                PreviousTime=at(30, seconds=-0.35).isoformat(), NewTime=at(30).isoformat())
    assert detect_clock_changes([sync]) == []
    assert len(detect_clock_changes([_change()])) == 1


def test_clock_skew_rebases_only_later_events_on_same_host():
    before = evtx("WS02", "Sysmon", 1, rid=1, t=at(40))
    change = _change()
    after = evtx("WS02", "Sysmon", 1, rid=2, t=at(60) + timedelta(hours=2))
    other_host = evtx("WS01", "Sysmon", 1, rid=3, t=at(60) + timedelta(hours=2))
    events = [before, change, after, other_host]
    findings = correct_clock_skew(events)

    assert before.corrected_timestamp == before.raw_timestamp and before.K_clock == 1.0
    assert after.corrected_timestamp == at(60) and after.K_clock == pytest.approx(2 / 3)
    assert change.corrected_timestamp == at(56)
    assert other_host.K_clock == 1.0 and other_host.corrected_timestamp == other_host.raw_timestamp
    assert len(findings) == 1 and findings[0].kind is FindingKind.CLOCK_SKEW
    assert findings[0].start == at(56) and findings[0].end == at(56) + timedelta(hours=2)


def test_apply_trust_sets_c_as_product_for_every_event():
    si = mft("SI", at(-60 * 24 * 300).replace(microsecond=0))
    fn = mft("FN", at(10))
    change = _change()
    late = evtx("WS02", "Sysmon", 1, rid=7, t=at(70) + timedelta(hours=2))
    dc = evtx("DC01", "Security", 4624, rid=3, t=at(5), dc=True)
    events, _ = apply_trust([si, fn, change, late, dc])
    for ev in events:
        assert ev.C_event == pytest.approx(ev.R_source * ev.K_clock * ev.T_timestamp)
    assert dc.C_event == pytest.approx(0.95)
    assert late.C_event == pytest.approx(0.85 * 2 / 3)
    assert si.C_event == pytest.approx(0.55 * 0.2)
    assert fn.C_event == pytest.approx(0.70)
