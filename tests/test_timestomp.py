from datetime import timedelta

import pytest

from src.schema import FindingKind
from src.trust_layer import (
    T_CLEAN,
    T_STRONG,
    T_SUSPECT,
    T_WEAK,
    analyse_timestomping,
    timestamp_trust,
    timestomp_indicators,
)
from tests.helpers import at, mft, usn

CREATE = ["USN_REASON_FILE_CREATE"]


def test_indicators_clean_file():
    t = at(10)
    assert timestomp_indicators(t, t, t + timedelta(milliseconds=2)) == set()


def test_indicators_within_tolerance_are_ignored():
    t = at(10)
    assert timestomp_indicators(t - timedelta(milliseconds=900), t, t) == set()


def test_indicators_si_before_fn_and_usn():
    fn = at(10)
    si = fn - timedelta(days=200)
    assert timestomp_indicators(si, fn, fn) == {"SI_BEFORE_FN", "SI_BEFORE_USN_CREATE", }


def test_indicator_zero_subsecond():
    fn = at(10)                                   # BASE carries .5 s
    si = fn.replace(microsecond=0) - timedelta(days=1)
    assert "SI_ZERO_SUBSECOND" in timestomp_indicators(si, fn)
    assert timestomp_indicators(fn.replace(microsecond=0), fn.replace(microsecond=0)) == set()


@pytest.mark.parametrize("indicators, expected", [
    (set(), T_CLEAN),
    ({"SI_ZERO_SUBSECOND"}, T_WEAK),
    ({"SI_BEFORE_FN"}, T_SUSPECT),
    ({"SI_BEFORE_USN_CREATE"}, T_SUSPECT),
    ({"SI_BEFORE_FN", "SI_BEFORE_USN_CREATE"}, T_SUSPECT),
    ({"SI_BEFORE_FN", "SI_ZERO_SUBSECOND"}, T_STRONG),
])
def test_timestamp_trust_levels(indicators, expected):
    assert timestamp_trust(indicators) == expected


def test_trust_levels_are_strictly_ordered():
    assert T_CLEAN > T_WEAK > T_SUSPECT > T_STRONG > 0


def test_analyse_flags_si_rebases_to_fn_and_marks_usn_artifact():
    true_create = at(12)
    si = mft("SI", true_create.replace(microsecond=0) - timedelta(days=286))
    fn = mft("FN", true_create)
    created = usn(CREATE, true_create + timedelta(milliseconds=2), usn_no=1)
    basic = usn(["USN_REASON_BASIC_INFO_CHANGE"], at(17), usn_no=2)
    findings = analyse_timestomping([si, fn, created, basic])

    assert len(findings) == 1 and findings[0].kind is FindingKind.TIMESTOMPING_SUSPECTED
    assert si.T_timestamp == T_STRONG and "TIMESTOMPING_SUSPECTED" in si.flags
    assert si.corrected_timestamp == fn.corrected_timestamp
    assert fn.T_timestamp == T_CLEAN and created.T_timestamp == T_CLEAN
    assert "TIMESTOMP_ARTIFACT" in basic.flags


def test_analyse_uses_usn_when_fn_missing():
    si = mft("SI", at(-5000))
    created = usn(CREATE, at(12))
    findings = analyse_timestomping([si, created])
    assert findings and si.corrected_timestamp == created.corrected_timestamp and si.T_timestamp == T_SUSPECT


def test_analyse_leaves_clean_and_unrelated_files_alone():
    a_si, a_fn = mft("SI", at(1), ref="1-1"), mft("FN", at(1), ref="1-1")
    b_fn = mft("FN", at(2), ref="2-1")            # no $SI -> nothing to compare
    assert analyse_timestomping([a_si, a_fn, b_fn]) == []
    assert a_si.T_timestamp == T_CLEAN and a_si.flags == []


def test_weak_indicator_lowers_trust_without_finding():
    fn = at(3)                                    # carries .5 s
    si = mft("SI", fn.replace(microsecond=0))     # same second, truncated: within tolerance, whole-second
    findings = analyse_timestomping([si, mft("FN", fn)])
    assert findings == [] and si.T_timestamp == T_WEAK and "SI_SUBSECOND_ANOMALY" in si.flags
