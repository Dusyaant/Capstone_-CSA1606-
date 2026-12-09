from datetime import timedelta

import pytest

from src.metrics import brier_score, finding_matches, match_findings, pairwise_ordering_accuracy, phase_precision_recall
from src.schema import FindingKind, GapFinding, Phase, Severity
from tests.helpers import at

P = Phase


# -- Brier --------------------------------------------------------------------

def test_brier_perfect_and_worst():
    assert brier_score({"a": 1.0, "b": 1.0}, {"a": 1, "b": 1}) == 0.0
    assert brier_score({"a": 0.0}, {"a": 1}) == 1.0
    assert brier_score({"x": 1.0}, {}) == 1.0           # confident spurious claim


def test_brier_hand_computed():
    # a: (0.9-1)^2 = 0.01 ; b: (0.6-1)^2 = 0.16 ; c missed -> (0-1)^2 = 1 ; d spurious -> 0.3^2 = 0.09
    pred = {"a": 0.9, "b": 0.6, "d": 0.3}
    truth = {"a": 1, "b": 1, "c": 1}
    assert brier_score(pred, truth) == pytest.approx((0.01 + 0.16 + 1.0 + 0.09) / 4)


def test_brier_empty_is_none():
    assert brier_score({}, {}) is None


# -- ordering -----------------------------------------------------------------

def test_ordering_perfect_reversed_and_partial():
    true = {k: at(i) for i, k in enumerate("abcd")}
    assert pairwise_ordering_accuracy(true, dict(true)) == (1.0, 6)
    rev = {k: at(-i) for i, k in enumerate("abcd")}
    assert pairwise_ordering_accuracy(true, rev) == (0.0, 6)
    swapped = {"a": at(1), "b": at(0), "c": at(2), "d": at(3)}   # one discordant pair of six
    assert pairwise_ordering_accuracy(true, swapped)[0] == pytest.approx(5 / 6)


def test_ordering_ties_and_missing_keys():
    true = {"a": at(0), "b": at(1), "c": at(2)}
    pred = {"a": at(5), "b": at(5)}                               # c missing, a/b tied
    assert pairwise_ordering_accuracy(true, pred) == (0.5, 1)
    assert pairwise_ordering_accuracy({"a": at(0), "b": at(0)}, {"a": at(0), "b": at(1)}) == (None, 0)


# -- phases --------------------------------------------------------------------

def test_phase_precision_recall_hand_computed():
    truth = [("k1", P.EXECUTION), ("k2", P.IMPACT), ("k3", P.IMPACT), (None, P.CREDENTIAL_ACCESS)]
    predicted = {"k1": P.EXECUTION, "k2": P.IMPACT, "k3": P.EXECUTION, "b1": P.IMPACT, "b2": None}
    precision, recall, per = phase_precision_recall(predicted, truth)
    assert precision == pytest.approx(2 / 4)      # k1, k2 correct of 4 predicted positives
    assert recall == pytest.approx(2 / 4)         # destroyed event (None key) counts as a miss
    assert per["IMPACT"] == {"tp": 1, "predicted": 2, "actual": 2, "precision": 0.5, "recall": 0.5}
    assert per["CREDENTIAL_ACCESS"]["recall"] == 0.0 and per["CREDENTIAL_ACCESS"]["precision"] is None


# -- tamper matching ------------------------------------------------------------

def _f(kind, host="WS01", channel="Security", start=at(10), end=at(20)):
    return GapFinding(kind=kind, host=host, channel=channel, start=start, end=end, severity=Severity.HIGH,
                      description="x")


def _gt(kind, host="WS01", channel="Security", start=at(15), end=at(25)):
    return {"kind": kind.value, "host": host, "channel": channel, "start": start.isoformat(), "end": end.isoformat()}


def test_finding_match_rules():
    k = FindingKind.LOG_CLEARED_1102
    assert finding_matches(_f(k), _gt(k))
    assert not finding_matches(_f(k), _gt(FindingKind.LOG_CLEARED_104))
    assert not finding_matches(_f(k, host="WS02"), _gt(k))
    assert not finding_matches(_f(k, channel="System"), _gt(k))
    assert finding_matches(_f(k, start=at(30), end=at(31)), _gt(k, start=at(0), end=at(26)))   # tolerance
    assert not finding_matches(_f(k, start=at(40), end=at(41)), _gt(k))


def test_match_findings_recall_and_false_positives():
    gt = [_gt(FindingKind.LOG_CLEARED_1102), _gt(FindingKind.CLOCK_SKEW, host="WS02")]
    findings = [_f(FindingKind.LOG_CLEARED_1102), _f(FindingKind.SILENT_GAP, channel="Sysmon")]
    detected, fp = match_findings(findings, gt)
    assert detected == [True, False] and fp == 1


def test_point_window_matches_with_tolerance():
    gt = [_gt(FindingKind.CLOCK_SKEW, start=at(56), end=at(56))]
    f = _f(FindingKind.CLOCK_SKEW, start=at(56) + timedelta(seconds=1), end=at(176))
    assert match_findings([f], gt) == ([True], 0)
