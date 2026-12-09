"""Score a reconstruction against ``ground_truth.json``.

Ordering accuracy
    Pairwise (Kendall-style) concordance between reconstructed and true order
    over ground-truth malicious events present in the evidence. A tie in the
    reconstruction counts as half a pair. The same figure computed on *raw*
    timestamps is reported as a naive baseline.
Phase precision / recall
    Event-level, micro-averaged. Recall's denominator includes malicious
    events destroyed by anti-forensics, so evidence loss shows up as lost recall.
Tamper-detection recall / false positives
    A finding matches an injected artefact if kind and host agree, the channel
    agrees (when both name one), and the windows overlap within a tolerance.
Brier score
    Mean squared error between C_claim and the truth label over the union of
    predicted and true claims. A missed true claim scores C = 0, and a
    spurious claim has label 0.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta

from pydantic import BaseModel

from src.schema import ForensicEvent, GapFinding, Phase, ReconstructedClaim, parse_timestamp

MATCH_TOLERANCE = timedelta(minutes=5)


class TamperStatus(BaseModel):
    kind: str
    host: str
    channel: str | None
    description: str
    detected: bool


class MetricsReport(BaseModel):
    scenario: str
    ordering_accuracy: float | None
    ordering_accuracy_raw: float | None
    ordering_pairs: int
    phase_precision: float | None
    phase_recall: float | None
    per_phase: dict[str, dict[str, float | int | None]]
    tamper_total: int
    tamper_detected: int
    tamper_recall: float | None
    false_positives: int
    findings_total: int
    brier_score: float | None
    claims_evaluated: int
    malicious_total: int
    malicious_present: int
    tamper_status: list[TamperStatus]


# --------------------------------------------------------------------------- #
# Individual metrics (pure)
# --------------------------------------------------------------------------- #


def pairwise_ordering_accuracy(true_times: Mapping[str, datetime],
                               predicted_times: Mapping[str, datetime]) -> tuple[float | None, int]:
    keys = [k for k in true_times if k in predicted_times]
    score = 0.0
    pairs = 0
    for i, a in enumerate(keys):
        for b in keys[i + 1:]:
            ta, tb = true_times[a], true_times[b]
            if ta == tb:
                continue
            pairs += 1
            pa, pb = predicted_times[a], predicted_times[b]
            if pa == pb:
                score += 0.5
            elif (ta < tb) == (pa < pb):
                score += 1.0
    return (score / pairs if pairs else None), pairs


def _ratio(num: int, den: int) -> float | None:
    return num / den if den else None


def phase_precision_recall(predicted: Mapping[str, Phase | None], truth: Iterable[tuple[str | None, Phase]]
                           ) -> tuple[float | None, float | None, dict[str, dict[str, float | int | None]]]:
    truth = list(truth)
    tp = sum(1 for k, p in truth if k is not None and predicted.get(k) == p)
    predicted_positive = sum(1 for p in predicted.values() if p is not None)
    per_phase: dict[str, dict[str, float | int | None]] = {}
    for ph in Phase:
        tp_ph = sum(1 for k, p in truth if p is ph and k is not None and predicted.get(k) is ph)
        pred_ph = sum(1 for p in predicted.values() if p is ph)
        true_ph = sum(1 for _, p in truth if p is ph)
        per_phase[ph.value] = {"tp": tp_ph, "predicted": pred_ph, "actual": true_ph,
                               "precision": _ratio(tp_ph, pred_ph), "recall": _ratio(tp_ph, true_ph)}
    return _ratio(tp, predicted_positive), _ratio(tp, len(truth)), per_phase


def finding_matches(f: GapFinding, gt: Mapping, tolerance: timedelta = MATCH_TOLERANCE) -> bool:
    if f.kind.value != gt["kind"] or f.host != gt["host"]:
        return False
    if f.channel and gt.get("channel") and f.channel != gt["channel"]:
        return False
    start, end = parse_timestamp(gt["start"]), parse_timestamp(gt["end"])
    return f.start <= end + tolerance and start - tolerance <= f.end


def match_findings(findings: list[GapFinding], gt_tamper: list[Mapping],
                   tolerance: timedelta = MATCH_TOLERANCE) -> tuple[list[bool], int]:
    detected = [any(finding_matches(f, t, tolerance) for f in findings) for t in gt_tamper]
    false_pos = sum(1 for f in findings if not any(finding_matches(f, t, tolerance) for t in gt_tamper))
    return detected, false_pos


def brier_score(predicted: Mapping[str, float], truth: Mapping[str, int]) -> float | None:
    ids = set(predicted) | set(truth)
    if not ids:
        return None
    return sum((predicted.get(i, 0.0) - truth.get(i, 0)) ** 2 for i in ids) / len(ids)


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #


def evaluate(events: list[ForensicEvent], findings: list[GapFinding], claims: list[ReconstructedClaim],
             ground_truth: Mapping) -> MetricsReport:
    gt_events = ground_truth["events"]
    by_key = {e.event_key: e for e in events}
    present = [g for g in gt_events if g["event_key"] and g["event_key"] in by_key]
    true_times = {g["event_key"]: parse_timestamp(g["true_time"]) for g in present}
    ordering, pairs = pairwise_ordering_accuracy(true_times, {k: by_key[k].corrected_timestamp for k in true_times})
    ordering_raw, _ = pairwise_ordering_accuracy(true_times, {k: by_key[k].raw_timestamp for k in true_times})

    precision, recall, per_phase = phase_precision_recall(
        {e.event_key: e.attck_phase for e in events},
        [(g["event_key"], Phase(g["phase"])) for g in gt_events])

    tamper = ground_truth.get("tamper", [])
    detected, false_pos = match_findings(findings, tamper)
    truth_claims = {c["claim_id"]: int(c.get("label", 1)) for c in ground_truth["claims"]}
    predicted_claims = {c.claim_id: c.C_claim for c in claims}

    return MetricsReport(
        scenario=ground_truth["scenario"],
        ordering_accuracy=ordering,
        ordering_accuracy_raw=ordering_raw,
        ordering_pairs=pairs,
        phase_precision=precision,
        phase_recall=recall,
        per_phase=per_phase,
        tamper_total=len(tamper),
        tamper_detected=sum(detected),
        tamper_recall=_ratio(sum(detected), len(tamper)),
        false_positives=false_pos,
        findings_total=len(findings),
        brier_score=brier_score(predicted_claims, truth_claims),
        claims_evaluated=len(set(predicted_claims) | set(truth_claims)),
        malicious_total=len(gt_events),
        malicious_present=len(present),
        tamper_status=[TamperStatus(kind=t["kind"], host=t["host"], channel=t.get("channel"),
                                    description=t.get("description", ""), detected=d)
                       for t, d in zip(tamper, detected)],
    )
