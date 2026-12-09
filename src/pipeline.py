"""End-to-end orchestration: ingest -> trust -> correlate -> evaluate -> report."""
from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from src.correlator import correlate
from src.ingest import ingest_scenario
from src.metrics import MetricsReport, evaluate
from src.schema import CustodyRecord, ForensicEvent, GapFinding, ReconstructedClaim
from src.synthetic_gen import SCENARIOS, write_scenario
from src.trust_layer import apply_trust


@dataclass
class PipelineResult:
    label: str
    description: str
    timeline: list[ForensicEvent]
    findings: list[GapFinding]
    claims: list[ReconstructedClaim]
    custody: list[CustodyRecord]
    duplicates_merged: int
    metrics: MetricsReport | None = None
    ground_truth: dict | None = None
    report_path: Path | None = None


def run_pipeline(plaso: Path | str | None, hayabusa: Path | str | None, *, label: str = "custom",
                 description: str = "", ground_truth: Path | str | dict | None = None,
                 dc_hosts: Iterable[str] | None = None) -> PipelineResult:
    if plaso is None and hayabusa is None:
        raise ValueError("at least one of plaso / hayabusa is required")
    ingested = ingest_scenario(plaso, hayabusa, dc_hosts)
    events, findings = apply_trust(ingested.events)
    timeline, claims = correlate(events)

    gt = ground_truth
    if isinstance(gt, (str, Path)):
        gt = json.loads(Path(gt).read_text(encoding="utf-8"))
    metrics = evaluate(events, findings, claims, gt) if gt else None
    return PipelineResult(label=label, description=description or (gt or {}).get("description", ""),
                          timeline=timeline, findings=findings, claims=claims, custody=ingested.custody,
                          duplicates_merged=ingested.duplicates_merged, metrics=metrics, ground_truth=gt)


def ensure_scenario_data(scenario: str, data_dir: Path | str = "data", seed: int = 42, regen: bool = False) -> Path:
    d = Path(data_dir) / scenario
    needed = [d / "plaso.jsonl", d / "hayabusa.jsonl", d / "ground_truth.json"]
    if regen or not all(p.exists() for p in needed):
        write_scenario(scenario, d, seed)
    return d


def run_scenario(scenario: str, *, data_dir: Path | str = "data", out_dir: Path | str | None = "output",
                 seed: int = 42, regen: bool = False, dc_hosts: Iterable[str] | None = None) -> PipelineResult:
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}")
    d = ensure_scenario_data(scenario, data_dir, seed, regen)
    result = run_pipeline(d / "plaso.jsonl", d / "hayabusa.jsonl", label=scenario,
                          description=SCENARIOS[scenario], ground_truth=d / "ground_truth.json", dc_hosts=dc_hosts)
    if out_dir is not None:
        from src.report_gen import write_report
        result.report_path = write_report(result, out_dir)
    return result
