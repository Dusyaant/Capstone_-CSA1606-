"""End-to-end acceptance tests: every scenario through the full pipeline."""
import pytest

import main as cli
from src.pipeline import run_scenario
from src.schema import FindingKind
from src.synthetic_gen import SCENARIOS

EXPECTED_KINDS = {
    "S0": set(),
    "S1": {FindingKind.LOG_CLEARED_1102, FindingKind.LOG_CLEARED_104},
    "S2": {FindingKind.SILENT_GAP},
    "S3": {FindingKind.TIMESTOMPING_SUSPECTED},
    "S4": {FindingKind.CLOCK_SKEW},
    "S5": {FindingKind.LOG_CLEARED_1102, FindingKind.LOG_CLEARED_104, FindingKind.SILENT_GAP,
           FindingKind.TIMESTOMPING_SUSPECTED, FindingKind.CLOCK_SKEW},
}


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    root = tmp_path_factory.mktemp("e2e")
    return {s: run_scenario(s, data_dir=root / "data", out_dir=root / "out", seed=42) for s in SCENARIOS}


@pytest.mark.parametrize("scenario", list(SCENARIOS))
def test_findings_are_exactly_the_injected_techniques(results, scenario):
    r = results[scenario]
    assert {f.kind for f in r.findings} == EXPECTED_KINDS[scenario]
    assert r.metrics.false_positives == 0


@pytest.mark.parametrize("scenario", list(SCENARIOS))
def test_reconstruction_quality(results, scenario):
    m = results[scenario].metrics
    assert m.ordering_accuracy == pytest.approx(1.0)
    assert m.phase_precision == pytest.approx(1.0)
    assert m.brier_score is not None and m.brier_score < 0.15
    assert all(c.verified for c in results[scenario].custody)


def test_clean_baseline(results):
    m = results["S0"].metrics
    assert m.tamper_total == 0 and m.findings_total == 0
    assert m.phase_recall == pytest.approx(1.0) and m.brier_score < 0.01


@pytest.mark.parametrize("scenario", ["S1", "S2", "S3", "S4", "S5"])
def test_full_tamper_recall(results, scenario):
    m = results[scenario].metrics
    assert m.tamper_total > 0 and m.tamper_recall == pytest.approx(1.0)


@pytest.mark.parametrize("scenario", ["S3", "S4", "S5"])
def test_trust_layer_repairs_ordering(results, scenario):
    m = results[scenario].metrics
    assert m.ordering_accuracy > m.ordering_accuracy_raw


def test_evidence_destruction_costs_recall_and_calibration(results):
    clean, combined = results["S0"].metrics, results["S5"].metrics
    assert combined.phase_recall < clean.phase_recall
    assert combined.brier_score > clean.brier_score
    assert combined.malicious_present < combined.malicious_total


def test_clock_skew_lowers_k_and_rebases_ws02(results):
    ws02 = [e for e in results["S4"].timeline if e.host == "WS02" and "CLOCK_CORRECTED" in e.flags]
    assert ws02 and all(e.K_clock == pytest.approx(2 / 3) for e in ws02)
    assert all((e.raw_timestamp - e.corrected_timestamp).total_seconds() == pytest.approx(7200) for e in ws02)


def test_timestomped_si_has_low_trust(results):
    si = [e for e in results["S3"].timeline if "TIMESTOMPING_SUSPECTED" in e.flags]
    assert len(si) == 1 and si[0].T_timestamp == pytest.approx(0.2) and si[0].C_event == pytest.approx(0.11)


@pytest.mark.parametrize("scenario", list(SCENARIOS))
def test_html_report_written_and_self_contained(results, scenario):
    path = results[scenario].report_path
    html = path.read_text(encoding="utf-8")
    assert path.name == f"report_{scenario}.html"
    assert "<script src" not in html and "<link" not in html and "http://cdn" not in html
    assert "color-scheme: dark" in html
    for kind in EXPECTED_KINDS[scenario]:
        assert kind.value in html
    if scenario == "S0":
        assert "NO ANTI-FORENSIC INDICATORS" in html


@pytest.mark.parametrize("seed", [1, 7, 1337, 2026])
def test_detection_is_robust_across_seeds(tmp_path, seed):
    r = run_scenario("S5", data_dir=tmp_path, out_dir=None, seed=seed)
    assert r.metrics.tamper_recall == pytest.approx(1.0) and r.metrics.false_positives == 0
    clean = run_scenario("S0", data_dir=tmp_path, out_dir=None, seed=seed)
    assert clean.findings == [] and clean.metrics.phase_precision == pytest.approx(1.0)


def test_cli_single_and_all(tmp_path, capsys):
    args = ["--data-dir", str(tmp_path / "d"), "--out-dir", str(tmp_path / "o")]
    assert cli.main(["--scenario", "S5", *args]) == 0
    out = capsys.readouterr().out
    assert "Tamper detection      5/5" in out and "report_S5.html" in out
    assert cli.main(["--scenario", "all", *args]) == 0
    out = capsys.readouterr().out
    assert "Scenario matrix" in out and all(s in out for s in SCENARIOS)


def test_cli_custom_input_without_ground_truth(tmp_path, capsys):
    run_scenario("S1", data_dir=tmp_path, out_dir=None)
    rc = cli.main(["--plaso", str(tmp_path / "S1" / "plaso.jsonl"), "--label", "CASE1", "--out-dir", str(tmp_path / "o")])
    assert rc == 0 and (tmp_path / "o" / "report_CASE1.html").exists()
    assert "LOG_CLEARED_1102" in capsys.readouterr().out
