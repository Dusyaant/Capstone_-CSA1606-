import json

import pytest

from src.schema import FindingKind
from src.synthetic_gen import SCENARIOS, build_scenario, write_scenario


def _lines(path):
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def _gt(root, s):
    return json.loads((root / s / "ground_truth.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("scenario", list(SCENARIOS))
def test_files_exist_and_sizes_are_realistic(scenario_root, scenario):
    d = scenario_root / scenario
    plaso, hayabusa = _lines(d / "plaso.jsonl"), _lines(d / "hayabusa.jsonl")
    assert 50 <= len(hayabusa) <= 90
    assert 60 <= len(plaso) <= 110
    assert {r["data_type"] for r in plaso} >= {"windows:evtx:record", "fs:stat:ntfs", "fs:ntfs:usn_change"}
    assert all({"Timestamp", "Computer", "Channel", "EventID", "RecordID", "RuleTitle"} <= r.keys() for r in hayabusa)


def test_generation_is_deterministic(tmp_path):
    a = write_scenario("S5", tmp_path / "a", seed=7)
    b = write_scenario("S5", tmp_path / "b", seed=7)
    for k in ("plaso", "hayabusa", "ground_truth"):
        assert a[k].read_bytes() == b[k].read_bytes()


def test_different_seeds_differ(tmp_path):
    a = write_scenario("S0", tmp_path / "a", seed=1)
    b = write_scenario("S0", tmp_path / "b", seed=2)
    assert a["plaso"].read_bytes() != b["plaso"].read_bytes()


def test_clean_scenario_has_no_tamper_and_all_evidence(scenario_root):
    gt = _gt(scenario_root, "S0")
    assert gt["tamper"] == []
    assert all(e["present"] for e in gt["events"])
    phases = {c["claim_id"] for c in gt["claims"]}
    assert "WS01:INITIAL_ACCESS" in phases and "WS02:IMPACT" in phases and "DC01:LATERAL_MOVEMENT" in phases


def test_s1_injects_1102_and_destroys_prior_security_records(scenario_root):
    plaso = _lines(scenario_root / "S1" / "plaso.jsonl")
    assert any(r.get("event_identifier") == 1102 for r in plaso)
    assert any(r.get("event_identifier") == 104 for r in plaso)
    gt = _gt(scenario_root, "S1")
    assert {t["kind"] for t in gt["tamper"]} == {"LOG_CLEARED_1102", "LOG_CLEARED_104"}
    assert any(not e["present"] for e in gt["events"])  # 4625/4624 lost with the Security log


def test_s2_record_ids_stay_contiguous_while_time_has_a_hole(scenario_root):
    plaso = _lines(scenario_root / "S2" / "plaso.jsonl")
    sysmon = sorted((r for r in plaso if r.get("hostname") == "WS01" and "Sysmon" in r.get("filename", "")),
                    key=lambda r: r["record_number"])
    ids = [r["record_number"] for r in sysmon]
    assert ids == list(range(ids[0], ids[0] + len(ids)))
    gaps = [(b["timestamp"] - a["timestamp"]) / 60e6 for a, b in zip(sysmon, sysmon[1:])]
    assert max(gaps) > 40


def test_s3_si_is_backdated_with_zero_subseconds(scenario_root):
    plaso = _lines(scenario_root / "S3" / "plaso.jsonl")
    lb3 = [r for r in plaso if r.get("parser") == "mft" and r["name"] == "lb3.exe"]
    si = next(r for r in lb3 if r["attribute_type"] == 16)
    fn = next(r for r in lb3 if r["attribute_type"] == 48)
    assert si["timestamp"] < fn["timestamp"]
    assert si["timestamp"] % 1_000_000 == 0 and fn["timestamp"] % 1_000_000 != 0


def test_s4_injects_4616_with_two_hour_offset(scenario_root):
    plaso = _lines(scenario_root / "S4" / "plaso.jsonl")
    ev = next(r for r in plaso if r.get("event_identifier") == 4616 and r["hostname"] == "WS02")
    assert "PreviousTime" in ev["xml_string"] and "NewTime" in ev["xml_string"]
    gt = _gt(scenario_root, "S4")
    assert gt["tamper"][0]["kind"] == FindingKind.CLOCK_SKEW.value


def test_s5_combines_all_four_techniques(scenario_root):
    kinds = {t["kind"] for t in _gt(scenario_root, "S5")["tamper"]}
    assert kinds == {"LOG_CLEARED_1102", "LOG_CLEARED_104", "SILENT_GAP", "TIMESTOMPING_SUSPECTED", "CLOCK_SKEW"}


def test_present_ground_truth_keys_are_unique():
    events, _ = build_scenario("S5")
    keys = [e.key() for e in events if e.present]
    assert len(keys) == len(set(keys))
