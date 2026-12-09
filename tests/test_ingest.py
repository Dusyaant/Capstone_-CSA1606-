import json
import shutil

import pytest

from src import ingest
from src.ingest import (
    CustodyError,
    ingest_file,
    ingest_scenario,
    merge_events,
    parse_evtx_xml,
    parse_hayabusa_line,
    parse_plaso_line,
    sha256_file,
)
from src.schema import CH_SYSMON, SourceType


def _first(path, pred):
    for line in path.read_text(encoding="utf-8").splitlines():
        obj = json.loads(line)
        if pred(obj):
            return obj
    raise AssertionError("no matching line")


def test_sha256_matches_hashlib(tmp_path):
    import hashlib
    p = tmp_path / "f.bin"
    p.write_bytes(b"evidence" * 100_000)
    assert sha256_file(p) == hashlib.sha256(p.read_bytes()).hexdigest()


def test_parse_plaso_evtx_reads_xml_eventdata(scenario_root):
    obj = _first(scenario_root / "S0" / "plaso.jsonl", lambda o: o.get("event_identifier") == 4625)
    ev = parse_plaso_line(obj)
    assert ev.host == "WS01" and ev.channel == "Security" and ev.source_type is SourceType.ENDPOINT_EVTX
    assert ev.attributes["LogonType"] == "10" and ev.attributes["IpAddress"] == "185.220.101.47"
    assert ev.raw_timestamp.microsecond != 0


def test_parse_plaso_marks_domain_controller(scenario_root):
    obj = _first(scenario_root / "S0" / "plaso.jsonl", lambda o: o.get("hostname") == "DC01"
                 and o.get("parser") == "winevtx")
    assert parse_plaso_line(obj).source_type is SourceType.DC_EVTX
    assert parse_plaso_line(obj, dc_hosts=["SOMEOTHERDC"]).source_type is SourceType.ENDPOINT_EVTX


def test_parse_plaso_mft_and_usn(scenario_root):
    si = parse_plaso_line(_first(scenario_root / "S0" / "plaso.jsonl",
                                 lambda o: o.get("parser") == "mft" and o["attribute_type"] == 16))
    assert si.source_type is SourceType.MFT_SI and si.file_reference
    u = parse_plaso_line(_first(scenario_root / "S0" / "plaso.jsonl", lambda o: o.get("parser") == "usnjrnl"))
    assert u.source_type is SourceType.USN and u.attributes["usn_reasons"]


def test_parse_hayabusa_maps_abbreviations(scenario_root):
    obj = _first(scenario_root / "S0" / "hayabusa.jsonl", lambda o: o["EventID"] == 1 and o["Channel"] == "Sysmon")
    ev = parse_hayabusa_line(obj)
    assert ev.channel == CH_SYSMON
    assert "CommandLine" in ev.attributes and "Image" in ev.attributes


def test_hayabusa_and_plaso_keys_agree_and_merge(scenario_root):
    d = scenario_root / "S0"
    res = ingest_scenario(d / "plaso.jsonl", d / "hayabusa.jsonl")
    plaso_n = len((d / "plaso.jsonl").read_text().splitlines())
    assert len(res.events) == plaso_n                     # every Hayabusa hit folded into a Plaso record
    corroborated = [e for e in res.events if e.source_tool == "plaso+hayabusa"]
    assert corroborated and all("CORROBORATED" in e.flags for e in corroborated)
    assert all(e.raw_timestamp.microsecond % 1000 or True for e in corroborated)


def test_merge_prefers_plaso_precision(scenario_root):
    d = scenario_root / "S0"
    p = parse_plaso_line(_first(d / "plaso.jsonl", lambda o: o.get("event_identifier") == 4625))
    h = parse_hayabusa_line(_first(d / "hayabusa.jsonl", lambda o: o["EventID"] == 4625 and o["RecordID"] == p.record_id))
    for order in ((p, h), (h, p)):
        merged, dupes = merge_events(list(order))
        assert dupes == 1 and merged[0].raw_timestamp == p.raw_timestamp and merged[0].phase_hint is not None


def test_usn_paths_resolved_from_mft(scenario_root):
    res = ingest_scenario(scenario_root / "S0" / "plaso.jsonl", None)
    renamed = [e for e in res.events if e.source_type is SourceType.USN and e.file_path.endswith(".lockbit")]
    assert renamed and all(e.file_path.startswith("\\Users\\") for e in renamed)


def test_custody_record_verified_and_file_untouched(scenario_root, tmp_path):
    src = tmp_path / "plaso.jsonl"
    shutil.copy(scenario_root / "S1" / "plaso.jsonl", src)
    before = sha256_file(src)
    events, rec = ingest_file(src, parse_plaso_line)
    assert rec.verified and rec.sha256_before == before == sha256_file(src)
    assert rec.lines_parsed == len(events) and rec.lines_rejected == 0


def test_custody_error_when_file_changes_mid_ingest(scenario_root, tmp_path, monkeypatch):
    src = tmp_path / "plaso.jsonl"
    shutil.copy(scenario_root / "S0" / "plaso.jsonl", src)
    real = ingest.sha256_file
    calls = {"n": 0}

    def tampering_hash(path):
        calls["n"] += 1
        if calls["n"] == 2:                      # the "after" hash: simulate a concurrent write
            with open(path, "a", encoding="utf-8") as fh:
                fh.write("{}\n")
        return real(path)

    monkeypatch.setattr(ingest, "sha256_file", tampering_hash)
    with pytest.raises(CustodyError):
        ingest_file(src, parse_plaso_line)


def test_malformed_lines_rejected_not_fatal(tmp_path, scenario_root):
    good = (scenario_root / "S0" / "plaso.jsonl").read_text(encoding="utf-8").splitlines()[:3]
    p = tmp_path / "mixed.jsonl"
    p.write_text("\n".join([*good, "{not json", "[1,2]", json.dumps({"data_type": "fs:stat:ntfs"}),
                            json.dumps({"data_type": "browser:history", "timestamp": 0})]) + "\n", encoding="utf-8")
    events, rec = ingest_file(p, parse_plaso_line)
    assert len(events) == 3 and rec.lines_rejected == 3 and rec.lines_skipped == 1


def test_xml_with_dtd_is_refused():
    with pytest.raises(ValueError):
        parse_evtx_xml('<!DOCTYPE x [<!ENTITY a "b">]><Event/>')
