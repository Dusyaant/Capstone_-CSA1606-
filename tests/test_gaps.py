from datetime import timedelta

from src.schema import CH_SYSMON, FindingKind, Severity
from src.trust_layer import detect_log_clearing, detect_silent_gaps
from tests.helpers import at, evtx


def _channel(host, channel, minutes, start_rid=100, tool="plaso"):
    return [evtx(host, channel, 1, rid=start_rid + i, t=at(m), tool=tool) for i, m in enumerate(minutes)]


def test_1102_raises_critical_log_cleared():
    prior = evtx("WS01", "System", 7036, rid=5, t=at(1))
    clear = evtx("WS01", "Security", 1102, rid=900, t=at(45), SubjectUserName="svc_backup")
    findings = detect_log_clearing([prior, clear])
    assert len(findings) == 1
    f = findings[0]
    assert f.kind is FindingKind.LOG_CLEARED_1102 and f.severity is Severity.CRITICAL
    assert f.channel == "Security" and f.start == at(1) and f.end == at(45)
    assert "LOG_CLEARED" in clear.flags


def test_104_raises_log_cleared_for_system():
    clear = evtx("WS01", "System", 104, rid=3, t=at(45), Channel="System")
    (f,) = detect_log_clearing([clear])
    assert f.kind is FindingKind.LOG_CLEARED_104 and f.start == f.end == at(45)


def test_event_ids_in_wrong_channel_are_ignored():
    assert detect_log_clearing([evtx("WS01", CH_SYSMON, 1102, rid=1), evtx("WS01", "Security", 104, rid=2)]) == []


def test_record_id_jump_is_a_silent_gap():
    evs = [evtx("WS01", "Security", 4624, rid=r, t=at(i)) for i, r in enumerate([10, 11, 12, 20, 21])]
    findings = detect_silent_gaps(evs)
    assert len(findings) == 1
    assert findings[0].kind is FindingKind.SILENT_GAP and "7 record(s) missing" in findings[0].description


def test_hayabusa_only_records_do_not_trigger_record_gaps():
    evs = [evtx("WS01", "Security", 4624, rid=r, t=at(i), tool="hayabusa") for i, r in enumerate([10, 50, 90])]
    assert detect_silent_gaps(evs) == []


def _busy_host(channel_times, other_times):
    sysmon = _channel("WS01", CH_SYSMON, channel_times)
    sec = _channel("WS01", "Security", other_times, start_rid=5000)
    return sysmon + sec


def test_time_gap_with_corroborating_activity_is_flagged():
    sysmon_times = [0, 3, 6, 9, 12, 15, 60, 63, 66, 69]      # 45 min hole, typical spacing 3 min
    other = [20, 25, 30, 35, 40, 45, 50]
    findings = detect_silent_gaps(_busy_host(sysmon_times, other))
    assert [(f.kind, f.channel) for f in findings] == [(FindingKind.SILENT_GAP, CH_SYSMON)]
    assert findings[0].start == at(15) and findings[0].end == at(60)


def test_time_gap_without_corroboration_is_not_flagged():
    sysmon_times = [0, 3, 6, 9, 12, 15, 60, 63, 66, 69]
    other = [20, 50]                                         # host itself was quiet
    assert detect_silent_gaps(_busy_host(sysmon_times, other)) == []


def test_regular_channel_has_no_gap():
    times = [i * 4 for i in range(20)]
    assert detect_silent_gaps(_busy_host(times, [i * 3 + 1 for i in range(20)])) == []


def test_sparse_channel_is_not_judged():
    times = [0, 2, 80]                                        # < GAP_MIN_CHANNEL_EVENTS
    assert detect_silent_gaps(_busy_host(times, list(range(5, 75, 5)))) == []


def test_trailing_silence_is_flagged():
    sysmon_times = [0, 3, 6, 9, 12, 15, 18, 21]
    other = [30, 40, 50, 60, 70, 80]
    findings = detect_silent_gaps(_busy_host(sysmon_times, other))
    assert len(findings) == 1 and "stopped logging" in findings[0].description
    assert findings[0].end == at(80)


def test_threshold_has_absolute_floor():
    # dense channel (1 min spacing) with a 12 min pause: 10x median = 10 min, floor = 15 min -> no alarm
    times = list(range(0, 10)) + list(range(22, 30))
    assert detect_silent_gaps(_busy_host(times, list(range(10, 22)))) == []
    # 20 min pause exceeds the floor -> alarm
    times = list(range(0, 10)) + list(range(30, 38))
    assert len(detect_silent_gaps(_busy_host(times, list(range(10, 30))))) == 1
