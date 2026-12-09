"""Trust layer: score every event and surface anti-forensic gaps.

    C_event = R_source * K_clock * T_timestamp

R - Source reliability. Fixed per artefact store, by tamper resistance:
    DC EVTX (0.95) > endpoint EVTX (0.85) > USN journal (0.75) > $MFT $FN (0.70) > $MFT $SI (0.55)
K - Clock confidence. 1.0 unless the host clock was moved (Event 4616 with |offset| >= 60 s).
    Events written after the change are rebased by the offset and scored
    K = 1 / (1 + 0.25 * |offset in hours|), so a 2 h jump gives K = 2/3.
T - Timestamp trust. 1.0 unless $STANDARD_INFORMATION disagrees with $FILE_NAME / USN:
    strong indicator (SI earlier than FN or USN create)       -> 0.3
    strong + whole-second SI while FN has sub-seconds         -> 0.2
    whole-second SI alone (weak, also seen with archive tools) -> 0.8

Gap findings: Event 1102 / 104 (log cleared), record-id discontinuities and
silent windows in which a channel stops while the rest of the host keeps logging.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import pairwise
from statistics import median

from src.schema import (
    CH_SECURITY,
    CH_SYSTEM,
    FindingKind,
    ForensicEvent,
    GapFinding,
    Severity,
    SourceType,
    parse_timestamp,
)

SOURCE_RELIABILITY: dict[SourceType, float] = {
    SourceType.DC_EVTX: 0.95,
    SourceType.ENDPOINT_EVTX: 0.85,
    SourceType.USN: 0.75,
    SourceType.MFT_FN: 0.70,
    SourceType.MFT_SI: 0.55,
}

CLOCK_SKEW_MIN = timedelta(seconds=60)          # below this a 4616 is routine w32time sync
CLOCK_K_DECAY_PER_HOUR = 0.25
CLOCK_APPLY_TOLERANCE = timedelta(seconds=1)

TIMESTOMP_TOLERANCE = timedelta(seconds=1)
T_CLEAN, T_WEAK, T_SUSPECT, T_STRONG = 1.0, 0.8, 0.3, 0.2
STRONG_STOMP_INDICATORS = frozenset({"SI_BEFORE_FN", "SI_BEFORE_USN_CREATE"})

GAP_MEDIAN_FACTOR = 10
GAP_MIN = timedelta(minutes=15)
GAP_MIN_CHANNEL_EVENTS = 8
GAP_MIN_CORROBORATING = 5


# --------------------------------------------------------------------------- #
# Pure scoring functions
# --------------------------------------------------------------------------- #


def source_reliability(source_type: SourceType) -> float:
    return SOURCE_RELIABILITY[source_type]


def clock_confidence(offset: timedelta) -> float:
    if abs(offset) < CLOCK_SKEW_MIN:
        return 1.0
    hours = abs(offset.total_seconds()) / 3600.0
    return 1.0 / (1.0 + CLOCK_K_DECAY_PER_HOUR * hours)


def timestomp_indicators(si_created: datetime, fn_created: datetime | None = None,
                         usn_created: datetime | None = None,
                         tolerance: timedelta = TIMESTOMP_TOLERANCE) -> set[str]:
    found: set[str] = set()
    if fn_created is not None and si_created < fn_created - tolerance:
        found.add("SI_BEFORE_FN")
    if usn_created is not None and si_created < usn_created - tolerance:
        found.add("SI_BEFORE_USN_CREATE")
    if fn_created is not None and si_created.microsecond == 0 and fn_created.microsecond != 0:
        found.add("SI_ZERO_SUBSECOND")
    return found


def timestamp_trust(indicators: Iterable[str]) -> float:
    ind = set(indicators)
    strong = bool(ind & STRONG_STOMP_INDICATORS)
    weak = "SI_ZERO_SUBSECOND" in ind
    if strong and weak:
        return T_STRONG
    if strong:
        return T_SUSPECT
    if weak:
        return T_WEAK
    return T_CLEAN


def event_confidence(r: float, k: float, t: float) -> float:
    for name, v in (("R", r), ("K", k), ("T", t)):
        if not 0.0 <= v <= 1.0:
            raise ValueError(f"{name}={v} outside [0, 1]")
    return r * k * t


# --------------------------------------------------------------------------- #
# R
# --------------------------------------------------------------------------- #


def assign_source_reliability(events: Iterable[ForensicEvent]) -> None:
    for ev in events:
        ev.R_source = source_reliability(ev.source_type)


# --------------------------------------------------------------------------- #
# K - clock skew from Event 4616
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ClockChange:
    host: str
    event_key: str
    previous_time: datetime
    new_time: datetime
    actor: str = ""
    process: str = ""

    @property
    def offset(self) -> timedelta:
        return self.new_time - self.previous_time


def detect_clock_changes(events: Iterable[ForensicEvent], min_offset: timedelta = CLOCK_SKEW_MIN) -> list[ClockChange]:
    changes = []
    for ev in events:
        if not (ev.is_evtx and ev.event_id == 4616 and ev.channel == CH_SECURITY):
            continue
        try:
            prev = parse_timestamp(ev.attributes["PreviousTime"])
            new = parse_timestamp(ev.attributes["NewTime"])
        except (KeyError, ValueError, TypeError):
            continue
        if abs(new - prev) >= min_offset:
            changes.append(ClockChange(ev.host, ev.event_key, prev, new,
                                       str(ev.attributes.get("SubjectUserName", "")),
                                       str(ev.attributes.get("ProcessName", ""))))
    return sorted(changes, key=lambda c: (c.host, c.new_time))


def correct_clock_skew(events: list[ForensicEvent]) -> list[GapFinding]:
    """Rebase events written after a clock change and lower their K.

    An event is "after" a change when its recorded time is at or beyond the
    change's NewTime. That is exact for forward jumps, which is the attacker
    pattern of interest. For backward jumps, events recorded in the overlap
    [NewTime, PreviousTime) can't be told apart by timestamp alone.
    """
    changes = detect_clock_changes(events)
    by_host: dict[str, list[ClockChange]] = defaultdict(list)
    for c in changes:
        by_host[c.host].append(c)

    rebased: Counter[str] = Counter()
    for ev in events:
        host_changes = by_host.get(ev.host)
        if not host_changes:
            continue
        total = sum((c.offset for c in host_changes if ev.raw_timestamp >= c.new_time - CLOCK_APPLY_TOLERANCE),
                    timedelta())
        if abs(total) < CLOCK_SKEW_MIN:
            continue
        ev.corrected_timestamp = ev.raw_timestamp - total
        ev.K_clock = clock_confidence(total)
        ev.add_flag("CLOCK_CORRECTED")
        rebased[ev.host] += 1

    findings = []
    for c in changes:
        hours = c.offset.total_seconds() / 3600
        findings.append(GapFinding(
            kind=FindingKind.CLOCK_SKEW, host=c.host, channel=CH_SECURITY,
            start=min(c.previous_time, c.new_time), end=max(c.previous_time, c.new_time),
            severity=Severity.HIGH if abs(hours) >= 1 else Severity.MEDIUM,
            description=(f"System clock on {c.host} moved {hours:+.2f} h (Event 4616 by {c.actor or '?'} via "
                         f"{c.process.rsplit(chr(92), 1)[-1] or '?'}). {rebased[c.host]} events rebased, "
                         f"K={clock_confidence(c.offset):.3f}."),
            evidence=[c.event_key],
        ))
    return findings


# --------------------------------------------------------------------------- #
# T - $SI vs $FN vs USN timestomping
# --------------------------------------------------------------------------- #


def _is_creation(ev: ForensicEvent) -> bool:
    return (ev.timestamp_desc or "").lower() == "creation time"


def analyse_timestomping(events: list[ForensicEvent]) -> list[GapFinding]:
    groups: dict[tuple[str, str], list[ForensicEvent]] = defaultdict(list)
    for ev in events:
        if ev.is_filesystem and ev.file_reference:
            groups[(ev.host, ev.file_reference)].append(ev)

    findings = []
    for (host, ref), evs in sorted(groups.items()):
        si_events = [e for e in evs if e.source_type is SourceType.MFT_SI]
        si = next((e for e in si_events if _is_creation(e)), None)
        if si is None:
            continue
        fn = next((e for e in evs if e.source_type is SourceType.MFT_FN and _is_creation(e)), None)
        usn_creates = [e for e in evs if e.source_type is SourceType.USN
                       and "USN_REASON_FILE_CREATE" in e.attributes.get("usn_reasons", [])]
        usn = min(usn_creates, key=lambda e: e.raw_timestamp, default=None)

        indicators = timestomp_indicators(si.raw_timestamp, fn.raw_timestamp if fn else None,
                                          usn.raw_timestamp if usn else None)
        trust = timestamp_trust(indicators)
        for e in si_events:
            e.T_timestamp = trust
        if not indicators & STRONG_STOMP_INDICATORS:
            if indicators:
                for e in si_events:
                    e.add_flag("SI_SUBSECOND_ANOMALY")
            continue

        anchor = fn or usn
        for e in si_events:
            e.add_flag("TIMESTOMPING_SUSPECTED")
            e.corrected_timestamp = anchor.corrected_timestamp
        for e in evs:
            if e.source_type is SourceType.USN and "USN_REASON_BASIC_INFO_CHANGE" in e.attributes.get("usn_reasons", []):
                e.add_flag("TIMESTOMP_ARTIFACT")
        findings.append(GapFinding(
            kind=FindingKind.TIMESTOMPING_SUSPECTED, host=host, channel="MFT",
            start=min(si.raw_timestamp, anchor.corrected_timestamp),
            end=max(si.raw_timestamp, anchor.corrected_timestamp),
            severity=Severity.HIGH,
            description=(f"{si.file_path}: $SI creation {si.raw_timestamp:%Y-%m-%d %H:%M:%S} contradicts "
                         f"{'$FN' if fn else 'USN'} creation {anchor.corrected_timestamp:%Y-%m-%d %H:%M:%S} "
                         f"[{', '.join(sorted(indicators))}]; T={trust}"),
            evidence=[e.event_key for e in (si, fn, usn) if e is not None],
        ))
    return findings


# --------------------------------------------------------------------------- #
# Gaps - log clearing, record discontinuities, silent channels
# --------------------------------------------------------------------------- #


def detect_log_clearing(events: list[ForensicEvent]) -> list[GapFinding]:
    findings = []
    for ev in events:
        if not ev.is_evtx:
            continue
        if ev.event_id == 1102 and ev.channel == CH_SECURITY:
            kind, cleared = FindingKind.LOG_CLEARED_1102, CH_SECURITY
        elif ev.event_id == 104 and ev.channel == CH_SYSTEM:
            kind, cleared = FindingKind.LOG_CLEARED_104, str(ev.attributes.get("Channel") or CH_SYSTEM)
        else:
            continue
        end = ev.corrected_timestamp
        earlier = [e.corrected_timestamp for e in events if e.is_evtx and e.host == ev.host
                   and e.channel != ev.channel and e.corrected_timestamp <= end]
        ev.add_flag("LOG_CLEARED")
        findings.append(GapFinding(
            kind=kind, host=ev.host, channel=cleared, start=min(earlier, default=end), end=end,
            severity=Severity.CRITICAL,
            description=(f"{cleared} log cleared on {ev.host} by {ev.attributes.get('SubjectUserName', '?')} "
                         f"(Event {ev.event_id}); records written before {end:%H:%M:%S} are gone from this channel."),
            evidence=[ev.event_key],
        ))
    return findings


def _record_gaps(host: str, channel: str, evs: list[ForensicEvent]) -> list[GapFinding]:
    out = []
    ordered = sorted((e for e in evs if e.record_id is not None), key=lambda e: e.record_id)
    for a, b in pairwise(ordered):
        missing = b.record_id - a.record_id - 1
        if missing > 0:
            out.append(GapFinding(
                kind=FindingKind.SILENT_GAP, host=host, channel=channel,
                start=min(a.corrected_timestamp, b.corrected_timestamp),
                end=max(a.corrected_timestamp, b.corrected_timestamp), severity=Severity.HIGH,
                description=f"{missing} record(s) missing from {channel} on {host} "
                            f"(EventRecordID {a.record_id} -> {b.record_id}).",
                evidence=[a.event_key, b.event_key],
            ))
    return out


def _time_gaps(host: str, channel: str, evs: list[ForensicEvent], other_times: list[datetime],
               reported: list[GapFinding]) -> list[GapFinding]:
    if len(evs) < GAP_MIN_CHANNEL_EVENTS:
        return []
    ordered = sorted(evs, key=lambda e: e.corrected_timestamp)
    times = [e.corrected_timestamp for e in ordered]
    typical = median((b - a).total_seconds() for a, b in pairwise(times))
    threshold = max(timedelta(seconds=GAP_MEDIAN_FACTOR * typical), GAP_MIN)

    def covered(a: datetime, b: datetime) -> bool:
        return any(f.start <= b and a <= f.end for f in reported)

    out = []
    for ea, eb in pairwise(ordered):
        a, b = ea.corrected_timestamp, eb.corrected_timestamp
        if b - a <= threshold or covered(a, b):
            continue
        n = bisect_left(other_times, b) - bisect_right(other_times, a)
        if n >= GAP_MIN_CORROBORATING:
            out.append(GapFinding(
                kind=FindingKind.SILENT_GAP, host=host, channel=channel, start=a, end=b, severity=Severity.HIGH,
                description=(f"{channel} on {host} silent for {(b - a).total_seconds() / 60:.0f} min "
                             f"(typical spacing {typical / 60:.1f} min) while {n} events were recorded "
                             f"elsewhere on the host."),
                evidence=[ea.event_key, eb.event_key],
            ))
    last = ordered[-1]
    after = other_times[bisect_right(other_times, last.corrected_timestamp):]
    if len(after) >= GAP_MIN_CORROBORATING and after[-1] - last.corrected_timestamp > threshold:
        out.append(GapFinding(
            kind=FindingKind.SILENT_GAP, host=host, channel=channel, start=last.corrected_timestamp, end=after[-1],
            severity=Severity.HIGH,
            description=f"{channel} on {host} stopped logging; {len(after)} later events exist elsewhere on the host.",
            evidence=[last.event_key],
        ))
    return out


def detect_silent_gaps(events: list[ForensicEvent]) -> list[GapFinding]:
    """Record-id holes and unexplained silences, per (host, channel).

    Only Plaso-backed EVTX records are used: Hayabusa emits rule hits only, so
    its record sequence is sparse by design and would trigger false alarms.
    """
    channels: dict[tuple[str, str], list[ForensicEvent]] = defaultdict(list)
    by_host: dict[str, list[ForensicEvent]] = defaultdict(list)
    for ev in events:
        by_host[ev.host].append(ev)
        if ev.is_evtx and "plaso" in ev.source_tool:
            channels[(ev.host, ev.channel)].append(ev)

    findings: list[GapFinding] = []
    for (host, channel), evs in sorted(channels.items()):
        rec = _record_gaps(host, channel, evs)
        others = sorted(e.corrected_timestamp for e in by_host[host] if e.channel != channel)
        findings += rec + _time_gaps(host, channel, evs, others, rec)
    return findings


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #


def apply_trust(events: list[ForensicEvent]) -> tuple[list[ForensicEvent], list[GapFinding]]:
    """Annotate events in place with R, K, T and C, and return all findings.

    Order matters: clock correction runs first so timestomp anchors and gap
    windows are evaluated on the corrected timeline.
    """
    assign_source_reliability(events)
    findings = correct_clock_skew(events)
    findings += analyse_timestomping(events)
    for ev in events:
        ev.C_event = event_confidence(ev.R_source, ev.K_clock, ev.T_timestamp)
    findings += detect_log_clearing(events)
    findings += detect_silent_gaps(events)
    findings.sort(key=lambda f: (f.start, f.host, f.kind.value))
    return events, findings
