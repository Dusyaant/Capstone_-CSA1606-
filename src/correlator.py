"""Correlate trusted events into ATT&CK ransomware phases and phase-level claims.

Phase mapping is rule-based and runs in two passes. The first pass builds
host context: remote service installs, and files that were renamed to a
ransomware extension. The second pass classifies each event, using that
context where a single record is ambiguous. One example is a type-3 logon,
which counts as lateral movement only when PsExec's service lands on the
same host within five minutes. Hayabusa's MITRE tactic tag is used only as
a fallback.

Claim confidence combines independent evidence with a noisy-OR:

    C_claim = 1 - prod_i (1 - C_event_i)

Plaso and Hayabusa views of the same record are merged during ingestion, so a
record is never counted twice.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from src.schema import (
    CH_DEFENDER,
    CH_RDP_LSM,
    CH_SECURITY,
    CH_SYSMON,
    CH_SYSTEM,
    ForensicEvent,
    Phase,
    ReconstructedClaim,
    SourceType,
    claim_id_for,
    parse_timestamp,
)

STAGING_DIRS = ("\\programdata\\", "\\windows\\temp\\", "\\users\\public\\", "\\appdata\\local\\temp\\")
EXECUTABLE_EXT = (".exe", ".dll", ".ps1", ".bat", ".scr", ".js", ".vbs")
RANSOM_EXTENSIONS = (".lockbit",)
RANSOM_NOTE_MARKERS = ("restore-my-files", "readme_lockbit", "how_to_decrypt")
LATERAL_WINDOW = timedelta(minutes=5)
CLOCK_TAMPER_MIN = timedelta(seconds=60)
DEFENDER_TAMPER_IDS = frozenset({5001, 5010, 5012})


class _Benign:
    """Sentinel: a rule positively judged the event benign (suppresses the Hayabusa fallback)."""


BENIGN = _Benign()


# --------------------------------------------------------------------------- #
# Primitive classifiers
# --------------------------------------------------------------------------- #


def is_external_ip(value: object) -> bool:
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_reserved)


def _in_staging(text: str) -> bool:
    t = text.lower()
    return any(d in t for d in STAGING_DIRS)


def classify_command(cmd: str, image: str = "") -> Phase | None:
    """Phase for a process command line (Sysmon 1 / Security 4688)."""
    c, img = cmd.lower(), image.lower()
    if "wevtutil" in c and (re.search(r"\bcl\b", c) or "/e:" in c):
        return Phase.DEFENSE_EVASION
    if "clear-eventlog" in c or ("set-mppreference" in c and "disable" in c) or "set-date" in c:
        return Phase.DEFENSE_EVASION
    if ("comsvcs" in c and "minidump" in c) or "sekurlsa" in c or ("procdump" in c and "lsass" in c):
        return Phase.CREDENTIAL_ACCESS
    if ("vssadmin" in c and "delete" in c and "shadows" in c) or ("wbadmin" in c and "delete" in c) \
            or ("bcdedit" in c and "recoveryenabled no" in c):
        return Phase.IMPACT
    if re.search(r"\s-pass\s", c + " ") and (_in_staging(c) or _in_staging(img)):
        return Phase.IMPACT  # LockBit 3.0 refuses to run without its -pass access token
    if re.search(r"psexec\w*(?:\.exe)?\"?\s+\\\\", c) or re.search(r"\\\\[^\\\s]+\\(?:c|admin)\$", c):
        return Phase.LATERAL_MOVEMENT
    if "powershell" in c + img and any(k in c for k in ("iwr ", "invoke-webrequest", "downloadstring",
                                                        "downloadfile", " -enc ", "-encodedcommand")):
        return Phase.EXECUTION
    if any(k in c for k in ("whoami", "nltest", "net group", "net user")):
        return Phase.EXECUTION
    return None


def classify_path(path: str, *, ransom_extension_counts: bool) -> Phase | None:
    p = path.lower()
    if any(m in p for m in RANSOM_NOTE_MARKERS):
        return Phase.IMPACT
    if ransom_extension_counts and p.endswith(RANSOM_EXTENSIONS):
        return Phase.IMPACT
    if p.endswith(".dmp") and _in_staging(p):
        return Phase.CREDENTIAL_ACCESS
    if p.endswith(EXECUTABLE_EXT) and _in_staging(p):
        return Phase.EXECUTION
    return None


# --------------------------------------------------------------------------- #
# Context-aware event classification
# --------------------------------------------------------------------------- #


@dataclass
class CorrelationContext:
    remote_service_installs: dict[str, list[datetime]] = field(default_factory=lambda: defaultdict(list))
    ransom_renamed_files: set[tuple[str, str]] = field(default_factory=set)

    def near_remote_service(self, ev: ForensicEvent) -> bool:
        return any(abs(t - ev.corrected_timestamp) <= LATERAL_WINDOW
                   for t in self.remote_service_installs.get(ev.host, ()))


def _is_remote_service_install(ev: ForensicEvent) -> bool:
    if not (ev.channel == CH_SYSTEM and ev.event_id == 7045):
        return False
    name = str(ev.attributes.get("ServiceName", "")).lower()
    image = str(ev.attributes.get("ImagePath", "")).lower()
    return "psexesvc" in name or "psexesvc" in image or image.startswith("\\\\") or _in_staging(image)


def build_context(events: Iterable[ForensicEvent]) -> CorrelationContext:
    ctx = CorrelationContext()
    for ev in events:
        if ev.is_evtx and _is_remote_service_install(ev):
            ctx.remote_service_installs[ev.host].append(ev.corrected_timestamp)
        elif ev.source_type is SourceType.USN and "USN_REASON_RENAME_NEW_NAME" in ev.attributes.get("usn_reasons", []) \
                and (ev.file_path or "").lower().endswith(RANSOM_EXTENSIONS):
            ctx.ransom_renamed_files.add((ev.host, ev.file_reference))
    return ctx


def _clock_offset(ev: ForensicEvent) -> timedelta:
    try:
        return abs(parse_timestamp(ev.attributes["NewTime"]) - parse_timestamp(ev.attributes["PreviousTime"]))
    except (KeyError, ValueError, TypeError):
        return timedelta(0)


def _classify_evtx(ev: ForensicEvent, ctx: CorrelationContext) -> Phase | _Benign | None:
    eid, ch, a = ev.event_id, ev.channel, ev.attributes
    if (eid == 1102 and ch == CH_SECURITY) or (eid == 104 and ch == CH_SYSTEM):
        return Phase.DEFENSE_EVASION
    if eid == 4616 and ch == CH_SECURITY:
        return Phase.DEFENSE_EVASION if _clock_offset(ev) >= CLOCK_TAMPER_MIN else BENIGN
    if ch == CH_DEFENDER and eid in DEFENDER_TAMPER_IDS:
        return Phase.DEFENSE_EVASION
    if ch == CH_SYSMON and eid == 2:
        return Phase.DEFENSE_EVASION
    if ch == CH_SECURITY and eid in (4624, 4625):
        logon_type = str(a.get("LogonType", ""))
        if logon_type in ("3", "10") and is_external_ip(a.get("IpAddress")):
            return Phase.INITIAL_ACCESS
        user = str(a.get("TargetUserName", ""))
        if eid == 4624 and logon_type == "3" and user and not user.endswith("$") and ctx.near_remote_service(ev):
            return Phase.LATERAL_MOVEMENT
        return None
    if ch == CH_RDP_LSM and eid in (21, 25):
        return Phase.INITIAL_ACCESS if is_external_ip(a.get("Address") or a.get("IpAddress")) else None
    if ch == CH_SYSMON and eid == 10:
        return Phase.CREDENTIAL_ACCESS if str(a.get("TargetImage", "")).lower().endswith("\\lsass.exe") else None
    if (ch == CH_SYSMON and eid == 1) or (ch == CH_SECURITY and eid == 4688):
        return classify_command(str(a.get("CommandLine", "")), str(a.get("Image") or a.get("NewProcessName") or ""))
    if ch == CH_SYSMON and eid == 11:
        return classify_path(str(a.get("TargetFilename", "")), ransom_extension_counts=True)
    if _is_remote_service_install(ev):
        return Phase.LATERAL_MOVEMENT
    return None


def _classify_fs(ev: ForensicEvent, ctx: CorrelationContext) -> Phase | None:
    path = ev.file_path or ""
    if ev.source_type is SourceType.USN:
        reasons = ev.attributes.get("usn_reasons", [])
        if "USN_REASON_RENAME_OLD_NAME" in reasons and (ev.host, ev.file_reference) in ctx.ransom_renamed_files:
            return Phase.IMPACT
        if "USN_REASON_RENAME_NEW_NAME" in reasons or "USN_REASON_FILE_CREATE" in reasons:
            return classify_path(path, ransom_extension_counts=True)
        return None
    # $MFT creation stamps of a renamed file reflect the original creation, not the encryption.
    return classify_path(path, ransom_extension_counts=False)


def classify_event(ev: ForensicEvent, ctx: CorrelationContext) -> Phase | _Benign | None:
    if "TIMESTOMP_ARTIFACT" in ev.flags:
        return Phase.DEFENSE_EVASION
    return _classify_evtx(ev, ctx) if ev.is_evtx else _classify_fs(ev, ctx)


def assign_phases(events: list[ForensicEvent]) -> list[ForensicEvent]:
    ctx = build_context(events)
    for ev in events:
        verdict = classify_event(ev, ctx)
        if isinstance(verdict, Phase):
            ev.attck_phase = verdict
        elif verdict is None and ev.phase_hint is not None:
            ev.attck_phase = ev.phase_hint
            ev.add_flag("PHASE_FROM_HAYABUSA")
        else:
            ev.attck_phase = None
    return events


# --------------------------------------------------------------------------- #
# Claims
# --------------------------------------------------------------------------- #


def claim_confidence(confidences: Iterable[float]) -> float:
    """Noisy-OR over independent pieces of evidence: ``1 - prod(1 - c_i)``."""
    cs = list(confidences)
    for c in cs:
        if not 0.0 <= c <= 1.0:
            raise ValueError(f"confidence {c} outside [0, 1]")
    return 1.0 - math.prod(1.0 - c for c in cs) if cs else 0.0


def build_claims(events: Iterable[ForensicEvent]) -> list[ReconstructedClaim]:
    groups: dict[tuple[str, Phase], list[ForensicEvent]] = defaultdict(list)
    for ev in events:
        if ev.attck_phase is not None:
            groups[(ev.host, ev.attck_phase)].append(ev)
    claims = []
    for (host, phase), evs in groups.items():
        evs.sort(key=lambda e: (e.corrected_timestamp, e.event_key))
        start, end = evs[0].corrected_timestamp, evs[-1].corrected_timestamp
        c = claim_confidence(e.C_event for e in evs)
        claims.append(ReconstructedClaim(
            claim_id=claim_id_for(host, phase), phase=phase, host=host, start=start, end=end,
            supporting_events=[e.event_key for e in evs], event_confidences=[e.C_event for e in evs],
            C_claim=c,
            statement=(f"{phase.label} ({phase.tactic_id}) on {host} between {start:%H:%M:%S} and "
                       f"{end:%H:%M:%S} UTC, supported by {len(evs)} event(s)."),
        ))
    claims.sort(key=lambda c: (c.start, c.phase.order, c.host))
    return claims


def ordered_timeline(events: Iterable[ForensicEvent]) -> list[ForensicEvent]:
    return sorted(events, key=lambda e: (e.corrected_timestamp, e.raw_timestamp, e.event_key))


def correlate(events: list[ForensicEvent]) -> tuple[list[ForensicEvent], list[ReconstructedClaim]]:
    assign_phases(events)
    return ordered_timeline(events), build_claims(events)
