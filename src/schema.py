"""Core data model for the ransomware trust reconstructor.

Every artefact that enters the pipeline is normalised into a ``ForensicEvent``.
The trust layer annotates each event with:

* ``R_source``    - source reliability (how tamper-resistant the artefact store is)
* ``K_clock``     - clock confidence (how much we trust the host clock at that moment)
* ``T_timestamp`` - timestamp trust (whether the timestamp itself looks manipulated)
* ``C_event``     - overall event confidence, ``R * K * T``

Anti-forensic indicators are emitted as ``GapFinding`` objects and correlated
phase-level conclusions as ``ReconstructedClaim`` objects.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator

# --------------------------------------------------------------------------- #
# Enumerations
# --------------------------------------------------------------------------- #


class Phase(str, Enum):
    """Six MITRE ATT&CK tactics that describe a human-operated ransomware intrusion."""

    INITIAL_ACCESS = "INITIAL_ACCESS"
    EXECUTION = "EXECUTION"
    DEFENSE_EVASION = "DEFENSE_EVASION"
    CREDENTIAL_ACCESS = "CREDENTIAL_ACCESS"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"
    IMPACT = "IMPACT"

    @property
    def label(self) -> str:
        return _PHASE_META[self][0]

    @property
    def tactic_id(self) -> str:
        return _PHASE_META[self][1]

    @property
    def order(self) -> int:
        return list(Phase).index(self)


_PHASE_META: dict[Phase, tuple[str, str]] = {
    Phase.INITIAL_ACCESS: ("Initial Access", "TA0001"),
    Phase.EXECUTION: ("Execution", "TA0002"),
    Phase.DEFENSE_EVASION: ("Defense Evasion", "TA0005"),
    Phase.CREDENTIAL_ACCESS: ("Credential Access", "TA0006"),
    Phase.LATERAL_MOVEMENT: ("Lateral Movement", "TA0008"),
    Phase.IMPACT: ("Impact", "TA0040"),
}


class SourceType(str, Enum):
    """Artefact store an event was recovered from, ordered by tamper resistance."""

    DC_EVTX = "DC_EVTX"              # Domain-controller event log (separate, hardened host)
    ENDPOINT_EVTX = "ENDPOINT_EVTX"  # Event log on the compromised endpoint
    USN = "USN"                      # $UsnJrnl:$J change journal
    MFT_FN = "MFT_FN"                # $MFT $FILE_NAME attribute (kernel-maintained)
    MFT_SI = "MFT_SI"                # $MFT $STANDARD_INFORMATION (user-mode writable)

    @property
    def is_evtx(self) -> bool:
        return self in (SourceType.DC_EVTX, SourceType.ENDPOINT_EVTX)

    @property
    def is_filesystem(self) -> bool:
        return not self.is_evtx


class FindingKind(str, Enum):
    LOG_CLEARED_1102 = "LOG_CLEARED_1102"
    LOG_CLEARED_104 = "LOG_CLEARED_104"
    SILENT_GAP = "SILENT_GAP"
    TIMESTOMPING_SUSPECTED = "TIMESTOMPING_SUSPECTED"
    CLOCK_SKEW = "CLOCK_SKEW"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


# --------------------------------------------------------------------------- #
# Shared constants and helpers (used by both the generator and the parsers so
# that event keys are guaranteed to agree).
# --------------------------------------------------------------------------- #

CH_SECURITY = "Security"
CH_SYSTEM = "System"
CH_SYSMON = "Microsoft-Windows-Sysmon/Operational"
CH_DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
CH_RDP_LSM = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"

#: Hayabusa abbreviates channel names in its timelines (channel_abbreviations.txt).
HAYABUSA_CHANNEL_ABBR: dict[str, str] = {
    "Sec": CH_SECURITY,
    "Sys": CH_SYSTEM,
    "Sysmon": CH_SYSMON,
    "Defender": CH_DEFENDER,
    "RDS-LSM": CH_RDP_LSM,
}

#: Hayabusa ``Details`` uses abbreviated field names; map them to EVTX EventData names.
HAYABUSA_FIELD_ABBR: dict[str, str] = {
    "Type": "LogonType",
    "TgtUser": "TargetUserName",
    "SrcUser": "SubjectUserName",
    "SrcIP": "IpAddress",
    "SrcComp": "WorkstationName",
    "Cmdline": "CommandLine",
    "Proc": "Image",
    "ParentCmdline": "ParentCommandLine",
    "SrcProc": "SourceImage",
    "TgtProc": "TargetImage",
    "Access": "GrantedAccess",
    "Path": "TargetFilename",
    "Svc": "ServiceName",
    "PrevTime": "PreviousTime",
    "NewTime": "NewTime",
}
#: Per-EventID overrides where Hayabusa reuses an abbreviation for a different field.
HAYABUSA_FIELD_OVERRIDES: dict[int, dict[str, str]] = {
    7045: {"Path": "ImagePath"},
    4688: {"Proc": "NewProcessName"},
    21: {"SrcIP": "Address"},
}


def hayabusa_field_map(event_id: int | None) -> dict[str, str]:
    return {**HAYABUSA_FIELD_ABBR, **HAYABUSA_FIELD_OVERRIDES.get(event_id or -1, {})}


MFT_ATTR_SI = 16   # $STANDARD_INFORMATION attribute type code
MFT_ATTR_FN = 48   # $FILE_NAME attribute type code

USN_REASONS: dict[int, str] = {
    0x00000001: "USN_REASON_DATA_OVERWRITE",
    0x00000002: "USN_REASON_DATA_EXTEND",
    0x00000100: "USN_REASON_FILE_CREATE",
    0x00000200: "USN_REASON_FILE_DELETE",
    0x00001000: "USN_REASON_RENAME_OLD_NAME",
    0x00002000: "USN_REASON_RENAME_NEW_NAME",
    0x00008000: "USN_REASON_BASIC_INFO_CHANGE",
    0x80000000: "USN_REASON_CLOSE",
}


def decode_usn_reasons(flags: int) -> list[str]:
    return [name for bit, name in USN_REASONS.items() if flags & bit]


def normalize_host(name: str | None) -> str:
    """``ws01.corp.local`` -> ``WS01``."""
    if not name:
        return "UNKNOWN"
    return name.strip().split(".")[0].upper() or "UNKNOWN"


def evtx_key(host: str, channel: str, record_id: int) -> str:
    return f"{host}|{channel}|{record_id}"


def mft_key(host: str, file_reference: str, attr: str, timestamp_desc: str) -> str:
    return f"{host}|MFT|{file_reference}|{attr}|{timestamp_desc}"


def usn_key(host: str, usn: int) -> str:
    return f"{host}|USN|{usn}"


_TZ_SUFFIX = re.compile(r"\s+([+-]\d{2}:?\d{2})$")
_FRACTION = re.compile(r"\.(\d+)")


def parse_timestamp(value: Any) -> datetime:
    """Parse the timestamp dialects seen in Plaso, Hayabusa and EVTX XML into aware UTC.

    Handles ``...Z``, 7-digit Windows ``SystemTime`` fractions and Hayabusa's
    ``2026-03-14 01:02:03.123 +00:00`` layout. Naive values are assumed to be UTC.
    """
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        s = value.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        s = _TZ_SUFFIX.sub(r"\1", s)
        m = _FRACTION.search(s)
        if m and len(m.group(1)) != 6:
            s = s[: m.start(1)] + m.group(1)[:6].ljust(6, "0") + s[m.end(1):]
        dt = datetime.fromisoformat(s.replace(" ", "T", 1))
    else:
        raise TypeError(f"unsupported timestamp value: {value!r}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_windows_time(dt: datetime) -> str:
    """Render like an EVTX ``SystemTime``: ``2026-03-14T01:02:03.1234560Z``."""
    dt = dt.astimezone(timezone.utc)
    return f"{dt:%Y-%m-%dT%H:%M:%S}.{dt.microsecond:06d}0Z"


# --------------------------------------------------------------------------- #
# Models
# --------------------------------------------------------------------------- #

_Unit = Field(default=1.0, ge=0.0, le=1.0)


class ForensicEvent(BaseModel):
    """A single normalised artefact plus its trust annotations."""

    model_config = ConfigDict(validate_assignment=True, extra="forbid")

    event_key: str = Field(min_length=1)
    source_tool: str                      # plaso | hayabusa | plaso+hayabusa
    source_file: str = ""
    source_type: SourceType
    host: str
    channel: str                          # EVTX channel, "MFT" or "UsnJrnl"
    event_id: int | None = None
    record_id: int | None = None
    provider: str | None = None
    file_path: str | None = None
    file_reference: str | None = None
    timestamp_desc: str | None = None
    message: str = ""
    attributes: dict[str, Any] = Field(default_factory=dict)
    phase_hint: Phase | None = None

    raw_timestamp: datetime
    corrected_timestamp: datetime | None = Field(default=None, validate_default=True)

    R_source: float = _Unit
    K_clock: float = _Unit
    T_timestamp: float = _Unit
    C_event: float = _Unit

    flags: list[str] = Field(default_factory=list)
    attck_phase: Phase | None = None

    @field_validator("raw_timestamp", mode="before")
    @classmethod
    def _raw_utc(cls, v: Any) -> datetime:
        return parse_timestamp(v)

    @field_validator("corrected_timestamp", mode="before")
    @classmethod
    def _corrected_default(cls, v: Any, info: ValidationInfo) -> datetime | None:
        if v is None:
            return info.data.get("raw_timestamp")
        return parse_timestamp(v)

    # convenience ---------------------------------------------------------
    @property
    def is_evtx(self) -> bool:
        return self.source_type.is_evtx

    @property
    def is_filesystem(self) -> bool:
        return self.source_type.is_filesystem

    @property
    def clock_shift_seconds(self) -> float:
        return (self.raw_timestamp - self.corrected_timestamp).total_seconds()

    def add_flag(self, flag: str) -> None:
        if flag not in self.flags:
            self.flags = [*self.flags, flag]


class GapFinding(BaseModel):
    """An anti-forensic indicator: a hole, a wipe or a manipulated clock/timestamp."""

    kind: FindingKind
    host: str
    channel: str | None = None
    start: datetime
    end: datetime
    severity: Severity
    description: str
    evidence: list[str] = Field(default_factory=list)

    @field_validator("start", "end", mode="before")
    @classmethod
    def _utc(cls, v: Any) -> datetime:
        return parse_timestamp(v)

    @model_validator(mode="after")
    def _ordered(self) -> "GapFinding":
        if self.end < self.start:
            raise ValueError("finding end precedes start")
        return self


class ReconstructedClaim(BaseModel):
    """'Phase P happened on host H between start and end', with a confidence."""

    claim_id: str
    phase: Phase
    host: str
    start: datetime
    end: datetime
    supporting_events: list[str]
    event_confidences: list[float]
    C_claim: float = Field(ge=0.0, le=1.0)
    statement: str = ""

    @model_validator(mode="after")
    def _consistent(self) -> "ReconstructedClaim":
        if len(self.supporting_events) != len(self.event_confidences):
            raise ValueError("supporting_events and event_confidences differ in length")
        if self.end < self.start:
            raise ValueError("claim end precedes start")
        return self


class CustodyRecord(BaseModel):
    """Chain-of-custody proof that an evidence file was not altered by ingestion."""

    path: str
    size_bytes: int
    sha256_before: str = Field(pattern=r"^[0-9a-f]{64}$")
    sha256_after: str = Field(pattern=r"^[0-9a-f]{64}$")
    lines_parsed: int = 0
    lines_rejected: int = 0
    lines_skipped: int = 0

    @property
    def verified(self) -> bool:
        return self.sha256_before == self.sha256_after


def claim_id_for(host: str, phase: Phase) -> str:
    return f"{host}:{phase.value}"
