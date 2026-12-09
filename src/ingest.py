"""Evidence ingestion: Plaso ``json_line`` and Hayabusa ``json-timeline`` -> ForensicEvent.

Every input file is SHA-256 hashed before and after it is read. If the two
digests differ the run aborts with ``CustodyError``: the pipeline must never
proceed on evidence that changed underneath it.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.schema import (
    HAYABUSA_CHANNEL_ABBR,
    MFT_ATTR_FN,
    MFT_ATTR_SI,
    CustodyRecord,
    ForensicEvent,
    Phase,
    SourceType,
    decode_usn_reasons,
    evtx_key,
    hayabusa_field_map,
    mft_key,
    normalize_host,
    parse_timestamp,
    usn_key,
)

log = logging.getLogger(__name__)

HASH_CHUNK = 1 << 20
DEFAULT_DC_PATTERN = re.compile(r"^DC\d*$", re.IGNORECASE)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

#: Hayabusa MITRE tactic abbreviations -> our six phases (others are ignored).
HAYABUSA_TACTICS: dict[str, Phase] = {
    "InitAccess": Phase.INITIAL_ACCESS,
    "Exec": Phase.EXECUTION,
    "Evas": Phase.DEFENSE_EVASION,
    "CredAccess": Phase.CREDENTIAL_ACCESS,
    "LatMov": Phase.LATERAL_MOVEMENT,
    "Impact": Phase.IMPACT,
}


class CustodyError(RuntimeError):
    """Raised when an evidence file's hash changes during ingestion."""


class UnsupportedRecord(Exception):
    """A well-formed record of a type this prototype does not model (counted as skipped)."""


Parser = Callable[..., ForensicEvent]


@dataclass
class IngestResult:
    events: list[ForensicEvent]
    custody: list[CustodyRecord] = field(default_factory=list)
    duplicates_merged: int = 0

    @property
    def rejected(self) -> int:
        return sum(c.lines_rejected for c in self.custody)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def sha256_file(path: Path | str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(HASH_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def is_domain_controller(host: str, dc_hosts: Iterable[str] | None = None) -> bool:
    if dc_hosts is not None:
        return host.upper() in {h.upper() for h in dc_hosts}
    return bool(DEFAULT_DC_PATTERN.match(host))


def _evtx_source_type(host: str, dc_hosts: Iterable[str] | None) -> SourceType:
    return SourceType.DC_EVTX if is_domain_controller(host, dc_hosts) else SourceType.ENDPOINT_EVTX


def parse_evtx_xml(xml: str) -> tuple[dict[str, str], dict[str, str]]:
    """Return (System fields, EventData fields) from an EVTX record's XML rendering."""
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        raise ValueError("DTD/entity declarations are never present in EVTX XML; refusing to parse")
    root = ET.fromstring(xml)
    system: dict[str, str] = {}
    data: dict[str, str] = {}
    for el in root.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag == "Data" and el.get("Name"):
            data[el.get("Name")] = el.text or ""
        elif tag in ("EventID", "EventRecordID", "Channel", "Computer"):
            system[tag] = (el.text or "").strip()
        elif tag == "Provider":
            system["Provider"] = el.get("Name", "")
        elif tag == "TimeCreated":
            system["SystemTime"] = el.get("SystemTime", "")
    return system, data


def _channel_from_evtx_filename(filename: str) -> str:
    stem = filename.replace("/", "\\").rsplit("\\", 1)[-1]
    return stem.removesuffix(".evtx").replace("%4", "/")


def _plaso_time(obj: dict) -> datetime:
    ts = obj.get("timestamp")
    if isinstance(ts, int):
        return _EPOCH + timedelta(microseconds=ts)
    return parse_timestamp(obj["datetime"])


def _first(*values):
    return next((v for v in values if v not in (None, "")), None)


# --------------------------------------------------------------------------- #
# Plaso json_line
# --------------------------------------------------------------------------- #


def parse_plaso_line(obj: dict, source_file: str = "", dc_hosts: Iterable[str] | None = None) -> ForensicEvent:
    data_type = obj.get("data_type")
    ts = _plaso_time(obj)

    if data_type == "windows:evtx:record":
        system, data = parse_evtx_xml(obj["xml_string"]) if obj.get("xml_string") else ({}, {})
        host = normalize_host(_first(obj.get("computer_name"), system.get("Computer"), obj.get("hostname")))
        channel = _first(system.get("Channel"), obj.get("channel"),
                         _channel_from_evtx_filename(obj.get("filename", "")))
        record = int(_first(obj.get("record_number"), system.get("EventRecordID")))
        eid = int(_first(obj.get("event_identifier"), system.get("EventID")))
        return ForensicEvent(
            event_key=evtx_key(host, channel, record), source_tool="plaso", source_file=source_file,
            source_type=_evtx_source_type(host, dc_hosts), host=host, channel=channel, event_id=eid,
            record_id=record, provider=_first(obj.get("source_name"), system.get("Provider")),
            message=obj.get("message", ""), attributes=data, raw_timestamp=ts,
            timestamp_desc=obj.get("timestamp_desc"),
        )

    if data_type == "fs:stat:ntfs":
        attr_type = int(obj["attribute_type"])
        if attr_type not in (MFT_ATTR_SI, MFT_ATTR_FN):
            raise UnsupportedRecord(f"MFT attribute type {attr_type}")
        attr = "SI" if attr_type == MFT_ATTR_SI else "FN"
        host = normalize_host(obj.get("hostname"))
        ref = str(obj["file_reference"])
        desc = obj.get("timestamp_desc", "")
        path = _first(obj.get("filename"), obj.get("display_name", "").removeprefix("NTFS:"))
        return ForensicEvent(
            event_key=mft_key(host, ref, attr, desc), source_tool="plaso", source_file=source_file,
            source_type=SourceType.MFT_SI if attr == "SI" else SourceType.MFT_FN, host=host, channel="MFT",
            file_path=path, file_reference=ref, timestamp_desc=desc, message=obj.get("message", ""),
            attributes={"attribute_type": attr_type, "name": obj.get("name")}, raw_timestamp=ts,
        )

    if data_type == "fs:ntfs:usn_change":
        host = normalize_host(obj.get("hostname"))
        flags = int(obj.get("update_reason_flags", 0))
        usn = int(obj["update_sequence_number"])
        return ForensicEvent(
            event_key=usn_key(host, usn), source_tool="plaso", source_file=source_file, source_type=SourceType.USN,
            host=host, channel="UsnJrnl", file_path=obj.get("filename"), file_reference=str(obj["file_reference"]),
            timestamp_desc=obj.get("timestamp_desc"), message=obj.get("message", ""), raw_timestamp=ts,
            attributes={"usn_reasons": decode_usn_reasons(flags), "update_reason_flags": flags,
                        "name": obj.get("filename"), "parent_file_reference": obj.get("parent_file_reference"),
                        "update_sequence_number": usn},
        )

    raise UnsupportedRecord(str(data_type))


# --------------------------------------------------------------------------- #
# Hayabusa json-timeline
# --------------------------------------------------------------------------- #


def _hayabusa_details(details) -> dict[str, str]:
    if isinstance(details, dict):
        return {str(k): v for k, v in details.items()}
    if isinstance(details, str):  # CSV-style "Type: 10 ¦ TgtUser: bob"
        out = {}
        for part in details.split("¦"):
            k, sep, v = part.partition(":")
            if sep:
                out[k.strip()] = v.strip()
        return out
    return {}


def phase_from_tactics(tactics: Iterable[str]) -> Phase | None:
    return next((HAYABUSA_TACTICS[t] for t in tactics if t in HAYABUSA_TACTICS), None)


def parse_hayabusa_line(obj: dict, source_file: str = "", dc_hosts: Iterable[str] | None = None) -> ForensicEvent:
    host = normalize_host(obj["Computer"])
    channel = HAYABUSA_CHANNEL_ABBR.get(obj["Channel"], obj["Channel"])
    eid = int(obj["EventID"])
    record = int(obj["RecordID"])
    field_map = hayabusa_field_map(eid)
    attrs: dict[str, object] = {field_map.get(k, k): v for k, v in _hayabusa_details(obj.get("Details")).items()}
    for k, v in (obj.get("ExtraFieldInfo") or {}).items():
        attrs.setdefault(k, v)
    attrs["hayabusa_rules"] = [{"title": obj.get("RuleTitle", ""), "level": obj.get("Level", "")}]
    return ForensicEvent(
        event_key=evtx_key(host, channel, record), source_tool="hayabusa", source_file=source_file,
        source_type=_evtx_source_type(host, dc_hosts), host=host, channel=channel, event_id=eid, record_id=record,
        message=obj.get("RuleTitle", ""), attributes=attrs, raw_timestamp=parse_timestamp(obj["Timestamp"]),
        phase_hint=phase_from_tactics(obj.get("MitreTactics") or []),
    )


# --------------------------------------------------------------------------- #
# File-level ingestion
# --------------------------------------------------------------------------- #


def ingest_file(path: Path | str, parser: Parser, dc_hosts: Iterable[str] | None = None
                ) -> tuple[list[ForensicEvent], CustodyRecord]:
    """Parse one JSONL evidence file read-only, proving it was not modified."""
    path = Path(path)
    before = sha256_file(path)
    events: list[ForensicEvent] = []
    rejected = skipped = 0
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                if not isinstance(obj, dict):
                    raise ValueError("record is not a JSON object")
                events.append(parser(obj, source_file=path.name, dc_hosts=dc_hosts))
            except UnsupportedRecord:
                skipped += 1
            except (ValueError, KeyError, TypeError, ET.ParseError) as exc:
                rejected += 1
                log.warning("%s:%d rejected: %s", path.name, lineno, exc)
    after = sha256_file(path)
    record = CustodyRecord(path=str(path), size_bytes=path.stat().st_size, sha256_before=before,
                           sha256_after=after, lines_parsed=len(events), lines_rejected=rejected,
                           lines_skipped=skipped)
    if not record.verified:
        raise CustodyError(f"{path}: SHA-256 changed during ingestion ({before} -> {after})")
    return events, record


def _merge_pair(a: ForensicEvent, b: ForensicEvent) -> ForensicEvent:
    """Fold two views of the same record. Plaso wins on fields (microsecond time, full XML)."""
    if "plaso" not in a.source_tool and "plaso" in b.source_tool:
        a, b = b, a
    attrs = {**b.attributes, **a.attributes}
    rules = [*a.attributes.get("hayabusa_rules", []), *b.attributes.get("hayabusa_rules", [])]
    if rules:
        attrs["hayabusa_rules"] = rules
    tools = {*a.source_tool.split("+"), *b.source_tool.split("+")}
    merged = a.model_copy(update={
        "attributes": attrs,
        "source_tool": "+".join(t for t in ("plaso", "hayabusa") if t in tools),
        "source_file": ", ".join(dict.fromkeys(filter(None, [a.source_file, b.source_file]))),
        "phase_hint": a.phase_hint or b.phase_hint,
        "message": a.message or b.message,
        "flags": list(a.flags),
    })
    if len(tools) > 1:
        merged.add_flag("CORROBORATED")
    return merged


def merge_events(events: Iterable[ForensicEvent]) -> tuple[list[ForensicEvent], int]:
    """De-duplicate on ``event_key`` (Plaso + Hayabusa, or several Hayabusa rule hits)."""
    merged: dict[str, ForensicEvent] = {}
    dupes = 0
    for ev in events:
        if ev.event_key in merged:
            merged[ev.event_key] = _merge_pair(merged[ev.event_key], ev)
            dupes += 1
        else:
            merged[ev.event_key] = ev
    return list(merged.values()), dupes


def resolve_usn_paths(events: list[ForensicEvent]) -> None:
    """USN records only carry a file name; rebuild the full path from the $MFT entry."""
    mft_paths = {(e.host, e.file_reference): e.file_path for e in events
                 if e.source_type in (SourceType.MFT_SI, SourceType.MFT_FN) and e.file_path}
    for ev in events:
        if ev.source_type is SourceType.USN and (ev.host, ev.file_reference) in mft_paths:
            parent = mft_paths[(ev.host, ev.file_reference)].rsplit("\\", 1)[0]
            ev.file_path = f"{parent}\\{ev.attributes.get('name') or ev.file_path}"


def ingest_scenario(plaso_path: Path | str | None, hayabusa_path: Path | str | None,
                    dc_hosts: Iterable[str] | None = None) -> IngestResult:
    raw: list[ForensicEvent] = []
    custody: list[CustodyRecord] = []
    for path, parser in ((plaso_path, parse_plaso_line), (hayabusa_path, parse_hayabusa_line)):
        if path is None:
            continue
        events, record = ingest_file(path, parser, dc_hosts)
        raw.extend(events)
        custody.append(record)
    events, dupes = merge_events(raw)
    resolve_usn_paths(events)
    return IngestResult(events=events, custody=custody, duplicates_merged=dupes)
