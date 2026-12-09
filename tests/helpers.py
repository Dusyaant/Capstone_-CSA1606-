"""Small factories for hand-built events used across unit tests."""
from datetime import datetime, timedelta, timezone

from src.schema import ForensicEvent, SourceType, evtx_key, mft_key, usn_key

UTC = timezone.utc
BASE = datetime(2026, 3, 14, 1, 0, 0, 500_000, tzinfo=UTC)


def at(minutes: float = 0, **kw) -> datetime:
    return BASE + timedelta(minutes=minutes, **kw)


def evtx(host="WS01", channel="Security", eid=4624, rid=1, t=None, tool="plaso", dc=False, **attrs) -> ForensicEvent:
    return ForensicEvent(
        event_key=evtx_key(host, channel, rid), source_tool=tool,
        source_type=SourceType.DC_EVTX if dc else SourceType.ENDPOINT_EVTX, host=host, channel=channel,
        event_id=eid, record_id=rid, raw_timestamp=t or at(rid), attributes=attrs)


def mft(attr: str, t: datetime, ref="100-1", host="WS01", path="\\ProgramData\\x.exe") -> ForensicEvent:
    return ForensicEvent(
        event_key=mft_key(host, ref, attr, "Creation Time"), source_tool="plaso",
        source_type=SourceType.MFT_SI if attr == "SI" else SourceType.MFT_FN, host=host, channel="MFT",
        file_path=path, file_reference=ref, timestamp_desc="Creation Time", raw_timestamp=t)


def usn(reasons: list[str], t: datetime, usn_no=1, ref="100-1", host="WS01", name="x.exe") -> ForensicEvent:
    return ForensicEvent(
        event_key=usn_key(host, usn_no), source_tool="plaso", source_type=SourceType.USN, host=host,
        channel="UsnJrnl", file_path=name, file_reference=ref, raw_timestamp=t,
        attributes={"usn_reasons": reasons, "name": name})
