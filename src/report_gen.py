"""Terminal summaries and the self-contained HTML dashboard."""
from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from jinja2 import Environment, FileSystemLoader, select_autoescape

from src import __version__
from src.schema import FindingKind, ForensicEvent, Phase

if TYPE_CHECKING:
    from src.pipeline import PipelineResult

TEMPLATE_DIR = Path(__file__).parent / "templates"
HIGH_CONF, MID_CONF = 0.8, 0.5

_CHANNEL_SHORT = {
    "Microsoft-Windows-Sysmon/Operational": "Sysmon",
    "Microsoft-Windows-Windows Defender/Operational": "Defender",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational": "RDP-LSM",
}
_FINDING_STYLE = {
    FindingKind.LOG_CLEARED_1102: "crit",
    FindingKind.LOG_CLEARED_104: "crit",
    FindingKind.SILENT_GAP: "warn",
    FindingKind.TIMESTOMPING_SUSPECTED: "stomp",
    FindingKind.CLOCK_SKEW: "clock",
}


# --------------------------------------------------------------------------- #
# Presentation helpers (shared by terminal + HTML)
# --------------------------------------------------------------------------- #


def conf_class(c: float | None) -> str:
    if c is None:
        return "none"
    return "hi" if c >= HIGH_CONF else "mid" if c >= MID_CONF else "lo"


def short_channel(channel: str) -> str:
    return _CHANNEL_SHORT.get(channel, channel)


def fmt_time(dt: datetime | None, ms: bool = True) -> str:
    if dt is None:
        return "-"
    s = dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
    return s[:-3] if ms else s[:-7]


def fmt_num(x: float | None, digits: int = 3) -> str:
    return "n/a" if x is None else f"{x:.{digits}f}"


def fmt_pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"


def describe(ev: ForensicEvent, limit: int = 150) -> str:
    a = ev.attributes
    if ev.is_evtx:
        if a.get("CommandLine"):
            text = str(a["CommandLine"])
        elif a.get("TargetFilename"):
            text = f"file {a['TargetFilename']}"
        elif a.get("TargetImage"):
            text = f"{a.get('SourceImage', '?')} -> {a['TargetImage']} ({a.get('GrantedAccess', '')})"
        elif a.get("ServiceName") and ev.event_id == 7045:
            text = f"service {a['ServiceName']} -> {a.get('ImagePath', '')}"
        elif a.get("NewTime"):
            text = f"clock {a.get('PreviousTime')} -> {a.get('NewTime')} by {a.get('SubjectUserName', '?')}"
        elif a.get("TargetUserName"):
            src = a.get("IpAddress") or a.get("WorkstationName") or ""
            text = f"{a['TargetUserName']} type {a.get('LogonType', '?')} from {src}".strip()
        elif ev.event_id in (1102, 104):
            text = f"log cleared by {a.get('SubjectUserName', '?')}"
        elif a.get("Address"):
            text = f"{a.get('User', '?')} from {a['Address']}"
        else:
            text = ev.message
    else:
        reasons = ", ".join(r.removeprefix("USN_REASON_") for r in a.get("usn_reasons", []))
        text = f"{ev.file_path} [{reasons or ev.timestamp_desc}]"
    return text if len(text) <= limit else text[: limit - 3] + "..."


def event_label(ev: ForensicEvent) -> str:
    if ev.is_evtx:
        return f"{short_channel(ev.channel)} {ev.event_id}"
    return {"MFT_SI": "$MFT $SI", "MFT_FN": "$MFT $FN", "USN": "$UsnJrnl"}[ev.source_type.value]


# --------------------------------------------------------------------------- #
# Terminal output
# --------------------------------------------------------------------------- #


def fmt_window(start: datetime, end: datetime) -> str:
    """Compact 'HH:MM:SS -> HH:MM:SS', with dates only when the window spans days."""
    if start.date() == end.date():
        return f"{fmt_time(start, False)[11:]} -> {fmt_time(end, False)[11:]}"
    return f"{fmt_time(start, False)} -> {fmt_time(end, False)}"


def _table(headers: Sequence[str], rows: Sequence[Sequence[object]], indent: str = "  ") -> str:
    cells = [[str(c) for c in headers]] + [[str(c) for c in r] for r in rows]
    widths = [max(len(r[i]) for r in cells) for i in range(len(headers))]
    lines = [indent + "  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip() for r in cells]
    lines.insert(1, indent + "  ".join("-" * w for w in widths))
    return "\n".join(lines)


def format_summary(result: "PipelineResult") -> str:
    bar = "=" * 92
    out = [bar, f" {result.label} - {result.description}", bar, "Chain of custody"]
    out.append(_table(
        ["File", "Parsed", "Rejected", "Skipped", "SHA-256", "Status"],
        [[Path(c.path).name, c.lines_parsed, c.lines_rejected, c.lines_skipped,
          f"{c.sha256_before[:16]}...{c.sha256_before[-8:]}", "VERIFIED" if c.verified else "ALTERED"]
         for c in result.custody]))
    out.append(f"  -> {len(result.timeline)} unique events after merging {result.duplicates_merged} duplicate views")

    out.append(f"\nAnti-forensic findings ({len(result.findings)})")
    if result.findings:
        out.append(_table(["Severity", "Kind", "Host", "Channel", "Window (UTC)", "Detail"],
                          [[f.severity.value, f.kind.value, f.host, short_channel(f.channel or "-"),
                            fmt_window(f.start, f.end),
                            f.description if len(f.description) <= 70 else f.description[:67] + "..."]
                           for f in result.findings]))
    else:
        out.append("  none - evidence shows no sign of tampering")

    out.append(f"\nReconstructed claims ({len(result.claims)})")
    out.append(_table(["Phase", "Tactic", "Host", "Events", "C_claim", "Level", "Window (UTC, corrected)"],
                      [[c.phase.label, c.phase.tactic_id, c.host, len(c.supporting_events), f"{c.C_claim:.3f}",
                        conf_class(c.C_claim).upper(), fmt_window(c.start, c.end)]
                       for c in result.claims]))

    m = result.metrics
    if m:
        out.append("\nEvaluation against ground truth")
        out.append(f"  Ordering accuracy     {fmt_num(m.ordering_accuracy)}   (raw timestamps {fmt_num(m.ordering_accuracy_raw)}, "
                   f"{m.ordering_pairs} pairs)")
        out.append(f"  Phase precision       {fmt_num(m.phase_precision)}   recall {fmt_num(m.phase_recall)}")
        out.append(f"  Tamper detection      {m.tamper_detected}/{m.tamper_total} recall {fmt_pct(m.tamper_recall)}   "
                   f"false positives {m.false_positives}")
        out.append(f"  Brier score (claims)  {fmt_num(m.brier_score, 4)}   over {m.claims_evaluated} claims")
        out.append(f"  Evidence survival     {m.malicious_present}/{m.malicious_total} malicious events present")
    if result.report_path:
        out.append(f"\nHTML report: {result.report_path}")
    return "\n".join(out)


def format_matrix(results: Sequence["PipelineResult"]) -> str:
    rows = []
    for r in results:
        m = r.metrics
        rows.append([r.label, len(r.timeline), len(r.findings),
                     f"{m.tamper_detected}/{m.tamper_total}" if m else "-", m.false_positives if m else "-",
                     fmt_num(m.ordering_accuracy if m else None), fmt_num(m.ordering_accuracy_raw if m else None),
                     fmt_num(m.phase_precision if m else None), fmt_num(m.phase_recall if m else None),
                     fmt_num(m.brier_score if m else None, 4),
                     "OK" if all(c.verified for c in r.custody) else "ALTERED"])
    return "Scenario matrix\n" + _table(
        ["Scenario", "Events", "Findings", "Tamper", "FP", "Order", "Order(raw)", "Prec", "Recall", "Brier", "Custody"],
        rows)


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #


def _environment() -> Environment:
    env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)), autoescape=select_autoescape(["html", "j2"]),
                      trim_blocks=True, lstrip_blocks=True)
    env.filters.update(t=fmt_time, num=fmt_num, pct=fmt_pct, conf=conf_class, chan=short_channel)
    return env


def _kill_chain(result: "PipelineResult") -> dict:
    hosts = sorted({c.host for c in result.claims} | {c["host"] for c in (result.ground_truth or {}).get("claims", [])})
    predicted = {(c.host, c.phase): c for c in result.claims}
    truth = {(c["host"], Phase(c["phase"])) for c in (result.ground_truth or {}).get("claims", [])}
    rows = []
    for h in hosts:
        cells = []
        for p in Phase:
            claim = predicted.get((h, p))
            cells.append({"claim": claim, "expected": (h, p) in truth, "graded": result.ground_truth is not None})
        rows.append({"host": h, "cells": cells})
    return {"phases": list(Phase), "rows": rows}


def render_report(result: "PipelineResult") -> str:
    rows = [{
        "ev": ev,
        "label": event_label(ev),
        "text": describe(ev),
        "shifted": ev.corrected_timestamp != ev.raw_timestamp,
        "cls": conf_class(ev.C_event),
    } for ev in result.timeline]
    findings = [{"f": f, "style": _FINDING_STYLE[f.kind]} for f in result.findings]
    return _environment().get_template("report.html.j2").render(
        r=result, m=result.metrics, rows=rows, findings=findings, kill_chain=_kill_chain(result),
        mapped=sum(1 for ev in result.timeline if ev.attck_phase), version=__version__,
        generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        custody_ok=all(c.verified for c in result.custody))


def write_report(result: "PipelineResult", out_dir: Path | str) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"report_{result.label}.html"
    path.write_text(render_report(result), encoding="utf-8")
    return path
