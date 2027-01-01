"""Windows EVTX parser built on python-evtx + lxml.

Produces normalised records (timestamp, channel, event_id, computer, user,
provider, parsed EventData/UserData) plus timeline entries and IOC occurrences.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from ..analysis.event_semantics import (
    EVENT_NAMES,
    extract_user,
    flatten_event_data,
    summarize_event,
)
from ..analysis.ioc import IOCIndex
from ..db import CaseDB
from ..utils import json_dumps, parse_timestamp, truncate, utc_now

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _localname(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def _text(elem: Any) -> str:
    return (elem.text or "").strip() if elem is not None else ""


def _flatten_node(node: Any, out: dict[str, Any], prefix: str = "") -> None:
    """Flatten nested UserData XML into simple key/value pairs."""
    for child in node:
        name = _localname(child.tag)
        if not name or name in {"System", "EventData"}:
            continue
        key = f"{prefix}{name}" if not prefix else f"{prefix}.{name}"
        kids = [c for c in child if isinstance(c.tag, str)]
        if not kids:
            val = _text(child)
            if val:
                base = key
                i = 2
                while key in out:
                    key = f"{base}_{i}"
                    i += 1
                out[key] = val
            continue
        # Some UserData nodes carry a Name attribute that identifies the field.
        attr_name = child.attrib.get("Name") if child.attrib else None
        if attr_name and not any(_localname(c.tag) not in {"Data", "Value"} for c in kids):
            vals = [_text(c) for c in kids if _text(c)]
            if vals:
                out[attr_name] = "\n".join(vals) if len(vals) > 1 else vals[0]
            continue
        _flatten_node(child, out, key)


def parse_event_xml(xml: str) -> dict[str, Any]:
    """Parse a single EVTX record XML string into normalised fields."""
    from lxml import etree

    parser = etree.XMLParser(resolve_entities=False, no_network=True, recover=True, huge_tree=True)
    root = etree.fromstring(xml.encode("utf-8", "replace"), parser=parser)
    sys_node = root.find("e:System", NS)
    data: dict[str, Any] = {}
    if sys_node is not None:
        system_meta: dict[str, Any] = {}
        for child in sys_node:
            name = _localname(child.tag)
            if name == "Provider":
                system_meta["Provider"] = child.attrib.get("Name") or child.attrib.get("Guid")
            elif name == "TimeCreated":
                system_meta["TimeCreated"] = child.attrib.get("SystemTime")
            elif name == "Execution":
                system_meta["ProcessID"] = child.attrib.get("ProcessID")
                system_meta["ThreadID"] = child.attrib.get("ThreadID")
            elif name == "Correlation":
                pass
            elif name == "Security":
                system_meta["UserID"] = child.attrib.get("UserID")
            else:
                val = _text(child)
                if val:
                    system_meta[name] = val
        # EventID can carry Qualifiers attribute
        event_id_raw = system_meta.get("EventID")
        try:
            event_id = int(str(event_id_raw).strip()) if event_id_raw not in (None, "") else None
        except (TypeError, ValueError):
            event_id = None
        channel = system_meta.get("Channel")
        computer = system_meta.get("Computer")
        record_id = system_meta.get("EventRecordID")
        provider = system_meta.get("Provider")
        level = system_meta.get("Level")
        timestamp = parse_timestamp(system_meta.get("TimeCreated"))
        data["_system"] = {k: v for k, v in system_meta.items() if v not in (None, "")}
    else:
        event_id = channel = computer = record_id = provider = level = timestamp = None

    event_data = root.find("e:EventData", NS)
    if event_data is not None:
        for idx, child in enumerate(event_data):
            if not isinstance(child.tag, str):
                continue
            lname = _localname(child.tag)
            if lname == "Data":
                key = child.attrib.get("Name") or f"Data{idx + 1}"
                val = _text(child)
                if key in data:
                    old = data[key]
                    data[key] = f"{old}\n{val}" if val else old
                elif val:
                    data[key] = val
            elif lname == "Binary":
                val = _text(child)
                if val:
                    data["Binary"] = val
            else:
                _flatten_node(child, data)
    user_data = root.find("e:UserData", NS)
    if user_data is not None:
        _flatten_node(user_data, data)

    # Common fallback for event ID stored in a non-standard location.
    if event_id is None and data.get("EventID"):
        try:
            event_id = int(str(data["EventID"]))
        except (TypeError, ValueError):
            pass
    summary = summarize_event(event_id, channel, data)
    user = extract_user(data, channel, event_id)
    return {
        "timestamp": timestamp,
        "channel": channel,
        "event_id": event_id,
        "computer": computer,
        "user_name": user,
        "record_id": str(record_id) if record_id is not None else None,
        "level": str(level) if level is not None else None,
        "provider": provider,
        "summary": summary,
        "data": data,
    }


def iter_evtx_records(path: str | Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read every record in an EVTX file. Returns (records, stats)."""
    from Evtx.Evtx import Evtx

    records: list[dict[str, Any]] = []
    stats: dict[str, Any] = {"records": 0, "errors": 0, "first_error": None, "error_samples": []}
    try:
        with Evtx(str(path)) as log:
            for rec in log.records():
                stats["records"] += 1
                try:
                    # rec.xml() re-renders the binary record each call (~5 ms); render once.
                    xml = rec.xml()
                    parsed = parse_event_xml(xml)
                    parsed["raw_xml"] = xml
                    records.append(parsed)
                except Exception as exc:  # malformed record: keep going
                    stats["errors"] += 1
                    if len(stats["error_samples"]) < 5:
                        stats["error_samples"].append(truncate(str(exc), 160))
                    continue
    except Exception as exc:
        stats["fatal_error"] = f"{type(exc).__name__}: {exc}"
    if stats["error_samples"]:
        stats["first_error"] = stats["error_samples"][0]
    return records, stats


def import_evtx_file(
    db: CaseDB,
    evidence_id: int,
    evtx_path: str | Path,
    ioc_index: IOCIndex,
    *,
    source_file: str | None = None,
    max_records: int | None = None,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Parse an EVTX file into evtx_records/timeline/iocs. Caller commits."""
    records, stats = iter_evtx_records(evtx_path)
    if max_records is not None and len(records) > max_records:
        stats["truncated_records"] = len(records) - max_records
        records = records[:max_records]
    now = utc_now()
    event_counts: dict[str, int] = {}
    channels: dict[str, int] = {}
    timestamps: list[str] = []
    parsed = 0
    for rec in records:
        raw_xml = rec.get("raw_xml") or ""
        if len(raw_xml) > 262_144:
            raw_xml = raw_xml[:262_144] + "\n<!-- truncated -->"
        data_json = json_dumps(rec["data"], separators=(",", ":"))
        cur = db.conn.execute(
            "INSERT INTO evtx_records (evidence_id, source_file, timestamp, channel, event_id, computer, user_name, "
            "record_id, level, provider, summary, data_json, raw_xml, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                evidence_id,
                source_file,
                rec["timestamp"],
                rec["channel"],
                rec["event_id"],
                rec["computer"],
                rec["user_name"],
                rec["record_id"],
                rec["level"],
                rec["provider"],
                rec["summary"],
                data_json,
                raw_xml,
                now,
            ),
        )
        rid = int(cur.lastrowid)
        parsed += 1
        eid = rec["event_id"]
        if eid is not None:
            event_counts[str(eid)] = event_counts.get(str(eid), 0) + 1
        if rec["channel"]:
            channels[rec["channel"]] = channels.get(rec["channel"], 0) + 1
        if rec["timestamp"]:
            timestamps.append(rec["timestamp"])
        db.add_timeline(
            evidence_id=evidence_id,
            ts=rec["timestamp"],
            source="evtx",
            kind="event",
            summary=rec["summary"],
            entity=f"{rec['channel'] or 'Event'}:{eid if eid is not None else '?'}",
            ref_table="evtx",
            ref_id=rid,
        )
        searchable = rec["summary"] + " " + flatten_event_data(rec["data"])
        ioc_index.index_text(
            searchable,
            evidence_id=evidence_id,
            source=f"evtx:{rec['channel'] or 'unknown'}",
            ref_table="evtx",
            ref_id=rid,
            context=rec["summary"][:280],
            timestamp=rec["timestamp"],
        )
    stats["parsed"] = parsed
    stats["event_counts"] = event_counts
    stats["channels"] = channels
    stats["first_timestamp"] = min(timestamps) if timestamps else None
    stats["last_timestamp"] = max(timestamps) if timestamps else None
    stats["source_file"] = source_file or str(evtx_path)
    return stats


def event_label(event_id: int | None) -> str:
    if event_id is None:
        return "Unknown event"
    return EVENT_NAMES.get(int(event_id), f"Event {int(event_id)}")
