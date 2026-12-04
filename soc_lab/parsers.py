"""Parsers that normalise Sysmon (XML), Linux auth.log and JSON-lines into Events."""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Iterable

from .models import Event

MAX_LINE = 8192
MAX_XML = 5_000_000
SYSMON_ACTIONS = {1: ("process", "process_create"), 3: ("network", "network_connect"),
                  11: ("file", "file_create"), 12: ("registry", "registry_event"),
                  13: ("registry", "registry_set"), 1102: ("other", "log_cleared")}
AUTH_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+"
    r"(?P<proc>[\w\-/]+)(?:\[\d+\])?:\s+(?P<msg>.*)$")
FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
ACCEPT_RE = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)")
SUDO_RE = re.compile(r"(?P<user>\S+)\s*:.*COMMAND=(?P<cmd>.*)$")
USERADD_RE = re.compile(r"new user: name=(?P<user>[\w\-]+)")


class ParseError(ValueError):
    """Raised when input cannot be parsed safely."""


def parse_sysmon_xml(xml_text: str, start_id: int = 1) -> list[Event]:
    """Parse one or more <Event> elements (wrapped in <Events> or concatenated)."""
    if len(xml_text) > MAX_XML:
        raise ParseError("input too large")
    if "<!DOCTYPE" in xml_text or "<!ENTITY" in xml_text:  # block XXE / entity expansion
        raise ParseError("DTD/entities are not allowed")
    cleaned = re.sub(r'\sxmlns="[^"]+"', "", xml_text)
    wrapped = cleaned if "<Events" in cleaned else f"<Events>{cleaned}</Events>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError as exc:
        raise ParseError(f"invalid XML: {exc}") from exc
    events: list[Event] = []
    n = start_id
    for ev in root.iter("Event"):
        sysd = ev.find("System")
        if sysd is None:
            continue
        try:
            eid = int((sysd.findtext("EventID") or "0").strip())
        except ValueError:
            continue
        tc = sysd.find("TimeCreated")
        ts = tc.get("SystemTime") if tc is not None else ""
        data = {d.get("Name"): (d.text or "") for d in ev.iter("Data") if d.get("Name")}
        cat, action = SYSMON_ACTIONS.get(eid, ("other", f"sysmon_event_{eid}"))
        port = data.get("DestinationPort", "")
        events.append(Event(
            id=n, timestamp=ts or "", source="sysmon", host=sysd.findtext("Computer") or "unknown",
            category=cat, action=action, user=data.get("User", ""),
            process=data.get("Image", ""), command_line=data.get("CommandLine", ""),
            parent_process=data.get("ParentImage", ""), src_ip=data.get("SourceIp", ""),
            dst_ip=data.get("DestinationIp", ""), dst_port=int(port) if port.isdigit() else 0,
            raw={"event_id": eid, **data}))
        n += 1
    return events


def parse_auth_log(lines: Iterable[str], year: int | None = None, start_id: int = 1) -> list[Event]:
    year = year or datetime.now(timezone.utc).year
    events: list[Event] = []
    n = start_id
    for line in lines:
        line = line.rstrip("\n")[:MAX_LINE]
        m = AUTH_RE.match(line)
        if not m:
            continue
        try:
            ts = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        msg = m["msg"]
        base = dict(id=n, timestamp=ts.replace(tzinfo=timezone.utc).isoformat(),
                    source="linux-auth", host=m["host"], raw={"line": line})
        ev = None
        if (f := FAILED_RE.search(msg)):
            ev = Event(**base, category="auth", action="ssh_failed_login", user=f["user"], src_ip=f["ip"])
        elif (a := ACCEPT_RE.search(msg)):
            ev = Event(**base, category="auth", action="ssh_login", user=a["user"], src_ip=a["ip"])
        elif m["proc"] == "sudo" and (s := SUDO_RE.search(msg)):
            ev = Event(**base, category="process", action="sudo_command", user=s["user"],
                       command_line=s["cmd"].strip())
        elif (u := USERADD_RE.search(msg)):
            ev = Event(**base, category="auth", action="user_created", user=u["user"])
        if ev:
            events.append(ev)
            n += 1
    return events


def parse_jsonl(lines: Iterable[str], start_id: int = 1) -> list[Event]:
    events, n = [], start_id
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line[: MAX_LINE * 4])
        except json.JSONDecodeError as exc:
            raise ParseError(f"invalid JSON line: {exc}") from exc
        if not isinstance(d, dict):
            raise ParseError("each JSON line must be an object")
        kw = {k: v for k, v in d.items() if k in Event.__dataclass_fields__ and k not in ("id", "raw")}
        kw.setdefault("timestamp", "")
        kw.setdefault("source", "jsonl")
        kw.setdefault("host", "unknown")
        kw.setdefault("category", "other")
        kw.setdefault("action", "unknown")
        events.append(Event(id=n, raw=d, **kw))
        n += 1
    return events


def parse_auto(text: str, fmt: str = "auto", start_id: int = 1) -> list[Event]:
    if fmt == "auto":
        s = text.lstrip()
        fmt = "sysmon" if s.startswith("<") else "jsonl" if s.startswith("{") else "auth"
    if fmt == "sysmon":
        return parse_sysmon_xml(text, start_id)
    if fmt == "jsonl":
        return parse_jsonl(text.splitlines(), start_id)
    if fmt == "auth":
        return parse_auth_log(text.splitlines(), start_id=start_id)
    raise ParseError(f"unknown format: {fmt}")
