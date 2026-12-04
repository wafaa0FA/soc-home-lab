"""Rule-based detection engine: match, threshold and sequence rules."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

from .mitre import lookup
from .models import Alert, Event

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "detections" / "rules.json"
SEVERITIES = {"low", "medium", "high", "critical"}
RULE_TYPES = {"match", "threshold", "sequence"}


class RuleError(ValueError):
    pass


def load_rules(path: Path | str = DEFAULT_RULES) -> list[dict[str, Any]]:
    try:
        rules = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuleError(f"cannot load rules: {exc}") from exc
    seen = set()
    for r in rules:
        for key in ("id", "title", "type", "severity", "level", "technique"):
            if key not in r:
                raise RuleError(f"rule {r.get('id', '?')} missing '{key}'")
        if r["type"] not in RULE_TYPES:
            raise RuleError(f"rule {r['id']}: unknown type {r['type']}")
        if r["severity"] not in SEVERITIES:
            raise RuleError(f"rule {r['id']}: bad severity")
        if r["id"] in seen:
            raise RuleError(f"duplicate rule id {r['id']}")
        seen.add(r["id"])
        for cond in _all_conditions(r):
            for pat in cond.values():
                try:
                    re.compile(pat)
                except re.error as exc:
                    raise RuleError(f"rule {r['id']}: bad regex {pat!r}: {exc}") from exc
    return rules


def _all_conditions(rule: dict) -> list[dict]:
    conds = []
    for key in ("where", "first", "then"):
        if key in rule:
            conds.append(rule[key])
    conds.extend(rule.get("any_of", []))
    return conds


def _matches(ev: Event, cond: dict[str, str]) -> bool:
    for fld, pat in cond.items():
        val = getattr(ev, fld, None)
        if val is None or not re.search(pat, str(val)):
            return False
    return True


def _rule_matches(ev: Event, rule: dict) -> bool:
    if "any_of" in rule:
        return any(_matches(ev, c) for c in rule["any_of"])
    return _matches(ev, rule.get("where", {}))


def _ts(ev: Event) -> datetime:
    try:
        return datetime.fromisoformat(ev.timestamp.replace("Z", "+00:00"))
    except ValueError:
        return datetime.min


def _mk(rule: dict, evs: list[Event], counter: int) -> Alert:
    name, tactic = lookup(rule["technique"])
    last = evs[-1]
    return Alert(id=counter, rule_id=rule["id"], title=rule["title"], severity=rule["severity"],
                 level=rule["level"], technique_id=rule["technique"], technique=name, tactic=tactic,
                 host=last.host, event_ids=[e.id for e in evs], timestamp=last.timestamp,
                 description=rule["description"])


def run_detection(events: list[Event], rules: list[dict[str, Any]], start_alert_id: int = 1) -> list[Alert]:
    alerts: list[Alert] = []
    n = start_alert_id
    ordered = sorted(events, key=_ts)
    for rule in rules:
        rtype = rule["type"]
        if rtype == "match":
            for ev in ordered:
                if _rule_matches(ev, rule):
                    alerts.append(_mk(rule, [ev], n)); n += 1
        elif rtype == "threshold":
            groups: dict[str, list[Event]] = defaultdict(list)
            for ev in ordered:
                if _rule_matches(ev, rule):
                    groups[getattr(ev, rule["group_by"], "")].append(ev)
            win = rule["window_seconds"]
            for key, evs in groups.items():
                i = 0
                while i < len(evs):
                    j = i
                    while j + 1 < len(evs) and (_ts(evs[j + 1]) - _ts(evs[i])).total_seconds() <= win:
                        j += 1
                    if j - i + 1 >= rule["count"]:
                        alerts.append(_mk(rule, evs[i:j + 1], n)); n += 1
                        i = j + 1  # one alert per burst
                    else:
                        i += 1
        elif rtype == "sequence":
            firsts: dict[str, list[Event]] = defaultdict(list)
            for ev in ordered:
                key = getattr(ev, rule["group_by"], "")
                if _matches(ev, rule["first"]):
                    firsts[key].append(ev)
                elif _matches(ev, rule["then"]) and len(firsts[key]) >= rule.get("min_first", 1):
                    alerts.append(_mk(rule, firsts[key] + [ev], n)); n += 1
                    firsts[key] = []
    alerts.sort(key=lambda a: (a.timestamp, a.id))
    for i, a in enumerate(alerts, start=start_alert_id):
        a.id = i
    return alerts
