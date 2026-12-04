from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class Event:
    """Normalised security event (source-agnostic)."""
    id: int
    timestamp: str
    source: str            # sysmon | linux-auth | jsonl
    host: str
    category: str          # process | network | auth | file | registry | other
    action: str
    user: str = ""
    process: str = ""
    command_line: str = ""
    parent_process: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: int = 0
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Alert:
    id: int
    rule_id: str
    title: str
    severity: str          # low | medium | high | critical
    level: int
    technique_id: str
    technique: str
    tactic: str
    host: str
    event_ids: list[int]
    timestamp: str
    description: str
    status: str = "new"    # new | investigating | resolved
    classification: str = "unclassified"  # unclassified | true_positive | false_positive | benign
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
