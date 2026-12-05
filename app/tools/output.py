"""Pure event-reader contract; no database, worker, web or settings imports."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class RawMatch:
    event: dict
    rule_name: str = ""
    rule_id: str = ""
    severity: object = None
    tags: list[str] = field(default_factory=list)
    timestamp: str | None = None


def event_timestamp(event: dict) -> str | None:
    from app.tools.event_fields import EventView

    return EventView(event).timestamp
