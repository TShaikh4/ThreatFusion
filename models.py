"""Shared dataclasses and literals for ThreatFusion."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

SourceName = Literal["CISA_KEV", "CISA_ALERTS", "OTX"]
ThreatCategory = Literal["credential", "ransomware", "phishing", "vulnerability", "apt", "other"]
Severity = Literal["critical", "high", "medium", "low"]


@dataclass(slots=True)
class ThreatItem:
    id: str
    source: SourceName
    title: str
    description: str
    date_published: str
    threat_category: ThreatCategory
    severity: Severity
    affected_sectors: list[str] = field(default_factory=list)
    indicators: list[str] = field(default_factory=list)
    source_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class CollectorResult:
    source: SourceName
    items: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: str | None = None
