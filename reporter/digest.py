"""Digest context builder for report rendering."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from models import CollectorResult, ThreatItem

CATEGORY_ORDER = ["ransomware", "credential", "phishing", "vulnerability", "apt", "other"]
SOURCE_ORDER = ["CISA_KEV", "OTX", "CISA_ALERTS"]



def _serialize(items: list[ThreatItem]) -> list[dict[str, Any]]:
    return [item.to_dict() for item in items]



def build_digest_context(
    *,
    deduplicated_items: list[ThreatItem],
    normalized_source_counts: dict[str, int],
    raw_ingested_total: int,
    collector_results: list[CollectorResult],
    generated_at: datetime,
    max_items_per_source: int,
) -> dict[str, Any]:
    warnings: list[str] = []
    errors: list[str] = []

    for result in collector_results:
        warnings.extend([f"{result.source}: {warning}" for warning in result.warnings])
        if result.error:
            errors.append(f"{result.source}: {result.error}")

    priority_items = [item for item in deduplicated_items if item.severity in {"critical", "high"}]
    finance_items = [item for item in deduplicated_items if "finance" in item.affected_sectors]

    by_category: dict[str, list[ThreatItem]] = {category: [] for category in CATEGORY_ORDER}
    for item in deduplicated_items:
        by_category[item.threat_category].append(item)

    source_breakdown = {source: normalized_source_counts.get(source, 0) for source in SOURCE_ORDER}

    return {
        "generated_at": generated_at.isoformat(),
        "raw_ingested_total": raw_ingested_total,
        "deduplicated_total": len(deduplicated_items),
        "finance_total": len(finance_items),
        "source_breakdown": source_breakdown,
        "max_items_per_source": max_items_per_source,
        "warnings": warnings,
        "errors": errors,
        "priority_items": _serialize(priority_items),
        "finance_items": _serialize(finance_items),
        "categories": {category: _serialize(by_category[category]) for category in CATEGORY_ORDER},
        "all_items": _serialize(deduplicated_items),
    }
