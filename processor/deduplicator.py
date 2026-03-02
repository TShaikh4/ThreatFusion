"""Deduplicate normalized ThreatItem records and merge overlaps."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from config import SEVERITY_ORDER, SOURCE_TRUST_ORDER
from models import ThreatItem
from processor.classifier import extract_cve_id

_STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "from",
    "this",
    "that",
    "cisa",
    "alert",
    "advisory",
}



def _parse_iso(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed
    except ValueError:
        return datetime(1970, 1, 1, tzinfo=UTC)



def _title_signature(title: str) -> str:
    tokens = [
        token
        for token in re.findall(r"[a-z0-9]+", (title or "").lower())
        if token not in _STOPWORDS and len(token) > 2
    ]
    unique = sorted(set(tokens))
    return "-".join(unique[:12]) if unique else "untitled"



def _extract_primary_cve(item: ThreatItem) -> str | None:
    context = f"{item.title} {item.description} {' '.join(item.indicators)}"
    return extract_cve_id(context)



def dedup_key(item: ThreatItem) -> str:
    cve = _extract_primary_cve(item)
    if cve:
        return f"cve:{cve}"

    signature = _title_signature(item.title)
    date_prefix = item.date_published[:10] if item.date_published else "unknown-date"
    if signature != "untitled":
        return f"title:{signature}:{date_prefix}"

    if item.source_url:
        return f"url:{item.source_url.lower()}"

    return f"id:{item.id}"



def _pick_higher_severity(existing: ThreatItem, incoming: ThreatItem) -> ThreatItem:
    if SEVERITY_ORDER[incoming.severity] > SEVERITY_ORDER[existing.severity]:
        return incoming
    return existing



def _pick_higher_trust_source(existing: ThreatItem, incoming: ThreatItem) -> ThreatItem:
    if SOURCE_TRUST_ORDER[incoming.source] > SOURCE_TRUST_ORDER[existing.source]:
        return incoming
    return existing



def _merge(existing: ThreatItem, incoming: ThreatItem) -> ThreatItem:
    severity_owner = _pick_higher_severity(existing, incoming)
    trust_owner = _pick_higher_trust_source(existing, incoming)

    merged_title = existing.title if len(existing.title) >= len(incoming.title) else incoming.title
    merged_description = existing.description if len(existing.description) >= len(incoming.description) else incoming.description

    merged_indicators = sorted({*(indicator.lower() for indicator in existing.indicators), *(indicator.lower() for indicator in incoming.indicators)})
    merged_sectors = sorted({*(sector.lower() for sector in existing.affected_sectors), *(sector.lower() for sector in incoming.affected_sectors)})

    merged_category = existing.threat_category
    if merged_category == "other" and incoming.threat_category != "other":
        merged_category = incoming.threat_category

    merged_date = max(existing.date_published, incoming.date_published, key=_parse_iso)

    return ThreatItem(
        id=existing.id,
        source=trust_owner.source,
        title=merged_title,
        description=merged_description,
        date_published=merged_date,
        threat_category=merged_category,
        severity=severity_owner.severity,
        affected_sectors=merged_sectors,
        indicators=merged_indicators,
        source_url=trust_owner.source_url,
    )



def deduplicate_items(items: list[ThreatItem]) -> list[ThreatItem]:
    merged: dict[str, ThreatItem] = {}

    for item in items:
        key = dedup_key(item)
        if key not in merged:
            merged[key] = item
            continue
        merged[key] = _merge(merged[key], item)

    return sorted(merged.values(), key=lambda item: _parse_iso(item.date_published), reverse=True)
