"""Normalization layer that maps source-specific records to ThreatItem."""

from __future__ import annotations

import html
import hashlib
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

from models import SourceName, ThreatItem
from processor.classifier import (
    classify_severity,
    classify_threat_category,
    extract_cve_id,
    infer_affected_sectors,
)

CISA_KEV_SOURCE_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"



def _to_iso8601(value: Any, *, fallback: str | None = None) -> str:
    if isinstance(value, datetime):
        dt = value
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.isoformat()

    text = str(value or "").strip()
    if text:
        candidate = text.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(candidate)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            return parsed.isoformat()
        except ValueError:
            pass

        try:
            parsed = parsedate_to_datetime(text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            return parsed.isoformat()
        except (TypeError, ValueError):
            pass

    if fallback:
        return fallback

    return datetime.now(UTC).isoformat()



def _to_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None



def _sanitize_title(value: str) -> str:
    compact = re.sub(r"\s+", " ", html.unescape(value or "")).strip()
    return compact[:180] if compact else "Untitled Threat Record"


def _sanitize_description(value: str, *, strip_html: bool = False) -> str:
    cleaned = html.unescape(value or "")
    if strip_html:
        cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned



def _canonical_key(
    *,
    cve_id: str | None,
    title: str,
    date_published: str,
    source_url: str,
) -> str:
    if cve_id:
        return cve_id.upper()
    title_blob = re.sub(r"\s+", " ", title.lower()).strip()
    if title_blob and date_published:
        return f"{title_blob}|{date_published[:10]}"
    return source_url.strip().lower()



def build_threat_id(
    *,
    source: SourceName,
    cve_id: str | None,
    title: str,
    date_published: str,
    source_url: str,
) -> str:
    canonical = _canonical_key(
        cve_id=cve_id,
        title=title,
        date_published=date_published,
        source_url=source_url,
    )
    digest = hashlib.sha256(f"{source}|{canonical}".encode("utf-8")).hexdigest()
    return digest[:16]



def _extract_indicators_from_text(text: str) -> list[str]:
    if not text:
        return []

    ipv4 = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    domains = re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b", text)
    hashes = re.findall(r"\b[a-fA-F0-9]{32,64}\b", text)

    indicators = {indicator.lower() for indicator in [*ipv4, *domains, *hashes]}
    return sorted(indicators)



def normalize_kev_item(record: dict[str, Any]) -> ThreatItem:
    cve_id = str(record.get("cveID") or "").strip().upper() or None
    vendor = str(record.get("vendorProject") or "").strip()
    product = str(record.get("product") or "").strip()
    vuln_name = str(record.get("vulnerabilityName") or "").strip()
    short_description = str(record.get("shortDescription") or "").strip()

    title = _sanitize_title(vuln_name or cve_id or f"{vendor} {product} vulnerability")
    description_parts = [part for part in [short_description, f"Vendor: {vendor}" if vendor else "", f"Product: {product}" if product else ""] if part]
    description = " | ".join(description_parts) or "Known exploited vulnerability listed by CISA."

    date_published = _to_iso8601(record.get("dateAdded"))

    source_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id else CISA_KEV_SOURCE_PAGE
    tags = ["actively exploited", "kev"]

    category = classify_threat_category(
        title=title,
        description=description,
        tags=tags,
        has_explicit_cve=bool(cve_id),
    )
    severity = classify_severity(
        title=title,
        description=description,
        tags=tags,
        cvss_score=_to_float(record.get("cvssScore")),
    )
    sectors = infer_affected_sectors(title=title, description=description, tags=tags)

    indicators = [cve_id] if cve_id else []

    item_id = build_threat_id(
        source="CISA_KEV",
        cve_id=cve_id,
        title=title,
        date_published=date_published,
        source_url=source_url,
    )

    return ThreatItem(
        id=item_id,
        source="CISA_KEV",
        title=title,
        description=description,
        date_published=date_published,
        threat_category=category,
        severity=severity,
        affected_sectors=sectors,
        indicators=indicators,
        source_url=source_url,
    )



def normalize_cisa_alert_item(record: dict[str, Any]) -> ThreatItem:
    title = _sanitize_title(str(record.get("title") or "CISA Advisory"))
    raw_description = str(record.get("summary") or record.get("description") or "")
    description = _sanitize_description(raw_description, strip_html=True)
    date_published = _to_iso8601(record.get("published") or record.get("updated") or record.get("date"))
    source_url = str(record.get("link") or CISA_KEV_SOURCE_PAGE).strip()

    tag_terms: list[str] = []
    for tag in record.get("tags", []) or []:
        if isinstance(tag, dict):
            term = tag.get("term")
            if term:
                tag_terms.append(str(term))
        elif isinstance(tag, str):
            tag_terms.append(tag)

    context = f"{title} {description}"
    cve_id = extract_cve_id(context)

    category = classify_threat_category(
        title=title,
        description=description,
        tags=tag_terms,
        has_explicit_cve=bool(cve_id),
    )
    severity = classify_severity(
        title=title,
        description=description,
        tags=tag_terms,
        cvss_score=None,
    )
    sectors = infer_affected_sectors(title=title, description=description, tags=tag_terms)

    indicators = _extract_indicators_from_text(context)

    item_id = build_threat_id(
        source="CISA_ALERTS",
        cve_id=cve_id,
        title=title,
        date_published=date_published,
        source_url=source_url,
    )

    return ThreatItem(
        id=item_id,
        source="CISA_ALERTS",
        title=title,
        description=description or "CISA cybersecurity advisory.",
        date_published=date_published,
        threat_category=category,
        severity=severity,
        affected_sectors=sectors,
        indicators=indicators,
        source_url=source_url,
    )



def normalize_otx_item(record: dict[str, Any]) -> ThreatItem:
    title = _sanitize_title(str(record.get("name") or "OTX Pulse"))
    description = str(record.get("description") or "").strip()
    date_published = _to_iso8601(record.get("modified") or record.get("created"))

    tags_raw = record.get("tags") or []
    tags = [str(tag) for tag in tags_raw if tag]

    indicators_raw = record.get("indicators") or []
    indicators: set[str] = set()
    for indicator in indicators_raw:
        if isinstance(indicator, dict):
            value = indicator.get("indicator")
            if value:
                indicators.add(str(value).strip().lower())
        elif indicator:
            indicators.add(str(indicator).strip().lower())

    references = record.get("references") or []
    pulse_id = str(record.get("id") or "").strip()
    source_url = ""
    for ref in references:
        if isinstance(ref, str) and ref.startswith("http"):
            source_url = ref
            break
    if not source_url and pulse_id:
        source_url = f"https://otx.alienvault.com/pulse/{pulse_id}"
    if not source_url:
        source_url = "https://otx.alienvault.com/"

    cve_id = extract_cve_id(f"{title} {description} {' '.join(tags)} {' '.join(indicators)}")

    category = classify_threat_category(
        title=title,
        description=description,
        tags=tags,
        has_explicit_cve=bool(cve_id),
    )
    severity = classify_severity(
        title=title,
        description=description,
        tags=tags,
        cvss_score=_to_float(record.get("cvss")),
    )
    sectors = infer_affected_sectors(title=title, description=description, tags=tags)

    item_id = build_threat_id(
        source="OTX",
        cve_id=cve_id,
        title=title,
        date_published=date_published,
        source_url=source_url,
    )

    return ThreatItem(
        id=item_id,
        source="OTX",
        title=title,
        description=description or "AlienVault OTX pulse.",
        date_published=date_published,
        threat_category=category,
        severity=severity,
        affected_sectors=sectors,
        indicators=sorted(indicators),
        source_url=source_url,
    )



def normalize_records(source: SourceName, records: list[dict[str, Any]]) -> list[ThreatItem]:
    if source == "CISA_KEV":
        return [normalize_kev_item(record) for record in records]
    if source == "CISA_ALERTS":
        return [normalize_cisa_alert_item(record) for record in records]
    if source == "OTX":
        return [normalize_otx_item(record) for record in records]

    return []
