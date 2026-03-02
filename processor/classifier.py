"""Deterministic classification logic for categories, severity, and sector relevance."""

from __future__ import annotations

import re
from collections.abc import Iterable

from config import (
    APT_KEYWORDS,
    CREDENTIAL_KEYWORDS,
    FINANCE_KEYWORDS,
    GOVERNMENT_KEYWORDS,
    PHISHING_KEYWORDS,
    RANSOMWARE_KEYWORDS,
    VULNERABILITY_KEYWORDS,
)
from models import Severity, ThreatCategory

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)



def _normalize_text(value: str) -> str:
    return re.sub(r"\s+", " ", value or "").strip().lower()



def _contains_keyword(text: str, keywords: Iterable[str]) -> bool:
    normalized = _normalize_text(text)
    return any(keyword.lower() in normalized for keyword in keywords)



def _join_context(title: str, description: str, tags: list[str] | None) -> str:
    tag_blob = " ".join(tags or [])
    return f"{title or ''} {description or ''} {tag_blob}".strip()



def has_cve(text: str) -> bool:
    return bool(CVE_PATTERN.search(text or ""))



def extract_cve_id(text: str) -> str | None:
    match = CVE_PATTERN.search(text or "")
    return match.group(0).upper() if match else None



def classify_threat_category(
    *,
    title: str,
    description: str,
    tags: list[str] | None,
    has_explicit_cve: bool = False,
) -> ThreatCategory:
    context = _join_context(title, description, tags)

    if _contains_keyword(context, RANSOMWARE_KEYWORDS):
        return "ransomware"
    if _contains_keyword(context, CREDENTIAL_KEYWORDS):
        return "credential"
    if _contains_keyword(context, PHISHING_KEYWORDS):
        return "phishing"
    if has_explicit_cve or has_cve(context) or _contains_keyword(context, VULNERABILITY_KEYWORDS):
        return "vulnerability"
    if _contains_keyword(context, APT_KEYWORDS):
        return "apt"
    return "other"



def classify_severity(
    *,
    title: str,
    description: str,
    tags: list[str] | None,
    cvss_score: float | None = None,
) -> Severity:
    context = _join_context(title, description, tags)

    active_exploit_cue = "actively exploited" in _normalize_text(context)
    if (
        _contains_keyword(context, RANSOMWARE_KEYWORDS)
        or (cvss_score is not None and cvss_score >= 9.0)
        or active_exploit_cue
    ):
        return "critical"

    if (
        _contains_keyword(context, PHISHING_KEYWORDS)
        or _contains_keyword(context, CREDENTIAL_KEYWORDS)
        or (cvss_score is not None and cvss_score >= 7.0)
    ):
        return "high"

    if (cvss_score is not None and cvss_score >= 4.0) or _contains_keyword(context, VULNERABILITY_KEYWORDS):
        return "medium"

    return "low"



def infer_affected_sectors(*, title: str, description: str, tags: list[str] | None) -> list[str]:
    context = _join_context(title, description, tags)
    sectors: set[str] = set()

    if _contains_keyword(context, FINANCE_KEYWORDS):
        sectors.add("finance")
    if _contains_keyword(context, GOVERNMENT_KEYWORDS):
        sectors.add("government")

    return sorted(sectors)
