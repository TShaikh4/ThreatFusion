"""Collector for CISA KEV JSON feed."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import requests

from config import CISA_KEV_URL
from models import CollectorResult



def _parse_date(value: Any) -> datetime:
    text = str(value or "").strip()
    if not text:
        return datetime(1970, 1, 1, tzinfo=UTC)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed
    except ValueError:
        return datetime(1970, 1, 1, tzinfo=UTC)



def collect_cisa_kev(*, max_items: int, timeout_seconds: int, url: str = CISA_KEV_URL) -> CollectorResult:
    result = CollectorResult(source="CISA_KEV")

    try:
        response = requests.get(url, timeout=timeout_seconds)
        response.raise_for_status()
        payload = response.json()

        vulnerabilities = payload.get("vulnerabilities", []) if isinstance(payload, dict) else []
        if not isinstance(vulnerabilities, list):
            vulnerabilities = []

        vulnerabilities.sort(key=lambda item: _parse_date(item.get("dateAdded")), reverse=True)
        result.items = vulnerabilities[:max_items]
    except Exception as exc:  # noqa: BLE001
        result.error = str(exc)

    return result
