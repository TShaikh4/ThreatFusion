"""Collector for AlienVault OTX subscribed pulses feed."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import requests

from config import OTX_SUBSCRIBED_URL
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



def collect_otx_pulses(
    *,
    max_items: int,
    timeout_seconds: int,
    api_key: str | None,
    url: str = OTX_SUBSCRIBED_URL,
) -> CollectorResult:
    result = CollectorResult(source="OTX")

    if not api_key:
        result.warnings.append("OTX API key missing; OTX collection skipped.")
        return result

    headers = {"X-OTX-API-KEY": api_key}

    try:
        response = requests.get(url, headers=headers, timeout=timeout_seconds)
        response.raise_for_status()

        payload = response.json()
        records = payload.get("results", []) if isinstance(payload, dict) else []
        if not isinstance(records, list):
            records = []

        records.sort(key=lambda item: _parse_date(item.get("modified") or item.get("created")), reverse=True)
        result.items = records[:max_items]
    except Exception as exc:  # noqa: BLE001
        result.error = str(exc)

    return result
