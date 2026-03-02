"""Collector for CISA advisories RSS feed."""

from __future__ import annotations

from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from time import struct_time
from typing import Any
from xml.etree import ElementTree

import requests

try:
    import feedparser
except ModuleNotFoundError:  # pragma: no cover
    feedparser = None

from config import CISA_ALERTS_RSS_URL
from models import CollectorResult



def _parse_struct_time(value: Any) -> datetime:
    if isinstance(value, struct_time):
        return datetime(*value[:6], tzinfo=UTC)
    return datetime(1970, 1, 1, tzinfo=UTC)


def _parse_with_stdlib(xml_text: str) -> list[dict[str, Any]]:
    root = ElementTree.fromstring(xml_text)
    channel = root.find("channel")
    if channel is None:
        return []

    entries: list[dict[str, Any]] = []
    for item in channel.findall("item"):
        published = item.findtext("pubDate")
        published_parsed = None
        if published:
            try:
                parsed_dt = parsedate_to_datetime(published)
                if parsed_dt.tzinfo is None:
                    parsed_dt = parsed_dt.replace(tzinfo=UTC)
                published_parsed = parsed_dt.utctimetuple()
            except (TypeError, ValueError):
                published_parsed = None
        categories = [{"term": node.text} for node in item.findall("category") if node.text]
        entries.append(
            {
                "title": item.findtext("title"),
                "summary": item.findtext("description"),
                "published": published,
                "updated": None,
                "link": item.findtext("link"),
                "tags": categories,
                "published_parsed": published_parsed,
                "updated_parsed": None,
            }
        )
    return entries



def collect_cisa_alerts(*, max_items: int, timeout_seconds: int, url: str = CISA_ALERTS_RSS_URL) -> CollectorResult:
    result = CollectorResult(source="CISA_ALERTS")

    try:
        response = requests.get(url, timeout=timeout_seconds)
        response.raise_for_status()

        if feedparser is not None:
            parsed = feedparser.parse(response.text)
            entries = list(parsed.entries or [])
        else:
            entries = _parse_with_stdlib(response.text)

        entries.sort(
            key=lambda entry: _parse_struct_time(entry.get("published_parsed") or entry.get("updated_parsed")),
            reverse=True,
        )

        normalized_entries: list[dict[str, Any]] = []
        for entry in entries[:max_items]:
            normalized_entries.append(
                {
                    "title": entry.get("title"),
                    "summary": entry.get("summary"),
                    "published": entry.get("published"),
                    "updated": entry.get("updated"),
                    "link": entry.get("link"),
                    "tags": entry.get("tags"),
                }
            )

        result.items = normalized_entries
    except Exception as exc:  # noqa: BLE001
        result.error = str(exc)

    return result
