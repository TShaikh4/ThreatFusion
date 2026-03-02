import json
from pathlib import Path
from xml.etree import ElementTree

from processor.normalizer import (
    build_threat_id,
    normalize_cisa_alert_item,
    normalize_kev_item,
    normalize_otx_item,
)


FIXTURES = Path(__file__).parent / "fixtures"


def test_kev_normalizer_maps_expected_fields():
    kev_payload = json.loads((FIXTURES / "kev.json").read_text(encoding="utf-8"))
    record = kev_payload["vulnerabilities"][0]

    item = normalize_kev_item(record)

    assert item.source == "CISA_KEV"
    assert item.threat_category in {"vulnerability", "ransomware"}
    assert item.severity == "critical"
    assert item.source_url.endswith("CVE-2025-12345")


def test_cisa_alert_normalizer_preserves_key_fields():
    xml = (FIXTURES / "cisa_alerts.xml").read_text(encoding="utf-8")
    root = ElementTree.fromstring(xml)
    entry = root.find("channel/item")
    assert entry is not None
    record = {
        "title": entry.findtext("title"),
        "summary": entry.findtext("description"),
        "published": entry.findtext("pubDate"),
        "updated": None,
        "link": entry.findtext("link"),
        "tags": [{"term": node.text} for node in entry.findall("category") if node.text],
    }

    item = normalize_cisa_alert_item(record)

    assert item.source == "CISA_ALERTS"
    assert item.title.startswith("AA26-060A")
    assert item.source_url.startswith("https://www.cisa.gov/")


def test_cisa_alert_normalizer_strips_html_from_description():
    record = {
        "title": "AA26-999A: Credential phishing campaign",
        "summary": "<p><a href='https://github.com/cisagov'>View</a> credential phishing against bank users.</p>",
        "published": "Sat, 28 Feb 2026 10:00:00 GMT",
        "updated": None,
        "link": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-999a",
        "tags": [{"term": "Phishing"}],
    }

    item = normalize_cisa_alert_item(record)

    assert "<" not in item.description
    assert "credential phishing against bank users" in item.description.lower()


def test_otx_normalizer_extracts_indicators_and_source_url():
    otx_payload = json.loads((FIXTURES / "otx.json").read_text(encoding="utf-8"))
    item = normalize_otx_item(otx_payload["results"][0])

    assert item.source == "OTX"
    assert "198.51.100.5" in item.indicators
    assert item.source_url == "https://otx.alienvault.com/pulse/pulse-1"


def test_build_threat_id_stable_for_identical_inputs():
    first = build_threat_id(
        source="OTX",
        cve_id="CVE-2025-12345",
        title="Some title",
        date_published="2026-02-01T00:00:00+00:00",
        source_url="https://example.com",
    )
    second = build_threat_id(
        source="OTX",
        cve_id="CVE-2025-12345",
        title="Some title",
        date_published="2026-02-01T00:00:00+00:00",
        source_url="https://example.com",
    )
    assert first == second
