import json
from pathlib import Path
from xml.etree import ElementTree

import pytest

import main
from models import CollectorResult


FIXTURES = Path(__file__).parent / "fixtures"


def _fixture_collector_results():
    kev_payload = json.loads((FIXTURES / "kev.json").read_text(encoding="utf-8"))
    otx_payload = json.loads((FIXTURES / "otx.json").read_text(encoding="utf-8"))

    root = ElementTree.fromstring((FIXTURES / "cisa_alerts.xml").read_text(encoding="utf-8"))
    alerts_records = [
        {
            "title": entry.findtext("title"),
            "summary": entry.findtext("description"),
            "published": entry.findtext("pubDate"),
            "updated": None,
            "link": entry.findtext("link"),
            "tags": [{"term": node.text} for node in entry.findall("category") if node.text],
        }
        for entry in root.findall("channel/item")
    ]

    return {
        "kev": CollectorResult(source="CISA_KEV", items=kev_payload["vulnerabilities"]),
        "otx": CollectorResult(source="OTX", items=otx_payload["results"]),
        "alerts": CollectorResult(source="CISA_ALERTS", items=alerts_records),
    }


def test_end_to_end_with_fixtures_generates_expected_sections(tmp_path, monkeypatch):
    fixtures = _fixture_collector_results()

    monkeypatch.setattr(main, "collect_cisa_kev", lambda **_: fixtures["kev"])
    monkeypatch.setattr(main, "collect_otx_pulses", lambda **_: fixtures["otx"])
    monkeypatch.setattr(main, "collect_cisa_alerts", lambda **_: fixtures["alerts"])

    output = tmp_path / "digest.html"
    report_path, context = main.generate_digest(
        output_path=output,
        max_items_per_source=100,
        strict=False,
        timezone="America/Toronto",
        otx_api_key_override="fake",
    )

    html = report_path.read_text(encoding="utf-8")
    assert "Digest Header" in html
    assert "Critical &amp; High Priority Items" in html
    assert "Finance Sector Highlights" in html
    assert "By Category Breakdown" in html
    assert "Raw Feed Summary" in html

    assert context["raw_ingested_total"] > 0
    assert context["deduplicated_total"] > 0


def test_partial_failure_still_renders_output(tmp_path, monkeypatch):
    fixtures = _fixture_collector_results()

    monkeypatch.setattr(main, "collect_cisa_kev", lambda **_: fixtures["kev"])
    monkeypatch.setattr(main, "collect_otx_pulses", lambda **_: CollectorResult(source="OTX", error="upstream timeout"))
    monkeypatch.setattr(main, "collect_cisa_alerts", lambda **_: fixtures["alerts"])

    output = tmp_path / "digest-partial.html"
    _, context = main.generate_digest(
        output_path=output,
        max_items_per_source=100,
        strict=False,
        timezone="America/Toronto",
        otx_api_key_override="fake",
    )

    assert output.exists()
    assert any("OTX" in error for error in context["errors"])


def test_strict_mode_raises_on_source_failure(tmp_path, monkeypatch):
    fixtures = _fixture_collector_results()

    monkeypatch.setattr(main, "collect_cisa_kev", lambda **_: fixtures["kev"])
    monkeypatch.setattr(main, "collect_otx_pulses", lambda **_: CollectorResult(source="OTX", error="401"))
    monkeypatch.setattr(main, "collect_cisa_alerts", lambda **_: fixtures["alerts"])

    with pytest.raises(RuntimeError):
        main.generate_digest(
            output_path=tmp_path / "digest-strict.html",
            max_items_per_source=100,
            strict=True,
            timezone="America/Toronto",
            otx_api_key_override="fake",
        )


def test_max_items_cap_propagates_to_collectors(tmp_path, monkeypatch):
    captured = {}

    def fake_kev(*, max_items, timeout_seconds):
        captured["kev"] = max_items
        return CollectorResult(source="CISA_KEV", items=[])

    def fake_otx(*, max_items, timeout_seconds, api_key):
        captured["otx"] = max_items
        return CollectorResult(source="OTX", items=[])

    def fake_alerts(*, max_items, timeout_seconds):
        captured["alerts"] = max_items
        return CollectorResult(source="CISA_ALERTS", items=[])

    monkeypatch.setattr(main, "collect_cisa_kev", fake_kev)
    monkeypatch.setattr(main, "collect_otx_pulses", fake_otx)
    monkeypatch.setattr(main, "collect_cisa_alerts", fake_alerts)

    main.generate_digest(
        output_path=tmp_path / "digest-cap.html",
        max_items_per_source=5,
        strict=False,
        timezone="America/Toronto",
        otx_api_key_override="fake",
    )

    assert captured == {"kev": 5, "otx": 5, "alerts": 5}
