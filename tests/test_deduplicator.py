from models import ThreatItem
from processor.deduplicator import deduplicate_items


def _item(**overrides):
    base = ThreatItem(
        id="id-1",
        source="OTX",
        title="CVE-2025-12345 exploitation campaign",
        description="Threat actor activity observed.",
        date_published="2026-02-28T10:00:00+00:00",
        threat_category="apt",
        severity="high",
        affected_sectors=["finance"],
        indicators=["198.51.100.10"],
        source_url="https://otx.alienvault.com/pulse/pulse-1",
    )
    for key, value in overrides.items():
        setattr(base, key, value)
    return base


def test_deduplicator_merges_duplicate_cve_records():
    otx_item = _item()
    kev_item = _item(
        id="id-2",
        source="CISA_KEV",
        description="Known exploited vulnerability listed by CISA with active exploitation.",
        severity="critical",
        indicators=["CVE-2025-12345"],
        source_url="https://nvd.nist.gov/vuln/detail/CVE-2025-12345",
    )

    deduped = deduplicate_items([otx_item, kev_item])

    assert len(deduped) == 1
    merged = deduped[0]
    assert merged.severity == "critical"
    assert merged.source == "CISA_KEV"
    assert "cve-2025-12345" in merged.indicators
    assert "finance" in merged.affected_sectors


def test_deduplicator_sorts_by_newest_date():
    older = _item(id="old", title="Old record", date_published="2026-02-10T00:00:00+00:00")
    newer = _item(id="new", title="New record", date_published="2026-02-28T00:00:00+00:00")

    deduped = deduplicate_items([older, newer])

    assert deduped[0].id == "new"
