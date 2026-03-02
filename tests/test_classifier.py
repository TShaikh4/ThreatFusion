from processor.classifier import classify_severity, classify_threat_category, infer_affected_sectors


def test_severity_critical_ransomware_precedence():
    severity = classify_severity(
        title="Ransomware incident in payment network",
        description="",
        tags=["credential"],
        cvss_score=7.1,
    )
    assert severity == "critical"


def test_severity_high_for_phishing():
    severity = classify_severity(
        title="Phishing lure targeting executives",
        description="",
        tags=[],
        cvss_score=None,
    )
    assert severity == "high"


def test_severity_medium_for_vulnerability_cue():
    severity = classify_severity(
        title="",
        description="New vulnerability disclosed for edge firewall",
        tags=[],
        cvss_score=None,
    )
    assert severity == "medium"


def test_severity_low_fallback():
    severity = classify_severity(
        title="Routine security bulletin",
        description="General awareness note with no technical indicators.",
        tags=[],
        cvss_score=None,
    )
    assert severity == "low"


def test_category_priority_order():
    category = classify_threat_category(
        title="Credential phishing campaign with ransomware extortion",
        description="",
        tags=[],
        has_explicit_cve=False,
    )
    assert category == "ransomware"


def test_finance_sector_detection():
    sectors = infer_affected_sectors(
        title="Account takeover attempts against bank customers",
        description="",
        tags=["phishing"],
    )
    assert "finance" in sectors
