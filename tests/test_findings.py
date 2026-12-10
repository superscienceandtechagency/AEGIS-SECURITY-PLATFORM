from app.intelligence import normalize_severity, calculate_risk


def test_normalize_known_severity() -> None:
    assert normalize_severity("high") == "high"
    assert normalize_severity("critical") == "critical"


def test_normalize_unknown_severity_to_info() -> None:
    assert normalize_severity("unknown-value") == "informational"


def test_risk_is_capped_at_100() -> None:
    score = calculate_risk(
        severity="critical",
        asset_criticality="critical",
        confidence=1.0,
        internet_exposed=True,
        recency_days=0,
    )
    assert score == 100


def test_risk_includes_asset_and_recency_factors() -> None:
    score = calculate_risk(
        severity="medium",
        asset_criticality="low",
        confidence=0.5,
        internet_exposed=False,
        recency_days=30,
    )
    assert 50 <= score <= 60
