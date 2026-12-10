SEVERITY_ORDER = {
    "informational": 10,
    "low": 25,
    "medium": 50,
    "high": 75,
    "critical": 95,
}

ASSET_CRITICALITY = {
    "low": 0,
    "medium": 5,
    "high": 10,
    "critical": 15,
}


def normalize_severity(value: str) -> str:
    normalized = value.strip().lower()
    if normalized in {"info", "informational"}:
        return "informational"
    if normalized in SEVERITY_ORDER:
        return normalized
    return "informational"


def calculate_risk(
    *,
    severity: str,
    asset_criticality: str = "low",
    confidence: float = 0.5,
    internet_exposed: bool = False,
    recency_days: int = 30,
) -> int:
    base = SEVERITY_ORDER.get(normalize_severity(severity), 10)
    asset = ASSET_CRITICALITY.get(asset_criticality.lower(), 0)
    confidence_bonus = round(max(0.0, min(1.0, confidence)) * 10)
    exposure_bonus = 10 if internet_exposed else 0
    recency_bonus = max(0, 10 - min(recency_days, 30) // 3)
    return min(100, base + asset + confidence_bonus + exposure_bonus + recency_bonus)
