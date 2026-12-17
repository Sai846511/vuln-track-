from typing import Dict, Tuple

CRITICALITY_WEIGHTS: Dict[str, float] = {
    "critical": 18.0,
    "high": 13.0,
    "medium": 8.0,
    "low": 3.0,
}

EXPOSURE_WEIGHTS: Dict[str, float] = {
    "internet_facing": 12.0,
    "dmz": 9.0,
    "internal": 5.0,
    "isolated": 1.0,
}

SEVERITY_DEFAULT_CVSS: Dict[str, float] = {
    "critical": 9.4,
    "high": 7.8,
    "medium": 5.3,
    "low": 2.6,
}


def classify_risk_tier(score: float) -> str:
    if score >= 80.0:
        return "Critical"
    if score >= 60.0:
        return "High"
    if score >= 35.0:
        return "Medium"
    return "Low"


def calculate_risk_score(
    severity: str,
    cvss_score: float | None,
    exploitability_score: float | None,
    asset_criticality: str,
    exposure_level: str,
) -> Tuple[float, str, str, Dict[str, float]]:
    """
    Calculate a transparent 0-100 risk score based on:
      - CVSS Base Score (up to 45 pts)
      - Exploitability Factor (up to 25 pts)
      - Asset Criticality (up to 18 pts)
      - Network Exposure Level (up to 12 pts)
    """
    normalized_sev = (severity or "medium").lower()
    effective_cvss = float(cvss_score) if cvss_score is not None else SEVERITY_DEFAULT_CVSS.get(normalized_sev, 5.0)
    effective_cvss = max(0.0, min(10.0, effective_cvss))

    effective_exploit = float(exploitability_score) if exploitability_score is not None else (effective_cvss * 0.85)
    effective_exploit = max(0.0, min(10.0, effective_exploit))

    cvss_points = round((effective_cvss / 10.0) * 45.0, 2)
    exploit_points = round((effective_exploit / 10.0) * 25.0, 2)
    criticality_points = CRITICALITY_WEIGHTS.get((asset_criticality or "medium").lower(), 8.0)
    exposure_points = EXPOSURE_WEIGHTS.get((exposure_level or "internal").lower(), 5.0)

    total_score = round(min(100.0, cvss_points + exploit_points + criticality_points + exposure_points), 1)
    tier = classify_risk_tier(total_score)

    crit_label = (asset_criticality or "medium").replace("_", " ").title()
    exp_label = (exposure_level or "internal").replace("_", " ").title()

    reason = (
        f"Score {total_score}/100 ({tier}): CVSS {effective_cvss:.1f} contributes {cvss_points:.1f} pts, "
        f"exploitability ({effective_exploit:.1f}/10) adds {exploit_points:.1f} pts, "
        f"{crit_label} asset criticality adds {criticality_points:.1f} pts, "
        f"and {exp_label} exposure adds {exposure_points:.1f} pts."
    )

    breakdown = {
        "cvss_points": cvss_points,
        "exploitability_points": exploit_points,
        "criticality_points": criticality_points,
        "exposure_points": exposure_points,
        "effective_cvss": round(effective_cvss, 1),
        "effective_exploitability": round(effective_exploit, 1),
    }
    return total_score, tier, reason, breakdown
