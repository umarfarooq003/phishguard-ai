"""MODULE 9 - explainable risk scoring.

Rules of the scoring model
--------------------------
1. Every point in the final score traces back to a named finding.
2. Weights are configurable per category (``CATEGORY_WEIGHTS``).
3. Diminishing returns stop a single noisy category from saturating the score.
4. A single weak indicator can never produce a Critical severity: escalation
   above High requires corroboration from several independent categories.
5. The ML probability contributes a capped number of points and can never, by
   itself, push an email into the phishing verdict.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.config import get_settings
from app.detection.confidence_engine import assess_confidence
from app.utils.logging import get_logger
from app.utils.validators import clamp

logger = get_logger("detection.risk")

# Multiplier applied to the raw weight of findings in each category.
CATEGORY_WEIGHTS: Dict[str, float] = {
    "authentication": 1.20,
    "attachment": 1.15,
    "sender": 1.10,
    "url": 1.00,
    "domain": 1.00,
    "threat_intel": 1.30,
    "correlation": 0.90,
    "header": 0.85,
    "html": 0.85,
    "content": 0.75,
    "ml": 1.00,
}

# Each additional finding in the same category counts for less.
CATEGORY_DECAY = 0.6
# Maximum points any single category may contribute.
CATEGORY_CAP = 35.0
# Maximum points the ML model may contribute.
ML_MAX_POINTS = 12.0

SEVERITY_ORDER = ["Informational", "Low", "Medium", "High", "Critical"]

VERDICT_RULES = (
    (80, "Likely Phishing"),
    (60, "Likely Phishing"),
    (40, "Suspicious"),
    (20, "Low Risk"),
    (0, "Likely Legitimate"),
)


def severity_for_score(score: float) -> str:
    for low, high, label in get_settings().severity_bands:
        if low <= score <= high:
            return label
    return "Informational"


def _verdict_for(score: float, confidence_value: float, confirmed_strong: bool) -> str:
    for threshold, verdict in VERDICT_RULES:
        if score >= threshold:
            base = verdict
            break
    else:  # pragma: no cover
        base = "Undetermined"
    # A high score built only on weak evidence is reported as Suspicious, not Phishing.
    if base == "Likely Phishing" and (confidence_value < 0.45 or not confirmed_strong):
        return "Suspicious"
    return base


def score_findings(findings: List[Dict[str, Any]], *,
                   ml_probability: Optional[float] = None,
                   ml_label: Optional[str] = None,
                   ml_model_version: Optional[str] = None,
                   authentication_available: bool = False,
                   threat_intel_available: bool = False,
                   data_gaps: Optional[List[str]] = None) -> Dict[str, Any]:
    """Convert findings into a 0-100 risk score with a full breakdown."""
    by_category: Dict[str, List[Dict[str, Any]]] = {}
    for finding in findings:
        by_category.setdefault(finding.get("category", "other"), []).append(finding)

    breakdown: List[Dict[str, Any]] = []
    total = 0.0

    for category, items in sorted(by_category.items()):
        multiplier = CATEGORY_WEIGHTS.get(category, 1.0)
        ordered = sorted(items, key=lambda f: f.get("weight", 0), reverse=True)
        category_points = 0.0
        contributions: List[Dict[str, Any]] = []
        for index, finding in enumerate(ordered):
            raw = float(finding.get("weight", 0))
            decayed = raw * (CATEGORY_DECAY ** index)
            points = decayed * multiplier
            category_points += points
            contributions.append(
                {
                    "finding_ref": finding.get("finding_ref"),
                    "rule_id": finding.get("rule_id"),
                    "title": finding.get("title"),
                    "evidence_status": finding.get("evidence_status"),
                    "raw_weight": raw,
                    "points_awarded": round(points, 2),
                }
            )
        capped = min(category_points, CATEGORY_CAP)
        if capped < category_points:
            contributions.append(
                {"note": f"Category contribution capped at {CATEGORY_CAP:.0f} points "
                         f"(uncapped {category_points:.1f})."}
            )
        total += capped
        breakdown.append(
            {
                "category": category,
                "finding_count": len(items),
                "category_weight": multiplier,
                "points": round(capped, 2),
                "contributions": contributions,
            }
        )

    # ML contribution: capped, and only above 0.5 so the model never adds noise
    # to clearly-benign mail.
    ml_points = 0.0
    if ml_probability is not None:
        ml_points = max(0.0, (ml_probability - 0.5) * 2.0) * ML_MAX_POINTS
        total += ml_points
        breakdown.append(
            {
                "category": "ml",
                "finding_count": 1,
                "category_weight": CATEGORY_WEIGHTS["ml"],
                "points": round(ml_points, 2),
                "contributions": [
                    {
                        "finding_ref": "ML-001",
                        "rule_id": "ML-001",
                        "title": f"ML classifier probability {ml_probability:.3f} ({ml_label})",
                        "evidence_status": "unverified",
                        "raw_weight": round(ml_points, 2),
                        "points_awarded": round(ml_points, 2),
                        "note": f"Capped at {ML_MAX_POINTS:.0f} points; demonstration model "
                                f"({ml_model_version or 'unknown version'}).",
                    }
                ],
            }
        )

    score = int(round(clamp(total, 0, 100)))
    severity = severity_for_score(score)

    confidence = assess_confidence(
        findings,
        authentication_available=authentication_available,
        threat_intel_available=threat_intel_available,
        ml_available=ml_probability is not None,
        data_gaps=data_gaps,
    )

    strong_categories = {
        f.get("category")
        for f in findings
        if f.get("evidence_status") == "confirmed" and float(f.get("weight", 0)) >= 12
    }
    confirmed_strong = len(strong_categories) >= 1

    # Rule 4: Critical requires corroboration from >= 3 independent categories.
    if severity == "Critical" and confidence["independent_signal_count"] < 3:
        severity = "High"
        confidence["reasons"].append(
            "Severity held at High: a Critical rating requires corroboration from at least three "
            "independent evidence categories."
        )
    # A score driven by one weak category is pulled back.
    if severity in ("High", "Critical") and not confirmed_strong:
        severity = "Medium"
        confidence["reasons"].append(
            "Severity reduced to Medium: no single finding rests on strong confirmed evidence."
        )

    verdict = _verdict_for(score, confidence["value"], confirmed_strong)

    limitations: List[str] = list(confidence["data_gaps"])
    if ml_probability is not None:
        limitations.append(
            "The ML score comes from a demonstration model trained on synthetic data; it is a supporting "
            "signal only."
        )
    limitations.append(
        "PhishGuard AI parses authentication headers; it does not perform cryptographic DKIM verification."
    )
    limitations.append("The final incident decision rests with the analyst, not with this tool.")

    result = {
        "risk_score": score,
        "severity": severity,
        "verdict": verdict,
        "confidence": confidence["band"],
        "confidence_value": confidence["value"],
        "confidence_reasons": confidence["reasons"],
        "breakdown": breakdown,
        "ml_probability": ml_probability,
        "ml_label": ml_label,
        "ml_model_version": ml_model_version,
        "ml_points": round(ml_points, 2),
        "limitations": sorted(set(limitations)),
        "scoring_policy": {
            "category_weights": CATEGORY_WEIGHTS,
            "category_decay": CATEGORY_DECAY,
            "category_cap": CATEGORY_CAP,
            "ml_max_points": ML_MAX_POINTS,
            "severity_bands": [{"min": low, "max": high, "label": label}
                               for low, high, label in get_settings().severity_bands],
        },
    }
    logger.info("risk score=%d severity=%s verdict=%s confidence=%s",
                score, severity, verdict, confidence["band"])
    return result
