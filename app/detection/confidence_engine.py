"""MODULE 9 (part 1) - confidence assessment.

Confidence answers "how good is the evidence?" and is deliberately kept
*separate* from severity, which answers "how bad would it be if true?".
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

CONFIDENCE_BANDS = (
    (0.80, "High"),
    (0.55, "Medium"),
    (0.30, "Low"),
    (0.00, "Very Low"),
)

# Evidence that came from a header written by the receiving infrastructure or
# from a cryptographic hash is stronger than a language heuristic.
STATUS_QUALITY = {"confirmed": 1.0, "suspicious": 0.6, "unverified": 0.25}
CATEGORY_INDEPENDENCE = {
    "authentication": 1.0,
    "attachment": 1.0,
    "url": 0.9,
    "sender": 0.9,
    "header": 0.8,
    "domain": 0.8,
    "threat_intel": 1.0,
    "correlation": 0.7,
    "html": 0.6,
    "content": 0.5,
    "ml": 0.4,
}


def band(value: float) -> str:
    for threshold, label in CONFIDENCE_BANDS:
        if value >= threshold:
            return label
    return "Very Low"


def assess_confidence(findings: List[Dict[str, Any]], *,
                      authentication_available: bool = False,
                      threat_intel_available: bool = False,
                      ml_available: bool = False,
                      data_gaps: Optional[List[str]] = None) -> Dict[str, Any]:
    """Compute a 0-1 confidence value plus the reasoning behind it."""
    reasons: List[str] = []
    gaps = list(data_gaps or [])

    if not findings:
        return {
            "value": 0.2,
            "band": "Very Low",
            "reasons": ["No indicators were raised, so there is little evidence either way."],
            "data_gaps": gaps,
            "independent_signal_count": 0,
        }

    categories = {}
    for finding in findings:
        category = finding.get("category", "other")
        quality = STATUS_QUALITY.get(finding.get("evidence_status", "suspicious"), 0.5)
        independence = CATEGORY_INDEPENDENCE.get(category, 0.5)
        score = quality * independence
        categories[category] = max(categories.get(category, 0.0), score)

    # Corroboration across independent evidence categories drives confidence.
    ranked = sorted(categories.values(), reverse=True)
    value = 0.0
    for index, score in enumerate(ranked):
        value += score * (0.5 ** index)  # diminishing contribution
    value = min(1.0, value / 1.9)

    independent_signals = sum(1 for score in categories.values() if score >= 0.5)
    if independent_signals >= 3:
        reasons.append(f"{independent_signals} independent evidence categories corroborate each other.")
    elif independent_signals == 2:
        reasons.append("Two independent evidence categories support the assessment.")
    elif independent_signals == 1:
        reasons.append("Only one independent evidence category supports the assessment.")
    else:
        reasons.append("Indicators are weak heuristics with no strong corroboration.")

    if authentication_available:
        value = min(1.0, value + 0.10)
        reasons.append("Email authentication results were present in the headers.")
    else:
        gaps.append("No SPF/DKIM/DMARC results were available in the headers.")
        value *= 0.85

    if threat_intel_available:
        value = min(1.0, value + 0.10)
        reasons.append("External threat-intelligence results were available.")
    else:
        gaps.append("No external threat-intelligence enrichment was performed.")

    if ml_available:
        reasons.append("A machine-learning score was available (demonstration model).")
    else:
        gaps.append("No ML score was available.")

    confirmed = sum(1 for f in findings if f.get("evidence_status") == "confirmed")
    if confirmed == 0:
        value *= 0.7
        reasons.append("No finding is based on directly confirmed evidence.")
    else:
        reasons.append(f"{confirmed} finding(s) rest on directly observable evidence.")

    value = round(max(0.05, min(1.0, value)), 3)
    return {
        "value": value,
        "band": band(value),
        "reasons": reasons,
        "data_gaps": sorted(set(gaps)),
        "independent_signal_count": independent_signals,
    }
