"""Risk scoring, confidence and MITRE mapping (MODULES 9 and 11)."""
from __future__ import annotations

from app.detection.confidence_engine import assess_confidence, band
from app.detection.risk_scoring import CATEGORY_CAP, ML_MAX_POINTS, score_findings, severity_for_score
from app.mitre.attack_mapping import load_techniques, map_findings_to_attack


def _finding(ref, category, rule_id, weight, status="confirmed", severity="High"):
    return {
        "finding_ref": ref, "category": category, "rule_id": rule_id, "title": f"{rule_id} finding",
        "weight": weight, "evidence_status": status, "severity_hint": severity, "evidence": "x",
    }


def test_no_findings_scores_zero():
    result = score_findings([])
    assert result["risk_score"] == 0
    assert result["severity"] == "Informational"
    assert result["verdict"] == "Likely Legitimate"


def test_every_point_traces_to_a_finding():
    findings = [_finding("F-001", "authentication", "AUTH-006", 22),
                _finding("F-002", "url", "URL-008", 20)]
    result = score_findings(findings)
    refs = {
        contribution.get("finding_ref")
        for item in result["breakdown"]
        for contribution in item["contributions"]
        if contribution.get("finding_ref")
    }
    assert refs == {"F-001", "F-002"}
    assert sum(item["points"] for item in result["breakdown"]) >= result["risk_score"] - 1


def test_single_weak_indicator_cannot_be_critical():
    result = score_findings([_finding("F-001", "content", "CNT-001", 7, status="suspicious", severity="Low")])
    assert result["severity"] in ("Informational", "Low")
    assert result["verdict"] != "Likely Phishing"


def test_critical_requires_three_independent_categories():
    two_categories = [
        _finding("F-001", "authentication", "AUTH-006", 22),
        _finding("F-002", "authentication", "AUTH-001", 18),
        _finding("F-003", "url", "URL-008", 20),
        _finding("F-004", "url", "URL-005", 20),
    ]
    result = score_findings(two_categories, authentication_available=True)
    assert result["severity"] != "Critical"

    three_categories = two_categories + [_finding("F-005", "attachment", "ATT-001", 22)]
    result = score_findings(three_categories, authentication_available=True)
    assert result["severity"] == "Critical"


def test_category_contribution_is_capped():
    many = [_finding(f"F-{i:03d}", "content", f"CNT-00{i}", 20) for i in range(1, 9)]
    result = score_findings(many)
    content = next(item for item in result["breakdown"] if item["category"] == "content")
    assert content["points"] <= CATEGORY_CAP


def test_ml_contribution_is_capped_and_cannot_decide_alone():
    result = score_findings([], ml_probability=1.0, ml_label="phishing", ml_model_version="demo-v1")
    ml_entry = next(item for item in result["breakdown"] if item["category"] == "ml")
    assert ml_entry["points"] <= ML_MAX_POINTS
    assert result["severity"] in ("Informational", "Low")
    assert result["verdict"] != "Likely Phishing"


def test_low_ml_probability_adds_nothing():
    result = score_findings([], ml_probability=0.2, ml_label="legitimate")
    assert result["risk_score"] == 0


def test_confidence_is_separate_from_severity():
    findings = [_finding("F-001", "authentication", "AUTH-006", 22),
                _finding("F-002", "url", "URL-008", 20),
                _finding("F-003", "attachment", "ATT-001", 22)]
    high = score_findings(findings, authentication_available=True, threat_intel_available=True)
    low = score_findings(findings, authentication_available=False, threat_intel_available=False)
    assert high["risk_score"] == low["risk_score"]
    assert high["confidence_value"] > low["confidence_value"]


def test_unverified_findings_lower_confidence():
    confirmed = assess_confidence([_finding("F-001", "authentication", "AUTH-006", 22)])
    unverified = assess_confidence(
        [_finding("F-001", "authentication", "AUTH-003", 3, status="unverified", severity="Informational")]
    )
    assert confirmed["value"] > unverified["value"]


def test_data_gaps_are_reported():
    result = assess_confidence([], data_gaps=["no headers"])
    assert "no headers" in result["data_gaps"]
    assert result["band"] == "Very Low"


def test_severity_bands():
    assert severity_for_score(0) == "Informational"
    assert severity_for_score(25) == "Low"
    assert severity_for_score(45) == "Medium"
    assert severity_for_score(65) == "High"
    assert severity_for_score(95) == "Critical"
    assert band(0.9) == "High"


def test_limitations_always_present():
    result = score_findings([_finding("F-001", "url", "URL-008", 20)])
    text = " ".join(result["limitations"]).lower()
    assert "cryptographic" in text
    assert "analyst" in text


# --------------------------------------------------------------------------- #
# MITRE mapping
# --------------------------------------------------------------------------- #
def test_attack_dataset_loads():
    dataset = load_techniques()
    assert dataset["techniques"]["T1566.001"]["name"].startswith("Phishing")
    assert dataset["dataset_version"]


def test_attachment_findings_map_to_spearphishing_attachment():
    mappings = map_findings_to_attack([_finding("F-001", "attachment", "ATT-001", 22)])
    ids = {m["technique_id"] for m in mappings}
    assert "T1566.001" in ids
    assert "T1036.007" in ids  # double extension -> masquerading
    assert "T1566" in ids  # parent technique added
    mapping = next(m for m in mappings if m["technique_id"] == "T1566.001")
    assert mapping["supporting_findings"] == ["F-001"]


def test_url_findings_map_to_spearphishing_link():
    mappings = map_findings_to_attack([_finding("F-001", "url", "URL-008", 20)])
    assert "T1566.002" in {m["technique_id"] for m in mappings}


def test_nothing_maps_without_supporting_evidence():
    assert map_findings_to_attack([]) == []
    # A generic urgency finding supports no technique on its own.
    assert map_findings_to_attack([_finding("F-001", "content", "CNT-001", 7)]) == []


def test_each_mapping_carries_required_fields():
    mappings = map_findings_to_attack([_finding("F-001", "attachment", "ATT-002", 22)])
    for mapping in mappings:
        for field in ("technique_id", "technique_name", "tactic", "explanation",
                      "supporting_findings", "confidence", "dataset_version"):
            assert mapping.get(field), f"{field} missing from mapping {mapping['technique_id']}"
        assert mapping["confidence"] in ("Low", "Medium", "High")
