"""MODULE 11 - MITRE ATT&CK mapping.

A technique is only mapped when a concrete finding supports it. Nothing is
mapped because the email merely "looks suspicious", and every mapping carries
the finding references that justify it.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

from app.utils.logging import get_logger

logger = get_logger("mitre")

TECHNIQUES_PATH = Path(__file__).resolve().parent / "techniques.json"


@lru_cache(maxsize=1)
def load_techniques() -> Dict[str, Any]:
    try:
        return json.loads(TECHNIQUES_PATH.read_text(encoding="utf-8"))
    except Exception as exc:  # pragma: no cover
        logger.error("failed to load ATT&CK dataset: %s", exc)
        return {"dataset_version": "unavailable", "techniques": {}}


# Rule -> technique mapping. Each entry states which rule IDs are acceptable
# evidence for the technique and how confident that evidence makes the mapping.
RULE_TO_TECHNIQUE: Dict[str, List[Dict[str, Any]]] = {
    "T1566.001": [
        {
            "rules": {"ATT-001", "ATT-002", "ATT-003", "ATT-004", "ATT-005", "ATT-006", "ATT-008", "ATT-009", "ATT-010"},
            "confidence": "High",
            "explanation": "The message delivered an attachment with characteristics used for malware delivery, "
                           "which is the defining behaviour of Spearphishing Attachment.",
        },
        {
            "rules": {"CNT-007"},
            "confidence": "Low",
            "explanation": "The body pushes the recipient to open an attachment, consistent with attachment-based "
                           "phishing, but the attachment itself showed no malicious characteristics.",
        },
    ],
    "T1566.002": [
        {
            "rules": {"URL-003", "URL-005", "URL-008", "URL-009", "URL-018", "URL-019", "URL-020", "HTML-002", "HTML-003"},
            "confidence": "High",
            "explanation": "The message contains a link whose destination is disguised or hostile, which is the "
                           "defining behaviour of Spearphishing Link.",
        },
        {
            "rules": {"URL-006", "URL-007", "URL-015", "URL-016", "URL-017", "RED-001"},
            "confidence": "Medium",
            "explanation": "Link characteristics (obfuscation, abuse-prone hosting or credential keywords) are "
                           "consistent with a credential-harvesting link.",
        },
    ],
    "T1566.003": [
        {
            "rules": {"URL-017"},
            "confidence": "Low",
            "explanation": "The link is hosted on a third-party service, which can indicate delivery via that "
                           "service rather than direct email infrastructure.",
        },
    ],
    "T1598.003": [
        {
            "rules": {"CNT-003", "CNT-009", "HTML-003"},
            "confidence": "Medium",
            "explanation": "The message solicits credentials from the recipient, which is Phishing for Information "
                           "via a link when no payload is delivered.",
        },
    ],
    "T1656": [
        {
            "rules": {"SND-003", "SND-004", "SND-005", "SND-006"},
            "confidence": "High",
            "explanation": "The sender impersonates a known brand or internal function through the display name.",
        },
    ],
    "T1036": [
        {
            "rules": {"ATT-008", "ATT-009", "URL-005"},
            "confidence": "Medium",
            "explanation": "Artifacts were manipulated to appear benign (mismatched file type or hidden "
                           "destination).",
        },
    ],
    "T1036.007": [
        {
            "rules": {"ATT-001"},
            "confidence": "High",
            "explanation": "A double file extension was used to disguise the attachment's true type.",
        },
    ],
    "T1204.001": [
        {
            "rules": {"URL-003", "URL-005", "URL-018", "URL-020", "HTML-002"},
            "confidence": "Medium",
            "explanation": "Successful compromise depends on the recipient clicking the link, which is User "
                           "Execution via a malicious link.",
        },
    ],
    "T1204.002": [
        {
            "rules": {"ATT-002", "ATT-003", "ATT-004", "ATT-006"},
            "confidence": "Medium",
            "explanation": "Successful compromise depends on the recipient opening the attached file.",
        },
    ],
    "T1137": [
        {
            "rules": {"ATT-004"},
            "confidence": "Low",
            "explanation": "A macro-capable Office document was attached. Whether macros are present was not "
                           "verified - the document was never opened.",
        },
    ],
    "T1027.013": [
        {
            "rules": {"ATT-005"},
            "confidence": "Medium",
            "explanation": "A password-protected archive prevents gateway inspection of its contents.",
        },
    ],
    "T1027": [
        {
            "rules": {"URL-013", "URL-014", "HTML-005"},
            "confidence": "Low",
            "explanation": "Content or URLs were encoded/hidden to hinder inspection.",
        },
    ],
    "T1583.001": [
        {
            "rules": {"SND-008", "URL-008", "URL-007", "DOM-001"},
            "confidence": "Medium",
            "explanation": "A lookalike or newly registered domain was acquired for the campaign.",
        },
    ],
    "T1585.002": [
        {
            "rules": {"SND-006"},
            "confidence": "Low",
            "explanation": "A free webmail account appears to have been created for the operation.",
        },
    ],
    "T1557": [
        {
            "rules": {"URL-019"},
            "confidence": "Low",
            "explanation": "An open-redirect / proxy-style URL can front an adversary-in-the-middle phishing kit "
                           "capable of relaying MFA.",
        },
    ],
}

# Spoofing of the sending domain is evidence of impersonation, not of a payload.
AUTH_TO_TECHNIQUE = {
    "AUTH-006": ("T1656", "High", "DMARC failure shows the visible sender domain was not authorised, i.e. the "
                                  "sender identity was spoofed."),
    "AUTH-001": ("T1656", "Low", "SPF failure is consistent with sender spoofing, though forwarding can also "
                                 "cause it."),
    "SND-002": ("T1656", "Medium", "A mismatched Reply-To redirects the victim's response to attacker-controlled "
                                   "infrastructure while presenting a trusted sender."),
}

CONFIDENCE_RANK = {"Low": 1, "Medium": 2, "High": 3}


def map_findings_to_attack(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Map findings to ATT&CK techniques, keeping the best-supported confidence."""
    dataset = load_techniques()
    catalogue = dataset.get("techniques", {})
    version = dataset.get("dataset_version")

    present: Dict[str, Dict[str, Any]] = {}
    rule_refs: Dict[str, List[str]] = {}
    for finding in findings:
        rule_id = finding.get("rule_id")
        if rule_id:
            rule_refs.setdefault(rule_id, []).append(finding.get("finding_ref") or rule_id)

    def _register(technique_id: str, confidence: str, explanation: str, supporting: Iterable[str]) -> None:
        supporting_list = sorted(set(supporting))
        if not supporting_list:
            return
        technique = catalogue.get(technique_id)
        if not technique:
            logger.warning("technique %s not present in the local ATT&CK subset", technique_id)
            return
        existing = present.get(technique_id)
        if existing and CONFIDENCE_RANK[existing["confidence"]] >= CONFIDENCE_RANK[confidence]:
            existing["supporting_findings"] = sorted(set(existing["supporting_findings"]) | set(supporting_list))
            return
        present[technique_id] = {
            "technique_id": technique_id,
            "technique_name": technique["name"],
            "tactic": technique["tactic"],
            "url": technique.get("url"),
            "explanation": explanation,
            "supporting_findings": supporting_list,
            "confidence": confidence,
            "dataset_version": version,
        }

    for technique_id, groups in RULE_TO_TECHNIQUE.items():
        for group in groups:
            matched_refs: List[str] = []
            for rule_id in group["rules"]:
                matched_refs.extend(rule_refs.get(rule_id, []))
            if matched_refs:
                _register(technique_id, group["confidence"], group["explanation"], matched_refs)

    for rule_id, (technique_id, confidence, explanation) in AUTH_TO_TECHNIQUE.items():
        refs = rule_refs.get(rule_id)
        if refs:
            _register(technique_id, confidence, explanation, refs)

    # The parent technique is only added when a sub-technique was mapped.
    if present and not any(tid == "T1566" for tid in present):
        children = [tid for tid in present if tid.startswith("T1566.")]
        if children:
            _register(
                "T1566",
                max((present[c]["confidence"] for c in children), key=lambda c: CONFIDENCE_RANK[c]),
                "Parent technique for the mapped phishing sub-technique(s): "
                + ", ".join(sorted(children)),
                [ref for c in children for ref in present[c]["supporting_findings"]],
            )

    results = sorted(
        present.values(), key=lambda m: (-CONFIDENCE_RANK[m["confidence"]], m["technique_id"])
    )
    logger.info("mapped %d ATT&CK techniques", len(results))
    return results


def technique_catalogue() -> Dict[str, Any]:
    """Expose the bundled technique list for the dashboard."""
    dataset = load_techniques()
    return {
        "dataset_version": dataset.get("dataset_version"),
        "source": dataset.get("source"),
        "count": len(dataset.get("techniques", {})),
        "techniques": dataset.get("techniques", {}),
    }
