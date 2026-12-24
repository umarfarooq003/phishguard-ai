"""MODULE 14 - incident-response recommendations.

Every recommendation is advisory and requires human approval. PhishGuard AI
never deletes mail, blocks IPs, changes firewall rules or disables accounts, and
it does not expose any endpoint that could.
"""
from __future__ import annotations

from typing import Any, Dict, List

HUMAN_APPROVAL_NOTICE = (
    "All recommendations require human approval and must be executed through the organisation's approved "
    "change and incident-response processes. PhishGuard AI performs no containment actions itself."
)

BASELINE = [
    "Verify the sender's identity through a known-good channel (phone directory, in-person, existing ticket) "
    "rather than by replying to the message.",
    "Preserve the original .eml file and this report as evidence for the case record.",
]


def build_recommendations(risk: Dict[str, Any], findings: List[Dict[str, Any]],
                          iocs: List[Dict[str, Any]] | None = None,
                          analyst_verdict: str | None = None) -> Dict[str, Any]:
    severity = risk.get("severity", "Informational")
    categories = {f.get("category") for f in findings}
    rule_ids = {f.get("rule_id") for f in findings}
    recommendations: List[Dict[str, str]] = []

    def add(action: str, rationale: str, priority: str, approval: str = "SOC lead approval required") -> None:
        if all(r["action"] != action for r in recommendations):
            recommendations.append({"action": action, "rationale": rationale, "priority": priority,
                                    "approval": approval})

    for action in BASELINE:
        add(action, "Standard triage hygiene for any suspicious message.", "Routine", "No approval needed")

    if severity in ("Medium", "High", "Critical"):
        add(
            "Search the mail gateway for other recipients of the same sender, subject or URL and quarantine "
            "those messages pending review.",
            "Phishing is rarely sent to a single recipient; scoping the campaign comes before containment.",
            "High",
        )
        add(
            "Check whether any recipient interacted with the message (clicked a link, opened an attachment, "
            "replied) using proxy, DNS, EDR and mail telemetry.",
            "Interaction determines whether this is an attempted or a successful compromise.",
            "High",
        )
    if "url" in categories:
        add(
            "Submit the extracted URLs and hostnames for blocking through the proxy/DNS blocklist process once "
            "they are confirmed malicious.",
            "Blocking confirmed infrastructure prevents further clicks on the same campaign.",
            "Medium",
            "Network team approval required",
        )
    if "attachment" in categories:
        add(
            "Detonate the attachment in an isolated malware sandbox - never on a production endpoint.",
            "Attachment behaviour cannot be determined from metadata alone and must not be executed locally.",
            "High",
        )
        add(
            "Add the attachment SHA-256 to endpoint-protection blocklists after confirmation.",
            "Hash-based blocking stops the same payload arriving by another route.",
            "Medium",
            "Endpoint team approval required",
        )
    if {"AUTH-006", "AUTH-001", "SND-002", "SND-003", "SND-008"} & rule_ids:
        add(
            "Report the impersonated brand or domain abuse to the legitimate owner and, where applicable, to "
            "the registrar.",
            "Takedown reduces the campaign's lifetime for everyone, not just this organisation.",
            "Medium",
        )
        add(
            "Review the organisation's own SPF, DKIM and DMARC policy if the spoofed domain is internal.",
            "A permissive DMARC policy is what allows a domain to be spoofed in the first place.",
            "Medium",
            "Mail administrator approval required",
        )
    if {"CNT-003", "HTML-003", "CNT-009"} & rule_ids:
        add(
            "If any recipient submitted credentials, reset those credentials, revoke active sessions and "
            "review MFA registrations for that account.",
            "Credential-harvesting pages capture the password immediately; session tokens may also be stolen.",
            "Critical",
            "Identity team approval required",
        )
    if {"CNT-004", "CNT-005"} & rule_ids:
        add(
            "Alert the finance team and verify any payment or bank-detail change request out of band before "
            "any funds move.",
            "Business email compromise targets payment redirection; out-of-band verification is the control "
            "that stops it.",
            "Critical",
        )
    if severity in ("High", "Critical"):
        add(
            "Escalate the case to L2 SOC with the generated incident report attached.",
            "The evidence meets the threshold for escalation under standard L1 triage criteria.",
            "High",
            "Escalation per runbook",
        )
    if risk.get("confidence") in ("Low", "Very Low"):
        add(
            "Close the evidence gaps listed in the report's limitations before taking irreversible action.",
            "Acting on low-confidence evidence risks both false positives and missed compromise.",
            "High",
        )
    if "correlation" in categories:
        add(
            "Link this case to the earlier investigations that share indicators and track them as one campaign.",
            "Campaign-level tracking avoids duplicated triage and reveals targeting patterns.",
            "Medium",
        )
    if severity in ("Informational", "Low") and not categories:
        add(
            "No containment action is indicated. Record the assessment and close the case if the analyst agrees.",
            "No indicators of compromise were found in the available evidence.",
            "Routine",
            "Analyst decision",
        )

    return {
        "severity": severity,
        "analyst_verdict": analyst_verdict,
        "human_approval_notice": HUMAN_APPROVAL_NOTICE,
        "prohibited_automation": [
            "Automatic deletion of mail",
            "Automatic IP or domain blocking",
            "Automatic firewall changes",
            "Automatic account disablement",
        ],
        "recommendations": recommendations,
    }
