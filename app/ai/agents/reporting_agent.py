"""Agent 6 - SOC reporting agent."""
from __future__ import annotations

from typing import Any, Dict, List

from app.ai.agents.base import AgentOutput, validate_citations

NAME = "reporting_agent"
ROLE = "Produces the investigation summary, a suggested severity and analyst recommendations."

PROMPT = """You are a SOC reporting agent. Write a concise investigation summary for
an L1 analyst's incident report using ONLY the evidence pack and the other
agents' outputs. Suggest a severity but state clearly that the final decision is
the analyst's. Mark every interpretation as a hypothesis.
"""

SEVERITY_ORDER = ["Informational", "Low", "Medium", "High", "Critical"]


def run_fallback(evidence: Dict[str, Any], agent_outputs: List[Dict[str, Any]] | None = None) -> AgentOutput:
    risk = evidence.get("risk", {}) or {}
    findings = evidence.get("findings", [])
    email = evidence.get("email", {})
    agent_outputs = agent_outputs or []

    confirmed = [f for f in findings if f.get("evidence_status") == "confirmed"]
    suspicious = [f for f in findings if f.get("evidence_status") == "suspicious"]
    unverified = [f for f in findings if f.get("evidence_status") == "unverified"]

    top = sorted(findings, key=lambda f: float(f.get("weight", 0)), reverse=True)[:5]
    observations = [
        f"Risk score {risk.get('risk_score')}/100, severity {risk.get('severity')}, "
        f"verdict {risk.get('verdict')}, confidence {risk.get('confidence')}.",
        f"Evidence quality: {len(confirmed)} confirmed, {len(suspicious)} suspicious, "
        f"{len(unverified)} unverified indicator(s).",
    ]
    observations.extend(
        f"[{f.get('finding_ref')}] {f.get('title')} (weight {f.get('weight')}, {f.get('evidence_status')})"
        for f in top
    )

    collected_hypotheses: List[Dict[str, str]] = []
    for output in agent_outputs:
        for hypothesis in output.get("hypotheses", []):
            if hypothesis not in collected_hypotheses:
                collected_hypotheses.append(hypothesis)

    summary = (
        f"Email '{(email.get('subject') or '(no subject)')[:100]}' from "
        f"{email.get('from_address') or 'unknown sender'} was assessed with {len(findings)} indicator(s) "
        f"across {len({f.get('category') for f in findings})} evidence categories. "
        f"The scoring engine assigned {risk.get('risk_score')}/100 ({risk.get('severity')}) with "
        f"{risk.get('confidence')} confidence, giving a working verdict of '{risk.get('verdict')}'. "
        "This is a tool-generated assessment: the incident decision belongs to the analyst."
    )

    recommendations: List[str] = []
    severity = risk.get("severity", "Informational")
    if severity in ("High", "Critical"):
        recommendations.append("Escalate to L2 SOC with this report attached.")
        recommendations.append("Search the mail gateway for other recipients of the same campaign.")
    if severity in ("Medium", "High", "Critical"):
        recommendations.append("Quarantine the message pending the analyst decision, following the change process.")
    if any(f.get("category") == "attachment" for f in findings):
        recommendations.append("Detonate the attachment in an isolated sandbox - never on a production endpoint.")
    if any(f.get("category") == "url" for f in findings):
        recommendations.append("Check proxy/DNS telemetry for recipients who contacted the extracted hostnames.")
    if risk.get("confidence") in ("Low", "Very Low"):
        recommendations.append(
            "Close the evidence gaps listed under limitations before deciding; the current confidence is low."
        )
    recommendations.append("Record the analyst's own verdict and reasoning on the case before closing it.")

    return validate_citations(
        AgentOutput(
            agent=NAME, role=ROLE, summary=summary, observations=observations,
            hypotheses=collected_hypotheses,
            cited_findings=[f.get("finding_ref") for f in top if f.get("finding_ref")],
            recommendations=recommendations,
            confidence=risk.get("confidence", "Low"),
        ),
        evidence,
    )


def suggest_severity(risk: Dict[str, Any]) -> str:
    severity = risk.get("severity", "Informational")
    return severity if severity in SEVERITY_ORDER else "Informational"
