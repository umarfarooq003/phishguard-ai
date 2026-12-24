"""Agent 2 - header and authentication review."""
from __future__ import annotations

from typing import Any, Dict

from app.ai.agents.base import (
    AgentOutput,
    confidence_from,
    describe,
    findings_by_category,
    refs_of,
    validate_citations,
)

NAME = "header_analysis_agent"
ROLE = "Reviews sender identity, authentication results and delivery-path consistency."

PROMPT = """You are a SOC header-analysis agent. Review the evidence pack's header,
sender and authentication findings. Never claim that cryptographic DKIM
verification was performed - the platform only parses recorded results. Cite
only finding_ref values from the pack. Return the same JSON schema as the other
agents.
"""


def run_fallback(evidence: Dict[str, Any]) -> AgentOutput:
    relevant = findings_by_category(evidence, "header", "sender", "authentication")
    auth = evidence.get("authentication", {}) or {}
    observations = describe(relevant)
    hypotheses = []

    spf = auth.get("spf", "unknown")
    dkim = auth.get("dkim", "unknown")
    dmarc = auth.get("dmarc", "unknown")
    observations.insert(0, f"Authentication as recorded by the receiving server: SPF={spf}, DKIM={dkim}, DMARC={dmarc}.")
    observations.append(
        "These verdicts were read from headers; PhishGuard AI did not re-verify the DKIM signature."
    )

    rule_ids = {f.get("rule_id") for f in relevant}
    if dmarc == "fail" or "AUTH-006" in rule_ids:
        hypotheses.append(
            {
                "hypothesis": "The visible sender domain was spoofed.",
                "basis": "DMARC was recorded as fail, meaning neither SPF nor DKIM aligned with the From domain.",
            }
        )
    elif spf in ("fail", "softfail"):
        hypotheses.append(
            {
                "hypothesis": "The sending host was not authorised for the envelope domain; spoofing or "
                              "forwarding both remain possible.",
                "basis": f"SPF was recorded as {spf}.",
            }
        )
    if "SND-002" in rule_ids:
        hypotheses.append(
            {
                "hypothesis": "Replies were deliberately redirected to attacker-controlled infrastructure.",
                "basis": "The Reply-To domain differs from the From domain.",
            }
        )
    if {"SND-003", "SND-004", "SND-005"} & rule_ids:
        hypotheses.append(
            {
                "hypothesis": "The display name is impersonating a trusted brand or internal function.",
                "basis": "Display-name impersonation indicators were raised.",
            }
        )
    if dmarc == "unknown" and spf == "unknown":
        observations.append(
            "No authentication results were available, so sender authenticity could not be assessed from "
            "the headers. This is a gap in the evidence, not a negative finding."
        )

    summary = (
        f"{len(relevant)} header/sender/authentication indicator(s) raised. "
        f"Recorded authentication: SPF={spf}, DKIM={dkim}, DMARC={dmarc}."
    )
    output = AgentOutput(
        agent=NAME, role=ROLE, summary=summary, observations=observations, hypotheses=hypotheses,
        cited_findings=refs_of(relevant),
        recommendations=(
            ["Check the mail gateway logs for other messages from the same sending infrastructure."]
            if relevant else []
        ),
        confidence=confidence_from(relevant),
    )
    return validate_citations(output, evidence)
