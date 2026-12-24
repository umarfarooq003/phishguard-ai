"""Agent 4 - threat-intelligence correlation."""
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

NAME = "threat_intel_agent"
ROLE = "Reviews optional reputation results and separates known reputation data from assumptions."

PROMPT = """You are a SOC threat-intelligence agent. Distinguish clearly between
(a) reputation data actually returned by a source, (b) indicators that were never
queried, and (c) your own inference. Never present an un-queried indicator as
clean. Cite only finding_ref values from the pack.
"""


def run_fallback(evidence: Dict[str, Any]) -> AgentOutput:
    relevant = findings_by_category(evidence, "threat_intel", "correlation")
    enrichment = evidence.get("threat_intel") or {}
    observations = describe(relevant)
    hypotheses = []

    if not enrichment or not enrichment.get("consent_granted"):
        observations.append(
            "No external threat-intelligence lookup was performed for this email, so the reputation of its "
            "indicators is UNKNOWN - not clean."
        )
    else:
        summary = enrichment.get("summary", {})
        observations.append(
            f"Lookups performed: {summary.get('queried', 0)}; malicious={summary.get('malicious', 0)}, "
            f"suspicious={summary.get('suspicious', 0)}, clean={summary.get('clean', 0)}, "
            f"unknown={summary.get('unknown', 0)}, errors={summary.get('errors', 0)}."
        )
        for result in (enrichment.get("results") or [])[:5]:
            if result.get("status") == "ok" and result.get("verdict") in ("malicious", "suspicious"):
                observations.append(
                    f"{result.get('source')} reported '{result.get('verdict')}' for "
                    f"{result.get('indicator_type')} {str(result.get('indicator'))[:70]} "
                    f"(looked up {result.get('looked_up_at')})."
                )
        excluded = enrichment.get("excluded_indicators") or []
        if excluded:
            observations.append(
                f"{len(excluded)} indicator(s) were deliberately excluded from public queries "
                "(private, reserved or documentation values)."
            )

    history = evidence.get("history_matches") or []
    if history:
        observations.append(
            f"{len(history)} indicator(s) from this email were already seen in earlier investigations."
        )
        hypotheses.append(
            {
                "hypothesis": "This email belongs to a campaign rather than being an isolated message.",
                "basis": "Indicator overlap with previously investigated emails in the local case history.",
            }
        )

    if any(f.get("rule_id") == "TI-001" for f in relevant):
        hypotheses.append(
            {
                "hypothesis": "The sending or hosting infrastructure is known-bad.",
                "basis": "An external source returned a malicious verdict for at least one indicator.",
            }
        )

    output = AgentOutput(
        agent=NAME, role=ROLE,
        summary=f"{len(relevant)} intelligence/correlation indicator(s); "
                f"external lookups {'performed' if enrichment.get('consent_granted') else 'not performed'}.",
        observations=observations, hypotheses=hypotheses, cited_findings=refs_of(relevant),
        recommendations=(
            ["Submit the extracted indicators to the organisation's own intelligence platform for a "
             "second opinion before blocking."]
            if relevant else []
        ),
        confidence=confidence_from(relevant),
    )
    return validate_citations(output, evidence)
