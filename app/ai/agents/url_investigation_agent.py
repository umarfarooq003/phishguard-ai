"""Agent 3 - URL investigation (uses local analysis only; never browses)."""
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

NAME = "url_investigation_agent"
ROLE = "Explains suspicious URL characteristics using existing local analysis; never visits a URL."

PROMPT = """You are a SOC URL-investigation agent. Work ONLY from the static URL
analysis in the evidence pack. You have no browsing capability and must not
claim to have visited any URL. Cite only finding_ref values from the pack.
"""


def run_fallback(evidence: Dict[str, Any]) -> AgentOutput:
    relevant = findings_by_category(evidence, "url", "domain")
    urls = evidence.get("urls", [])
    observations = describe(relevant)
    hypotheses = []

    if urls:
        top = sorted(urls, key=lambda u: u.get("risk_points", 0), reverse=True)[:3]
        for item in top:
            observations.append(
                f"{item.get('defanged_url')} - {len(item.get('risk_indicators', []))} static indicator(s), "
                f"{item.get('risk_points', 0)} risk points, host {item.get('registered_domain') or 'unknown'}."
            )
    else:
        observations.append("No URLs were present in the message body.")

    rule_ids = {f.get("rule_id") for f in relevant}
    if {"URL-008", "URL-007", "URL-009"} & rule_ids:
        hypotheses.append(
            {
                "hypothesis": "At least one link uses a lookalike or brand-abusing hostname to pass a quick "
                              "visual check.",
                "basis": "Lookalike/punycode/brand-in-subdomain indicators were raised on the extracted URLs.",
            }
        )
    if "URL-020" in rule_ids:
        hypotheses.append(
            {
                "hypothesis": "The message hides its real destination behind trusted-looking link text.",
                "basis": "Displayed link text does not match the href destination.",
            }
        )
    if {"URL-003", "URL-018"} & rule_ids:
        hypotheses.append(
            {
                "hypothesis": "A link points directly at attacker infrastructure or a payload download.",
                "basis": "A bare-IP host or a direct executable/archive link was detected.",
            }
        )
    if "URL-006" in rule_ids:
        observations.append(
            "A URL shortener was used, so the final destination is unknown without an explicit, "
            "analyst-approved redirect investigation."
        )

    redirects = evidence.get("redirect_analyses") or []
    for chain in redirects:
        observations.append(
            f"Analyst-requested redirect check on {chain.get('defanged_start_url')}: "
            f"{len(chain.get('hops', []))} hop(s), final status {chain.get('final_status')}."
        )

    summary = f"{len(urls)} URL(s) analysed statically; {len(relevant)} URL/domain indicator(s) raised."
    output = AgentOutput(
        agent=NAME, role=ROLE, summary=summary, observations=observations, hypotheses=hypotheses,
        cited_findings=refs_of(relevant),
        recommendations=(
            [
                "Search proxy and DNS logs for recipients who contacted the extracted hostnames.",
                "If the destination must be confirmed, detonate the URL in an isolated sandbox rather than "
                "on a production host.",
            ]
            if relevant else []
        ),
        confidence=confidence_from(relevant),
    )
    return validate_citations(output, evidence)
