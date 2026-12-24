"""Agent 5 - ATT&CK mapping review."""
from __future__ import annotations

from typing import Any, Dict

from app.ai.agents.base import AgentOutput, validate_citations

NAME = "mitre_agent"
ROLE = "Explains which ATT&CK techniques the evidence supports and where it does not."

PROMPT = """You are a SOC ATT&CK-mapping agent. Only discuss techniques already
present in the evidence pack's mitre_mappings, which the deterministic mapper
produced from findings. Do not add techniques. Explain relevance and state
uncertainty explicitly.
"""


def run_fallback(evidence: Dict[str, Any]) -> AgentOutput:
    mappings = evidence.get("mitre_mappings") or []
    observations = []
    cited = []
    hypotheses = []

    for mapping in mappings:
        refs = mapping.get("supporting_findings", [])
        cited.extend(refs)
        observations.append(
            f"{mapping['technique_id']} ({mapping['technique_name']}, {mapping['tactic']}) - "
            f"confidence {mapping['confidence']}; supported by {', '.join(refs) or 'no reference'}. "
            f"{mapping.get('explanation', '')}"
        )
        if mapping["confidence"] == "Low":
            hypotheses.append(
                {
                    "hypothesis": f"{mapping['technique_id']} may apply, but the supporting evidence is weak.",
                    "basis": mapping.get("explanation", ""),
                }
            )

    if not mappings:
        observations.append(
            "No ATT&CK technique was mapped: the available findings do not specifically support any "
            "technique. A suspicious-looking email is not by itself grounds for a mapping."
        )

    output = AgentOutput(
        agent=NAME, role=ROLE,
        summary=f"{len(mappings)} ATT&CK technique(s) mapped from the available evidence.",
        observations=observations, hypotheses=hypotheses, cited_findings=cited,
        recommendations=(
            ["Use the mapped techniques to select detection content and hunting queries for this campaign."]
            if mappings else []
        ),
        confidence="Medium" if mappings else "Low",
    )
    return validate_citations(output, evidence)
