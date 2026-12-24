"""Shared contract for PhishGuard investigation agents.

Every agent returns an :class:`AgentOutput`. Two invariants are enforced for all
agents, in both LLM and fallback mode:

1. **Citations are validated.** Any finding reference an agent emits that does
   not exist in the evidence pack is dropped and recorded in
   ``invalid_citations``. An agent therefore cannot invent evidence.
2. **Hypotheses are labelled.** Anything that is interpretation rather than
   observation goes in ``hypotheses`` and is rendered as AI-generated.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


@dataclass
class AgentOutput:
    agent: str
    role: str
    engine: str = "rule_based_fallback"
    summary: str = ""
    observations: List[str] = field(default_factory=list)
    hypotheses: List[Dict[str, str]] = field(default_factory=list)
    cited_findings: List[str] = field(default_factory=list)
    invalid_citations: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    confidence: str = "Low"
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent": self.agent,
            "role": self.role,
            "engine": self.engine,
            "summary": self.summary,
            "observations": self.observations,
            "hypotheses": self.hypotheses,
            "cited_findings": self.cited_findings,
            "invalid_citations": self.invalid_citations,
            "recommendations": self.recommendations,
            "confidence": self.confidence,
            "error": self.error,
        }


def valid_refs(evidence: Dict[str, Any]) -> Set[str]:
    refs = {f.get("finding_ref") for f in evidence.get("findings", []) if f.get("finding_ref")}
    refs.add("ML-001")  # the ML score is a legitimate, system-generated reference
    return {r for r in refs if r}


def validate_citations(output: AgentOutput, evidence: Dict[str, Any]) -> AgentOutput:
    """Strip any citation the evidence pack does not contain."""
    allowed = valid_refs(evidence)
    kept: List[str] = []
    rejected: List[str] = []
    for ref in output.cited_findings:
        (kept if ref in allowed else rejected).append(ref)
    output.cited_findings = sorted(set(kept))
    output.invalid_citations = sorted(set(rejected))
    if rejected:
        output.error = (output.error + " | " if output.error else "") + (
            f"Dropped {len(rejected)} citation(s) that do not match any finding reference."
        )
    return output


def findings_by_category(evidence: Dict[str, Any], *categories: str) -> List[Dict[str, Any]]:
    wanted = set(categories)
    return [f for f in evidence.get("findings", []) if f.get("category") in wanted]


def refs_of(findings: List[Dict[str, Any]]) -> List[str]:
    return [f["finding_ref"] for f in findings if f.get("finding_ref")]


def describe(findings: List[Dict[str, Any]], limit: int = 6) -> List[str]:
    lines: List[str] = []
    for finding in findings[:limit]:
        ref = finding.get("finding_ref", "F-???")
        lines.append(f"[{ref}] {finding.get('title')} - evidence: {str(finding.get('evidence'))[:180]}")
    if len(findings) > limit:
        lines.append(f"(+{len(findings) - limit} further finding(s) of this type)")
    return lines


def confidence_from(findings: List[Dict[str, Any]]) -> str:
    if not findings:
        return "Low"
    confirmed = [f for f in findings if f.get("evidence_status") == "confirmed"]
    strong = [f for f in confirmed if float(f.get("weight", 0)) >= 14]
    if strong and len(confirmed) >= 2:
        return "High"
    if confirmed:
        return "Medium"
    return "Low"
