"""MODULE 7 - IOC correlation across the current email and the case history."""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.models import IOCIndicator
from app.url_analysis.typosquatting import registrable_domain


def correlate_within_email(iocs: List[Dict[str, Any]],
                           findings: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Group IOCs by type and infrastructure, and attach related finding refs."""
    by_type: Dict[str, List[str]] = defaultdict(list)
    for ioc in iocs:
        by_type[ioc["ioc_type"]].append(ioc["value"])

    domain_clusters: Dict[str, List[str]] = defaultdict(list)
    for value in by_type.get("domain", []):
        registrable = registrable_domain(value)
        if registrable:
            domain_clusters[registrable].append(value)
    for value in by_type.get("url", []):
        from urllib.parse import urlsplit

        host = urlsplit(value).hostname or ""
        registrable = registrable_domain(host)
        if registrable:
            domain_clusters[registrable].append(value)

    finding_refs_by_category: Dict[str, List[str]] = defaultdict(list)
    for finding in findings or []:
        ref = finding.get("finding_ref")
        if ref:
            finding_refs_by_category[finding.get("category", "other")].append(ref)

    for ioc in iocs:
        related = set(ioc.get("related_findings") or [])
        if ioc["ioc_type"] in ("url", "domain"):
            related.update(finding_refs_by_category.get("url", []))
            related.update(finding_refs_by_category.get("domain", []))
        if ioc["ioc_type"] in ("sha256", "md5", "filename") and ioc.get("source_location", "").startswith("attachment"):
            related.update(finding_refs_by_category.get("attachment", []))
        if ioc["ioc_type"] == "email":
            related.update(finding_refs_by_category.get("sender", []))
            related.update(finding_refs_by_category.get("header", []))
        ioc["related_findings"] = sorted(related)

    return {
        "counts": {ioc_type: len(values) for ioc_type, values in by_type.items()},
        "total": len(iocs),
        "infrastructure_clusters": {
            domain: sorted(set(values)) for domain, values in domain_clusters.items() if len(set(values)) > 1
        },
        "distinct_registrable_domains": sorted(domain_clusters.keys()),
    }


def correlate_with_history(session: Session, iocs: List[Dict[str, Any]],
                           current_email_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Find IOCs from this email that were already seen in earlier investigations."""
    matches: List[Dict[str, Any]] = []
    for ioc in iocs:
        stmt = (
            select(IOCIndicator.email_id, func.count(IOCIndicator.id))
            .where(IOCIndicator.value == ioc["value"], IOCIndicator.ioc_type == ioc["ioc_type"])
            .group_by(IOCIndicator.email_id)
        )
        rows = session.execute(stmt).all()
        other_emails = [email_id for email_id, _ in rows if email_id != current_email_id]
        if other_emails:
            matches.append(
                {
                    "ioc_type": ioc["ioc_type"],
                    "value": ioc["value"],
                    "defanged_value": ioc.get("defanged_value"),
                    "previously_seen_in_emails": other_emails,
                    "occurrence_count": len(other_emails),
                }
            )
    return matches


def build_campaign_findings(history_matches: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not history_matches:
        return []
    top = sorted(history_matches, key=lambda m: m["occurrence_count"], reverse=True)[:3]
    evidence = "; ".join(f"{m['ioc_type']}={m.get('defanged_value') or m['value']} "
                         f"(seen in {m['occurrence_count']} other email(s))" for m in top)
    return [
        {
            "rule_id": "IOC-001",
            "category": "correlation",
            "title": "Indicators overlap with previously investigated emails",
            "description": "One or more indicators from this email already appear in the case history, "
                           "which suggests a campaign rather than an isolated message.",
            "evidence": evidence[:500],
            "severity_hint": "Medium",
            "weight": 10,
            "evidence_status": "confirmed",
            "source_engine": "rules",
        }
    ]
