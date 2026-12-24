"""MODULE 3 - SPF / DKIM / DMARC analysis.

IMPORTANT HONESTY CONSTRAINT
----------------------------
This module parses authentication results that a receiving mail server already
recorded in the headers. It does **not** perform cryptographic DKIM signature
verification and it does not re-evaluate SPF for the original connecting IP.
Anything it reports is "as recorded by the receiving infrastructure"; when no
such header exists the result is ``unknown``, never ``fail``.

The optional DNS checks describe how a domain is *configured today*. They say
nothing about whether this particular message passed authentication.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from app.email_analysis.parser import ParsedEmail, address_domain
from app.utils.logging import get_logger

logger = get_logger("email.auth")

VALID_SPF = ("pass", "fail", "softfail", "neutral", "none", "temperror", "permerror")
VALID_DKIM = ("pass", "fail", "none", "policy", "neutral", "temperror", "permerror")
VALID_DMARC = ("pass", "fail", "none", "bestguesspass", "temperror", "permerror")

_MECH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z]+)", re.IGNORECASE)
_HEADER_D_RE = re.compile(r"header\.d\s*=\s*([A-Za-z0-9.\-_]+)", re.IGNORECASE)
_HEADER_FROM_RE = re.compile(r"header\.from\s*=\s*([A-Za-z0-9.\-_@]+)", re.IGNORECASE)
_SMTP_MAILFROM_RE = re.compile(r"smtp\.mailfrom\s*=\s*([A-Za-z0-9.\-_@]+)", re.IGNORECASE)


def _finding(rule_id: str, title: str, description: str, evidence: str, severity: str,
             weight: int, status: str = "confirmed") -> Dict[str, Any]:
    return {
        "rule_id": rule_id,
        "category": "authentication",
        "title": title,
        "description": description,
        "evidence": evidence,
        "severity_hint": severity,
        "weight": weight,
        "evidence_status": status,
        "source_engine": "rules",
    }


def _normalise(result: Optional[str], allowed: tuple) -> str:
    if not result:
        return "unknown"
    value = result.strip().lower()
    return value if value in allowed else "unknown"


def parse_authentication_results(parsed: ParsedEmail) -> Dict[str, Any]:
    """Read SPF/DKIM/DMARC verdicts from Authentication-Results / Received-SPF."""
    auth_headers = parsed.header_values("Authentication-Results")
    arc_headers = parsed.header_values("ARC-Authentication-Results")
    spf_headers = parsed.header_values("Received-SPF")

    combined = " ; ".join(auth_headers + arc_headers)

    results: Dict[str, Any] = {
        "spf": "unknown",
        "dkim": "unknown",
        "dmarc": "unknown",
        "dkim_signing_domain": None,
        "header_from_in_auth": None,
        "smtp_mailfrom": None,
        "source_headers": {
            "authentication_results": auth_headers[:3],
            "arc_authentication_results": arc_headers[:3],
            "received_spf": spf_headers[:3],
        },
        "verification_method": "header-parsing-only",
        "cryptographic_verification_performed": False,
        "dkim_signature_header_present": bool(parsed.header_values("DKIM-Signature")),
    }

    for mechanism, verdict in _MECH_RE.findall(combined):
        key = mechanism.lower()
        if key == "spf":
            results["spf"] = _normalise(verdict, VALID_SPF)
        elif key == "dkim" and results["dkim"] == "unknown":
            results["dkim"] = _normalise(verdict, VALID_DKIM)
        elif key == "dmarc":
            results["dmarc"] = _normalise(verdict, VALID_DMARC)

    # Received-SPF is authoritative for SPF when Authentication-Results is absent.
    if results["spf"] == "unknown" and spf_headers:
        first_word = spf_headers[0].strip().split()[0] if spf_headers[0].strip() else ""
        results["spf"] = _normalise(first_word, VALID_SPF)

    d_match = _HEADER_D_RE.search(combined)
    if d_match:
        results["dkim_signing_domain"] = d_match.group(1).lower().rstrip(".")
    elif results["dkim_signature_header_present"]:
        sig = parsed.header_values("DKIM-Signature")[0]
        sig_d = re.search(r"\bd\s*=\s*([A-Za-z0-9.\-_]+)", sig)
        if sig_d:
            results["dkim_signing_domain"] = sig_d.group(1).lower().rstrip(".")

    hf_match = _HEADER_FROM_RE.search(combined)
    if hf_match:
        results["header_from_in_auth"] = hf_match.group(1).lower()

    mf_match = _SMTP_MAILFROM_RE.search(combined)
    if mf_match:
        results["smtp_mailfrom"] = mf_match.group(1).lower()

    return results


def evaluate_alignment(parsed: ParsedEmail, results: Dict[str, Any]) -> Dict[str, Any]:
    """Assess DKIM/SPF alignment with the From domain where data permits."""
    from_domain = parsed.from_domain
    alignment: Dict[str, Any] = {
        "from_domain": from_domain,
        "dkim_aligned": None,
        "spf_aligned": None,
        "note": "Alignment is only evaluated when the relevant identifiers are present in the headers.",
    }
    if not from_domain:
        return alignment

    signing = results.get("dkim_signing_domain")
    if signing:
        alignment["dkim_aligned"] = signing == from_domain or from_domain.endswith("." + signing) or signing.endswith("." + from_domain)

    mailfrom = results.get("smtp_mailfrom") or parsed.return_path
    mailfrom_domain = address_domain(mailfrom) if mailfrom and "@" in str(mailfrom) else (mailfrom or None)
    if mailfrom_domain:
        mailfrom_domain = str(mailfrom_domain).lower().rstrip(".")
        alignment["spf_aligned"] = (
            mailfrom_domain == from_domain
            or from_domain.endswith("." + mailfrom_domain)
            or mailfrom_domain.endswith("." + from_domain)
        )
        alignment["spf_identity"] = mailfrom_domain
    return alignment


def analyze_authentication(parsed: ParsedEmail) -> Dict[str, Any]:
    results = parse_authentication_results(parsed)
    alignment = evaluate_alignment(parsed, results)
    findings: List[Dict[str, Any]] = []

    spf, dkim, dmarc = results["spf"], results["dkim"], results["dmarc"]

    if spf in ("fail", "softfail"):
        findings.append(
            _finding(
                "AUTH-001",
                f"SPF recorded as {spf} by the receiving mail server",
                "SPF checks whether the sending IP is authorised to send for the envelope domain. A "
                "fail/softfail means the receiving server judged the sending host unauthorised, which "
                "is consistent with spoofing or with mail forwarded through an intermediary.",
                f"Authentication-Results / Received-SPF reports spf={spf}",
                "High" if spf == "fail" else "Medium",
                18 if spf == "fail" else 10,
            )
        )
    elif spf == "none":
        findings.append(
            _finding(
                "AUTH-002",
                "Sender domain publishes no SPF policy",
                "With no SPF record the receiving server cannot judge whether the sending host was "
                "authorised. It weakens the evidence available rather than proving abuse.",
                "spf=none",
                "Low",
                5,
                status="unverified",
            )
        )
    elif spf == "unknown":
        findings.append(
            _finding(
                "AUTH-003",
                "SPF result unavailable in the headers",
                "No Authentication-Results or Received-SPF header was found, so SPF status is unknown. "
                "This application does not re-evaluate SPF itself.",
                "No SPF result header present",
                "Informational",
                3,
                status="unverified",
            )
        )

    if dkim == "fail":
        findings.append(
            _finding(
                "AUTH-004",
                "DKIM recorded as fail by the receiving mail server",
                "A DKIM failure means the signature did not validate against the signing domain's public "
                "key as checked at delivery time - the message body or headers were altered in transit, "
                "or the signature was forged.",
                "Authentication-Results reports dkim=fail",
                "High",
                16,
            )
        )
    elif dkim in ("none", "unknown") and not results["dkim_signature_header_present"]:
        findings.append(
            _finding(
                "AUTH-005",
                "Message carries no DKIM signature",
                "An unsigned message cannot be cryptographically attributed to the sending domain. Many "
                "legitimate internal systems still send unsigned mail.",
                "No DKIM-Signature header and no dkim= result",
                "Low",
                5,
                status="unverified",
            )
        )

    if dmarc == "fail":
        findings.append(
            _finding(
                "AUTH-006",
                "DMARC recorded as fail by the receiving mail server",
                "DMARC failure means neither SPF nor DKIM aligned with the visible From domain. This is "
                "the strongest header-level evidence of domain spoofing.",
                "Authentication-Results reports dmarc=fail",
                "Critical",
                22,
            )
        )
    elif dmarc == "unknown":
        findings.append(
            _finding(
                "AUTH-007",
                "DMARC result unavailable in the headers",
                "No DMARC verdict was recorded, so alignment with the From domain cannot be confirmed "
                "from the headers alone.",
                "No dmarc= result present",
                "Informational",
                3,
                status="unverified",
            )
        )

    if alignment.get("dkim_aligned") is False:
        findings.append(
            _finding(
                "AUTH-008",
                "DKIM signing domain is not aligned with the From domain",
                "The message was signed by a domain unrelated to the visible sender. Relaxed alignment "
                "or a legitimate third-party sending platform can explain this, but combined with other "
                "indicators it supports an impersonation hypothesis.",
                f"DKIM d={results.get('dkim_signing_domain')} vs From domain {alignment.get('from_domain')}",
                "Medium",
                9,
            )
        )

    if alignment.get("spf_aligned") is False:
        findings.append(
            _finding(
                "AUTH-009",
                "SPF identity is not aligned with the From domain",
                "The envelope sender used for SPF belongs to a different domain than the visible From "
                "address, so even an SPF pass does not vouch for the displayed sender.",
                f"SPF identity '{alignment.get('spf_identity')}' vs From domain '{alignment.get('from_domain')}'",
                "Medium",
                9,
            )
        )

    summary = {
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
        "all_pass": spf == "pass" and dkim == "pass" and dmarc == "pass",
        "any_fail": "fail" in (spf, dkim, dmarc),
        "evidence_note": (
            "Results were read from headers written by the receiving mail infrastructure. "
            "PhishGuard AI did not perform cryptographic DKIM verification or re-evaluate SPF."
        ),
    }
    return {"observations": {**results, "alignment": alignment, "summary": summary}, "findings": findings}


def check_domain_authentication_dns(domain: str, timeout: float = 5.0) -> Dict[str, Any]:
    """OPTIONAL: read a domain's current SPF/DMARC/MX configuration from DNS.

    This is an explicit analyst action. It reports how the domain is configured
    *now* and proves nothing about an individual message.
    """
    report: Dict[str, Any] = {
        "domain": domain,
        "checked": False,
        "spf_record": None,
        "spf_policy": None,
        "dmarc_record": None,
        "dmarc_policy": None,
        "mx_records": [],
        "errors": [],
        "disclaimer": (
            "DNS configuration describes the domain's current published policy. It does NOT show "
            "whether this specific email passed SPF, DKIM or DMARC."
        ),
    }
    try:
        import dns.resolver  # type: ignore
    except ImportError:
        report["errors"].append("dnspython is not installed; DNS checks are unavailable.")
        return report

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    report["checked"] = True

    try:
        for rdata in resolver.resolve(domain, "TXT"):
            text = b"".join(rdata.strings).decode("utf-8", errors="replace") if hasattr(rdata, "strings") else str(rdata)
            if text.lower().startswith("v=spf1"):
                report["spf_record"] = text
                match = re.search(r"\s([-~?+])all\b", text)
                qualifier = match.group(1) if match else None
                report["spf_policy"] = {
                    "-": "hardfail (-all)",
                    "~": "softfail (~all)",
                    "?": "neutral (?all)",
                    "+": "pass-all (+all) - permits any sender",
                }.get(qualifier, "no explicit all mechanism")
    except Exception as exc:
        report["errors"].append(f"SPF TXT lookup failed: {exc}")

    try:
        for rdata in resolver.resolve(f"_dmarc.{domain}", "TXT"):
            text = b"".join(rdata.strings).decode("utf-8", errors="replace") if hasattr(rdata, "strings") else str(rdata)
            if text.lower().startswith("v=dmarc1"):
                report["dmarc_record"] = text
                policy_match = re.search(r"\bp\s*=\s*(none|quarantine|reject)", text, re.IGNORECASE)
                report["dmarc_policy"] = policy_match.group(1).lower() if policy_match else "unspecified"
    except Exception as exc:
        report["errors"].append(f"DMARC TXT lookup failed: {exc}")

    try:
        report["mx_records"] = sorted(
            str(rdata.exchange).rstrip(".") for rdata in resolver.resolve(domain, "MX")
        )
    except Exception as exc:
        report["errors"].append(f"MX lookup failed: {exc}")

    return report
