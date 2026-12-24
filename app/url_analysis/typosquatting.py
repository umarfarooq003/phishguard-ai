"""Lookalike / typosquatting detection for domains (MODULE 4 & 5)."""
from __future__ import annotations

import unicodedata
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple

POPULAR_DOMAINS: Tuple[str, ...] = (
    "microsoft.com", "microsoftonline.com", "office.com", "office365.com", "outlook.com", "live.com",
    "google.com", "gmail.com", "googlemail.com", "youtube.com", "drive.google.com",
    "apple.com", "icloud.com", "amazon.com", "amazonaws.com", "paypal.com", "netflix.com",
    "facebook.com", "instagram.com", "whatsapp.com", "linkedin.com", "twitter.com", "x.com",
    "dropbox.com", "docusign.com", "adobe.com", "salesforce.com", "zoom.us", "slack.com",
    "github.com", "gitlab.com", "atlassian.com", "okta.com", "cloudflare.com",
    "dhl.com", "fedex.com", "ups.com", "usps.com", "hsbc.com", "chase.com", "wellsfargo.com",
    "bankofamerica.com", "citibank.com", "barclays.co.uk", "santander.com", "hdfcbank.com",
    "meezanbank.com", "hbl.com", "ubldigital.com", "nadra.gov.pk", "fbr.gov.pk",
)

# Characters frequently substituted to build lookalikes. The mapping is
# deliberately one-directional (substitute -> canonical letter): a two-way map
# such as l<->i would cycle and destroy the very brand names being matched.
HOMOGLYPHS = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "6": "g", "7": "t", "8": "b", "9": "g",
}
MULTI_CHAR_HOMOGLYPHS = {"rn": "m", "vv": "w", "cl": "d"}

CYRILLIC_LOOKALIKES = set("аеорсхуіјԁӏ")


def levenshtein(a: str, b: str, max_distance: int = 4) -> int:
    """Iterative Levenshtein distance with early exit."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > max_distance:
        return max_distance + 1
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        current = [i]
        for j, cb in enumerate(b, start=1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        if min(current) > max_distance:
            return max_distance + 1
        previous = current
    return previous[-1]


@lru_cache(maxsize=1)
def _extractor():
    """A tldextract instance that NEVER touches the network.

    ``suffix_list_urls=()`` forces use of the public-suffix snapshot bundled with
    the package, which matters on an air-gapped SOC workstation: without it
    tldextract tries to fetch publicsuffix.org on first use.
    """
    try:
        import tldextract  # type: ignore

        return tldextract.TLDExtract(suffix_list_urls=(), fallback_to_snapshot=True)
    except Exception:
        return None


def registrable_domain(domain: str) -> str:
    """Best-effort registrable domain. Uses the offline tldextract snapshot."""
    domain = (domain or "").strip().strip(".").lower()
    if not domain:
        return ""
    extractor = _extractor()
    if extractor is not None:
        try:
            extracted = extractor(domain)
            if extracted.domain and extracted.suffix:
                return f"{extracted.domain}.{extracted.suffix}"
        except Exception:
            pass
    parts = domain.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def contains_punycode(domain: str) -> bool:
    return any(label.startswith("xn--") for label in (domain or "").lower().split("."))


def decode_punycode(domain: str) -> Optional[str]:
    if not contains_punycode(domain):
        return None
    try:
        return domain.encode("ascii").decode("idna")
    except Exception:
        return None


def contains_mixed_scripts(domain: str) -> bool:
    """True when a label mixes Latin with another script (homograph attack)."""
    for label in (domain or "").split("."):
        if label.startswith("xn--"):
            decoded = decode_punycode(label)
            label = decoded or label
        scripts = set()
        for ch in label:
            if not ch.isalpha():
                continue
            try:
                name = unicodedata.name(ch)
            except ValueError:
                continue
            scripts.add(name.split()[0])
        if len(scripts) > 1:
            return True
    return False


def _normalise_homoglyphs(value: str) -> str:
    """Fold common character substitutions back to their canonical letters.

    ``micros0ft`` -> ``microsoft``, ``rnicrosoft`` -> ``microsoft``.
    """
    out = value.lower()
    for source, target in MULTI_CHAR_HOMOGLYPHS.items():
        out = out.replace(source, target)
    return "".join(HOMOGLYPHS.get(ch, ch) for ch in out)


def lookalike_report(domain: str, reference_domains: Optional[List[str]] = None) -> Dict[str, Any]:
    """Compare *domain* against popular domains and report resemblance."""
    report: Dict[str, Any] = {
        "domain": domain,
        "registrable_domain": registrable_domain(domain),
        "is_lookalike": False,
        "closest_match": None,
        "distance": None,
        "technique": None,
        "punycode": contains_punycode(domain),
        "punycode_decoded": decode_punycode(domain),
        "mixed_scripts": contains_mixed_scripts(domain),
        "cyrillic_lookalike_chars": sorted(set(domain) & CYRILLIC_LOOKALIKES) if domain else [],
    }
    if not domain:
        return report

    candidates = list(reference_domains or POPULAR_DOMAINS)
    target = report["registrable_domain"]
    target_label = target.split(".")[0] if target else ""

    if report["punycode"] or report["mixed_scripts"] or report["cyrillic_lookalike_chars"]:
        report["is_lookalike"] = True
        report["technique"] = "internationalised/homograph domain"

    best: Tuple[Optional[str], int] = (None, 99)
    for candidate in candidates:
        if target == candidate:
            report["is_lookalike"] = False
            report["closest_match"] = candidate
            report["distance"] = 0
            report["technique"] = "exact match with known domain"
            return report
        distance = levenshtein(target, candidate, max_distance=3)
        if distance < best[1]:
            best = (candidate, distance)

    candidate, distance = best
    if candidate is not None and distance <= 2:
        report["is_lookalike"] = True
        report["closest_match"] = candidate
        report["distance"] = distance
        report["technique"] = report["technique"] or f"character edit distance {distance}"
        return report

    # Brand name embedded in, or substituted inside, a different registrable
    # domain: microsoft-login.example, micros0ft-verify.example, rnicrosoft.com
    normalised = _normalise_homoglyphs(target_label)
    for candidate in candidates:
        brand = candidate.split(".")[0]
        if len(brand) < 5 or target == candidate:
            continue
        if brand in target_label:
            report["is_lookalike"] = True
            report["closest_match"] = candidate
            report["technique"] = "brand name embedded in an unrelated domain"
            report["distance"] = levenshtein(target_label, brand, max_distance=10)
            return report
        if brand in normalised:
            report["is_lookalike"] = True
            report["closest_match"] = candidate
            report["technique"] = "homoglyph/character substitution"
            report["distance"] = levenshtein(target_label, brand, max_distance=10)
            return report
        if levenshtein(normalised, brand, max_distance=2) <= 1 and normalised != brand:
            report["is_lookalike"] = True
            report["closest_match"] = candidate
            report["technique"] = "homoglyph/character substitution"
            report["distance"] = levenshtein(target_label, brand, max_distance=10)
            return report

    if candidate is not None and distance <= 3:
        report["closest_match"] = candidate
        report["distance"] = distance
    return report


def subdomain_brand_abuse(domain: str) -> Optional[Dict[str, Any]]:
    """Detect a brand placed in the subdomain of an unrelated registrable domain."""
    domain = (domain or "").lower().strip(".")
    registrable = registrable_domain(domain)
    if not registrable or domain == registrable:
        return None
    prefix = domain[: -len(registrable)].strip(".")
    for candidate in POPULAR_DOMAINS:
        brand = candidate.split(".")[0]
        if len(brand) >= 5 and brand in prefix and registrable != candidate:
            return {
                "brand": brand,
                "legitimate_domain": candidate,
                "observed_domain": domain,
                "registrable_domain": registrable,
                "subdomain": prefix,
            }
    return None
