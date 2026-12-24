"""Optional threat-intelligence enrichment."""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from components import api, ui  # noqa: E402

ui.page_setup(
    "Threat Intelligence",
    "Optional reputation lookups. Nothing is queried without your explicit consent, and no email body or "
    "attachment file is ever uploaded - only indicator values.",
)

try:
    sources = api.get("/threat-intel/sources")
except api.ApiError as exc:
    ui.connection_banner(exc)
    st.stop()

st.subheader("Configured sources")
cols = st.columns(4)
for column, name in zip(cols, ("virustotal", "abuseipdb", "urlhaus", "phishtank")):
    info = sources["sources"][name]
    colour = "#52c41a" if info["enabled"] else "#8c9bab"
    with column:
        st.markdown(
            f"**{name}**<br>{ui.pill('enabled' if info['enabled'] else 'disabled', colour)}"
            f'<div class="pg-note">{info.get("reason") or info.get("attribution", "")[:70]}</div>',
            unsafe_allow_html=True,
        )
global_state = sources["sources"]["_global"]
if not global_state["external_lookups_enabled"]:
    st.warning(
        "External lookups are disabled in configuration. Set PHISHGUARD_ENABLE_EXTERNAL_LOOKUPS=true in "
        ".env to allow them. Per-request consent is still required."
    )
ui.note(sources["notice"])

st.divider()
try:
    selected = ui.require_email_selection(api)
except api.ApiError as exc:
    ui.connection_banner(exc)
    st.stop()
if not selected:
    st.stop()
email_id = selected["email_id"]

st.subheader("Run enrichment")
chosen_sources = st.multiselect(
    "Sources to query", ["virustotal", "abuseipdb", "urlhaus", "phishtank"],
    default=[name for name in ("virustotal", "abuseipdb", "urlhaus", "phishtank")
             if sources["sources"][name]["enabled"]],
)
consent = st.checkbox(
    "I authorise PhishGuard AI to send this email's indicator values (URLs, domains, IPs, hashes) to the "
    "selected external services",
    value=False,
)
if st.button("Enrich indicators", type="primary"):
    if not consent:
        st.warning("Consent is required. No external request was made.")
    elif not chosen_sources:
        st.warning("Select at least one source.")
    else:
        with st.spinner("Querying threat-intelligence sources..."):
            try:
                result = api.post(f"/emails/{email_id}/enrich",
                                  json_body={"consent": True, "sources": chosen_sources})
                api.refresh()
                summary = result["enrichment"]["summary"]
                st.success(
                    f"{summary['queried']} lookup(s): {summary['malicious']} malicious, "
                    f"{summary['suspicious']} suspicious, {summary['clean']} clean, "
                    f"{summary['unknown']} unknown, {summary['errors']} error(s)."
                )
                updated = result["updated_risk"]
                st.info(
                    f"Re-scored: {updated['risk_score']}/100, {updated['severity']}, "
                    f"verdict {updated['verdict']}, confidence {updated['confidence']}."
                )
                excluded = result["enrichment"].get("excluded_indicators") or []
                if excluded:
                    with st.expander(f"{len(excluded)} indicator(s) deliberately excluded from lookups"):
                        st.dataframe(pd.DataFrame(excluded), use_container_width=True, hide_index=True)
            except api.ApiError as exc:
                st.error(str(exc))

st.subheader("Recorded results")
try:
    results = api.get("/threat-intel/results", {"email_id": email_id})
except api.ApiError as exc:
    st.error(str(exc))
    st.stop()

if results["count"]:
    frame = pd.DataFrame(results["results"])
    st.dataframe(
        frame[["source", "indicator", "indicator_type", "status", "verdict", "score", "looked_up_at"]],
        use_container_width=True, hide_index=True,
    )
    attributions = sorted({r["attribution"] for r in results["results"] if r.get("attribution")})
    if attributions:
        ui.note("Attribution: " + " | ".join(attributions))
else:
    st.info(
        "No lookups have been recorded for this email. The reputation of its indicators is therefore "
        "**unknown** - which is not the same as clean."
    )
