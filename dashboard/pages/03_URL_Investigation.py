"""Extracted URL review and optional redirect investigation."""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from components import api, ui  # noqa: E402

ui.page_setup(
    "URL Investigation",
    "Static analysis of every extracted link. URLs are never fetched automatically - redirect "
    "investigation is a separate, explicitly authorised action.",
)

try:
    selected = ui.require_email_selection(api)
except api.ApiError as exc:
    ui.connection_banner(exc)
    st.stop()
if not selected:
    st.stop()

email_id = selected["email_id"]
try:
    detail = api.get(f"/emails/{email_id}")
    findings = api.get(f"/emails/{email_id}/findings")
except api.ApiError as exc:
    st.error(str(exc))
    st.stop()

urls = detail.get("urls") or []
st.subheader(f"Extracted URLs ({len(urls)})")
if urls:
    frame = pd.DataFrame(
        [
            {
                "Defanged URL": u["defanged_url"],
                "Registered domain": u.get("registered_domain"),
                "Source": u.get("source_location"),
                "Link text": (u.get("anchor_text") or "")[:60],
                "Risk points": u.get("risk_points", 0),
                "Indicators": len(u.get("risk_indicators") or []),
            }
            for u in sorted(urls, key=lambda x: x.get("risk_points", 0), reverse=True)
        ]
    )
    st.dataframe(frame, use_container_width=True, hide_index=True)
    ui.note("URLs are defanged (hxxp, [.]) so they cannot be clicked accidentally from this screen.")

    st.subheader("Per-URL indicators")
    options = [u["defanged_url"] for u in urls]
    chosen = st.selectbox("URL", options)
    record = next(u for u in urls if u["defanged_url"] == chosen)
    for indicator in record.get("risk_indicators") or []:
        st.markdown(
            ui.pill(indicator.get("severity", "Low"),
                    ui.SEVERITY_COLOURS.get(indicator.get("severity", "Low"), "#8c9bab"))
            + f" **{indicator.get('label')}** (`{indicator.get('code')}`, weight {indicator.get('weight')})",
            unsafe_allow_html=True,
        )
        ui.note(indicator.get("detail", ""))
    if not (record.get("risk_indicators") or []):
        st.info("No static risk indicators were raised for this URL.")
else:
    st.info("No URLs were extracted from this email.")

st.subheader("URL and domain findings")
ui.evidence_legend()
ui.findings_table([f for f in findings if f["category"] in ("url", "domain")])

st.divider()
st.subheader("Optional: redirect investigation")
st.warning(
    "This makes a real outbound HTTP request from this host. Every hop is re-validated against the SSRF "
    "allow-list, redirects are followed one at a time and content is never rendered or executed. "
    "Prefer an isolated analysis network."
)
target = st.text_input("URL to investigate", value=(urls[0]["url"] if urls else ""))
max_hops = st.slider("Maximum hops", 1, 10, 5)
consent = st.checkbox("I authorise PhishGuard AI to request this URL from this host", value=False)
if st.button("Follow redirects", type="primary") and target:
    if not consent:
        st.warning("Tick the consent box first. No request was made.")
    else:
        with st.spinner("Following redirects..."):
            try:
                chain = api.post("/analysis/redirects",
                                 json_body={"url": target, "consent": True, "max_hops": max_hops})
                if chain.get("blocked_reason"):
                    st.error(chain["blocked_reason"])
                for hop in chain.get("hops", []):
                    st.markdown(
                        f"**Hop {hop.get('index')}** - `{hop.get('url')}` - "
                        f"status {hop.get('status_code')} - {hop.get('content_type') or 'unknown type'}"
                    )
                    if hop.get("location"):
                        st.markdown(f"&nbsp;&nbsp;redirects to `{hop['location']}`", unsafe_allow_html=True)
                    if hop.get("blocked"):
                        st.error(hop["blocked"])
                if chain.get("final_url"):
                    st.success(f"Final destination: {chain['final_url']} (status {chain.get('final_status')})")
            except api.ApiError as exc:
                st.error(str(exc))

st.divider()
st.subheader("Ad-hoc URL check (offline)")
ui.note("Analyses a URL string without contacting it. Useful for links pasted from another source.")
adhoc = st.text_input("URL string")
anchor = st.text_input("Displayed link text (optional)")
if st.button("Analyse URL") and adhoc:
    try:
        st.json(api.get("/analysis/url", {"url": adhoc, "anchor_text": anchor or None}))
    except api.ApiError as exc:
        st.error(str(exc))
