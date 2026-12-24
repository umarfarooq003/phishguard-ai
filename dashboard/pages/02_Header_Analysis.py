"""Header, sender and authentication review."""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from components import api, ui  # noqa: E402

ui.page_setup(
    "Header Analysis",
    "Sender identity, delivery path and the SPF/DKIM/DMARC results recorded by the receiving mail server.",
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

headers = {h["name"].lower(): h["value"] for h in detail.get("headers", [])}
meta = detail["email"]

st.subheader("Sender identity")
cols = st.columns(4)
cols[0].markdown(f"**From**  \n{meta.get('from_address') or '-'}")
cols[1].markdown(f"**Display name**  \n{meta.get('from_display_name') or '-'}")
cols[2].markdown(f"**Reply-To**  \n{headers.get('reply-to', '-')}")
cols[3].markdown(f"**Return-Path**  \n{headers.get('return-path', '-')}")

reply_to = headers.get("reply-to", "")
if reply_to and meta.get("from_domain") and meta["from_domain"] not in reply_to:
    st.error(
        f"Reply-To domain differs from the From domain: replies would go to `{reply_to}` rather than "
        f"`{meta.get('from_address')}`."
    )

st.subheader("Authentication results")
auth_findings = [f for f in findings if f["category"] == "authentication"]
auth_header = headers.get("authentication-results") or headers.get("received-spf") or ""
if auth_header:
    ui.evidence_block(auth_header[:800])
else:
    st.warning(
        "No Authentication-Results or Received-SPF header is present, so SPF/DKIM/DMARC status is "
        "**unknown** for this message. Unknown is not the same as fail."
    )
ui.note(
    "PhishGuard AI reads verdicts recorded by the receiving mail infrastructure. It does not perform "
    "cryptographic DKIM verification and does not re-evaluate SPF for the connecting IP."
)
ui.findings_table(auth_findings)

st.subheader("Received chain")
received = [h["value"] for h in detail.get("headers", []) if h["name"].lower() == "received"]
if received:
    for index, hop in enumerate(received):
        st.markdown(f"**Hop {index}**")
        ui.evidence_block(" ".join(hop.split())[:600])
else:
    st.info("No Received headers were present. The delivery path cannot be reconstructed.")

st.subheader("Header and sender findings")
ui.evidence_legend()
ui.findings_table([f for f in findings if f["category"] in ("header", "sender")])

with st.expander("All headers"):
    st.dataframe(pd.DataFrame(detail.get("headers", [])), use_container_width=True, hide_index=True)

st.divider()
st.subheader("Optional: check the sender domain's current DNS configuration")
ui.note(
    "This is an outbound DNS/WHOIS lookup and runs only when you ask for it. It describes how the domain "
    "is configured **today** and proves nothing about whether this specific email passed authentication."
)
domain = st.text_input("Domain", value=meta.get("from_domain") or "")
consent = st.checkbox("I authorise an outbound DNS/WHOIS lookup for this domain", value=False)
if st.button("Run domain check") and domain:
    if not consent:
        st.warning("Tick the consent box first. No request was made.")
    else:
        try:
            report = api.post("/analysis/domain", json_body={"domain": domain, "consent": True})
            st.json(report)
        except api.ApiError as exc:
            st.error(str(exc))
