"""IOC review, correlation and export."""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from components import api, ui  # noqa: E402

ui.page_setup(
    "IOC Analysis",
    "Indicators extracted from the investigated emails, with their source, confidence and related findings.",
)

scope = st.radio("Scope", ["This email", "All investigations"], horizontal=True)
email_id = None
if scope == "This email":
    try:
        selected = ui.require_email_selection(api)
    except api.ApiError as exc:
        ui.connection_banner(exc)
        st.stop()
    if not selected:
        st.stop()
    email_id = selected["email_id"]

try:
    payload = api.get("/iocs", {"email_id": email_id} if email_id else None)
except api.ApiError as exc:
    ui.connection_banner(exc)
    st.stop()

iocs = payload["iocs"]
cols = st.columns(4)
with cols[0]:
    ui.metric_card("Indicators", payload["count"])
with cols[1]:
    ui.metric_card("Enrichable", payload["enrichable_count"], "valid and publicly routable")
with cols[2]:
    ui.metric_card("Excluded", payload["excluded_count"], "private / reserved / documentation")
with cols[3]:
    ui.metric_card("Types", len({i["type"] for i in iocs}))

ui.note(payload["notice"])

if not iocs:
    st.info("No indicators yet. Analyse an email first.")
    st.stop()

frame = pd.DataFrame(iocs)
left, right = st.columns([0.4, 0.6])
with left:
    counts = frame["type"].value_counts().reset_index()
    counts.columns = ["Type", "Count"]
    figure = px.bar(counts, x="Count", y="Type", orientation="h", text="Count",
                    color_discrete_sequence=["#1D7874"])
    figure.update_layout(template="plotly_dark", paper_bgcolor="#0d1117", plot_bgcolor="#111823",
                         height=300, margin=dict(l=10, r=10, t=10, b=10), showlegend=False)
    st.plotly_chart(figure, use_container_width=True)
with right:
    types = sorted(frame["type"].unique())
    chosen = st.multiselect("Filter by type", types, default=types)
    confidence = st.multiselect("Confidence", ["High", "Medium", "Low"], default=["High", "Medium", "Low"])
    filtered = frame[frame["type"].isin(chosen) & frame["confidence"].isin(confidence)]
    st.dataframe(
        filtered[["type", "defanged_value", "source_location", "confidence", "public_routable",
                  "related_findings", "first_observed"]],
        use_container_width=True, hide_index=True, height=300,
    )

st.subheader("Export")
export_cols = st.columns(2)
params = {"email_id": email_id} if email_id else {}
with export_cols[0]:
    if st.button("Prepare CSV export"):
        try:
            data = api.download("/iocs/export?fmt=csv" + (f"&email_id={email_id}" if email_id else ""))
            st.download_button("Download IOC CSV", data, file_name="phishguard_iocs.csv", mime="text/csv")
        except api.ApiError as exc:
            st.error(str(exc))
with export_cols[1]:
    if st.button("Prepare JSON export"):
        try:
            data = api.download("/iocs/export?fmt=json" + (f"&email_id={email_id}" if email_id else ""))
            st.download_button("Download IOC JSON", data, file_name="phishguard_iocs.json",
                               mime="application/json")
        except api.ApiError as exc:
            st.error(str(exc))

if email_id:
    st.subheader("Related evidence")
    try:
        findings = api.get(f"/emails/{email_id}/findings")
        ui.findings_table([f for f in findings if f["category"] in ("correlation", "threat_intel")])
    except api.ApiError as exc:
        st.error(str(exc))
