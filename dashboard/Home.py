"""PhishGuard AI - SOC home dashboard."""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from components import api, ui  # noqa: E402

ui.page_setup(
    "PhishGuard AI - SOC Overview",
    "AI-assisted phishing email investigation. Analysis only: the platform never blocks, deletes or "
    "quarantines anything, and the incident decision rests with the analyst.",
)

try:
    health = api.health()
    payload = api.stats()
except api.ApiError as exc:
    ui.connection_banner(exc)
    st.stop()

counters = payload["counters"]
recent = payload["recent"]

columns = st.columns(6)
cards = [
    ("Emails investigated", counters["total_emails"], f"{counters['analyzed_emails']} analysed"),
    ("Phishing detections", counters["phishing_detections"], "verdict: Likely Phishing"),
    ("Likely legitimate", counters["likely_legitimate"], "verdict: Likely Legitimate"),
    ("Pending analysis", counters["pending_investigations"], "awaiting investigation"),
    ("Critical incidents", counters["critical_incidents"], "severity: Critical"),
    ("High-risk emails", counters["high_risk_emails"], "severity: High"),
]
for column, (label, value, hint) in zip(columns, cards):
    with column:
        ui.metric_card(label, value, hint)

left, right = st.columns([0.55, 0.45])

with left:
    st.subheader("Detection statistics")
    severity = counters.get("severity_breakdown") or {}
    if severity:
        order = ["Critical", "High", "Medium", "Low", "Informational"]
        frame = pd.DataFrame(
            [{"Severity": k, "Assessments": v} for k, v in severity.items()]
        ).sort_values("Severity", key=lambda s: s.map({name: i for i, name in enumerate(order)}))
        figure = px.bar(
            frame, x="Severity", y="Assessments", color="Severity",
            color_discrete_map=ui.SEVERITY_COLOURS, text="Assessments",
        )
        figure.update_layout(
            template="plotly_dark", paper_bgcolor="#0d1117", plot_bgcolor="#111823",
            showlegend=False, height=320, margin=dict(l=10, r=10, t=10, b=10),
        )
        st.plotly_chart(figure, use_container_width=True)
    else:
        st.info("No risk assessments yet. Upload and analyse an email to populate this chart.")

with right:
    st.subheader("Verdict distribution")
    verdicts = counters.get("verdict_breakdown") or {}
    if verdicts:
        frame = pd.DataFrame([{"Verdict": k, "Count": v} for k, v in verdicts.items()])
        figure = px.pie(
            frame, names="Verdict", values="Count", hole=0.55,
            color="Verdict", color_discrete_map=ui.VERDICT_COLOURS,
        )
        figure.update_layout(
            template="plotly_dark", paper_bgcolor="#0d1117", height=320,
            margin=dict(l=10, r=10, t=10, b=10),
            legend=dict(orientation="h", y=-0.1),
        )
        st.plotly_chart(figure, use_container_width=True)
    else:
        st.info("No verdicts recorded yet.")

st.subheader("Recent investigations")
if recent:
    frame = pd.DataFrame(recent)
    frame = frame.rename(
        columns={
            "subject": "Subject", "from_address": "Sender", "status": "Status",
            "risk_score": "Risk", "severity": "Severity", "verdict": "Verdict", "uploaded": "Uploaded",
        }
    )
    st.dataframe(
        frame[["Subject", "Sender", "Status", "Risk", "Severity", "Verdict", "Uploaded"]],
        use_container_width=True, hide_index=True,
    )
else:
    st.info("No emails have been uploaded yet. Open **Email Investigation** to upload a .eml file.")

st.subheader("Platform status")
col_a, col_b, col_c = st.columns(3)
capabilities = health["capabilities"]
with col_a:
    st.markdown("**Threat intelligence**")
    for name in ("virustotal", "abuseipdb", "urlhaus", "phishtank"):
        state = "configured" if capabilities.get(name) else "not configured"
        colour = "#52c41a" if capabilities.get(name) else "#8c9bab"
        st.markdown(f"{ui.pill(state, colour)} &nbsp;{name}", unsafe_allow_html=True)
    ui.note(
        "External lookups are "
        + ("enabled" if capabilities.get("external_lookups_enabled") else "disabled")
        + " and always require per-request analyst consent."
    )
with col_b:
    st.markdown("**AI investigation**")
    engine = health["ai_engine"]
    colour = "#52c41a" if engine["llm_engine_available"] else "#f2c14e"
    st.markdown(
        ui.pill(engine["default_engine"], colour)
        + f'<div class="pg-note">{engine.get("llm_unavailable_reason") or "LLM agents available."}</div>'
        + '<div class="pg-note">The rule-based engine always runs without any API key.</div>',
        unsafe_allow_html=True,
    )
with col_c:
    st.markdown("**ML classifier**")
    model = health["ml_model"]
    if model["trained"]:
        st.markdown(
            ui.pill(f"{model['model_type']} ({model['status']})", "#f2c14e")
            + f'<div class="pg-note">Measured F1 on a held-out synthetic split: {model["f1"]}. '
              "Demonstration model - not a real-world accuracy claim.</div>",
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            ui.pill("not trained", "#8c9bab")
            + '<div class="pg-note">Run: python -m app.detection.ml_classifier --train</div>',
            unsafe_allow_html=True,
        )

st.caption(
    f"PhishGuard AI v{health['version']} - database {health['database']} - "
    "defensive tooling for authorised SOC use only."
)
