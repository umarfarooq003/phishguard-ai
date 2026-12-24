"""MITRE ATT&CK mapping view."""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from components import api, ui  # noqa: E402

ui.page_setup(
    "MITRE ATT&CK",
    "Techniques supported by the evidence in this investigation. A technique is only mapped when a "
    "specific finding supports it - not because an email looks suspicious.",
)

try:
    catalogue = api.get("/mitre/techniques")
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
    evidence_lookup = {f["finding_ref"]: f for f in findings}
except api.ApiError as exc:
    st.error(str(exc))
    st.stop()

st.subheader("Mapped techniques")
try:
    techniques = api.get(f"/emails/{email_id}/mitre")
except api.ApiError as exc:
    st.error(str(exc))
    techniques = None

if techniques is None:
    st.info(
        "Run the analysis on the **Email Investigation** page to populate the ATT&CK mapping for this email."
    )
else:
    if techniques.get("mappings"):
        for item in techniques["mappings"]:
            with st.container():
                cols = st.columns([0.2, 0.55, 0.25])
                cols[0].markdown(f"### {item['technique_id']}")
                cols[1].markdown(f"**{item['technique_name']}**  \nTactic: {item['tactic']}")
                cols[2].markdown(
                    ui.pill(f"{item['confidence']} confidence",
                            {"High": "#ff8c42", "Medium": "#f2c14e", "Low": "#8c9bab"}[item["confidence"]]),
                    unsafe_allow_html=True,
                )
                ui.note(item.get("explanation", ""))
                refs = item.get("supporting_findings") or []
                if refs:
                    st.markdown("**Supporting findings:** " + ", ".join(f"`{r}`" for r in refs))
                    for ref in refs[:4]:
                        finding = evidence_lookup.get(ref)
                        if finding:
                            ui.evidence_block(f"{ref} - {finding['title']}: {str(finding['evidence'])[:200]}")
                st.divider()
        ui.note(f"ATT&CK dataset: {techniques.get('dataset_version')}")
    else:
        st.success(
            "No ATT&CK technique was mapped for this email. The findings present do not specifically "
            "support any technique."
        )

with st.expander("Bundled ATT&CK technique reference"):
    frame = pd.DataFrame(
        [
            {"ID": tid, "Name": meta["name"], "Tactic": meta["tactic"], "Description": meta["description"]}
            for tid, meta in catalogue["techniques"].items()
        ]
    )
    st.dataframe(frame, use_container_width=True, hide_index=True)
    ui.note(catalogue.get("source", ""))
