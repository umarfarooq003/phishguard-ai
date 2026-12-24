"""AI investigation: agent findings, hypotheses and analyst Q&A."""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from components import api, ui  # noqa: E402

ui.page_setup(
    "AI Investigator",
    "Six agents reason over the locally-produced evidence. Every statement cites a finding reference and "
    "interpretation is labelled as a hypothesis.",
)

try:
    health = api.health()
    cases = api.get("/investigations")
except api.ApiError as exc:
    ui.connection_banner(exc)
    st.stop()

engine = health["ai_engine"]
colour = "#52c41a" if engine["llm_engine_available"] else "#f2c14e"
st.markdown(
    "**Engine:** " + ui.pill(engine["default_engine"], colour)
    + f'<div class="pg-note">{engine.get("llm_unavailable_reason") or "LangGraph + OpenAI agents available."} '
      "The local rule-based engine performs the full investigation with no API key and no network access."
      "</div>",
    unsafe_allow_html=True,
)

if not cases:
    st.warning("Create a case on the **Email Investigation** page first - the AI workflow runs against a case.")
    st.stop()

case_ids = [c["case_id"] for c in cases]
default_index = case_ids.index(st.session_state["active_case_id"]) if st.session_state.get("active_case_id") in case_ids else 0
case_id = st.selectbox("Case", case_ids, index=default_index)
st.session_state["active_case_id"] = case_id
case = next(c for c in cases if c["case_id"] == case_id)

if not case.get("email_id"):
    st.warning("This case has no email associated with it. Associate one when creating the case.")
    st.stop()

st.subheader("Run the investigation workflow")
consent = st.checkbox(
    "I authorise sending neutralised email content to the configured external AI provider "
    "(leave unticked to use the local rule-based engine)",
    value=False,
)
if consent and not engine["llm_engine_available"]:
    st.info(f"External AI is unavailable ({engine.get('llm_unavailable_reason')}). The local engine will run.")

if st.button("Run AI investigation", type="primary"):
    with st.spinner("Running agents over the evidence pack..."):
        try:
            result = api.post(f"/investigations/{case_id}/ai-investigation",
                              json_body={"consent_to_send_to_ai": consent})
            st.session_state["ai_result"] = result
            st.success(f"Investigation complete using the {result['engine']} engine.")
        except api.ApiError as exc:
            st.error(str(exc))

result = st.session_state.get("ai_result")
if result and result.get("case_id") == case_id:
    if result.get("prompt_injection_detected"):
        st.error(
            "**Prompt-injection content detected in this email.** The text was handled strictly as data; "
            "no instruction inside it was followed."
        )
        with st.expander("Injection indicators"):
            st.dataframe(pd.DataFrame(result.get("prompt_injection_details") or []),
                         use_container_width=True, hide_index=True)

    st.subheader("Investigation summary")
    st.markdown(result.get("summary") or "(no summary)")
    ui.note(result.get("notice", ""))

    st.subheader("Agent findings")
    for output in result.get("agent_outputs", []):
        with st.expander(f"{output['agent']} - confidence {output['confidence']}", expanded=False):
            ui.note(output.get("role", ""))
            st.markdown(f"**Summary:** {output.get('summary')}")
            if output.get("observations"):
                st.markdown("**Observations**")
                for item in output["observations"]:
                    st.markdown(f"- {item}")
            if output.get("hypotheses"):
                st.markdown("**Hypotheses (AI-generated, not evidence)**")
                for item in output["hypotheses"]:
                    st.markdown(f"- _{item.get('hypothesis')}_ - basis: {item.get('basis')}")
            if output.get("cited_findings"):
                st.markdown("**Cited findings:** " + ", ".join(f"`{c}`" for c in output["cited_findings"]))
            if output.get("invalid_citations"):
                st.error(
                    "Citations dropped because they match no finding: "
                    + ", ".join(output["invalid_citations"])
                )
            if output.get("error"):
                st.warning(output["error"])

    if result.get("hypotheses"):
        st.subheader("Consolidated hypotheses")
        st.dataframe(pd.DataFrame(result["hypotheses"]), use_container_width=True, hide_index=True)

    if result.get("recommendations"):
        st.subheader("Recommended next steps")
        for item in result["recommendations"]:
            st.markdown(f"- {item}")
        ui.note("All actions require human approval. PhishGuard AI performs no containment itself.")

    st.markdown(
        f"**Suggested severity:** {ui.severity_pill(result.get('suggested_severity'))} "
        "&nbsp;- the analyst makes the final decision on the case.",
        unsafe_allow_html=True,
    )

st.divider()
st.subheader("Ask about this investigation")
ui.note(
    "Questions are answered strictly from the evidence pack for this case. The local engine never "
    "speculates beyond the recorded findings."
)
question = st.text_input("Question", placeholder="e.g. why did authentication fail? what are the riskiest URLs?")
q_consent = st.checkbox("Use the external AI provider for this answer (if configured)", value=False)
if st.button("Ask") and question.strip():
    try:
        answer = api.post(f"/investigations/{case_id}/ai-question",
                          json_body={"question": question, "consent_to_send_to_ai": q_consent})
        st.markdown(f"**Answer** ({answer.get('engine')})")
        st.markdown(answer.get("answer") or "(no answer)")
        if answer.get("cited_findings"):
            st.markdown("**Cited findings:** " + ", ".join(f"`{c}`" for c in answer["cited_findings"]))
        ui.note(answer.get("note", ""))
    except api.ApiError as exc:
        st.error(str(exc))

with st.expander("Evidence pack given to the agents (transparency)"):
    try:
        st.json(api.get(f"/investigations/{case_id}/evidence"))
    except api.ApiError as exc:
        st.error(str(exc))
