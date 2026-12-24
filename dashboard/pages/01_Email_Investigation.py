"""Upload an email, run the investigation and review the evidence."""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from components import api, ui  # noqa: E402

ui.page_setup(
    "Email Investigation",
    "Upload a suspicious .eml file, run the full offline analysis chain and review the evidence.",
)

upload_tab, review_tab, case_tab = st.tabs(["Upload & analyse", "Parsed email", "Case management"])

with upload_tab:
    st.subheader("1. Upload a suspicious email")
    ui.note(
        "Supported: .eml (preferred), .txt containing raw headers and body, .msg (needs the optional "
        "extract-msg package). The original file is preserved and SHA-256 hashed as evidence. "
        "Attachments are never executed and URLs are never fetched."
    )
    uploaded = st.file_uploader("Email file", type=["eml", "txt", "msg"], accept_multiple_files=False)
    if uploaded is not None and st.button("Upload", type="primary"):
        try:
            result = api.post(
                "/emails/upload",
                files={"file": (uploaded.name, uploaded.getvalue(), "message/rfc822")},
            )
            api.refresh()
            st.session_state["active_email_id"] = result["email"]["email_id"]
            if result["duplicate"]:
                st.warning(result["message"])
            else:
                st.success(result["message"])
            if result.get("parse_warnings"):
                st.warning("Parser warnings: " + "; ".join(result["parse_warnings"]))
        except api.ApiError as exc:
            st.error(f"Upload rejected: {exc}")

    st.divider()
    st.subheader("2. Run the investigation")
    try:
        selected = ui.require_email_selection(api, key="analyse_email_picker")
    except api.ApiError as exc:
        ui.connection_banner(exc)
        st.stop()

    if selected:
        email_id = selected["email_id"]
        st.session_state["active_email_id"] = email_id
        info_cols = st.columns(4)
        info_cols[0].metric("Status", selected["analysis_status"])
        info_cols[1].metric("Risk score", selected.get("risk_score") if selected.get("risk_score") is not None else "-")
        info_cols[2].markdown("**Severity**<br>" + ui.severity_pill(selected.get("severity")), unsafe_allow_html=True)
        info_cols[3].markdown("**Verdict**<br>" + ui.verdict_pill(selected.get("verdict")), unsafe_allow_html=True)

        enable_yara = st.checkbox(
            "Enable YARA scanning of attachments (requires yara-python and rules in datasets/yara_rules)",
            value=False,
        )
        if st.button("Run full analysis", type="primary"):
            with st.spinner("Parsing headers, analysing URLs and attachments, extracting IOCs, scoring..."):
                try:
                    analysis = api.post(f"/emails/{email_id}/analyze", params={"enable_yara": enable_yara})
                    api.refresh()
                    st.session_state["last_analysis"] = analysis
                    st.success(
                        f"Analysis complete: {analysis['finding_count']} finding(s), "
                        f"{analysis['ioc_count']} IOC(s), risk {analysis['risk']['risk_score']}/100."
                    )
                except api.ApiError as exc:
                    st.error(f"Analysis failed: {exc}")

        analysis = st.session_state.get("last_analysis")
        if analysis and analysis.get("email_id") == email_id:
            risk = analysis["risk"]
            st.divider()
            st.subheader("3. Results")
            result_cols = st.columns(4)
            with result_cols[0]:
                ui.metric_card("Risk score", f"{risk['risk_score']}/100")
            with result_cols[1]:
                st.markdown("**Severity**<br>" + ui.severity_pill(risk["severity"]), unsafe_allow_html=True)
            with result_cols[2]:
                st.markdown("**Verdict**<br>" + ui.verdict_pill(risk["verdict"]), unsafe_allow_html=True)
            with result_cols[3]:
                ui.metric_card("Confidence", f"{risk['confidence']} ({risk['confidence_value']})",
                               "evidence quality, tracked separately from severity")

            st.markdown("#### Score breakdown")
            rows = [
                {
                    "Category": item["category"],
                    "Findings": item["finding_count"],
                    "Weight": item["category_weight"],
                    "Points": item["points"],
                    "Contributing refs": ", ".join(
                        str(c.get("finding_ref")) for c in item.get("contributions", []) if c.get("finding_ref")
                    ),
                }
                for item in risk["breakdown"]
            ]
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

            st.markdown("#### Findings")
            ui.evidence_legend()
            categories = sorted({f["category"] for f in analysis["findings"]})
            chosen = st.multiselect("Filter by category", categories, default=categories)
            ui.findings_table([f for f in analysis["findings"] if f["category"] in chosen])

            with st.expander("Machine-learning assessment"):
                ml = analysis["ml_prediction"]
                st.json(ml)
                ui.note(
                    "The ML score contributes at most 12 of the 100 risk points and can never, on its own, "
                    "produce a phishing verdict."
                )
            with st.expander("Limitations recorded with this assessment"):
                for item in risk["limitations"]:
                    st.markdown(f"- {item}")
            with st.expander("Recommended response (requires human approval)"):
                recommendations = analysis.get("recommendations", {})
                ui.note(recommendations.get("human_approval_notice", ""))
                for item in recommendations.get("recommendations", []):
                    st.markdown(
                        f"**[{item['priority']}] {item['action']}**  \n"
                        f"_{item['rationale']}_  \nApproval: {item['approval']}"
                    )

with review_tab:
    st.subheader("Parsed email")
    try:
        selected = ui.require_email_selection(api, key="review_email_picker")
    except api.ApiError as exc:
        ui.connection_banner(exc)
        st.stop()
    if selected:
        try:
            detail = api.get(f"/emails/{selected['email_id']}")
        except api.ApiError as exc:
            st.error(str(exc))
            st.stop()
        meta = detail["email"]
        cols = st.columns(3)
        cols[0].markdown(f"**Subject**  \n{meta.get('subject') or '(none)'}")
        cols[1].markdown(f"**From**  \n{meta.get('from_display_name') or ''} &lt;{meta.get('from_address')}&gt;",
                         unsafe_allow_html=True)
        cols[2].markdown(f"**SHA-256**  \n`{meta.get('sha256')}`")
        if detail.get("parse_warnings"):
            st.warning("Parser warnings: " + "; ".join(detail["parse_warnings"]))

        body_tab, html_tab, att_tab, hdr_tab = st.tabs(
            ["Plain-text body", "Sanitised HTML", "Attachments", "Raw headers"]
        )
        with body_tab:
            st.code(detail.get("body_text") or "(no plain-text body)", language=None)
        with html_tab:
            ui.note("Scripts, iframes, forms and inline event handlers are stripped before display.")
            st.code((detail.get("body_html_sanitized") or "(no HTML body)")[:20000], language="html")
        with att_tab:
            attachments = detail.get("attachments") or []
            if attachments:
                st.dataframe(pd.DataFrame(attachments), use_container_width=True, hide_index=True)
                ui.note("Metadata only. Nothing was executed, opened or extracted to disk.")
            else:
                st.info("No attachments.")
        with hdr_tab:
            st.dataframe(pd.DataFrame(detail.get("headers") or []), use_container_width=True, hide_index=True)

with case_tab:
    st.subheader("Investigation cases")
    try:
        cases = api.get("/investigations")
    except api.ApiError as exc:
        ui.connection_banner(exc)
        st.stop()

    with st.expander("Open a new case", expanded=not cases):
        labels, lookup = api.email_options()
        with st.form("create_case"):
            title = st.text_input("Incident title", value="Suspected phishing email")
            description = st.text_area("Description", value="")
            priority = st.selectbox("Priority", ["Low", "Medium", "High", "Critical"], index=1)
            analyst = st.text_input("Analyst", value="analyst")
            email_label = st.selectbox("Associate email", ["(none)"] + labels)
            if st.form_submit_button("Create case", type="primary"):
                body = {
                    "title": title, "description": description or None, "priority": priority,
                    "analyst": analyst or None,
                    "email_id": lookup[email_label]["email_id"] if email_label != "(none)" else None,
                }
                try:
                    created = api.post("/investigations", json_body=body)
                    api.refresh()
                    st.success(f"Case {created['case_id']} created.")
                    st.rerun()
                except api.ApiError as exc:
                    st.error(str(exc))

    if cases:
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Case ID": c["case_id"], "Title": c["title"], "Priority": c["priority"],
                        "Status": c["status"], "Analyst": c.get("analyst"),
                        "Analyst verdict": c.get("analyst_verdict") or "-", "Notes": len(c.get("notes") or []),
                    }
                    for c in cases
                ]
            ),
            use_container_width=True, hide_index=True,
        )
        case_ids = [c["case_id"] for c in cases]
        chosen = st.selectbox("Manage case", case_ids)
        st.session_state["active_case_id"] = chosen
        case = next(c for c in cases if c["case_id"] == chosen)

        update_col, note_col = st.columns(2)
        with update_col:
            st.markdown("**Update case**")
            statuses = ["New", "Under Investigation", "Escalated", "Resolved", "Closed"]
            new_status = st.selectbox("Status", statuses, index=statuses.index(case["status"]))
            new_priority = st.selectbox(
                "Priority ", ["Low", "Medium", "High", "Critical"],
                index=["Low", "Medium", "High", "Critical"].index(case["priority"]),
            )
            verdict = st.selectbox(
                "Analyst verdict (overrides the tool's assessment)",
                ["(not set)", "Phishing", "Spam", "Legitimate", "Inconclusive"],
            )
            reason = st.text_area("Reason for the verdict / override", value=case.get("analyst_verdict_reason") or "")
            if st.button("Save case changes"):
                body = {"status": new_status, "priority": new_priority}
                if verdict != "(not set)":
                    body["analyst_verdict"] = verdict
                    body["analyst_verdict_reason"] = reason or None
                try:
                    api.patch(f"/investigations/{chosen}", body)
                    api.refresh()
                    st.success("Case updated. The change and the reason are recorded in the audit log.")
                    st.rerun()
                except api.ApiError as exc:
                    st.error(str(exc))
        with note_col:
            st.markdown("**Add an analyst note**")
            note_text = st.text_area("Note", value="")
            note_type = st.selectbox("Type", ["observation", "decision", "override", "escalation"])
            author = st.text_input("Author", value=case.get("analyst") or "analyst")
            if st.button("Add note") and note_text.strip():
                try:
                    api.post(f"/investigations/{chosen}/notes",
                             json_body={"note": note_text, "note_type": note_type, "author": author})
                    st.success("Note added.")
                    st.rerun()
                except api.ApiError as exc:
                    st.error(str(exc))

        if case.get("notes"):
            st.markdown("**Case notes**")
            for item in case["notes"]:
                st.markdown(f"- `{item['at']}` **{item['author']}** ({item['type']}): {item['note']}")
