"""Shared dashboard styling and widgets (dark SOC theme)."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

import streamlit as st

SEVERITY_COLOURS = {
    "Critical": "#ff4d4f",
    "High": "#ff8c42",
    "Medium": "#f2c14e",
    "Low": "#52c41a",
    "Informational": "#8c9bab",
}
STATUS_COLOURS = {
    "confirmed": "#52c41a",
    "suspicious": "#f2c14e",
    "unverified": "#8c9bab",
}
VERDICT_COLOURS = {
    "Likely Phishing": "#ff4d4f",
    "Suspicious": "#ff8c42",
    "Low Risk": "#f2c14e",
    "Likely Legitimate": "#52c41a",
    "Undetermined": "#8c9bab",
}

CSS = """
<style>
  .stApp { background-color: #0d1117; }
  section[data-testid="stSidebar"] { background-color: #111823; border-right: 1px solid #1f2a37; }
  h1, h2, h3, h4 { color: #e6edf3 !important; letter-spacing: 0.2px; }
  .pg-banner {
      background: linear-gradient(90deg, #0b2545 0%, #12395f 100%);
      border: 1px solid #1f3b5c; border-radius: 10px; padding: 14px 18px; margin-bottom: 14px;
  }
  .pg-banner h1 { margin: 0; font-size: 1.45rem; color: #e6edf3 !important; }
  .pg-banner p { margin: 4px 0 0 0; color: #9db4cc; font-size: 0.86rem; }
  .pg-card {
      background: #111823; border: 1px solid #1f2a37; border-radius: 10px;
      padding: 12px 14px; margin-bottom: 10px;
  }
  .pg-metric-label { color: #8c9bab; font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.08em; }
  .pg-metric-value { color: #e6edf3; font-size: 1.6rem; font-weight: 650; line-height: 1.2; }
  .pg-pill {
      display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 0.74rem;
      font-weight: 650; letter-spacing: 0.03em;
  }
  .pg-note { color: #8c9bab; font-size: 0.8rem; line-height: 1.45; }
  .pg-evidence {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.78rem;
      color: #c9d7e4; background: #0b1016; border: 1px solid #1f2a37; border-radius: 6px;
      padding: 8px 10px; white-space: pre-wrap; word-break: break-word;
  }
  div[data-testid="stMetricValue"] { color: #e6edf3; }
  .stTabs [data-baseweb="tab"] { color: #9db4cc; }
</style>
"""


def page_setup(title: str, subtitle: str, icon: str = "shield") -> None:
    st.set_page_config(page_title=f"PhishGuard AI - {title}", page_icon=":shield:", layout="wide")
    st.markdown(CSS, unsafe_allow_html=True)
    st.markdown(
        f'<div class="pg-banner"><h1>{title}</h1><p>{subtitle}</p></div>',
        unsafe_allow_html=True,
    )


def pill(text: str, colour: str) -> str:
    return (
        f'<span class="pg-pill" style="background:{colour}22;color:{colour};'
        f'border:1px solid {colour}66">{text}</span>'
    )


def severity_pill(severity: Optional[str]) -> str:
    return pill(severity or "Unknown", SEVERITY_COLOURS.get(severity or "", "#8c9bab"))


def verdict_pill(verdict: Optional[str]) -> str:
    return pill(verdict or "Undetermined", VERDICT_COLOURS.get(verdict or "", "#8c9bab"))


def status_pill(status: Optional[str]) -> str:
    return pill(status or "unknown", STATUS_COLOURS.get(status or "", "#8c9bab"))


def metric_card(label: str, value: Any, hint: str = "") -> None:
    st.markdown(
        f'<div class="pg-card"><div class="pg-metric-label">{label}</div>'
        f'<div class="pg-metric-value">{value}</div>'
        + (f'<div class="pg-note">{hint}</div>' if hint else "")
        + "</div>",
        unsafe_allow_html=True,
    )


def note(text: str) -> None:
    st.markdown(f'<div class="pg-note">{text}</div>', unsafe_allow_html=True)


def evidence_block(text: str) -> None:
    safe = (text or "").replace("<", "&lt;").replace(">", "&gt;")
    st.markdown(f'<div class="pg-evidence">{safe}</div>', unsafe_allow_html=True)


def findings_table(findings: List[Dict[str, Any]]) -> None:
    if not findings:
        st.info("No findings in this category.")
        return
    for finding in findings:
        with st.container():
            left, right = st.columns([0.76, 0.24])
            with left:
                st.markdown(
                    f"**{finding.get('finding_ref')} &middot; {finding.get('title')}** "
                    f"`{finding.get('rule_id')}`",
                    unsafe_allow_html=True,
                )
                if finding.get("description"):
                    note(finding["description"])
                if finding.get("evidence"):
                    evidence_block(str(finding["evidence"])[:600])
            with right:
                st.markdown(
                    status_pill(finding.get("evidence_status")) + " "
                    + severity_pill(finding.get("severity_hint"))
                    + f'<div class="pg-note">weight {finding.get("weight")} &middot; '
                      f'{finding.get("category")}</div>',
                    unsafe_allow_html=True,
                )
            st.divider()


def connection_banner(error: Exception) -> None:
    st.error(str(error))
    st.markdown(
        "**Start the backend first:**\n```bash\ncd phishguard-ai\n./scripts/start.sh\n```\n"
        "or run `uvicorn app.main:app --host 127.0.0.1 --port 8000`."
    )


def evidence_legend() -> None:
    st.markdown(
        status_pill("confirmed") + " directly observable &nbsp;&nbsp;"
        + status_pill("suspicious") + " needs corroboration &nbsp;&nbsp;"
        + status_pill("unverified") + " information was missing",
        unsafe_allow_html=True,
    )


def require_email_selection(api_module, key: str = "email_picker") -> Optional[Dict[str, Any]]:
    """Shared email picker used by most pages.

    ``key`` must be unique per rendered widget: Streamlit derives a widget ID
    from the element type and its parameters, so two pickers with the same label
    on one page would collide.
    """
    labels, lookup = api_module.email_options()
    if not labels:
        st.warning("No emails have been uploaded yet. Start on the **Email Investigation** page.")
        return None
    default = 0
    if st.session_state.get("selected_email_label") in labels:
        default = labels.index(st.session_state["selected_email_label"])
    choice = st.selectbox("Email under investigation", labels, index=default, key=key)
    st.session_state["selected_email_label"] = choice
    return lookup[choice]
