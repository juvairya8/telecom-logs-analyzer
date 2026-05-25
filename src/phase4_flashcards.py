"""Streamlit UI: Phase 4 DA Agent result as flashcards / cards (no raw JSON wall)."""

from __future__ import annotations

import html
import json
from typing import Any, Dict, List

import streamlit as st


def _esc(s: Any) -> str:
    return html.escape(str(s), quote=True)


def _card_html(title: str, body_html: str, accent: str = "#1f77b4") -> str:
    return (
        f'<div style="border-left:4px solid {accent};background:rgba(30,30,30,0.04);'
        f'border-radius:8px;padding:14px 16px;margin:10px 0;">'
        f'<div style="font-weight:600;font-size:1.05rem;margin-bottom:8px;">{_esc(title)}</div>'
        f'<div style="font-size:0.95rem;">{body_html}</div></div>'
    )


def _format_anomaly_card(rec: Dict[str, Any]) -> str:
    sev = rec.get("severity") or "—"
    issue = str(rec.get("issue_type") or "Anomaly")
    det = rec.get("detector") or ""
    entity = rec.get("entity") or rec.get("details") or "—"
    evidence = rec.get("evidence") or ""
    rec_text = rec.get("recommendation") or ""
    parts = [
        f"<b>Severity:</b> {_esc(sev)}",
        f"<b>Detector:</b> {_esc(det)}" if det else "",
        f"<b>Entity / details:</b> {_esc(entity)}",
    ]
    if evidence:
        parts.append(f"<b>Evidence:</b> {_esc(evidence)}")
    if rec_text:
        parts.append(f"<b>Action:</b> {_esc(rec_text)}")
    body = "<br/><br/>".join(p for p in parts if p)
    accent = "#c0392b" if str(sev).lower() == "critical" else "#e67e22" if str(sev).lower() == "high" else "#1f77b4"
    return _card_html(issue, body, accent=accent)


def _format_recommendation_card(rec: Dict[str, Any]) -> str:
    it = str(rec.get("issue_type") or "Recommendation")
    action = rec.get("recommended_action") or "—"
    body = f"<b>Recommended action:</b><br/><br/>{_esc(action)}"
    return _card_html(it, body, accent="#27ae60")


def _format_error_card(err: Dict[str, Any]) -> str:
    et = str(err.get("error_type") or "Error")
    msg = err.get("message") or "—"
    body = f"<b>Message:</b><br/><br/>{_esc(msg)}"
    return _card_html(et, body, accent="#c0392b")


def render_phase4_flashcards(result: Dict[str, Any]) -> None:
    """Render Phase 4 response as metrics, tabbed cards, anomaly carousel, and optional raw JSON."""
    st.subheader("Phase 4: Data Analyzer Agent")

    status = result.get("status", "—")
    ok = status == "success"
    if ok:
        st.success("Analysis completed successfully.")
    else:
        st.error("Analysis failed. See error cards below.")

    phase_label = str(result.get("phase", "—"))
    if len(phase_label) > 32:
        phase_label = phase_label[:29] + "…"

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Status", str(status))
    c2.metric("Log type", str(result.get("log_type", "—")))
    c3.metric("Parser", str(result.get("parser_type", "—")))
    c4.metric("Phase", phase_label)

    routing = result.get("routing")
    if routing:
        with st.expander("Routing detail", expanded=False):
            st.write(routing)

    anomalies: List[Dict[str, Any]] = list(result.get("anomalies") or [])
    recommendations: List[Dict[str, Any]] = list(result.get("recommendations") or [])
    errors: List[Dict[str, Any]] = list(result.get("errors") or [])

    tab_summary, tab_anom, tab_rec, tab_files = st.tabs(
        ["Summary cards", "Anomaly flashcards", "Recommendations", "Output files"]
    )

    with tab_summary:
        summary = result.get("summary") or {}
        if not summary:
            st.info("No summary payload.")
        else:
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Total rows", summary.get("total_rows", "—"))
            m2.metric("Parsed events", summary.get("parsed_events", "—"))
            m3.metric("Unique interfaces", summary.get("unique_interfaces", "—"))
            m4.metric("Unique users", summary.get("unique_users", "—"))

            top_events = summary.get("event_summary_top_10") or []
            if top_events:
                st.markdown("#### Top events")
                for ev in top_events[:10]:
                    code = ev.get("event_code", "—")
                    cnt = ev.get("count", "—")
                    st.markdown(f"- **{code}** — {cnt} occurrences")

            ph = summary.get("process_hog_stats")
            if ph:
                with st.expander("Process hog stats (JSON)", expanded=False):
                    st.json(ph)

    with tab_anom:
        if errors and not ok:
            for err in errors:
                st.markdown(_format_error_card(err), unsafe_allow_html=True)
        if not anomalies:
            if ok:
                st.info("No anomalies in this result.")
        else:
            if "p4_anom_idx" not in st.session_state:
                st.session_state.p4_anom_idx = 0
            n = len(anomalies)
            idx = max(0, min(int(st.session_state.p4_anom_idx), n - 1))
            st.session_state.p4_anom_idx = idx

            st.caption(f"Flashcard **{idx + 1}** of **{n}** — use Prev / Next or jump.")
            b1, b2, b3 = st.columns([1, 6, 1])
            with b1:
                if st.button("◀ Prev", key="p4_anom_prev", disabled=(idx <= 0)):
                    st.session_state.p4_anom_idx = idx - 1
                    st.rerun()
            with b3:
                if st.button("Next ▶", key="p4_anom_next", disabled=(idx >= n - 1)):
                    st.session_state.p4_anom_idx = idx + 1
                    st.rerun()
            with b2:
                st.markdown(_format_anomaly_card(anomalies[idx]), unsafe_allow_html=True)

    with tab_rec:
        if not recommendations:
            st.info("No recommendations.")
        else:
            for rec in recommendations:
                st.markdown(_format_recommendation_card(rec), unsafe_allow_html=True)

    with tab_files:
        outs = result.get("output_files") or {}
        if not outs:
            st.info("No output file paths (in-memory run or no output_dir).")
        else:
            for k, v in outs.items():
                st.markdown(f"- **{k}:** `{v}`")

    st.divider()
    raw = json.dumps(result, indent=2, default=str)
    c_dl, _ = st.columns([1, 2])
    with c_dl:
        st.download_button(
            label="Download result JSON",
            data=raw.encode("utf-8"),
            file_name="phase4_result.json",
            mime="application/json",
        )

    with st.expander("Raw JSON (optional)", expanded=False):
        st.code(raw, language="json")

    st.markdown(
        """
**How to use:** open **Summary cards**, then step through **Anomaly flashcards**, then read **Recommendations**.
Use **Download result JSON** when you need the full file for submission or diffing.
"""
    )
