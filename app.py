import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import streamlit as st
import pandas as pd
import plotly
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime

from config.users import USERS, ROLES
from data.generator import generate_records
from checks.dq_hipaa import (
    mask_ssn, run_checks, auto_fix,
    get_flag_summary, severity_counts, FLAG_META
)
from permissions.rbac import apply_rbac, get_role_config, visible_columns, COLUMN_LABELS
from reports.metrics import compute_metrics

# ── Page config ────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="HealthFlow Analytics",
    page_icon="🏥",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# ── Design tokens ──────────────────────────────────────────────────────────────
NAVY    = "#1F3864"
TEAL    = "#2E75B6"
SLATE   = "#4A5568"
CREAM   = "#F8F9FC"
WHITE   = "#FFFFFF"
RED     = "#C00000"
ORANGE  = "#FF6600"
GOLD    = "#FFC000"
GREEN   = "#375623"

st.markdown(f"""
<style>
  @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');

  html, body, [class*="css"] {{
    font-family: 'Inter', sans-serif;
    background: {CREAM};
  }}

  /* Hide default streamlit chrome */
  #MainMenu, footer, header {{ visibility: hidden; }}
  .block-container {{ padding: 0 2rem 2rem 2rem; max-width: 1400px; }}

  /* Top nav bar */
  .nav-bar {{
    background: {NAVY};
    padding: 0.75rem 2rem;
    margin: -1rem -2rem 1.5rem -2rem;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }}
  .nav-title {{ color: white; font-size: 1.1rem; font-weight: 600; letter-spacing: 0.02em; }}
  .nav-user  {{ color: #BDD7EE; font-size: 0.8rem; }}
  .nav-role  {{ 
    background: rgba(255,255,255,0.15); 
    color: white; 
    padding: 2px 10px; 
    border-radius: 12px; 
    font-size: 0.75rem;
    font-weight: 500;
  }}

  /* KPI cards */
  .kpi-card {{
    background: white;
    border-radius: 10px;
    padding: 1.2rem 1rem;
    text-align: center;
    border-top: 4px solid {TEAL};
    box-shadow: 0 1px 4px rgba(0,0,0,0.08);
  }}
  .kpi-card.red   {{ border-top-color: {RED}; }}
  .kpi-card.green {{ border-top-color: {GREEN}; }}
  .kpi-card.gold  {{ border-top-color: {GOLD}; }}
  .kpi-card.navy  {{ border-top-color: {NAVY}; }}
  .kpi-value {{ font-size: 2rem; font-weight: 700; color: {NAVY}; line-height: 1; }}
  .kpi-label {{ font-size: 0.7rem; font-weight: 600; color: {SLATE}; text-transform: uppercase;
                letter-spacing: 0.08em; margin-top: 0.3rem; }}
  .kpi-sub   {{ font-size: 0.72rem; color: #999; margin-top: 0.2rem; }}

  /* Section headers */
  .section-head {{
    font-size: 0.7rem; font-weight: 700; color: {SLATE};
    text-transform: uppercase; letter-spacing: 0.1em;
    border-bottom: 2px solid #E2E8F0;
    padding-bottom: 0.4rem; margin-bottom: 1rem;
  }}

  /* Flag badges */
  .flag-critical {{ background:#FDECEA; color:{RED};    border:1px solid #FBCDC7; 
                    border-radius:4px; padding:1px 7px; font-size:0.7rem; font-weight:600; }}
  .flag-high     {{ background:#FEF0E6; color:{ORANGE}; border:1px solid #FDD5B2;
                    border-radius:4px; padding:1px 7px; font-size:0.7rem; font-weight:600; }}
  .flag-medium   {{ background:#FFFBEA; color:#92600A;  border:1px solid #FDE68A;
                    border-radius:4px; padding:1px 7px; font-size:0.7rem; font-weight:600; }}
  .flag-low      {{ background:#F0FBF0; color:{GREEN};  border:1px solid #C6EBB3;
                    border-radius:4px; padding:1px 7px; font-size:0.7rem; font-weight:600; }}

  /* DQ warning banner */
  .dq-banner {{
    background: #FFFBEA; border: 1px solid {GOLD}; border-left: 4px solid {GOLD};
    border-radius: 8px; padding: 0.9rem 1.2rem; margin-bottom: 1rem;
  }}
  .dq-banner.critical {{
    background: #FDECEA; border-color: {RED}; border-left-color: {RED};
  }}

  /* Tab styling */
  .stTabs [data-baseweb="tab-list"] {{
    gap: 0; background: white; border-radius: 8px;
    padding: 4px; box-shadow: 0 1px 3px rgba(0,0,0,0.08);
    border: 1px solid #E2E8F0;
  }}
  .stTabs [data-baseweb="tab"] {{
    border-radius: 6px; padding: 0.5rem 1.2rem;
    font-size: 0.85rem; font-weight: 500;
  }}
  .stTabs [aria-selected="true"] {{
    background: {NAVY} !important; color: white !important;
  }}

  /* Change log table */
  .change-row {{ border-bottom: 1px solid #E2E8F0; padding: 0.5rem 0; font-size: 0.82rem; }}

  /* Login modal override */
  div[data-testid="stDialog"] > div {{
    border-radius: 12px !important;
  }}

  /* Dataframe tweaks */
  .stDataFrame {{ border-radius: 8px; overflow: hidden; }}

  /* Buttons */
  .stButton > button {{
    border-radius: 6px; font-weight: 500; font-size: 0.85rem;
  }}
</style>
""", unsafe_allow_html=True)


# ── Session state init ─────────────────────────────────────────────────────────
def init_state():
    defaults = {
        "current_user":      None,
        "raw_records":       None,
        "clean_records":     None,
        "change_log":        [],
        "dq_acknowledged":   False,
        "login_error":       "",
        "active_tab":        0,
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v

init_state()


# ── Data pipeline ──────────────────────────────────────────────────────────────
@st.cache_data(show_spinner=False)
def load_and_check():
    records = generate_records(200)
    records = mask_ssn(records)
    records = run_checks(records)
    return records


# ── Login modal ────────────────────────────────────────────────────────────────
@st.dialog("Sign in to HealthFlow Analytics", width="small")
def login_modal():
    st.markdown("##### Enter your credentials")
    if st.session_state.login_error:
        st.error(st.session_state.login_error)

    username = st.text_input("Username", placeholder="e.g. jess", key="login_username")
    password = st.text_input("Password", type="password", key="login_password")

    st.caption("Demo accounts: jess / admin123 · dreyes / exec123 · mlopez / mgr123 · jpark / staff123 · baudit / audit123")

    col1, col2 = st.columns([2, 1])
    with col1:
        if st.button("Sign In", type="primary", use_container_width=True):
            user = USERS.get(username.strip())
            if user and user["password"] == password:
                st.session_state.current_user    = user
                st.session_state.login_error     = ""
                st.session_state.raw_records     = None
                st.session_state.clean_records   = None
                st.session_state.change_log      = []
                st.session_state.dq_acknowledged = False
                st.rerun()
            else:
                st.session_state.login_error = "Invalid username or password."
                st.rerun()
    with col2:
        if st.button("Cancel", use_container_width=True):
            st.rerun()


# ── DQ Warning modal ───────────────────────────────────────────────────────────
@st.dialog("⚠️ Data Quality Issues Detected", width="large")
def dq_warning_modal(records, role_config):
    sev = severity_counts(records)
    summary = get_flag_summary(records)
    flagged = sum(1 for r in records if r["dq_flags"])
    has_critical = sev["critical"] > 0

    if has_critical:
        st.markdown(f"""
        <div class="dq-banner critical">
          <strong>🔴 {sev['critical']} critical HIPAA issue(s) found.</strong>
          These records contain exposed PHI and must be addressed before export.
        </div>""", unsafe_allow_html=True)
    else:
        st.markdown(f"""
        <div class="dq-banner">
          <strong>⚠️ {flagged} records flagged</strong> across {len(summary)} issue type(s).
          Review before proceeding.
        </div>""", unsafe_allow_html=True)

    # Flag breakdown table
    rows = []
    for flag, count in summary.items():
        meta = FLAG_META.get(flag, {})
        sev_label = meta.get("severity", "low").upper()
        fixable   = "✅ Auto-fixable" if meta.get("auto_fixable") else "⚠ Manual review"
        rows.append({"Flag": flag, "Count": count, "Severity": sev_label, "Resolution": fixable})

    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    st.markdown("---")
    st.markdown("**How would you like to proceed?**")

    col1, col2, col3 = st.columns(3)

    with col1:
        if st.button("🔧 Fix Myself", use_container_width=True, type="secondary"):
            st.session_state.dq_acknowledged = True
            st.session_state.active_tab = 1  # jump to queue tab
            st.rerun()

    with col2:
        if role_config["can_autofix"]:
            if st.button("✨ Clean for Me", use_container_width=True, type="primary"):
                new_log = []
                fixed = auto_fix(
                    [dict(r) for r in st.session_state.clean_records],
                    new_log
                )
                st.session_state.clean_records  = fixed
                st.session_state.change_log    += new_log
                st.session_state.dq_acknowledged = True
                st.rerun()
        else:
            st.button("✨ Clean for Me", use_container_width=True, disabled=True,
                      help="Your role does not have auto-fix permission")

    with col3:
        if st.button("Proceed Anyway →", use_container_width=True):
            st.session_state.dq_acknowledged = True
            st.rerun()

    if not role_config["can_autofix"]:
        st.caption("Auto-fix requires dept_manager or admin role.")


# ── Nav bar ────────────────────────────────────────────────────────────────────
def render_nav(user):
    role_label = ROLES[user["role"]]["label"]
    scope = ""
    if user.get("provider"):
        scope = f" · {user['provider']}"
    elif user.get("department"):
        scope = f" · {user['department']}"

    st.markdown(f"""
    <div class="nav-bar">
      <span class="nav-title">🏥 HealthFlow Analytics</span>
      <span style="display:flex;align-items:center;gap:12px;">
        <span class="nav-user">{user['name']}{scope}</span>
        <span class="nav-role">{role_label}</span>
      </span>
    </div>""", unsafe_allow_html=True)


# ── KPI card helper ────────────────────────────────────────────────────────────
def kpi(label, value, sub="", color=""):
    st.markdown(f"""
    <div class="kpi-card {color}">
      <div class="kpi-value">{value}</div>
      <div class="kpi-label">{label}</div>
      {'<div class="kpi-sub">' + sub + '</div>' if sub else ''}
    </div>""", unsafe_allow_html=True)


# ── Dashboard tab ──────────────────────────────────────────────────────────────
def render_dashboard(records, user, m):
    role_config = get_role_config(user)

    st.markdown('<div class="section-head">Appointment Volume</div>', unsafe_allow_html=True)
    c1, c2, c3, c4, c5 = st.columns(5)
    with c1: kpi("Total Appointments", m["total"], "all statuses", "navy")
    with c2: kpi("Completed", m["completed"], "successfully seen", "green")
    with c3: kpi("Scheduled", m["scheduled"], "upcoming / pending")
    with c4: kpi("No Shows", m["no_show"], "missed appointments", "red")
    with c5: kpi("Cancelled", m["cancelled"], "patient or provider")

    st.markdown("")
    st.markdown('<div class="section-head">Operational Metrics</div>', unsafe_allow_html=True)
    c1, c2, c3, c4 = st.columns(4)
    with c1: kpi("Checked In", m["checked_in"], "arrived, awaiting")
    with c2: kpi("In Progress", m["in_progress"], "currently being seen")
    with c3: kpi("Avg Wait (min)", m["avg_wait"], f"max: {m['max_wait']} min", "gold")
    with c4:
        if role_config["dq_view"] != "none":
            kpi("DQ Flagged", m["flagged"], "records need review",
                "red" if m["flagged"] > 0 else "green")

    st.markdown("")

    # Charts
    col_left, col_right = st.columns([3, 2])

    with col_left:
        st.markdown('<div class="section-head">Volume by Department</div>', unsafe_allow_html=True)
        if m["by_dept"]:
            dept_df = pd.DataFrame([
                {"Department": d, "Completed": v["completed"],
                 "No Show": v["no_show"], "Scheduled": v["total"] - v["completed"] - v["no_show"] - v["cancelled"]}
                for d, v in m["by_dept"].items()
            ])
            fig = px.bar(dept_df, x="Department",
                         y=["Completed", "Scheduled", "No Show"],
                         color_discrete_map={"Completed": GREEN, "Scheduled": TEAL, "No Show": RED},
                         barmode="stack", height=280)
            fig.update_layout(
                plot_bgcolor="white", paper_bgcolor="white",
                margin=dict(l=0, r=0, t=10, b=0),
                legend=dict(orientation="h", y=-0.15),
                font=dict(family="Inter", size=11),
                xaxis=dict(showgrid=False),
                yaxis=dict(showgrid=True, gridcolor="#F0F0F0"),
            )
            st.plotly_chart(fig, use_container_width=True)

    with col_right:
        st.markdown('<div class="section-head">Appointment Types</div>', unsafe_allow_html=True)
        if m["by_type"]:
            type_df = pd.DataFrame(
                [{"Type": k, "Count": v} for k, v in m["by_type"].items()]
            ).sort_values("Count", ascending=False)
            fig2 = px.pie(type_df, names="Type", values="Count",
                          color_discrete_sequence=[NAVY, TEAL, "#4A90D9", "#7FB3D9", "#B0CFE8"],
                          height=280)
            fig2.update_layout(
                paper_bgcolor="white", margin=dict(l=0, r=0, t=10, b=0),
                font=dict(family="Inter", size=11),
                legend=dict(orientation="h", y=-0.15),
            )
            fig2.update_traces(textposition="inside", textinfo="percent")
            st.plotly_chart(fig2, use_container_width=True)

    # Dept detail table
    if m["by_dept"] and user["role"] != "clinical_staff":
        st.markdown('<div class="section-head">Department Detail</div>', unsafe_allow_html=True)
        dept_detail = pd.DataFrame([
            {"Department": d, "Total": v["total"], "Completed": v["completed"],
             "No Show": v["no_show"], "Cancelled": v["cancelled"],
             "Avg Wait (min)": v["avg_wait"], "Utilization %": f"{v['util_pct']}%"}
            for d, v in m["by_dept"].items()
        ])
        st.dataframe(dept_detail, use_container_width=True, hide_index=True)


# ── Patient Queue tab ──────────────────────────────────────────────────────────
def render_queue(records, user):
    role_config = get_role_config(user)
    cols        = visible_columns(user)
    col_labels  = {c: COLUMN_LABELS.get(c, c) for c in cols if c != "dq_flags"}
    display_cols = [c for c in cols if c != "dq_flags"]

    st.markdown('<div class="section-head">Patient Queue</div>', unsafe_allow_html=True)

    # Filters
    fc1, fc2, fc3 = st.columns([2, 2, 2])
    with fc1:
        dept_opts = ["All Departments"] + sorted(set(r.get("department","") for r in records if r.get("department")))
        dept_filter = st.selectbox("Department", dept_opts, key="q_dept")
    with fc2:
        status_opts = ["All Statuses"] + sorted(set(r.get("status","") for r in records if r.get("status")))
        status_filter = st.selectbox("Status", status_opts, key="q_status")
    with fc3:
        if role_config["dq_view"] != "none":
            flag_filter = st.selectbox("DQ Flags", ["All Records", "Flagged Only", "Clean Only"], key="q_flags")
        else:
            flag_filter = "All Records"

    filtered = records
    if dept_filter   != "All Departments":
        filtered = [r for r in filtered if r.get("department") == dept_filter]
    if status_filter != "All Statuses":
        filtered = [r for r in filtered if r.get("status") == status_filter]
    if flag_filter == "Flagged Only":
        filtered = [r for r in filtered if r.get("dq_flags")]
    elif flag_filter == "Clean Only":
        filtered = [r for r in filtered if not r.get("dq_flags")]

    st.caption(f"Showing {len(filtered)} of {len(records)} records")

    # Build display df
    rows = []
    for r in filtered:
        row = {col_labels.get(c, c): r.get(c, "") for c in display_cols}
        if "dq_flags" in cols and r.get("dq_flags"):
            row["DQ Flags"] = " | ".join(r["dq_flags"])
        elif "dq_flags" in cols:
            row["DQ Flags"] = "✓ Clean"
        rows.append(row)

    if rows:
        df = pd.DataFrame(rows)

        def highlight_flags(row):
            flags_col = "DQ Flags" if "DQ Flags" in row.index else None
            if not flags_col or row.get(flags_col) == "✓ Clean":
                return [""] * len(row)
            flags = str(row.get(flags_col, ""))
            if "EXPOSED_SSN" in flags or "CRITICAL" in flags:
                return [f"background-color: #FDECEA"] * len(row)
            elif "DUPLICATE" in flags or "MISSING_MRN" in flags:
                return [f"background-color: #FEF0E6"] * len(row)
            else:
                return [f"background-color: #FFFBEA"] * len(row)

        if role_config["dq_view"] != "none" and "DQ Flags" in df.columns:
            styled = df.style.apply(highlight_flags, axis=1)
            st.dataframe(styled, use_container_width=True, hide_index=True, height=420)
        else:
            st.dataframe(df, use_container_width=True, hide_index=True, height=420)

    # Inline edit (for authorized roles)
    if role_config["can_edit"] and role_config["dq_view"] == "full":
        flagged_records = [r for r in filtered if r.get("dq_flags")]
        if flagged_records:
            st.markdown("")
            st.markdown('<div class="section-head">Manual Record Fix</div>', unsafe_allow_html=True)
            st.caption("Select a flagged record to edit it directly.")

            rec_options = {
                f"#{r.get('id')} — {r.get('patient_name','N/A')} ({', '.join(r['dq_flags'])})": r
                for r in flagged_records[:20]
            }
            selected_label = st.selectbox("Select record", list(rec_options.keys()), key="edit_select")
            selected_rec   = rec_options[selected_label]

            with st.expander("Edit record", expanded=True):
                ec1, ec2 = st.columns(2)
                with ec1:
                    new_mrn = st.text_input("MRN",  value=selected_rec.get("mrn",""),  key="edit_mrn")
                    new_dob = st.text_input("DOB (YYYY-MM-DD)", value=selected_rec.get("dob",""), key="edit_dob")
                with ec2:
                    new_appt = st.text_input("Appointment (YYYY-MM-DD HH:MM)",
                                             value=selected_rec.get("appt_datetime",""), key="edit_appt")
                    new_phone = st.text_input("Phone", value=selected_rec.get("phone",""), key="edit_phone")

                if st.button("💾 Save & Re-check", type="primary", key="save_edit"):
                    for r in st.session_state.clean_records:
                        if r["id"] == selected_rec["id"]:
                            changes = []
                            for field, new_val in [("mrn", new_mrn), ("dob", new_dob),
                                                   ("appt_datetime", new_appt), ("phone", new_phone)]:
                                if r.get(field) != new_val:
                                    st.session_state.change_log.append({
                                        "mrn":       r.get("mrn") or "N/A",
                                        "patient":   r.get("patient_name",""),
                                        "field":     field,
                                        "original":  r.get(field,""),
                                        "corrected": new_val,
                                        "rule":      "Manual edit by user",
                                        "method":    "manual",
                                        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                    })
                                    r[field] = new_val
                            break

                    # Re-run checks on updated records
                    st.session_state.clean_records = run_checks(st.session_state.clean_records)
                    st.success("Record updated and re-checked.")
                    st.rerun()


# ── DQ Summary tab ─────────────────────────────────────────────────────────────
def render_dq(records, user):
    role_config = get_role_config(user)
    if role_config["dq_view"] == "none":
        st.info("Your role does not have access to data quality reports.")
        return

    summary = get_flag_summary(records)
    sev     = severity_counts(records)
    flagged = sum(1 for r in records if r["dq_flags"])

    st.markdown('<div class="section-head">Issue Overview</div>', unsafe_allow_html=True)
    c1, c2, c3, c4, c5 = st.columns(5)
    with c1: kpi("Total Flagged", flagged, "records", "red" if flagged else "green")
    with c2: kpi("Critical", sev["critical"], "HIPAA exposure", "red")
    with c3: kpi("High", sev["high"], "identity issues", "gold")
    with c4: kpi("Medium", sev["medium"], "incomplete fields")
    with c5: kpi("Low", sev["low"], "format issues", "green")

    st.markdown("")

    if role_config["dq_view"] == "full" and summary:
        st.markdown('<div class="section-head">Flag Breakdown</div>', unsafe_allow_html=True)
        rows = []
        for flag, count in summary.items():
            meta = FLAG_META.get(flag, {})
            rows.append({
                "Flag": flag,
                "Count": count,
                "Severity": meta.get("severity","low").upper(),
                "Auto-fixable": "Yes" if meta.get("auto_fixable") else "No — manual review",
                "Description": meta.get("label",""),
            })
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

        if role_config["can_autofix"]:
            st.markdown("")
            auto_fixable_count = sum(
                v for k, v in summary.items()
                if FLAG_META.get(k, {}).get("auto_fixable")
            )
            if auto_fixable_count > 0:
                st.info(f"**{auto_fixable_count} flag(s)** can be resolved automatically.")
                if st.button("✨ Run Auto-Clean Now", type="primary"):
                    new_log = []
                    fixed = auto_fix([dict(r) for r in st.session_state.clean_records], new_log)
                    st.session_state.clean_records  = fixed
                    st.session_state.change_log    += new_log
                    st.success(f"Auto-clean complete. {len(new_log)} change(s) applied.")
                    st.rerun()
            else:
                st.success("No auto-fixable issues remain. Any outstanding flags require manual review.")
    elif role_config["dq_view"] == "summary":
        st.info("You have summary-level DQ access. Contact your Data Admin for detailed flag reports.")


# ── Change Log tab ─────────────────────────────────────────────────────────────
def render_changelog(user):
    role_config = get_role_config(user)
    if role_config["dq_view"] == "none":
        st.info("Your role does not have access to the change log.")
        return

    st.markdown('<div class="section-head">Audit Trail</div>', unsafe_allow_html=True)
    log = st.session_state.change_log

    if not log:
        st.info("No changes recorded yet. Changes appear here after manual edits or auto-clean runs.")
        return

    st.caption(f"{len(log)} change(s) recorded this session")
    log_df = pd.DataFrame(log)[["timestamp","mrn","patient","field","original","corrected","method","rule"]]
    log_df.columns = ["Timestamp","MRN","Patient","Field","Original","Corrected","Method","Rule Applied"]

    def color_method(val):
        if val == "auto":
            return "background-color: #EEF6FF"
        elif val == "manual":
            return "background-color: #F0FBF0"
        return ""

    styled = log_df.style.applymap(color_method, subset=["Method"])
    st.dataframe(styled, use_container_width=True, hide_index=True, height=400)

    if role_config["export"]:
        csv = log_df.to_csv(index=False)
        st.download_button("⬇ Export Change Log (CSV)", csv,
                           file_name=f"change_log_{datetime.now().strftime('%Y%m%d_%H%M')}.csv",
                           mime="text/csv")


# ── Main app ───────────────────────────────────────────────────────────────────
def main():
    user = st.session_state.current_user

    if user is None:
        # Show landing before login
        st.markdown(f"""
        <div style="text-align:center; padding: 4rem 2rem 2rem;">
          <div style="font-size:3rem; margin-bottom:1rem;">🏥</div>
          <h1 style="color:{NAVY}; font-size:2rem; font-weight:700; margin-bottom:0.5rem;">
            HealthFlow Analytics
          </h1>
          <p style="color:{SLATE}; font-size:1rem; max-width:480px; margin:0 auto 2rem;">
            Role-based healthcare reporting with automated data quality 
            and HIPAA compliance checks.
          </p>
        </div>
        """, unsafe_allow_html=True)
        
        col = st.columns([1, 1, 1])[1]
        with col:
            if st.button("Sign In →", type="primary", use_container_width=True):
                login_modal()
        return

    # Load data once per session
    if st.session_state.raw_records is None:
        with st.spinner("Loading patient data..."):
            records = load_and_check()
            st.session_state.raw_records   = records
            st.session_state.clean_records = [dict(r) for r in records]

    render_nav(user)

    role_config = get_role_config(user)
    records     = st.session_state.clean_records

    # Apply RBAC
    scoped = apply_rbac(records, user)
    m      = compute_metrics(scoped)

    # DQ warning gate
    flagged_count = sum(1 for r in records if r.get("dq_flags"))
    if flagged_count > 0 and not st.session_state.dq_acknowledged and role_config["dq_view"] != "none":
        # Show banner with trigger button
        sev = severity_counts(records)
        banner_class = "critical" if sev["critical"] > 0 else ""
        icon = "🔴" if sev["critical"] > 0 else "⚠️"
        st.markdown(f"""
        <div class="dq-banner {banner_class}">
          {icon} <strong>{flagged_count} records flagged</strong> — 
          {sev['critical']} critical · {sev['high']} high · {sev['medium']} medium · {sev['low']} low
        </div>""", unsafe_allow_html=True)

        col1, col2 = st.columns([1, 5])
        with col1:
            if st.button("Review Issues", type="primary"):
                dq_warning_modal(records, role_config)

    # Tabs
    tab_names = ["📊 Dashboard", "🗂 Patient Queue", "🔍 Data Quality", "📋 Change Log"]
    tabs = st.tabs(tab_names)

    with tabs[0]:
        render_dashboard(scoped, user, m)
    with tabs[1]:
        render_queue(scoped, user)
    with tabs[2]:
        render_dq(records, user)
    with tabs[3]:
        render_changelog(user)

    # Sidebar: sign out + session info
    with st.sidebar:
        st.markdown(f"**{user['name']}**")
        st.caption(f"{ROLES[user['role']]['label']}")
        if user.get("department"):
            st.caption(f"Dept: {user['department']}")
        if user.get("provider"):
            st.caption(f"Provider: {user['provider']}")
        st.markdown("---")
        if st.button("Sign Out", use_container_width=True):
            for key in list(st.session_state.keys()):
                del st.session_state[key]
            st.rerun()


if __name__ == "__main__":
    main()
