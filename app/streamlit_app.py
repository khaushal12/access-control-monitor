import os
from datetime import date

import duckdb
import pandas as pd
import streamlit as st

DB_PATH = os.path.join("warehouse", "audit.duckdb")
RULES_SQL_PATH = os.path.join("pipeline", "rules.sql")
GEN_SCRIPT = os.path.join("pipeline", "generate_synthetic.py")
BUILD_SCRIPT = os.path.join("pipeline", "build_duckdb.py")

def ensure_warehouse():
    """Build the DuckDB warehouse if it's missing (for Streamlit Cloud deploys)."""
    os.makedirs("warehouse", exist_ok=True)

    # If raw data is missing, generate it
    if not os.path.exists(os.path.join("data", "raw", "access_events.csv")):
        st.info("Raw demo data missing — generating synthetic datasets...")
        import runpy
        runpy.run_path(GEN_SCRIPT, run_name="__main__")

    # If DB missing, build it
    if not os.path.exists(DB_PATH):
        st.info("Warehouse missing — building DuckDB (first run only)...")
        import runpy
        runpy.run_path(BUILD_SCRIPT, run_name="__main__")


st.set_page_config(page_title="Access Control Monitor (ITGC)", layout="wide")

@st.cache_data(show_spinner=False)
def load_findings():
    con = duckdb.connect(DB_PATH, read_only=True)
    df = con.execute("""
        SELECT
          finding_id,
          control_type,
          system,
          severity,
          finding_time,
          target_user,
          summary,
          status
        FROM findings
        ORDER BY finding_time DESC
    """).df()
    con.close()
    df["finding_time"] = pd.to_datetime(df["finding_time"])
    return df

@st.cache_data(show_spinner=False)
def load_evidence_for_finding(finding_id: str):
    con = duckdb.connect(DB_PATH, read_only=True)
    df = con.execute("""
        SELECT
          e.event_time,
          e.system,
          e.actor,
          e.target_user,
          e.action,
          e.role,
          e.ticket_id,
          e.raw_ref,
          e.event_id
        FROM finding_evidence fe
        JOIN evidence_events e
          ON e.event_id = fe.event_id
        WHERE fe.finding_id = ?
        ORDER BY e.event_time ASC
    """, [finding_id]).df()
    con.close()
    df["event_time"] = pd.to_datetime(df["event_time"])
    return df

def sidebar_filters(findings: pd.DataFrame):
    st.sidebar.header("Filters")

    systems = sorted(findings["system"].dropna().unique().tolist())
    severities = ["HIGH", "MED", "LOW"]
    controls = sorted(findings["control_type"].dropna().unique().tolist())

    sel_systems = st.sidebar.multiselect("System", systems, default=systems)
    sel_sev = st.sidebar.multiselect("Severity", severities, default=severities)
    sel_controls = st.sidebar.multiselect("Control type", controls, default=controls)

    # Date range
    min_dt = findings["finding_time"].min().date()
    max_dt = findings["finding_time"].max().date()
    sel_range = st.sidebar.date_input(
        "Finding date range",
        value=(min_dt, max_dt),
        min_value=min_dt,
        max_value=max_dt
    )
    if isinstance(sel_range, tuple) and len(sel_range) == 2:
        start_d, end_d = sel_range
    else:
        start_d, end_d = min_dt, max_dt

    search = st.sidebar.text_input("Search (user or finding id)", value="").strip()

    return sel_systems, sel_sev, sel_controls, start_d, end_d, search

def apply_filters(df, sel_systems, sel_sev, sel_controls, start_d: date, end_d: date, search: str):
    out = df.copy()

    out = out[out["system"].isin(sel_systems)]
    out = out[out["severity"].isin(sel_sev)]
    out = out[out["control_type"].isin(sel_controls)]

    out = out[(out["finding_time"].dt.date >= start_d) & (out["finding_time"].dt.date <= end_d)]

    if search:
        s = search.lower()
        out = out[
            out["target_user"].str.lower().str.contains(s, na=False) |
            out["finding_id"].str.lower().str.contains(s, na=False)
        ]

    return out

def kpis(df: pd.DataFrame):
    total = len(df)
    high = int((df["severity"] == "HIGH").sum())
    impacted = df["target_user"].nunique()

    c1, c2, c3 = st.columns(3)
    c1.metric("Findings", total)
    c2.metric("High severity", high)
    c3.metric("Impacted users", impacted)

def main():
    st.title("Access Control Monitor (ITGC Audit Analytics)")
    st.caption("Synthetic demo data • DuckDB warehouse • Rule-based ITGC exception detection")
    with st.expander("Control definitions (what each test checks)"):
        st.markdown("""
                    - **TERMINATED_STILL_ACTIVE**: A terminated user has login activity after their termination timestamp.
                    - **ACCESS_REMOVAL_DELAYED**: The first disable event occurs more than 48 hours after termination.
                    - **PRIVILEGE_ADDED_NO_TICKET**: A privileged role is added without an approved ticket prior to the change.
                    - **PRIV_USER_NOT_REVIEWED**: A user with privileged access is missing from the latest UAR review coverage.
                    """)

    ensure_warehouse()

    findings = load_findings()

    sel_systems, sel_sev, sel_controls, start_d, end_d, search = sidebar_filters(findings)
    filtered = apply_filters(findings, sel_systems, sel_sev, sel_controls, start_d, end_d, search)

    kpis(filtered)

    st.subheader("Findings")
    st.dataframe(
        filtered[["finding_time","system","severity","control_type","target_user","summary","finding_id"]],
        use_container_width=True,
        hide_index=True
    )

    st.divider()
    st.subheader("Finding drilldown")

    if len(filtered) == 0:
        st.info("No findings match the filters.")
        return

    # Pick a finding (simple + reliable for MVP)
    default_id = filtered.iloc[0]["finding_id"]
    chosen = st.selectbox(
        "Select a finding to view evidence",
        options=filtered["finding_id"].tolist(),
        index=0
    )

    chosen_row = findings[findings["finding_id"] == chosen].iloc[0]

    left, right = st.columns([1, 2])
    with left:
        st.markdown("**Finding details**")
        st.write({
            "finding_id": chosen_row["finding_id"],
            "control_type": chosen_row["control_type"],
            "system": chosen_row["system"],
            "severity": chosen_row["severity"],
            "finding_time": str(chosen_row["finding_time"]),
            "target_user": chosen_row["target_user"],
            "status": chosen_row["status"],
        })
        st.markdown("**Summary**")
        st.write(chosen_row["summary"])

    with right:
        evidence = load_evidence_for_finding(chosen)
        st.markdown("**Evidence events**")
        if len(evidence) == 0:
            st.warning("No evidence events linked to this finding (demo mapping may be strict).")
        else:
            st.dataframe(
                evidence[["event_time","system","actor","target_user","action","role","ticket_id","event_id"]],
                use_container_width=True,
                hide_index=True
            )

            # Quick “timeline-ish” view: event counts per day
            per_day = evidence.copy()
            per_day["day"] = per_day["event_time"].dt.date
            counts = per_day.groupby("day")["event_id"].count().reset_index(name="events")
            st.markdown("**Event volume over time**")
            st.line_chart(counts.set_index("day"))

if __name__ == "__main__":
    main()
