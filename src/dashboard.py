import json
import os
import pandas as pd
import streamlit as st
import plotly.express as px

PROJECT_ROOT = os.path.abspath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ALERTS_PATH = os.path.join(PROJECT_ROOT, "output", "alerts.json")
EVAL_PATH = os.path.join(PROJECT_ROOT, "output", "evaluation_results.json")

st.set_page_config(page_title="Security Log Analyzer", layout="wide")
st.title("Security Log Analyzer — Alert Dashboard")

if not os.path.exists(ALERTS_PATH):
    st.error(f"alerts.json not found at {ALERTS_PATH}. Run run_pipeline.py first.")
    st.stop()

with open(ALERTS_PATH, encoding="utf-8") as f:
    alerts = json.load(f)

# KPI cards
col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Alerts", len(alerts))
col2.metric("High", sum(1 for a in alerts if a.get("severity") == "High"))
col3.metric("Medium", sum(1 for a in alerts if a.get("severity") == "Medium"))
col4.metric("Low", sum(1 for a in alerts if a.get("severity") == "Low"))

st.divider()

# Charts
c1, c2 = st.columns(2)
with c1:
    st.subheader("Alerts by Rule")
    rules = [a.get("rule") for a in alerts]
    df_rules = pd.DataFrame({"rule": rules})
    fig = px.bar(df_rules.groupby("rule").size().reset_index(name="count"), x="rule", y="count")
    st.plotly_chart(fig, use_container_width=True)

with c2:
    st.subheader("Alerts by Severity")
    sevs = [a.get("severity") for a in alerts]
    df_sev = pd.DataFrame({"severity": sevs})
    fig2 = px.pie(df_sev.groupby("severity").size().reset_index(name="count"), names="severity", values="count")
    st.plotly_chart(fig2, use_container_width=True)

st.divider()

# Filters
st.subheader("Alerts")
f1, f2 = st.columns(2)
rule_filter = f1.selectbox("Filter by rule", ["All"] + sorted(set(a.get("rule") for a in alerts)))
sev_filter = f2.selectbox("Filter by severity", ["All"] + sorted(set(a.get("severity") for a in alerts)))

filtered = alerts
if rule_filter != "All":
    filtered = [a for a in filtered if a.get("rule") == rule_filter]
if sev_filter != "All":
    filtered = [a for a in filtered if a.get("severity") == sev_filter]

for a in filtered:
    with st.expander(f"{a.get('rule')} | {a.get('severity')} | {a.get('entity')} | {a.get('timestamp')}"):
        st.write("**Alert ID:**", a.get("alert_id"))
        st.write("**Evidence:**")
        for ev in a.get("evidence", []):
            st.code(ev)

# Evaluation metrics
if os.path.exists(EVAL_PATH):
    st.divider()
    st.subheader("Evaluation Metrics")
    with open(EVAL_PATH, encoding="utf-8") as f:
        ev = json.load(f)
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Precision", ev.get("precision"))
    c2.metric("Recall", ev.get("recall"))
    c3.metric("F1", ev.get("f1"))
    c4.metric("FPR", ev.get("false_positive_rate"))

# Download filtered alerts
st.divider()
st.download_button(
    "Download filtered alerts as JSON",
    data=json.dumps(filtered, indent=2),
    file_name="filtered_alerts.json",
    mime="application/json",
)
