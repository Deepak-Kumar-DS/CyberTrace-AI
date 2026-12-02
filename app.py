from pathlib import Path
from datetime import datetime
import pandas as pd
import plotly.express as px
import streamlit as st
from cybertrace.parsers import load_events
from cybertrace.analyzer import analyze_events
from cybertrace.reporting import build_report

st.set_page_config(page_title="CyberTrace AI", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
.block-container{padding-top:1.7rem}
[data-testid="stMetric"]{background:#111827;border:1px solid #263449;padding:14px;border-radius:10px}
.hero{padding:22px 24px;border-radius:14px;background:linear-gradient(110deg,#101c30,#172b40);border:1px solid #263b53;margin-bottom:18px}
.hero h1{margin:0;color:#f3f7fb}.hero p{color:#a9bacb;margin-bottom:0}
</style>
<div class="hero"><h1>🛡️ CyberTrace AI</h1><p>Security event investigation workspace · Local analysis · Evidence-first findings</p></div>
""", unsafe_allow_html=True)

with st.sidebar:
    st.header("Investigation")
    upload = st.file_uploader("Choose a log file", type=["csv","json","jsonl","log","txt"])
    sample = st.checkbox("Load sample investigation", value=upload is None)
    st.caption("CSV, JSON, JSONL and plain-text logs are supported.")
    st.caption("Files are processed in this session; no remote service is used.")

if upload:
    try:
        raw = load_events(upload.name, upload.getvalue())
        source = upload.name
    except Exception as exc:
        st.error(f"Could not read file: {exc}")
        st.stop()
elif sample:
    p = Path(__file__).parent / "data" / "sample_security_events.csv"
    raw = load_events(p.name, p.read_bytes())
    source = p.name
else:
    st.info("Upload a log file or select the sample investigation.")
    st.stop()

if not raw:
    st.warning("No usable events found.")
    st.stop()

df = pd.DataFrame(analyze_events(raw))
df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
df = df.sort_values("timestamp", na_position="last")
st.caption(f"Source: **{source}** · {len(df):,} events parsed · {datetime.now():%d %b %Y, %H:%M:%S}")

a,b,c,d = st.columns(4)
a.metric("Events analyzed", f"{len(df):,}")
b.metric("Flagged events", int((df.severity != "Informational").sum()))
c.metric("High / Critical", int(df.severity.isin(["High","Critical"]).sum()))
d.metric("Unique source IPs", int(df.source_ip.replace("", pd.NA).nunique()))

left,right = st.columns([1.2,1])
with left:
    st.subheader("Event severity")
    counts = df.severity.value_counts().reindex(["Critical","High","Medium","Low","Informational"], fill_value=0).rename_axis("Severity").reset_index(name="Events")
    fig = px.bar(counts, x="Severity", y="Events", color="Severity")
    fig.update_layout(showlegend=False, height=300, margin=dict(l=5,r=5,t=10,b=5))
    st.plotly_chart(fig, use_container_width=True)
with right:
    st.subheader("Top source IPs")
    ips = df[df.source_ip != ""].source_ip.value_counts().head(8).rename_axis("Source IP").reset_index(name="Events")
    st.dataframe(ips, use_container_width=True, hide_index=True, height=300)

st.subheader("Investigation findings")
levels = st.multiselect("Severity", ["Critical","High","Medium","Low","Informational"], default=["Critical","High","Medium","Low"])
rules = st.multiselect("Detection", sorted(df.detection.unique()))
view = df[df.severity.isin(levels)]
if rules:
    view = view[view.detection.isin(rules)]
st.dataframe(view[["timestamp","severity","detection","source_ip","username","event","evidence"]], use_container_width=True, hide_index=True)

with st.expander("Event details"):
    if not view.empty:
        idx = st.selectbox("Select event", view.index, format_func=lambda i: f"{view.loc[i,'severity']} · {view.loc[i,'detection']} · {view.loc[i,'timestamp']}")
        st.json({k: str(v) for k,v in view.loc[idx].to_dict().items()})
    else:
        st.info("No events match the selected filters.")

st.subheader("Investigation report")
st.download_button("Download report (.md)", build_report(df, source), "cybertrace-investigation-report.md", "text/markdown")
st.download_button("Export analyzed events (.csv)", df.to_csv(index=False).encode(), "cybertrace-analyzed-events.csv", "text/csv")
st.caption("Rule-based triage aid only. Findings are indicators, not proof of compromise. Validate against endpoint, identity and network evidence.")

st.divider()
st.markdown(
    "<div style='text-align:center; color:#94a3b8; padding:12px;'>"
    "Developed by <strong>Deepak Kumar</strong>"
    "</div>",
    unsafe_allow_html=True
)
