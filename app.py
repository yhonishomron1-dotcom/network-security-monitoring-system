"""Streamlit dashboard. Run: streamlit run app.py"""
import io
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import networkx as nx
import pandas as pd
import streamlit as st
from monitor import Thresholds, analyse, evaluate, load_logs
from monitor.graph import build_graph

st.set_page_config(page_title="Network Security Monitor", layout="wide")
st.title("Network Security Monitoring System")
st.caption("Analyses connection logs for scans, brute force, data exfiltration, beaconing and host sweeps. "
           "Use only on traffic you are authorised to monitor.")

SAMPLE, TRUTH = "data/sample_traffic.csv", "data/ground_truth.csv"
with st.sidebar:
    st.header("Data")
    source = st.radio("Source", ["Sample data (synthetic)", "Upload CSV"])
    upload = st.file_uploader("Traffic log CSV", type="csv") if source == "Upload CSV" else None
    st.header("Thresholds")
    d = Thresholds()
    th = Thresholds(
        port_scan_ports=st.slider("Port scan: distinct ports per window", 5, 200, d.port_scan_ports),
        brute_force_failures=st.slider("Brute force: failures per window", 5, 200, d.brute_force_failures),
        exfil_bytes=st.slider("Exfiltration: MB per window", 1, 500, d.exfil_bytes // 1_000_000) * 1_000_000,
        sweep_hosts=st.slider("Host sweep: hosts per window", 5, 100, d.sweep_hosts),
        ml_percentile=st.slider("ML: flag top % of windows", 90.0, 99.9, d.ml_percentile, 0.1))

@st.cache_data(show_spinner="Analysing traffic...")
def run(raw: bytes, th: Thresholds):
    df = load_logs(io.BytesIO(raw))
    return df, analyse(df, th)

try:
    if source == "Upload CSV":
        if upload is None:
            st.info("Upload a CSV with columns: timestamp, src_ip, dst_ip, dst_port, protocol, "
                    "bytes_sent, bytes_received, duration_s, status.")
            st.stop()
        raw = upload.getvalue()
    else:
        raw = open(SAMPLE, "rb").read()
    df, res = run(raw, th)
except ValueError as e:
    st.error(f"Could not read the log: {e}")
    st.stop()

alerts = res.alerts
c = st.columns(4)
c[0].metric("Log rows", f"{len(df):,}")
c[1].metric("Source IPs", df["src_ip"].nunique())
c[2].metric("High-severity alerts", int((alerts["severity"] == "high").sum()))
c[3].metric("Rows dropped", df.attrs["dropped_rows"])

tab1, tab2, tab3, tab4 = st.tabs(["Alerts", "Traffic", "Network graph", "Evaluation"])
with tab1:
    sev = st.multiselect("Severity", ["high", "medium", "low"], default=["high", "medium"])
    st.dataframe(alerts[alerts["severity"].isin(sev)], use_container_width=True, hide_index=True)
    st.subheader("Riskiest IP addresses")
    st.dataframe(res.risk.head(10), use_container_width=True, hide_index=True)
    st.download_button("Download alerts (CSV)", alerts.to_csv(index=False), "alerts.csv", "text/csv")
    st.caption("Low-severity machine-learning alerts are review leads. They always flag a fixed share of windows.")
with tab2:
    per_window = df.set_index("timestamp").resample(th.window).size().rename("connections")
    st.line_chart(per_window)
    st.subheader("Top senders by bytes")
    st.bar_chart(df.groupby("src_ip")["bytes_sent"].sum().nlargest(10))
with tab3:
    g = build_graph(df)
    keep = set(alerts[alerts["severity"] != "low"]["src_ip"]) | {n for n, _ in sorted(g.degree, key=lambda x: -x[1])[:40]}
    sub = g.subgraph(keep | {t for s in keep & set(g) for t in g.successors(s)} if len(g) > 120 else g.nodes)
    flagged = set(alerts[alerts["severity"] != "low"]["src_ip"])
    fig, ax = plt.subplots(figsize=(9, 7))
    internal = set(df.loc[df["src_internal"], "src_ip"]) | set(df.loc[df["dst_internal"], "dst_ip"])
    shells = [sorted(n for n in sub if n in flagged),
              sorted(n for n in sub if n in internal and n not in flagged),
              sorted(n for n in sub if n not in internal and n not in flagged)]
    pos = nx.shell_layout(sub, [x for x in shells if x])
    nx.draw_networkx_edges(sub, pos, ax=ax, edge_color="#cccccc", arrows=False, width=0.3, alpha=0.25)
    nx.draw_networkx_nodes(sub, pos, ax=ax, node_size=[50 + 6 * sub.degree(n) for n in sub],
                           node_color=["#d62728" if n in flagged else "#7f9fc4" for n in sub])
    nx.draw_networkx_labels(sub, pos, ax=ax, labels={n: n for n in flagged}, font_size=7)
    ax.axis("off")
    st.pyplot(fig)
    st.caption("Inner ring: IPs with a medium or high alert (red). Middle ring: other internal hosts. Outer ring: other addresses.")
with tab4:
    if source.startswith("Sample"):
        out = evaluate(alerts, pd.read_csv(TRUTH))
        st.write(f"Medium and high alerts: precision **{out['precision']:.0%}**, recall **{out['recall']:.0%}**")
        st.json({k: out[k] for k in ("true_positives", "false_positives", "missed")})
        st.caption("Computed on synthetic data with attacks planted by the generator. "
                   "This is not a measure of performance on real traffic.")
    else:
        st.info("Evaluation needs labelled data. It is available for the synthetic sample only.")
