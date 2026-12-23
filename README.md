# Network Security Monitoring System

Yhoni Hilton-Shomron, Independent Computational Research and Scientific Software Development

Analyses network traffic logs, detects unusual connection patterns and suspicious IP activity,
generates alerts and shows them in a Streamlit dashboard. Python, pandas, scikit-learn, NetworkX, Streamlit.

Use only on traffic you are authorised to monitor. The bundled data is synthetic.

## Run
    pip install -r requirements.txt
    python -m monitor.cli generate --out data              # synthetic logs + ground truth
    python -m monitor.cli analyse data/sample_traffic.csv --out alerts.csv --truth data/ground_truth.csv
    streamlit run app.py
    pytest tests -q

## Log format (CSV)
timestamp, src_ip, dst_ip, dst_port, protocol, bytes_sent, bytes_received, duration_s, status
(status: success, failed or blocked). Rows with bad times, addresses or negative numbers are dropped and counted.

## Detections
| Type | Rule | Severity |
|---|---|---|
| port_scan | at least 30 distinct ports on one target in a 10-minute window | high |
| brute_force | at least 20 failed attempts on one target port in a window | high |
| exfiltration | at least 50 MB sent from internal to external in a window | high |
| host_sweep | at least 20 distinct destinations from one source in a window (NetworkX out-degree) | high |
| beaconing | at least 20 connections on one source/destination/port with interval variation (CV) of 0.10 or less | medium |
| ml_anomaly | Isolation Forest flags the top 0.5% of source-windows | low |

Thresholds are in `monitor/config.py` and the dashboard sidebar. Internal means RFC 1918 and similar ranges.

## Limitations
- Synthetic data only; the thresholds were set with this data in view, so 5/5 detection is not a performance estimate.
- Low-and-slow activity (for example 5 ports per window) is not detected.
- The ML detector always flags a fixed share of windows, so most of its alerts are normal hosts. Treat them as leads.
- Batch analysis of flow-level metadata; no payloads, DNS content or live capture.
