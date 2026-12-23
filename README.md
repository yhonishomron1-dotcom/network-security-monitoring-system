# Network Security Monitoring System

### Python-Based Network Traffic Analysis, Anomaly Detection and Security Monitoring

**Author:** Yhoni D. Shomron  
**Research area:** Independent Computational Research and Scientific Software Development  
**Category:** Cybersecurity | Network Monitoring | Machine Learning | Scientific Computing  
**Status:** Built and tested research demonstrator  
**Year:** 2026

> **Research demonstrator only.** Uses synthetic data and is not validated for operational intrusion detection or security decisions.

---

## 1. Project Overview

The Network Security Monitoring System analyses network connection logs, identifies suspicious IP activity, generates ranked alerts and displays results in an interactive Streamlit dashboard. It combines rule-based detection, statistical features, Isolation Forest anomaly detection and NetworkX graph analysis.

This is a defensive, educational and portfolio project. Analyse only traffic you own or are authorised to monitor.

## 2. Technology Stack

| Technology | Purpose |
| --- | --- |
| Python | Application logic |
| pandas | Log processing and aggregation |
| scikit-learn | Isolation Forest anomaly detection |
| NetworkX | Connection graph and host-sweep analysis |
| Streamlit | Interactive dashboard |
| CSV | Input data and alert exports |
| pytest | Automated tests |

## 3. Project Objectives

1. Validate and analyse structured network connection logs.
2. Detect unusual connection patterns and suspicious IP activity.
3. Combine five rules with an unsupervised anomaly detector.
4. Consolidate alerts and rank IPs by risk points.
5. Present results in a dashboard and export alerts.
6. Evaluate behaviour reproducibly on synthetic data.

## 4. System Architecture

```text
Network CSV
    |
    v
loader.py (validation)
    |
    +--> features.py (source IP / 10-minute window)
    |             |
    |             +--> detectors.py (five rules)
    |             +--> ml.py (Isolation Forest)
    |
    +--> graph.py (NetworkX connections / host sweep)
                  |
                  v
           pipeline.py (alerts and risk table)
                  |
             +----+----+
             |         |
           cli.py     app.py (Streamlit)
```

## 5. Network Traffic Data

Expected CSV columns:

| Column | Meaning |
| --- | --- |
| `timestamp` | Connection time |
| `src_ip` | Source address |
| `dst_ip` | Destination address |
| `dst_port` | Destination port |
| `protocol` | Protocol |
| `bytes_sent` | Outbound bytes |
| `bytes_received` | Inbound bytes |
| `duration_s` | Connection duration in seconds |
| `status` | `success`, `failed` or `blocked` |

The loader checks required columns, timestamps, addresses and numeric fields. Invalid rows, including negative numeric values, are dropped and counted.

## 6. Feature Engineering

**Default analysis window: 10 minutes.** The system aggregates activity per source IP and time window for rule-based and machine-learning analysis. Relevant measures include connection counts, destination and port diversity, failed attempts, transfer volume and timing patterns.

## 7. Security Detection Methods

Five rule-based detectors and one ML detector are implemented.

| Detection | Default condition | Severity |
| --- | --- | --- |
| Port scan | At least 30 distinct ports on one target in a window | High |
| Brute force | At least 20 failed attempts on one target port in a window | High |
| Exfiltration | At least 50 MB sent from an internal to external address in a window | High |
| Host sweep | At least 20 distinct destinations from one source in a window (NetworkX out-degree) | High |
| Beaconing | At least 20 connections for one source/destination/port with interval CV ≤ 0.10 | Medium |
| ML anomaly | Isolation Forest flags approximately 0.5% of source-windows | Low |

Defaults are configured in `monitor/config.py`; the dashboard exposes adjustable thresholds. Internal-address classification is handled explicitly in the loader.

## 8. Machine Learning Anomaly Detection

The scikit-learn Isolation Forest uses six activity features and a configured contamination proportion of **0.005 (0.5%)**. Its alerts are **investigative leads, not confirmed attacks**. The detector has not been independently validated on labelled real-world traffic.

## 9. Network Graph Analysis

NetworkX represents connections between source and destination addresses and supports windowed out-degree for host-sweep detection. The dashboard graph distinguishes flagged IPs, other internal hosts and other addresses.

## 10. Security Alert Generation

Alerts include an identifier, severity, first and last observed times, score, target and plain-language details. They are consolidated by IP and type and can be exported to CSV.

| Severity | Risk points per alert type |
| --- | ---: |
| High | 5 |
| Medium | 3 |
| Low | 1 |

These are demonstration prioritisation scores, not calibrated probabilities of compromise.

## 11. Streamlit Dashboard

The dashboard provides alerts, riskiest IPs, traffic charts, a NetworkX connection graph, adjustable thresholds and CSV download.

```bash
streamlit run app.py
```

## 12. Project Structure

```text
network-security-monitoring-system/
├── monitor/
│   ├── config.py
│   ├── loader.py
│   ├── features.py
│   ├── graph.py
│   ├── detectors.py
│   ├── ml.py
│   ├── pipeline.py
│   ├── synthetic.py
│   └── cli.py
├── tests/
│   └── test_monitor.py
├── app.py
├── requirements.txt
└── README.md
```

| Component | Role |
| --- | --- |
| `config.py` | Thresholds, validation, severity and risk points |
| `loader.py` | CSV validation and internal/external addresses |
| `features.py` | Windowed source-IP features |
| `graph.py` | Network connections and out-degree |
| `detectors.py` | Five rule-based detectors |
| `ml.py` | Isolation Forest |
| `pipeline.py` | Consolidation, risk table and evaluation |
| `synthetic.py` | Synthetic traffic and planted scenarios |
| `cli.py` | Command-line interface |
| `app.py` | Dashboard |
| `test_monitor.py` | Automated tests |

## 13. Installation

Clone the repository and install dependencies:

```bash
git clone https://github.com/yhonishomron1-dotcom/network-security-monitoring-system.git
cd network-security-monitoring-system
pip install -r requirements.txt
```

Use a compatible Python environment with the dependencies specified in `requirements.txt`.

## 14. Running the Application

Generate synthetic traffic and ground truth:

```bash
python -m monitor.cli generate --out data
```

Analyse the generated sample:

```bash
python -m monitor.cli analyse data/sample_traffic.csv --out alerts.csv --truth data/ground_truth.csv
```

Launch the dashboard:

```bash
streamlit run app.py
```

Run tests:

```bash
pytest tests -q
```

## 15. Synthetic Dataset

The documented sample includes **49,170 rows**, **24 hours**, **40 internal hosts** and **five planted attack scenarios**. The dataset is synthetic and is not representative of all production network conditions.

## 16. Detection Results

| Planted scenario | Reported detection | Severity |
| --- | --- | --- |
| Port scan (200 ports) | `port_scan` | High |
| SSH brute force (150 attempts) | `brute_force` | High |
| Exfiltration (~118 MB in one window) | `exfiltration` | High |
| Host sweep (40 hosts) | `host_sweep` | High |
| Beaconing (every 60 seconds) | `beaconing` | Medium |

**Reported synthetic-sample outcome:** Five of five planted scenarios were found by medium/high alerts, with no medium/high false positives. Seven further random seeds reportedly produced the same outcome.

The **22 low-severity ML alerts** included four on attacking IPs and 18 on normal hosts. The ML detector did not flag the beaconing host.

**Interpretation:** Thresholds were selected with this synthetic dataset in view. The results are not estimates of accuracy or false-positive rates on real traffic.

## 17. Performance

The project report records approximate analysis times of **1.2 seconds for 49,170 rows** and **1.8 seconds for 295,000 rows**. These are reported observations, not independently verified benchmarks or performance guarantees.

## 18. Automated Testing

The accompanying project report states that **24 automated tests passed**. Run them with:

```bash
pytest tests -q
```

Passing tests supports the documented implementation under tested conditions; it does not validate real-world security effectiveness.

## 19. Known Limitations

- A deliberately slow scan of five ports per window did not raise an alert.
- Fixed thresholds require calibration for each environment.
- Isolation Forest flags a configured share of windows; many low-severity alerts may involve normal hosts.
- Batch flow-level analysis only: no live capture, payload inspection or DNS content analysis.
- Real labelled traffic and independent evaluation are needed before operational use.

## 20. Security and Ethical Use

Use only on traffic that you own or are explicitly authorised to monitor. This repository is intended for defensive research, education, controlled testing and portfolio demonstration. It is not an authorisation to monitor third-party networks.

## 21. Disclaimer

This repository demonstrates network monitoring, software engineering, statistical analysis and anomaly detection using synthetic data. It is **not validated operational security software** and must not be relied upon for production intrusion detection, incident response, regulatory determinations or safety-critical decisions. Independent review, testing and operational validation would be required before real-world deployment.

## 22. Development Transparency

The project report states that code and tests were written with assistance from **Claude** and that **24 tests passed**. These are reported development results; an independent code review is advisable. AI assistance and successful unit tests do not constitute certification.

## 23. Licence

**Copyright © 2026 Yhoni D. Shomron. All Rights Reserved.**

This project is presented as proprietary intellectual property. No permission is granted to copy, modify, redistribute, sublicense or commercially exploit original project materials without prior written authorisation from the relevant rights holder. Public availability is for viewing and reference, not a grant of reuse rights.

Third-party dependencies and any third-party contributions retain their own applicable terms. If a separate `LICENSE` file exists, ensure its terms are consistent with this section. Any permissions validly granted for earlier releases may continue to apply.

## 24. Author

**Yhoni D. Shomron**  
Independent Computational Research and Scientific Software Development

**Research interests:** Cybersecurity, Python development, scientific computing, machine learning, statistical analysis, software engineering, risk assessment and defensive security research.

## 25. Project Status

**Built and tested research demonstrator.** The project integrates windowed network analysis, rule-based detection, anomaly detection, graph analysis and an interactive dashboard.

Potential future work:

- Independent labelled-dataset validation
- Additional detection techniques and better anomaly classification
- Expanded automated testing and performance benchmarking
- Environment-specific threshold calibration
- Enhanced dashboard reporting

The system remains a research and portfolio demonstrator, **not a validated operational security platform**.

---

**Network Security Monitoring System**  
**© 2026 Yhoni D. Shomron. All Rights Reserved.**
