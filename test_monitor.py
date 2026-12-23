import os
import io
import pandas as pd
import pytest
from monitor import Thresholds, analyse, evaluate, load_logs
from monitor.detectors import detect_beaconing, detect_brute_force, detect_exfiltration, detect_port_scan
from monitor.loader import REQUIRED
from monitor.synthetic import generate

def logs(df):
    return load_logs(io.StringIO(df.to_csv(index=False)))

@pytest.fixture(scope="module")
def sample():
    df, truth = generate(0)
    return logs(df), truth

def row(ts, src="10.0.0.1", dst="8.8.8.8", port=443, sent=100, status="success"):
    return dict(timestamp=ts, src_ip=src, dst_ip=dst, dst_port=port, protocol="tcp", bytes_sent=sent,
                bytes_received=10, duration_s=1.0, status=status)

# loading and validation
def test_missing_column_is_rejected():
    with pytest.raises(ValueError, match="Missing required columns"):
        load_logs(io.StringIO("timestamp,src_ip\n2026-12-01,1.1.1.1\n"))

def test_empty_file_is_rejected():
    with pytest.raises(ValueError, match="no rows"):
        load_logs(io.StringIO(",".join(REQUIRED) + "\n"))

def test_bad_rows_are_dropped_and_counted():
    d = pd.DataFrame([row("2026-12-01T00:00:00Z"), row("not a time"), row("2026-12-01T00:00:01Z", src="999.1.1.1"),
                      row("2026-12-01T00:00:02Z", sent=-5)])
    out = logs(d)
    assert len(out) == 1 and out.attrs["dropped_rows"] == 3

def test_documentation_ranges_are_not_internal():
    out = logs(pd.DataFrame([row("2026-12-01T00:00:00Z", src="10.1.1.1", dst="192.0.2.5")]))
    assert out["src_internal"].iloc[0] and not out["dst_internal"].iloc[0]

def test_threshold_validation():
    for kw in ({"port_scan_ports": 0}, {"beacon_max_cv": 1.5}, {"ml_percentile": 10}):
        with pytest.raises(ValueError):
            Thresholds(**kw)

# individual detectors on tiny hand-made logs
def test_port_scan_threshold_is_respected():
    th = Thresholds(port_scan_ports=10)
    few = logs(pd.DataFrame([row(f"2026-12-01T00:00:{i:02d}Z", port=i + 1) for i in range(9)]))
    many = logs(pd.DataFrame([row(f"2026-12-01T00:00:{i:02d}Z", port=i + 1) for i in range(10)]))
    assert detect_port_scan(few, th).empty and len(detect_port_scan(many, th)) == 1

def test_brute_force_counts_only_failures():
    th = Thresholds(brute_force_failures=5)
    ok = logs(pd.DataFrame([row(f"2026-12-01T00:00:{i:02d}Z", port=22) for i in range(8)]))
    bad = logs(pd.DataFrame([row(f"2026-12-01T00:00:{i:02d}Z", port=22, status="failed") for i in range(5)]))
    assert detect_brute_force(ok, th).empty and len(detect_brute_force(bad, th)) == 1

def test_exfiltration_needs_internal_source_and_external_destination():
    th = Thresholds(exfil_bytes=1000)
    out = logs(pd.DataFrame([row("2026-12-01T00:00:00Z", dst="9.9.9.9", sent=2000)]))
    inbound = logs(pd.DataFrame([row("2026-12-01T00:00:00Z", src="9.9.9.9", dst="10.0.0.2", sent=2000)]))
    assert len(detect_exfiltration(out, th)) == 1 and detect_exfiltration(inbound, th).empty

def test_beaconing_regular_vs_random():
    th = Thresholds(beacon_min_conns=10)
    reg = logs(pd.DataFrame([row(pd.Timestamp("2026-12-01", tz="UTC") + pd.Timedelta(seconds=60 * i)) for i in range(15)]))
    irr = logs(pd.DataFrame([row(pd.Timestamp("2026-12-01", tz="UTC") + pd.Timedelta(seconds=s))
                             for s in [0, 5, 200, 230, 900, 905, 1500, 1503, 2500, 2900, 3000, 3600]]))
    assert len(detect_beaconing(reg, th)) == 1 and detect_beaconing(irr, th).empty

# whole pipeline on synthetic data
def test_every_planted_attack_is_found_without_false_positives(sample):
    df, truth = sample
    out = evaluate(analyse(df).alerts, truth)
    assert out["recall"] == 1.0 and out["precision"] == 1.0

@pytest.mark.parametrize("seed", range(1, 8))
def test_detection_is_stable_across_random_seeds(seed):
    df, truth = generate(seed)
    out = evaluate(analyse(logs(df)).alerts, truth)
    assert out["recall"] == 1.0 and not out["false_positives"]

def test_ml_alerts_are_low_severity_only(sample):
    alerts = analyse(sample[0]).alerts
    assert set(alerts[alerts["type"] == "ml_anomaly"]["severity"]) == {"low"}

def test_alert_ids_unique_and_sorted_by_severity(sample):
    a = analyse(sample[0]).alerts
    assert a["alert_id"].is_unique
    order = a["severity"].map({"high": 0, "medium": 1, "low": 2})
    assert order.is_monotonic_increasing

def test_generation_and_analysis_are_reproducible():
    a, _ = generate(3); b, _ = generate(3)
    assert a.equals(b)
    r1, r2 = analyse(logs(a)).alerts, analyse(logs(b)).alerts
    assert r1.equals(r2)

def test_quiet_traffic_raises_no_rule_alerts():
    df, truth = generate(0)
    quiet = logs(df[~df["src_ip"].isin(truth["src_ip"])])
    types = set(analyse(quiet).alerts["type"])
    assert types <= {"ml_anomaly"}

def test_tiny_log_does_not_crash():
    out = analyse(logs(pd.DataFrame([row("2026-12-01T00:00:00Z")])))
    assert out.alerts.empty

def test_stricter_threshold_finds_more(sample):
    loose = analyse(sample[0], Thresholds(port_scan_ports=5)).alerts
    assert (loose["type"] == "port_scan").sum() >= 1

def test_dashboard_runs_without_errors():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(os.path.join(os.path.dirname(__file__), "..", "app.py"), default_timeout=120).run()
    assert not at.exception
    assert len(at.metric) == 4
