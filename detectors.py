import numpy as np
import pandas as pd
from .config import Thresholds
from .graph import fanout_by_window

COLS = ["window", "src_ip", "dst_ip", "type", "score", "detail"]

def _out(rows):
    return pd.DataFrame(rows, columns=COLS)

def detect_port_scan(df, th: Thresholds):
    d = df.assign(window=df["timestamp"].dt.floor(th.window))
    n = d.groupby(["src_ip", "dst_ip", "window"])["dst_port"].nunique().reset_index(name="ports")
    n = n[n["ports"] >= th.port_scan_ports]
    return _out([(r.window, r.src_ip, r.dst_ip, "port_scan", r.ports / th.port_scan_ports,
                  f"{r.ports} distinct ports probed on {r.dst_ip}") for r in n.itertuples()])

def detect_brute_force(df, th: Thresholds):
    d = df[df["failed"]].assign(window=lambda x: x["timestamp"].dt.floor(th.window))
    n = d.groupby(["src_ip", "dst_ip", "dst_port", "window"]).size().reset_index(name="fails")
    n = n[n["fails"] >= th.brute_force_failures]
    return _out([(r.window, r.src_ip, r.dst_ip, "brute_force", r.fails / th.brute_force_failures,
                  f"{r.fails} failed attempts on {r.dst_ip}:{r.dst_port}") for r in n.itertuples()])

def detect_exfiltration(df, th: Thresholds):
    d = df[df["src_internal"] & ~df["dst_internal"]].assign(window=lambda x: x["timestamp"].dt.floor(th.window))
    n = d.groupby(["src_ip", "dst_ip", "window"])["bytes_sent"].sum().reset_index()
    n = n[n["bytes_sent"] >= th.exfil_bytes]
    return _out([(r.window, r.src_ip, r.dst_ip, "exfiltration", r.bytes_sent / th.exfil_bytes,
                  f"{r.bytes_sent / 1e6:.0f} MB sent to external {r.dst_ip}") for r in n.itertuples()])

def detect_beaconing(df, th: Thresholds):
    keys = ["src_ip", "dst_ip", "dst_port"]
    big = df.groupby(keys)["timestamp"].transform("size") >= th.beacon_min_conns
    rows = []
    for key, g in df[big].groupby(keys):
        t = g["timestamp"]
        gaps = np.diff((t - t.iloc[0]).dt.total_seconds().to_numpy())
        if len(gaps) == 0 or gaps.mean() < th.beacon_min_interval_s:
            continue
        cv = gaps.std() / gaps.mean()
        if cv <= th.beacon_max_cv:
            rows.append((t.iloc[0].floor(th.window), key[0], key[1], "beaconing",
                         th.beacon_max_cv / max(cv, 1e-6),
                         f"{len(g)} connections to {key[1]}:{key[2]} every {gaps.mean():.0f}s (CV {cv:.3f})"))
    return _out(rows)

def detect_host_sweep(df, th: Thresholds):
    f = fanout_by_window(df, th.window)
    f = f[f["out_degree"] >= th.sweep_hosts]
    return _out([(r.window, r.src_ip, "", "host_sweep", r.out_degree / th.sweep_hosts,
                  f"contacted {r.out_degree} different hosts in one window") for r in f.itertuples()])

RULES = (detect_port_scan, detect_brute_force, detect_exfiltration, detect_beaconing, detect_host_sweep)
