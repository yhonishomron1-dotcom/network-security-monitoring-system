"""Synthetic traffic with five injected attacks. Contains no real network data."""
import numpy as np
import pandas as pd

START = pd.Timestamp("2026-12-01", tz="UTC")

def _rows(ts, src, dst, port, proto, sent, recv, dur, status):
    n = len(ts)
    return pd.DataFrame({"timestamp": ts, "src_ip": src, "dst_ip": dst, "dst_port": port, "protocol": proto,
                         "bytes_sent": np.asarray(sent, int), "bytes_received": np.asarray(recv, int),
                         "duration_s": dur, "status": status}).iloc[:n]

def generate(seed: int = 0, hours: int = 24, n_hosts: int = 40):
    rng = np.random.default_rng(seed)
    hosts = np.array([f"10.0.0.{i}" for i in range(10, 10 + n_hosts)])
    ext = np.array([f"93.184.216.{i}" for i in range(1, 13)])
    n = n_hosts * hours * 50
    ts = START + pd.to_timedelta(rng.uniform(0, hours * 3600, n), unit="s")
    kind = rng.choice(3, n, p=[0.70, 0.15, 0.15])
    dst = np.where(kind == 0, rng.choice(ext, n), np.where(kind == 1, "10.0.1.11", "10.0.1.10"))
    port = np.where(kind == 0, rng.choice([443, 80], n, p=[.8, .2]), np.where(kind == 1, 53, 445))
    proto = np.where(kind == 1, "udp", "tcp")
    status = np.where(rng.random(n) < 0.02, "failed", "success")
    parts = [_rows(ts, rng.choice(hosts, n), dst, port, proto, rng.lognormal(8, 1.5, n),
                   rng.lognormal(9, 1.5, n), rng.lognormal(0, 1, n), status)]
    truth = []

    def at(h, secs): return START + pd.Timedelta(hours=h) + pd.to_timedelta(secs, unit="s")

    # 1 port scan: 200 ports on one host in two minutes
    k = 200; s = rng.uniform(0, 120, k)
    parts.append(_rows(at(3, s), "203.0.113.50", "10.0.0.20", rng.choice(np.arange(1, 1025), k, replace=False),
                       "tcp", np.full(k, 60), np.zeros(k, int), np.full(k, .1),
                       np.where(rng.random(k) < .9, "blocked", "success")))
    truth.append(("203.0.113.50", "port_scan"))
    # 2 brute force: 150 SSH attempts in ten minutes
    k = 150; s = np.sort(rng.uniform(0, 600, k))
    parts.append(_rows(at(8, s), "198.51.100.23", "10.0.0.15", np.full(k, 22), "tcp", np.full(k, 400),
                       np.full(k, 300), np.full(k, 1.0), np.where(np.arange(k) < k - 1, "failed", "success")))
    truth.append(("198.51.100.23", "brute_force"))
    # 3 exfiltration: about 9 MB per connection, one hour, to an unusual external host
    k = 60; s = np.sort(rng.uniform(0, 3600, k))
    parts.append(_rows(at(14, s), "10.0.0.17", "192.0.2.99", np.full(k, 443), "tcp", rng.normal(9e6, 1e6, k),
                       np.full(k, 2000), np.full(k, 20.0), "success"))
    truth.append(("10.0.0.17", "exfiltration"))
    # 4 beaconing: every 60 seconds (plus or minus 1) for 12 hours
    k = 720; s = np.arange(k) * 60 + rng.uniform(-1, 1, k)
    parts.append(_rows(at(0, np.clip(s, 0, None)), "10.0.0.29", "198.51.100.77", np.full(k, 8443), "tcp",
                       rng.normal(300, 20, k), rng.normal(150, 10, k), np.full(k, .3), "success"))
    truth.append(("10.0.0.29", "beaconing"))
    # 5 host sweep: SMB probe of 40 hosts in five minutes
    targets = np.array([f"10.0.0.{i}" for i in range(10, 50)]); k = len(targets)
    parts.append(_rows(at(18, rng.uniform(0, 300, k)), "10.0.0.88", targets, np.full(k, 445), "tcp",
                       np.full(k, 80), np.full(k, 40), np.full(k, .2), np.where(rng.random(k) < .6, "failed", "success")))
    truth.append(("10.0.0.88", "host_sweep"))

    df = pd.concat(parts, ignore_index=True).sort_values("timestamp").reset_index(drop=True)
    df["timestamp"] = df["timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return df, pd.DataFrame(truth, columns=["src_ip", "attack_type"])
