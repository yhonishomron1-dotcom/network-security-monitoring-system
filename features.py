import pandas as pd

FEATURES = ["n_conns", "distinct_dsts", "distinct_ports", "n_failed", "failed_ratio", "bytes_out"]

def build_features(df: pd.DataFrame, window: str) -> pd.DataFrame:
    """One row per (source IP, time window)."""
    d = df.assign(window=df["timestamp"].dt.floor(window))
    g = d.groupby(["src_ip", "window"])
    f = g.agg(n_conns=("dst_ip", "size"), distinct_dsts=("dst_ip", "nunique"),
              distinct_ports=("dst_port", "nunique"), n_failed=("failed", "sum"),
              bytes_out=("bytes_sent", "sum")).reset_index()
    f["failed_ratio"] = f["n_failed"] / f["n_conns"]
    return f
