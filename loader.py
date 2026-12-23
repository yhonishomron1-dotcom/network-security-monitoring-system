import ipaddress
import pandas as pd

REQUIRED = ["timestamp", "src_ip", "dst_ip", "dst_port", "protocol",
            "bytes_sent", "bytes_received", "duration_s", "status"]
FAILED = {"failed", "blocked"}

def _valid_ip(value) -> bool:
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False

INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                      "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "::1/128")]

def _private(value) -> bool:
    """Internal means RFC 1918 and similar. ipaddress.is_private is not used: it also counts the
    documentation ranges (192.0.2.0/24 and others) as private."""
    ip = ipaddress.ip_address(value)
    return any(ip.version == n.version and ip in n for n in INTERNAL_NETS)

def load_logs(source) -> pd.DataFrame:
    """Read and validate a traffic log (path or file object). Rows with bad values are dropped
    and counted in df.attrs['dropped_rows']."""
    df = pd.read_csv(source)
    missing = [c for c in REQUIRED if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {', '.join(missing)}")
    if df.empty:
        raise ValueError("The log file contains no rows")
    n0 = len(df)
    df = df[REQUIRED].copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    for col in ("dst_port", "bytes_sent", "bytes_received", "duration_s"):
        df[col] = pd.to_numeric(df[col], errors="coerce")
    df["status"] = df["status"].astype(str).str.strip().str.lower()
    df["protocol"] = df["protocol"].astype(str).str.strip().str.lower()
    ok_ips = {ip for col in ("src_ip", "dst_ip") for ip in df[col].dropna().unique() if _valid_ip(ip)}
    ok = (df["timestamp"].notna() & df[["dst_port", "bytes_sent", "bytes_received", "duration_s"]].notna().all(axis=1)
          & df["src_ip"].isin(ok_ips) & df["dst_ip"].isin(ok_ips)
          & (df[["dst_port", "bytes_sent", "bytes_received", "duration_s"]] >= 0).all(axis=1))
    df = df[ok].reset_index(drop=True)
    if df.empty:
        raise ValueError("No valid rows remain after validation")
    df["dst_port"] = df["dst_port"].astype(int)
    df["failed"] = df["status"].isin(FAILED)
    internal = {ip: _private(ip) for ip in set(df["src_ip"]) | set(df["dst_ip"])}
    df["src_internal"] = df["src_ip"].map(internal)
    df["dst_internal"] = df["dst_ip"].map(internal)
    df = df.sort_values("timestamp", kind="stable").reset_index(drop=True)
    df.attrs["dropped_rows"] = n0 - len(df)
    return df
