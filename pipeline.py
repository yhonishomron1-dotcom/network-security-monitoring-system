from dataclasses import dataclass
import pandas as pd
from .config import POINTS, SEVERITY, Thresholds
from .detectors import COLS, RULES
from .features import build_features
from .ml import ml_alerts

@dataclass
class Result:
    features: pd.DataFrame
    raw: pd.DataFrame
    alerts: pd.DataFrame
    risk: pd.DataFrame

def consolidate(raw: pd.DataFrame) -> pd.DataFrame:
    """One alert per (source IP, type), with first and last time seen."""
    cols = ["alert_id", "src_ip", "type", "severity", "first_seen", "last_seen", "windows",
            "max_score", "target", "detail"]
    if raw.empty:
        return pd.DataFrame(columns=cols)
    g = raw.sort_values("score", ascending=False).groupby(["src_ip", "type"])
    a = g.agg(first_seen=("window", "min"), last_seen=("window", "max"), windows=("window", "nunique"),
              max_score=("score", "max"), target=("dst_ip", "first"), detail=("detail", "first")).reset_index()
    a["severity"] = a["type"].map(SEVERITY)
    a["_rank"] = a["severity"].map({"high": 0, "medium": 1, "low": 2})
    a = a.sort_values(["_rank", "max_score"], ascending=[True, False]).drop(columns="_rank").reset_index(drop=True)
    a.insert(0, "alert_id", [f"A{i + 1:04d}" for i in range(len(a))])
    return a[cols]

def risk_table(alerts: pd.DataFrame) -> pd.DataFrame:
    if alerts.empty:
        return pd.DataFrame(columns=["src_ip", "risk_points", "alert_types"])
    r = alerts.assign(points=alerts["severity"].map(POINTS)).groupby("src_ip").agg(
        risk_points=("points", "sum"), alert_types=("type", lambda s: ", ".join(sorted(s)))).reset_index()
    return r.sort_values("risk_points", ascending=False).reset_index(drop=True)

def analyse(df: pd.DataFrame, th: Thresholds = Thresholds()) -> Result:
    feats = build_features(df, th.window)
    parts = [rule(df, th) for rule in RULES] + [ml_alerts(feats, th)]
    raw = pd.concat([p for p in parts if not p.empty], ignore_index=True) if any(not p.empty for p in parts) \
        else pd.DataFrame(columns=COLS)
    alerts = consolidate(raw)
    return Result(feats, raw, alerts, risk_table(alerts))

def evaluate(alerts: pd.DataFrame, truth: pd.DataFrame, severities=("high", "medium")) -> dict:
    """Compare alerted source IPs with known malicious ones (synthetic data only)."""
    flagged = set(alerts[alerts["severity"].isin(severities)]["src_ip"])
    bad = set(truth["src_ip"])
    tp = flagged & bad
    return {"severities": list(severities), "true_positives": sorted(tp),
            "false_positives": sorted(flagged - bad), "missed": sorted(bad - flagged),
            "precision": len(tp) / len(flagged) if flagged else float("nan"),
            "recall": len(tp) / len(bad) if bad else float("nan")}
