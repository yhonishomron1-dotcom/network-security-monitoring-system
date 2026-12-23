from dataclasses import dataclass

@dataclass(frozen=True)
class Thresholds:
    """Detection settings. Defaults suit the synthetic sample data, not any real network."""
    window: str = "10min"
    port_scan_ports: int = 30          # distinct ports on one target in one window
    brute_force_failures: int = 20     # failed attempts on one target port in one window
    exfil_bytes: int = 50_000_000      # bytes sent internal -> external in one window
    beacon_min_conns: int = 20         # connections on one src/dst/port pair
    beacon_max_cv: float = 0.10        # interval std / mean at or below this is "regular"
    beacon_min_interval_s: float = 5.0
    sweep_hosts: int = 20              # distinct destinations from one source in one window
    ml_percentile: float = 99.5        # share of source-windows flagged by Isolation Forest
    seed: int = 42

    def __post_init__(self):
        for name in ("port_scan_ports", "brute_force_failures", "exfil_bytes",
                     "beacon_min_conns", "sweep_hosts"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be at least 1")
        if not 0 < self.beacon_max_cv < 1:
            raise ValueError("beacon_max_cv must be between 0 and 1")
        if not 50 <= self.ml_percentile < 100:
            raise ValueError("ml_percentile must be in [50, 100)")

SEVERITY = {"port_scan": "high", "brute_force": "high", "exfiltration": "high",
            "host_sweep": "high", "beaconing": "medium", "ml_anomaly": "low"}
POINTS = {"high": 5, "medium": 3, "low": 1}
