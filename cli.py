import argparse
import os
import pandas as pd
from .config import Thresholds
from .loader import load_logs
from .pipeline import analyse, evaluate
from .synthetic import generate

def main(argv=None):
    p = argparse.ArgumentParser(prog="monitor", description="Network security monitoring from traffic logs")
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate", help="create synthetic sample logs and ground truth")
    g.add_argument("--out", default="data"); g.add_argument("--seed", type=int, default=0)
    a = sub.add_parser("analyse", help="analyse a traffic log and write alerts")
    a.add_argument("logfile"); a.add_argument("--out", default="alerts.csv"); a.add_argument("--truth")
    args = p.parse_args(argv)
    if args.cmd == "generate":
        os.makedirs(args.out, exist_ok=True)
        df, truth = generate(args.seed)
        df.to_csv(os.path.join(args.out, "sample_traffic.csv"), index=False)
        truth.to_csv(os.path.join(args.out, "ground_truth.csv"), index=False)
        print(f"Wrote {len(df)} log rows and {len(truth)} labelled attacks to {args.out}/")
        return 0
    df = load_logs(args.logfile)
    res = analyse(df, Thresholds())
    res.alerts.to_csv(args.out, index=False)
    print(f"{len(df)} rows ({df.attrs['dropped_rows']} dropped), {len(res.alerts)} alerts -> {args.out}")
    print(res.alerts.head(10).to_string(index=False))
    if args.truth:
        print(evaluate(res.alerts, pd.read_csv(args.truth)))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
