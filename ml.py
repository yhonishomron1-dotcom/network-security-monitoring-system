import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from .config import Thresholds
from .detectors import COLS
from .features import FEATURES

def ml_alerts(feats: pd.DataFrame, th: Thresholds) -> pd.DataFrame:
    """Flag the most unusual (source, window) rows. It always flags a fixed share, so treat the
    results as leads for review, not detections."""
    if len(feats) < 20:
        return pd.DataFrame(columns=COLS)
    x = np.log1p(feats[FEATURES].to_numpy(float))
    model = IsolationForest(n_estimators=200, random_state=th.seed).fit(x)
    score = -model.score_samples(x)
    cut = np.percentile(score, th.ml_percentile)
    hit = feats[score >= cut].assign(score=score[score >= cut])
    return pd.DataFrame([(r.window, r.src_ip, "", "ml_anomaly", r.score,
                          f"unusual activity pattern (score {r.score:.2f}; {r.n_conns} conns, "
                          f"{r.distinct_ports} ports, {r.n_failed} failed)") for r in hit.itertuples()], columns=COLS)
