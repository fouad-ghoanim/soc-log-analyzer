"""Module 2b - ML anomaly detection (unsupervised, no labelled data needed).

Each source IP is described by a small behaviour vector. An Isolation Forest
learns what "normal" looks like *from the log itself* and flags IPs whose
behaviour is easy to isolate (i.e. statistically unusual). Because rules only
catch attacks someone thought of in advance, this layer adds coverage for
behaviour that no rule describes.

Explainability: every flagged IP reports which features deviate most from the
median (robust z-score), so the analyst sees *why* the model flagged it.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

MIN_ENTITIES = 10        # need enough IPs to learn a baseline
CONTAMINATION = 0.08     # expected share of anomalous IPs
MIN_Z = 3.0              # at least one feature must be clearly abnormal
FEATURES = ["events", "failed", "success", "distinct_users", "distinct_hosts",
            "fail_ratio", "rate_per_min", "night_ratio"]
LABELS = {"events": "total events", "failed": "failed logins", "success": "successful logins",
          "distinct_users": "distinct accounts used", "distinct_hosts": "hosts touched",
          "fail_ratio": "failure ratio", "rate_per_min": "events per minute",
          "night_ratio": "night-time share"}


def build_features(events: list[dict]) -> pd.DataFrame:
    df = pd.DataFrame([e for e in events if e["ip"]])
    if df.empty:
        return pd.DataFrame(columns=FEATURES)
    rows = {}
    for ip, g in df.groupby("ip"):
        span = max((g["timestamp"].max() - g["timestamp"].min()).total_seconds() / 60, 1.0)
        failed = int((g["event_type"] == "FAILED_LOGIN").sum())
        success = int((g["event_type"] == "LOGIN_SUCCESS").sum())
        night = g["timestamp"].dt.hour.map(lambda h: h < 5 or h >= 23).mean()
        rows[ip] = {
            "events": len(g), "failed": failed, "success": success,
            "distinct_users": g["user"].nunique(), "distinct_hosts": g["host"].nunique(),
            "fail_ratio": failed / len(g), "rate_per_min": len(g) / span, "night_ratio": float(night),
        }
    return pd.DataFrame.from_dict(rows, orient="index")[FEATURES]


def _robust_z(X: pd.DataFrame) -> pd.DataFrame:
    med = X.median()
    mad = (X - med).abs().median() * 1.4826
    return (X - med) / mad.clip(lower=1.0)


class IsolationForest:
    """Isolation Forest (Liu et al., 2008) implemented from scratch with numpy.

    Idea: anomalies are few and different, so random splits isolate them in fewer
    steps. Score = 2^(-E[path length] / c(n)); close to 1 => anomalous, ~0.5 => normal.
    """

    def __init__(self, n_trees: int = 200, sample_size: int = 256, seed: int = 42):
        self.n_trees, self.sample_size, self.rng = n_trees, sample_size, np.random.RandomState(seed)

    @staticmethod
    def _c(n: int) -> float:                       # average path length of an unsuccessful BST search
        if n <= 1:
            return 0.0
        return 2.0 * (np.log(n - 1) + 0.5772156649) - 2.0 * (n - 1) / n

    def _build(self, X, depth, limit):
        if depth >= limit or len(X) <= 1:
            return ("leaf", len(X))
        cols = np.where(X.max(axis=0) > X.min(axis=0))[0]
        if cols.size == 0:
            return ("leaf", len(X))
        f = self.rng.choice(cols)
        t = self.rng.uniform(X[:, f].min(), X[:, f].max())
        m = X[:, f] < t
        return ("node", f, t, self._build(X[m], depth + 1, limit), self._build(X[~m], depth + 1, limit))

    def fit(self, X):
        self.psi = min(self.sample_size, len(X))
        limit = int(np.ceil(np.log2(self.psi)))
        self.trees = [self._build(X[self.rng.choice(len(X), self.psi, replace=False)], 0, limit)
                      for _ in range(self.n_trees)]
        return self

    def _path(self, x, node, depth=0):
        if node[0] == "leaf":
            return depth + self._c(node[1])
        return self._path(x, node[3] if x[node[1]] < node[2] else node[4], depth + 1)

    def score_samples(self, X):
        mean_path = np.array([np.mean([self._path(x, t) for t in self.trees]) for x in X])
        return 2.0 ** (-mean_path / self._c(self.psi))


def find_anomalies(events: list[dict]) -> dict[str, dict]:
    """Returns {ip: {score (0-1), reasons, features}} for anomalous IPs only."""
    X = build_features(events)
    if len(X) < MIN_ENTITIES:
        return {}
    raw = IsolationForest().fit(X.values).score_samples(X.values)   # higher = more anomalous
    norm = (raw - raw.min()) / ((raw.max() - raw.min()) or 1.0)
    flagged = raw >= np.quantile(raw, 1 - CONTAMINATION)
    z = _robust_z(X)
    out = {}
    for i, ip in enumerate(X.index):
        if not flagged[i]:
            continue
        top = z.loc[ip].sort_values(ascending=False)
        top = top[top >= MIN_Z].head(3)
        if top.empty:
            continue
        out[ip] = {
            "score": round(float(norm[i]), 2),
            "reasons": [f"{LABELS[f]}: {X.loc[ip, f]:.4g} (typical {X[f].median():.4g})" for f in top.index],
            "features": {f: round(float(X.loc[ip, f]), 2) for f in FEATURES},
        }
    return out
