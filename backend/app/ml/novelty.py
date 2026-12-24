# NetShield AI — "Nearest normal" anomaly detector
# Developed by Krish | SKK Projects
"""
Idea in one line: remember many examples of NORMAL traffic; a new flow that is far away from
all of them is an anomaly. It never sees an attack label, so it can flag attack types nobody
has labelled yet.

Why it exists next to Isolation Forest: on CICIDS2017 many attacks (small, very regular flows)
sit in a quiet spot BETWEEN groups of normal traffic. Isolation Forest looks for extreme
values and misses those; measuring the distance to the closest normal flows does not.
"""
import numpy as np
from sklearn.neighbors import NearestNeighbors


class NearestNormal:
    def __init__(self, neighbors: int = 5, max_examples: int = 40_000, seed: int = 42):
        self.neighbors, self.max_examples, self.seed = neighbors, max_examples, seed

    def fit(self, normal: np.ndarray) -> "NearestNormal":
        if len(normal) > self.max_examples:
            normal = normal[np.random.default_rng(self.seed).choice(len(normal), self.max_examples, replace=False)]
        self.index_ = NearestNeighbors(n_neighbors=min(self.neighbors, len(normal)), algorithm="kd_tree")
        self.index_.fit(normal.astype(np.float32))
        return self

    def score_samples(self, x: np.ndarray) -> np.ndarray:
        """Same meaning as in scikit-learn: lower = more abnormal (here: minus the distance)."""
        distances, _ = self.index_.kneighbors(np.asarray(x, dtype=np.float32))
        return -distances.mean(axis=1)
