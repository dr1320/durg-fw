"""
Copyright (C) 2026 DURG Networks
All rights reserved. BSD 2-Clause.

Pure-Python Isolation Forest scorer (phase 2). The forest is trained offline
with scikit-learn (tools/train-anomaly.py), exported as plain JSON, signed
into a scorer pack, and evaluated here - no numpy, scikit-learn or ONNX on
the firewall. Scores match sklearn's -score_samples() (tested).

Scorer JSON:
  {"type": "iforest", "features_version": 1, "features": [...],
   "max_samples": 256, "threshold": 0.62,
   "medians": [...], "mads": [...],
   "trees": [{"l": [...], "r": [...], "f": [...], "t": [...], "n": [...]}, ...]}
l/r = child node ids (-1 = leaf), f = feature index, t = threshold,
n = training samples that reached the node.

fit() trains the same structure on the firewall itself (pure Python, used by
baseline.py for the self-learned model). It follows Liu, Ting & Zhou (2008):
random feature, uniform random split between the node's min and max, height
limit ceil(log2(max_samples)).
"""

import json
import math
import random

EULER = 0.5772156649015329


def c_factor(n):
    """Average path length of an unsuccessful BST search (sklearn's
    _average_path_length)."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1.0) + EULER) - 2.0 * (n - 1.0) / n


class ScorerError(ValueError):
    pass


class Forest:
    def __init__(self, data, features):
        if not isinstance(data, dict) or data.get('type') != 'iforest':
            raise ScorerError('not an iforest scorer')
        if list(data.get('features', [])) != list(features):
            raise ScorerError('scorer was trained on a different feature list - retrain it')
        self.features = list(features)
        self.threshold = float(data['threshold'])
        if not 0.0 < self.threshold < 1.0:
            raise ScorerError('threshold must be between 0 and 1')
        self.medians = [float(v) for v in data['medians']]
        self.mads = [float(v) for v in data['mads']]
        self.max_samples = int(data['max_samples'])
        self.trees = []
        nf = len(self.features)
        if len(self.medians) != nf or len(self.mads) != nf:
            raise ScorerError('medians/mads length mismatch')
        for t in data['trees']:
            left, right, feat, thr, nsamp = (list(map(int, t['l'])), list(map(int, t['r'])),
                                             list(map(int, t['f'])), list(map(float, t['t'])),
                                             list(map(int, t['n'])))
            size = len(left)
            if not size or any(len(a) != size for a in (right, feat, thr, nsamp)):
                raise ScorerError('malformed tree')
            for i in range(size):
                if left[i] != -1 and not (0 < left[i] < size and 0 < right[i] < size
                                          and 0 <= feat[i] < nf):
                    raise ScorerError('malformed tree node')
            self.trees.append((left, right, feat, thr, nsamp))
        if not self.trees:
            raise ScorerError('empty forest')
        self.norm = c_factor(self.max_samples)
        # optional robust z-score companion (self-learned models): catches a
        # vector that is extreme in one or two features, which an Isolation
        # Forest over many features can score as almost normal
        self.z_idx = [int(i) for i in data.get('z_features', []) if 0 <= int(i) < nf]
        self.z_threshold = float(data['z_threshold']) if data.get('z_threshold') else None

    @classmethod
    def load(cls, path, features):
        with open(path) as fh:
            return cls(json.load(fh), features)

    def score(self, x):
        """Anomaly score in (0, 1]; higher = more unusual. ~0.5 is normal."""
        total = 0.0
        for left, right, feat, thr, nsamp in self.trees:
            node, depth, steps = 0, 0, 0
            while left[node] != -1:
                node = left[node] if x[feat[node]] <= thr[node] else right[node]
                depth += 1
                steps += 1
                if steps > 4096:          # a cycle in a corrupt tree
                    raise ScorerError('tree cycle')
            total += depth + c_factor(nsamp[node])
        mean = total / len(self.trees)
        return 2.0 ** (-mean / self.norm) if self.norm else 0.5

    def zmax(self, x):
        if not self.z_idx:
            return 0.0
        return max(abs(x[i] - self.medians[i]) / max(1.4826 * self.mads[i], 1e-3) for i in self.z_idx)

    def flag(self, x):
        """Anomalous by the forest OR (if the model has one) the z-score."""
        if self.score(x) >= self.threshold:
            return True
        return self.z_threshold is not None and self.zmax(x) >= self.z_threshold

    def explain(self, x, top=3):
        """The features furthest from their training median (robust z)."""
        out = []
        for i, name in enumerate(self.features):
            z = (x[i] - self.medians[i]) / (1.4826 * self.mads[i] + 1e-6)
            out.append((abs(z), name, round(x[i], 3), round(self.medians[i], 3)))
        out.sort(reverse=True)
        return [{'feature': n, 'value': v, 'typical': m} for _z, n, v, m in out[:top]]


def fit(rows, n_trees=100, max_samples=256, seed=1):
    """Train a forest on rows (lists of floats). Returns the tree dict list
    and the effective max_samples, in the scorer JSON layout."""
    rnd = random.Random(seed)
    psi = min(max_samples, len(rows))
    if psi < 2:
        raise ScorerError('need at least 2 rows to train')
    limit = int(math.ceil(math.log2(psi)))
    nf = len(rows[0])
    trees = []
    for _ in range(n_trees):
        sample = rnd.sample(range(len(rows)), psi)
        t = {'l': [], 'r': [], 'f': [], 't': [], 'n': []}
        stack = [(sample, 0, None, None)]          # (rows, depth, parent, is_left)
        while stack:
            idx, depth, parent, is_left = stack.pop()
            node = len(t['l'])
            for k in ('l', 'r', 'f'):
                t[k].append(-1 if k != 'f' else 0)
            t['t'].append(0.0)
            t['n'].append(len(idx))
            if parent is not None:
                t['l' if is_left else 'r'][parent] = node
            if depth >= limit or len(idx) <= 1:
                continue
            feats = list(range(nf))
            rnd.shuffle(feats)
            split = None
            for f in feats:
                vals = [rows[i][f] for i in idx]
                lo, hi = min(vals), max(vals)
                if hi > lo:
                    split = (f, lo + (hi - lo) * rnd.random())
                    break
            if split is None:
                continue                            # all rows identical: leaf
            f, thr = split
            t['f'][node] = f
            t['t'][node] = thr
            left = [i for i in idx if rows[i][f] <= thr]
            right = [i for i in idx if rows[i][f] > thr]
            # right first so the left child gets the lower id (cosmetic)
            stack.append((right, depth + 1, node, False))
            stack.append((left, depth + 1, node, True))
        trees.append(t)
    return trees, psi


def quantile(values, q):
    v = sorted(values)
    if not v:
        return 0.0
    pos = (len(v) - 1) * q
    lo = int(math.floor(pos))
    hi = min(lo + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (pos - lo)


def medians_mads(rows):
    nf = len(rows[0])
    med, mad = [], []
    for f in range(nf):
        col = [r[f] for r in rows]
        m = quantile(col, 0.5)
        med.append(m)
        mad.append(quantile([abs(x - m) for x in col], 0.5))
    return med, mad
