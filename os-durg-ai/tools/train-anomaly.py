#!/usr/bin/env python3
"""
Copyright (C) 2026 DURG Networks
All rights reserved. BSD 2-Clause.

Train the phase-2 Isolation Forest OFFLINE (analyst workstation or the DURG
AI server - never on the firewall) and export it as scorer.json for a
signed scorer pack.

  1. On the firewall: Services: DURG AI: Settings: Anomaly detection ->
     "Collect feature vectors" on, for 2-4 weeks of NORMAL operation.
  2. Copy /var/db/durg-ai/features/features-*.csv off the unit.
  3. python3 train-anomaly.py --out scorer.json features-*.csv
  4. sh make-model-pack.sh -t scorer -k model-signing.key -n iforest -v <date> -o scorer.tar scorer.json
  5. On the firewall: configctl durgai model load /var/db/durg-ai/incoming/scorer.tar

Needs numpy and scikit-learn. features.py is imported from the plugin so
training and scoring use the same feature definitions.

The threshold is the --quantile of the training scores (default 0.995: about
1 in 200 host-windows of the training data would be flagged). Data with known
incidents in it teaches the model that they are normal - clean it first.
"""

import argparse
import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
for cand in (os.path.join(HERE, '..', 'security', 'durg-ai', 'src', 'opnsense', 'scripts', 'durgai'),
             '/usr/local/opnsense/scripts/durgai'):
    if os.path.exists(os.path.join(cand, 'features.py')):
        sys.path.insert(0, os.path.abspath(cand))
        break
import features  # noqa: E402


def load(paths):
    rows = []
    for p in paths:
        with open(p, newline='') as fh:
            r = csv.reader(fh)
            header = next(r)
            if header[2:] != list(features.FEATURES):
                sys.exit('%s: columns %s do not match features.FEATURES - collected with another version?'
                         % (p, header[2:]))
            for line in r:
                try:
                    rows.append([float(v) for v in line[2:]])
                except ValueError:
                    continue
    return rows


def export(model, X, quantile):
    import numpy as np
    trees = []
    for est, feats in zip(model.estimators_, model.estimators_features_):
        t = est.tree_
        f = [int(feats[t.feature[i]]) if t.children_left[i] != -1 else 0 for i in range(t.node_count)]
        trees.append({'l': t.children_left.tolist(), 'r': t.children_right.tolist(), 'f': f,
                      't': [float(v) for v in t.threshold], 'n': t.n_node_samples.tolist()})
    scores = -model.score_samples(X)
    med = np.median(X, axis=0)
    mad = np.median(np.abs(X - med), axis=0)
    return {
        'type': 'iforest',
        'features_version': features.FEATURES_VERSION,
        'features': list(features.FEATURES),
        'max_samples': int(model.max_samples_),
        'threshold': float(np.quantile(scores, quantile)),
        'medians': med.tolist(),
        'mads': mad.tolist(),
        'training_rows': int(len(X)),
        'trees': trees,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('csv', nargs='+')
    ap.add_argument('--out', required=True)
    ap.add_argument('--trees', type=int, default=100)
    ap.add_argument('--max-samples', type=int, default=256)
    ap.add_argument('--quantile', type=float, default=0.995)
    ap.add_argument('--seed', type=int, default=1)
    a = ap.parse_args()

    import numpy as np
    from sklearn.ensemble import IsolationForest

    rows = load(a.csv)
    if len(rows) < 1000:
        sys.exit('only %d rows: collect more normal traffic (at least a few thousand host-windows)' % len(rows))
    X = np.array(rows, dtype=float)
    model = IsolationForest(n_estimators=a.trees, max_samples=min(a.max_samples, len(X)),
                            random_state=a.seed).fit(X)
    out = export(model, X, a.quantile)
    with open(a.out, 'w') as fh:
        json.dump(out, fh, separators=(',', ':'))
    print('%s: %d trees, %d rows, threshold %.4f (quantile %.3f)' % (
        a.out, len(out['trees']), len(X), out['threshold'], a.quantile))


if __name__ == '__main__':
    main()
