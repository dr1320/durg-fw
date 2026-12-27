#!/usr/local/bin/python3
"""
Copyright (C) 2026 DURG Networks
All rights reserved. BSD 2-Clause.

Self-learned behaviour baseline with concept-drift handling (phase 2).

Lifecycle
---------
1. LEARN    Every anomaly run stores the per-host feature vectors (features.py)
            in a day-stratified reservoir (samples.db). Vectors of hosts that
            are part of a pending or approved finding are stored as "flagged"
            and never used for training.
2. TRAIN    When baseline_days (default 30) of clean data exist, an Isolation
            Forest is trained ON THE UNIT (iforest.fit, pure Python), with the
            top 1 % trimmed and a re-fit (robust to a little contamination),
            plus a robust z-score companion (median/MAD per continuous
            feature) for vectors extreme in only one or two features. Both
            thresholds are learned quantiles of the model's own training data
            and share the alert budget of the chosen sensitivity.
3. STORE    The model is written as models/vN.json, pinned by sha256 in
            registry.json, and its hash is logged to auth (-> TLS collector).
            The first model becomes the CHAMPION directly.
4. DRIFT    Daily: PSI (population stability index) of every feature over the
            last 7 days against the training distribution, and the alert rate
            against the expected rate.
5. ADAPT    A CHALLENGER is trained on the latest sliding window every
            retrain_days, or early when drift is significant. It runs in SHADOW
            next to the champion for shadow_days, scoring the same traffic
            without raising findings.
6. PROMOTE  The challenger replaces the champion only if (a) its alert rate on
            live traffic is sane - not much noisier and not blind - and (b) it
            still flags the CANARIES: vectors of incidents an administrator
            approved. A model that learned to call an attack normal fails (b).
            Promotion is automatic or needs an approval (setting).
7. RECOVER  Rebaseline (after a planned change: new site, new application)
            restarts the training window from now while the champion keeps
            working; rollback returns to the previous version.

Poisoning guards: flagged hosts excluded; per-host cap (no host > 20 % of the
training rows); day stratification (busy days do not dominate); trimming;
canary recall; at most one retrain per 2 days; changes are logged.

  baseline.py maintain          daily (cron)
  baseline.py status            JSON for the GUI
  baseline.py rebaseline <user>
  baseline.py rollback <user>
"""

import hashlib
import json
import math
import os
import random
import re
import sqlite3
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import durgai_common as dc  # noqa: E402
import features  # noqa: E402
import iforest  # noqa: E402

DIR = os.path.join(dc.STATE, 'baseline')
DB = os.path.join(DIR, 'samples.db')
REGISTRY = os.path.join(DIR, 'registry.json')
PER_DAY_CAP = 5000            # reservoir size per day
MAX_TRAIN = 30000             # rows used for one training run
MIN_ROWS = 2000
HOST_CAP = 0.20               # no host may be more than 20 % of the training rows
TRIM = 0.99                   # drop the top 1 % and re-fit
DRIFT_DAYS = 7
PSI_DRIFT = 0.25              # > 0.25 significant shift, 0.1-0.25 moderate
ALERT_RATIO_DRIFT = 3.0
MIN_RETRAIN_GAP = 2 * 86400
MIN_SHADOW_ROWS = 500
KEEP_VERSIONS = 5
REBASELINE_MIN_DAYS = 7
SENSITIVITY = {'low': 0.999, 'normal': 0.995, 'high': 0.99}
# continuous behaviour features for the z-score companion (rare counts and the
# clock are left to the forest and the deterministic detectors)
Z_FEATURES = ('flows', 'dsts', 'dports', 'bytes_out', 'bytes_in', 'out_ratio', 'ext_dsts',
              'dns_queries', 'dns_unique_ratio', 'dns_avg_len')
Z_FLOOR = 4.0
USER_RE = re.compile(r'^[A-Za-z0-9._@\-]{1,64}$')

SCHEMA = """
CREATE TABLE IF NOT EXISTS fv (day TEXT, t INT, host TEXT, vec TEXT, flagged INT);
CREATE INDEX IF NOT EXISTS fv_day ON fv (day);
CREATE TABLE IF NOT EXISTS dayseen (day TEXT PRIMARY KEY, seen INT);
CREATE TABLE IF NOT EXISTS incident (sid TEXT, host TEXT, t INT, vec TEXT, PRIMARY KEY (sid, host));
CREATE TABLE IF NOT EXISTS shadow (version INT PRIMARY KEY, n INT, champ INT, chall INT);
"""


# ------------------------------------------------------------------ storage
def db():
    os.makedirs(DIR, mode=0o750, exist_ok=True)
    con = sqlite3.connect(DB, timeout=30)
    con.executescript(SCHEMA)
    return con


def day_of(t):
    return time.strftime('%Y-%m-%d', time.gmtime(t))


def registry():
    return dc.read_json(REGISTRY, {'champion': 0, 'challenger': 0, 'versions': {}, 'history': [],
                                   'last_train': 0, 'rebaseline_from': 0, 'drift_streak': 0})


def save_registry(reg):
    reg['history'] = reg.get('history', [])[-100:]
    dc.write_json(REGISTRY, reg)


def event(reg, what, version=0, detail='', now=None):
    reg.setdefault('history', []).append({'t': int(now or time.time()), 'event': what,
                                          'version': version, 'detail': dc.clean_text(detail, 300)})
    dc.audit('baseline: %s v%d %s' % (what, version, detail))


def model_path(v):
    return os.path.join(DIR, 'v%d.json' % v)


def load_model(v, reg=None):
    """A stored model, verified against its pin. None if absent/tampered."""
    reg = registry() if reg is None else reg
    meta = reg.get('versions', {}).get(str(v))
    if not v or not meta:
        return None
    try:
        with open(model_path(v), 'rb') as fh:
            raw = fh.read()
    except OSError:
        return None
    if hashlib.sha256(raw).hexdigest() != meta.get('sha256'):
        dc.log('baseline: v%d does not match its pin - ignored' % v)
        return None
    data = json.loads(raw)
    try:
        return iforest.Forest(data, features.FEATURES), data
    except (iforest.ScorerError, KeyError, ValueError, TypeError):
        return None


def champion(reg=None):
    m = load_model((reg or registry()).get('champion', 0), reg)
    return m[0] if m else None


def challenger(reg=None):
    reg = reg or registry()
    m = load_model(reg.get('challenger', 0), reg)
    return (reg['challenger'], m[0]) if m else (0, None)


# ----------------------------------------------------------------- sampling
def record(rows, flagged_hosts, now, rnd=None):
    """rows: [(host, vector)] from one anomaly run. Day-stratified reservoir:
    every vector of the day has the same chance of being kept."""
    if not rows:
        return
    rnd = rnd or random.Random()
    day = day_of(now)
    con = db()
    try:
        row = con.execute('SELECT seen FROM dayseen WHERE day=?', (day,)).fetchone()
        seen = row[0] if row else 0
        for host, vec in rows:
            seen += 1
            item = (day, now, host, json.dumps([round(v, 6) for v in vec]), 1 if host in flagged_hosts else 0)
            if seen <= PER_DAY_CAP:
                con.execute('INSERT INTO fv VALUES (?,?,?,?,?)', item)
            else:
                j = rnd.randrange(seen)
                if j < PER_DAY_CAP:
                    rid = con.execute('SELECT rowid FROM fv WHERE day=? LIMIT 1 OFFSET ?', (day, j)).fetchone()
                    if rid:
                        con.execute('UPDATE fv SET t=?, host=?, vec=?, flagged=? WHERE rowid=?', item[1:] + (rid[0],))
        con.execute('INSERT OR REPLACE INTO dayseen VALUES (?,?)', (day, seen))
        con.commit()
    finally:
        con.close()


def add_incident(sid, host, vec, now):
    """Vector of a host at the time of a finding. Becomes a canary once an
    administrator approves the finding."""
    con = db()
    try:
        con.execute('INSERT OR IGNORE INTO incident VALUES (?,?,?,?)',
                    (sid, host, now, json.dumps([round(v, 6) for v in vec])))
        con.commit()
    finally:
        con.close()


def shadow_update(version, n, champ_alerts, chall_alerts):
    con = db()
    try:
        con.execute('INSERT INTO shadow VALUES (?,?,?,?) ON CONFLICT(version) DO UPDATE SET '
                    'n=n+excluded.n, champ=champ+excluded.champ, chall=chall+excluded.chall',
                    (version, n, champ_alerts, chall_alerts))
        con.commit()
    finally:
        con.close()


def canaries(con):
    approved = {s['id'] for s in dc.read_json(dc.STORE, {'items': []}).get('items', [])
                if s.get('status') == 'approved' and s.get('kind') in ('anomaly', 'alert_group')}
    out = []
    for sid, vec in con.execute('SELECT sid, vec FROM incident').fetchall():
        if sid in approved:
            v = json.loads(vec)
            if len(v) == len(features.FEATURES):
                out.append(v)
    return out


# ----------------------------------------------------------------- training
def training_rows(con, since, until_day, rnd):
    """Clean rows from [since, until_day), stratified per day, host-capped."""
    days = [d for (d,) in con.execute(
        'SELECT DISTINCT day FROM fv WHERE t>=? AND day<? ORDER BY day', (since, until_day)).fetchall()]
    if not days:
        return [], 0
    per_day = max(1, MAX_TRAIN // len(days))
    rows = []
    for d in days:
        part = con.execute('SELECT host, vec FROM fv WHERE day=? AND t>=? AND flagged=0', (d, since)).fetchall()
        rnd.shuffle(part)
        rows.extend(part[:per_day])
    cap = max(1, int(len(rows) * HOST_CAP))
    count, kept = {}, []
    for host, vec in rows:
        if count.get(host, 0) < cap:
            count[host] = count.get(host, 0) + 1
            v = json.loads(vec)
            if len(v) == len(features.FEATURES):
                kept.append(v)
    return kept, len(days)


def drift_reference(rows):
    """Decile edges per feature and the training fraction in each bin."""
    edges, expected = [], []
    for f in range(len(rows[0])):
        col = sorted(r[f] for r in rows)
        e = sorted(set(iforest.quantile(col, q / 10.0) for q in range(1, 10)))
        counts = bin_counts([r[f] for r in rows], e)
        edges.append(e)
        expected.append([c / len(rows) for c in counts])
    return {'edges': edges, 'expected': expected}


def bin_counts(values, edges):
    counts = [0] * (len(edges) + 1)
    for v in values:
        i = 0
        while i < len(edges) and v > edges[i]:
            i += 1
        counts[i] += 1
    return counts


def psi(expected, actual_counts):
    n = sum(actual_counts) or 1
    total = 0.0
    for e, a in zip(expected, actual_counts):
        e = max(e, 1e-4)
        a = max(a / n, 1e-4)
        total += (a - e) * math.log(a / e)
    return total


def train(con, cfg, since, now, version, reason):
    rnd = random.Random(version * 7919 + now // 86400)
    rows, days = training_rows(con, since, day_of(now), rnd)
    if len(rows) < MIN_ROWS:
        return None, 'only %d clean rows in %d days (need %d)' % (len(rows), days, MIN_ROWS)
    q = SENSITIVITY.get(cfg.get('sensitivity', 'normal'), 0.995)
    q2 = 1 - (1 - q) / 2          # the forest and the z-score share the alert budget
    # fit, trim the most anomalous 1 %, re-fit
    trees, psi_n = iforest.fit(rows, 100, 256, seed=rnd.randrange(1 << 30))
    probe = iforest.Forest(_doc(trees, psi_n, 0.5, rows), features.FEATURES)
    scores = [probe.score(r) for r in rows]
    cut = iforest.quantile(scores, TRIM)
    rows = [r for r, s in zip(rows, scores) if s <= cut]
    trees, psi_n = iforest.fit(rows, 100, 256, seed=rnd.randrange(1 << 30))
    model = iforest.Forest(_doc(trees, psi_n, 0.5, rows), features.FEATURES)
    scores = [model.score(r) for r in rows]
    threshold = min(max(iforest.quantile(scores, q2), 0.5), 0.95)
    doc = _doc(trees, psi_n, threshold, rows)
    doc['z_features'] = [features.FEATURES.index(n) for n in Z_FEATURES]
    zf = iforest.Forest(dict(doc, z_threshold=1.0), features.FEATURES)
    doc['z_threshold'] = max(iforest.quantile([zf.zmax(r) for r in rows], q2), Z_FLOOR)
    doc.update(version=version, trained_at=now, data_from=since, data_days=days, rows=len(rows),
               quantile=q, reason=reason, drift_ref=drift_reference(rows),
               expected_alert_rate=round(1 - q, 4))
    return doc, None


def _doc(trees, psi_n, threshold, rows):
    med, mad = iforest.medians_mads(rows)
    return {'type': 'iforest', 'features_version': features.FEATURES_VERSION, 'features': list(features.FEATURES),
            'max_samples': psi_n, 'threshold': threshold, 'medians': med, 'mads': mad, 'trees': trees}


def store(reg, doc):
    raw = json.dumps(doc, separators=(',', ':')).encode()
    path = model_path(doc['version'])
    with open(path + '.new', 'wb') as fh:
        fh.write(raw)
    os.chmod(path + '.new', 0o600)
    os.replace(path + '.new', path)
    sha = hashlib.sha256(raw).hexdigest()
    reg.setdefault('versions', {})[str(doc['version'])] = {
        'sha256': sha, 'trained_at': doc['trained_at'], 'rows': doc['rows'], 'days': doc['data_days'],
        'threshold': round(doc['threshold'], 4), 'reason': doc['reason']}
    return sha


def prune_versions(reg):
    keep = {reg.get('champion', 0), reg.get('challenger', 0)}
    vs = sorted(int(v) for v in reg.get('versions', {}))
    for v in vs[:-KEEP_VERSIONS]:
        if v not in keep:
            reg['versions'].pop(str(v), None)
            try:
                os.unlink(model_path(v))
            except OSError:
                pass


# -------------------------------------------------------------------- drift
def measure_drift(con, reg, now):
    m = load_model(reg.get('champion', 0), reg)
    if not m:
        return None
    forest, doc = m
    ref = doc.get('drift_ref')
    rows = [json.loads(v) for (v,) in con.execute(
        'SELECT vec FROM fv WHERE t>=? AND flagged=0', (now - DRIFT_DAYS * 86400,)).fetchall()]
    rows = [r for r in rows if len(r) == len(features.FEATURES)]
    if len(rows) < MIN_SHADOW_ROWS or not ref:
        return {'rows': len(rows), 'psi_max': 0.0, 'alert_ratio': 0.0, 'top': []}
    per = []
    for f, name in enumerate(features.FEATURES):
        if name in ('hour_sin', 'hour_cos', 'weekend'):
            continue                      # the clock is not a behaviour change
        per.append((psi(ref['expected'][f], bin_counts([r[f] for r in rows], ref['edges'][f])), name))
    per.sort(reverse=True)
    rate = sum(1 for r in rows if forest.flag(r)) / len(rows)
    expected = doc.get('expected_alert_rate', 0.005) or 0.005
    return {'rows': len(rows), 'psi_max': round(per[0][0], 3) if per else 0.0,
            'top': [{'feature': n, 'psi': round(p, 3)} for p, n in per[:3]],
            'alert_rate': round(rate, 4), 'alert_ratio': round(rate / expected, 2)}


# ------------------------------------------------------------------ promote
def evaluate_challenger(con, reg):
    """-> (ok, reason, stats). Needs enough shadow traffic."""
    v = reg.get('challenger', 0)
    m = load_model(v, reg)
    if not m:
        return False, 'challenger missing or tampered', {}
    chall, cdoc = m
    row = con.execute('SELECT n, champ, chall FROM shadow WHERE version=?', (v,)).fetchone()
    n, champ_alerts, chall_alerts = row if row else (0, 0, 0)
    stats = {'shadow_rows': n, 'champion_alerts': champ_alerts, 'challenger_alerts': chall_alerts}
    if n < MIN_SHADOW_ROWS:
        return None, 'not enough shadow traffic yet (%d/%d)' % (n, MIN_SHADOW_ROWS), stats
    expected = cdoc.get('expected_alert_rate', 0.005) or 0.005
    cr, pr = chall_alerts / n, champ_alerts / n
    stats.update(challenger_rate=round(cr, 4), champion_rate=round(pr, 4))
    if cr > max(3 * expected, 1.5 * pr):
        return False, 'challenger too noisy (%.2f%% vs champion %.2f%%)' % (cr * 100, pr * 100), stats
    if cr < min(0.2 * expected, 0.5 * pr):
        return False, 'challenger nearly blind (%.2f%% vs champion %.2f%%)' % (cr * 100, pr * 100), stats
    cans = canaries(con)
    if cans:
        champ = champion(reg)
        rc = sum(1 for c in cans if chall.flag(c)) / len(cans)
        rp = sum(1 for c in cans if champ.flag(c)) / len(cans) if champ else rc
        stats.update(canaries=len(cans), challenger_recall=round(rc, 3), champion_recall=round(rp, 3))
        if rc < rp - 0.1:
            return False, ('challenger no longer flags %d of %d confirmed incidents - possible poisoning '
                           'or drift towards attack behaviour' % (len(cans) - round(rc * len(cans)), len(cans))), stats
    return True, 'passed', stats


def drop_challenger(reg, by, now):
    """Caller holds the lock (suggestions.py reject of a model_update)."""
    v = reg.get('challenger', 0)
    if v:
        reg['challenger'] = 0
        reg.pop('challenger_since', None)
        reg.pop('challenger_ok', None)
        event(reg, 'challenger rejected', v, 'by %s' % by, now)


def promote(reg, version, by, now):
    if reg.get('challenger') != version or not load_model(version, reg):
        return False, 'v%d is not the current challenger' % version
    old = reg.get('champion', 0)
    reg['champion'], reg['challenger'] = version, 0
    reg.pop('challenger_since', None)
    reg.pop('challenger_ok', None)
    event(reg, 'promoted', version, 'by %s, replaces v%d, sha256 %s' % (by, old, reg['versions'][str(version)]['sha256']), now)
    prune_versions(reg)
    return True, 'v%d is now the baseline model' % version


def model_suggestion(version, stats, reg):
    meta = reg['versions'][str(version)]
    return {
        'id': dc.suggestion_id('model_update', version),
        'kind': 'model_update',
        'source': 'baseline',
        'severity': 4,
        'score': 0,
        'title': 'Promote retrained baseline model v%d (%s)' % (version, meta['reason']),
        'explanation': ('A model retrained on the last %d days passed shadow testing. Approving makes it '
                        'the baseline; rejecting keeps the current one.' % meta['days']),
        'facts': dict(stats, version=version, trained_rows=meta['rows'], reason=meta['reason']),
        'action': {'type': 'promote_model', 'version': version},
    }


def drift_finding(drift):
    tops = ', '.join('%s (PSI %.2f)' % (t['feature'], t['psi']) for t in drift['top'])
    return {
        'id': dc.suggestion_id('baseline_drift'),
        'kind': 'anomaly',
        'source': 'baseline',
        'severity': 3,
        'score': 50,
        'title': 'Network behaviour has shifted from the learned baseline',
        'explanation': ('Sustained change in %s; alert rate %.1fx the expected rate. The model is retraining '
                        'on recent traffic. If the change was planned (new site, new application), use '
                        'Re-baseline; if not, investigate before the new behaviour becomes the baseline.'
                        % (tops or 'several features', drift['alert_ratio'])),
        'facts': dict(drift, detector='drift'),
        'action': None,
    }


# --------------------------------------------------------------- maintain
def maintain(cfg, now=None):
    now = int(time.time()) if now is None else now
    days = cfg.get('baseline_days', 30)
    con = db()
    suggestions = []
    try:
        with dc.locked():
            reg = registry()
        start = max(reg.get('rebaseline_from', 0), now - days * 86400)
        status = {}
        if not reg.get('champion'):
            have = con.execute('SELECT COUNT(DISTINCT day) FROM fv WHERE t>=? AND day<?',
                               (start, day_of(now))).fetchone()[0]
            if have >= days:
                v = max([int(x) for x in reg.get('versions', {})] + [0]) + 1
                doc, why = train(con, cfg, start, now, v, 'initial %d-day baseline' % days)
                if doc:
                    store(reg, doc)
                    reg['champion'], reg['last_train'] = v, now
                    event(reg, 'trained+activated', v, 'initial baseline, %d rows over %d days, sha256 %s'
                          % (doc['rows'], doc['data_days'], reg['versions'][str(v)]['sha256']), now)
                else:
                    status['note'] = why
        else:
            drift = measure_drift(con, reg, now)
            reg['last_drift'] = dict(drift or {}, t=now)
            significant = bool(drift) and (drift['psi_max'] > PSI_DRIFT or drift['alert_ratio'] > ALERT_RATIO_DRIFT)
            reg['drift_streak'] = reg.get('drift_streak', 0) + 1 if significant else 0
            if reg['drift_streak'] >= 3:
                suggestions.append(drift_finding(drift))

            if reg.get('challenger'):
                ok, why, stats = evaluate_challenger(con, reg)
                since = reg.get('challenger_since', now)
                if ok is False:
                    event(reg, 'challenger rejected', reg['challenger'], why, now)
                    reg['challenger'] = 0
                    reg.pop('challenger_since', None)
                elif ok and now - since >= cfg.get('shadow_days', 3) * 86400:
                    if cfg.get('promote', 'auto') == 'auto':
                        promote(reg, reg['challenger'], 'auto', now)
                    elif not reg.get('challenger_ok'):
                        reg['challenger_ok'] = True
                        suggestions.append(model_suggestion(reg['challenger'], stats, reg))
                status['shadow'] = dict(stats, check=why)
            else:
                due = now - reg.get('last_train', 0) >= cfg.get('retrain_days', 7) * 86400
                early = significant and now - reg.get('last_train', 0) >= MIN_RETRAIN_GAP
                rb = reg.get('rebaseline_from', 0)
                if rb and now - rb < REBASELINE_MIN_DAYS * 86400:
                    due = early = False         # wait for enough post-change data
                if due or early:
                    v = max(int(x) for x in reg['versions']) + 1
                    reason = 'drift (PSI %.2f, alerts %.1fx)' % (drift['psi_max'], drift['alert_ratio']) if early and not due \
                        else 'scheduled sliding-window retrain'
                    if rb and rb > now - days * 86400:
                        reason += ', since re-baseline'
                    doc, why = train(con, cfg, start, now, v, reason)
                    reg['last_train'] = now
                    if doc:
                        store(reg, doc)
                        reg['challenger'], reg['challenger_since'] = v, now
                        event(reg, 'challenger trained', v, '%s, %d rows' % (reason, doc['rows']), now)
                    else:
                        status['note'] = why
        reg['status'] = status
        prune_versions(reg)
        with dc.locked():
            # a re-baseline or rollback requested while this ran wins
            cur = registry()
            if cur.get('rebaseline_from', 0) > reg.get('rebaseline_from', 0):
                reg['rebaseline_from'] = cur['rebaseline_from']
                reg['challenger'] = 0
            if cur.get('champion') != reg.get('champion') and cur.get('history', [])[-1:] != reg.get('history', [])[-1:] \
                    and any(h.get('event') == 'rolled back' for h in cur.get('history', [])[-1:]):
                reg['champion'], reg['challenger'] = cur['champion'], 0
            save_registry(reg)
            if suggestions:
                dc.merge_suggestions(suggestions)
        # samples older than the window (+ a week for drift) are dropped
        con.execute('DELETE FROM fv WHERE t<?', (now - (days + DRIFT_DAYS) * 86400,))
        con.execute('DELETE FROM dayseen WHERE day<?', (day_of(now - (days + DRIFT_DAYS) * 86400),))
        con.execute('DELETE FROM incident WHERE t<?', (now - 365 * 86400,))
        con.commit()
    finally:
        con.close()
    return reg


def rebaseline(user, now=None):
    now = int(time.time()) if now is None else now
    with dc.locked():
        reg = registry()
        reg['rebaseline_from'] = now
        if reg.get('challenger'):
            event(reg, 'challenger dropped', reg['challenger'], 're-baseline', now)
            reg['challenger'] = 0
        event(reg, 're-baseline', reg.get('champion', 0), 'requested by %s; the current model stays active '
              'until %d days of new data exist' % (user, REBASELINE_MIN_DAYS), now)
        save_registry(reg)
    return {'status': 'ok', 'message': 'Re-baseline started. The current model stays active; a new one is '
                                       'trained after %d days of new traffic.' % REBASELINE_MIN_DAYS}


def rollback(user, now=None):
    now = int(time.time()) if now is None else now
    with dc.locked():
        reg = registry()
        cur = reg.get('champion', 0)
        older = sorted((int(v) for v in reg.get('versions', {}) if int(v) < cur and load_model(int(v), reg)),
                       reverse=True)
        if not older:
            return {'status': 'error', 'message': 'no earlier model version to roll back to'}
        reg['champion'], reg['challenger'] = older[0], 0
        reg['last_train'] = now               # no immediate retrain over the rollback
        event(reg, 'rolled back', older[0], 'by %s, from v%d' % (user, cur), now)
        save_registry(reg)
    return {'status': 'ok', 'message': 'v%d is the baseline model again' % older[0]}


def status(cfg, now=None):
    now = int(time.time()) if now is None else now
    reg = registry()
    con = db()
    try:
        start = max(reg.get('rebaseline_from', 0), now - cfg.get('baseline_days', 30) * 86400)
        days = con.execute('SELECT COUNT(DISTINCT day) FROM fv WHERE t>=?', (start,)).fetchone()[0]
    finally:
        con.close()
    champ = reg.get('versions', {}).get(str(reg.get('champion', 0)))
    return {
        'status': 'ok',
        'phase': 'active' if champ else 'learning',
        'learned_days': days,
        'baseline_days': cfg.get('baseline_days', 30),
        'champion': reg.get('champion', 0),
        'champion_trained': champ['trained_at'] if champ else 0,
        'challenger': reg.get('challenger', 0),
        'last_drift': reg.get('last_drift', {}),
        'rebaseline_from': reg.get('rebaseline_from', 0),
        'detail': reg.get('status', {}),
        'history': reg.get('history', [])[-10:],
    }


def main(argv):
    cfg = dc.load_config()
    cmd = argv[1] if len(argv) > 1 else ''
    if cmd == 'status':
        print(json.dumps(status(cfg)))
    elif cmd == 'maintain':
        if cfg['enabled'] and cfg['anomaly_enabled'] and cfg['scorer_source'] == 'self':
            with dc.run_once('baseline') as ok:
                if ok:
                    maintain(cfg)
    elif cmd in ('rebaseline', 'rollback') and len(argv) == 3 and USER_RE.match(argv[2]):
        print(json.dumps((rebaseline if cmd == 'rebaseline' else rollback)(argv[2])))
    else:
        print(json.dumps({'status': 'error', 'message': 'usage'}))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
