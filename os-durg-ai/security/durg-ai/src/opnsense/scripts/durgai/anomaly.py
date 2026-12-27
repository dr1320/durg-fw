#!/usr/local/bin/python3
"""
Copyright (C) 2026 DURG Networks
All rights reserved. BSD 2-Clause.

Phase 2 - anomaly detection on Suricata flow, dns and tls events.

Detectors (deterministic, explainable, tested):
  beacon    an internal host contacts one external destination at regular
            intervals (robust coefficient of variation of the gaps)
  exfil     an internal host sends far more to the internet today than its
            own baseline (log-scale z-score, learned over learning_days)
  dns       many long, high-entropy names under one domain (DNS tunnelling)
  scan      an internal host touches many internal hosts or many ports of
            one host in 15 minutes (sweep / port scan / lateral movement)
  ja4       a TLS client fingerprint never seen before (after learning)
  model     Isolation Forest on the per-host feature vectors of features.py:
            SELF-LEARNED on this unit from 30 days of normal traffic and kept
            current against concept drift (baseline.py), or a signed scorer
            pack trained offline

"Internal" means inside the "Never block" networks. Only the beacon detector
can propose an action (block the EXTERNAL destination, Suggest mode, high
score); internal hosts are never blocked. Everything else is a finding for
an analyst.

  anomaly.py            run (cron)
  anomaly.py status     JSON status for the GUI
"""

import csv
import datetime
import hashlib
import json
import math
import os
import sqlite3
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import baseline  # noqa: E402
import durgai_common as dc  # noqa: E402
import features  # noqa: E402
import iforest  # noqa: E402

DB = os.path.join(dc.STATE, 'anomaly.db')
SCORER = os.path.join(dc.MODELS, 'scorer.json')
SCORER_PIN = os.path.join(dc.MODELS, 'scorer.sha256')
FEATURE_DIR = os.path.join(dc.STATE, 'features')
MAX_FEATURE_FILE = 50 * 1024 * 1024

BEACON_WINDOW = 6 * 3600
BEACON_MIN_CONN = 12
BEACON_MAX_RCV = 0.10           # robust coefficient of variation of the gaps
BEACON_MIN_GAP, BEACON_MAX_GAP = 10, 3600
BEACON_SKIP_PORTS = {53, 123}   # DNS / NTP are periodic by design
EXFIL_MIN_BYTES = 500 * 1000 * 1000
EXFIL_Z = 3.0
DNS_WINDOW = 3600
DNS_MIN_UNIQUE, DNS_MIN_LEN, DNS_MIN_ENTROPY = 60, 30, 3.6
SCAN_WINDOW = 900
SCAN_MIN_HOSTS, SCAN_MIN_PORTS = 64, 100
SECOND_LEVEL = {'co', 'com', 'net', 'org', 'gov', 'ac', 'edu', 'nic', 'res', 'mil', 'gen', 'firm', 'ind'}

SCHEMA = """
CREATE TABLE IF NOT EXISTS pairs (src TEXT, dst TEXT, dport INT, proto TEXT, ts TEXT, sni TEXT,
    last INT, PRIMARY KEY (src, dst, dport, proto));
CREATE TABLE IF NOT EXISTS hostday (host TEXT, day TEXT, bytes_out INT, bytes_in INT,
    PRIMARY KEY (host, day));
CREATE TABLE IF NOT EXISTS hostdst (host TEXT, dst TEXT, day TEXT, bytes INT, PRIMARY KEY (host, dst, day));
CREATE TABLE IF NOT EXISTS exfil_flag (host TEXT, day TEXT, PRIMARY KEY (host, day));
CREATE TABLE IF NOT EXISTS ja4 (hash TEXT PRIMARY KEY, first INT, last INT, hosts INT);
CREATE TABLE IF NOT EXISTS dnsq (src TEXT, base TEXT, sub TEXT, ts INT, PRIMARY KEY (src, base, sub));
CREATE TABLE IF NOT EXISTS fan (src TEXT, dst TEXT, dport INT, ts INT, PRIMARY KEY (src, dst, dport));
"""


# ------------------------------------------------------------------ helpers
def epoch(ts):
    if not isinstance(ts, str):
        return None
    for fmt in ('%Y-%m-%dT%H:%M:%S.%f%z', '%Y-%m-%dT%H:%M:%S%z'):
        try:
            return int(datetime.datetime.strptime(ts, fmt).timestamp())
        except ValueError:
            continue
    return None


def day_of(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime('%Y-%m-%d')


def split_domain(name):
    labels = [x for x in name.lower().rstrip('.').split('.') if x]
    if len(labels) < 2:
        return None, None
    n = 3 if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL else 2
    if len(labels) <= n:
        return '.'.join(labels), ''
    return '.'.join(labels[-n:]), '.'.join(labels[:-n])


def entropy(s):
    s = s.replace('.', '')
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def dns_names(ev):
    d = ev.get('dns')
    if not isinstance(d, dict):
        return []
    if d.get('type') in ('query', 'request') and isinstance(d.get('rrname'), str):
        return [d['rrname']]                                   # eve dns v2
    out = []
    if d.get('type') in ('query', 'request', None) and isinstance(d.get('queries'), list):
        for q in d['queries'][:10]:                              # eve dns v3 (Suricata 8)
            if isinstance(q, dict) and isinstance(q.get('rrname'), str):
                out.append(q['rrname'])
    return out


def in_allow(ip, cfg):
    return dc.is_internal(ip, {'protected_nets': cfg['allow_nets']})


def finding(kind_key, title, severity, score, facts, action=None):
    return {
        'id': dc.suggestion_id('anomaly', *kind_key),
        'kind': 'anomaly',
        'source': 'local',
        'severity': severity,
        'score': int(max(0, min(100, round(score)))),
        'title': dc.clean_text(title, 200),
        'facts': facts,
        'action': action,
    }


def load_scorer():
    """The trained model, only if it matches its pin (written by a verified
    scorer-pack load)."""
    try:
        with open(SCORER_PIN) as fh:
            want = fh.read().strip()
        with open(SCORER, 'rb') as fh:
            data = fh.read()
    except OSError:
        return None, 'no scorer pack loaded'
    if hashlib.sha256(data).hexdigest() != want:
        return None, 'scorer.json does not match its pin - ignored'
    try:
        return iforest.Forest(json.loads(data), features.FEATURES), 'loaded'
    except (ValueError, KeyError, TypeError) as exc:
        return None, 'scorer rejected: %s' % exc


# --------------------------------------------------------------- detectors
class Run:
    def __init__(self, cfg, db, now):
        self.cfg = cfg
        self.db = db
        self.now = now
        self.today = day_of(now)
        meta = dc.read_json(dc.META, {})
        self.started = meta.get('anomaly_started') or now
        self.learning = now < self.started + cfg['learning_days'] * 86400
        self.hosts = {}
        self.touched_pairs = set()
        self.touched_dns = set()
        self.touched_fan = set()
        self.new_ja4 = []
        self.sni = {}
        self.findings = []
        self.counts = {'flow': 0, 'dns': 0, 'tls': 0}

    def host(self, ip):
        h = self.hosts.get(ip)
        if h is None:
            h = self.hosts[ip] = features.HostStats()
        return h

    # ---- ingest
    def ingest(self, events):
        for ev in events:
            et = ev.get('event_type')
            src, dst = ev.get('src_ip'), ev.get('dest_ip')
            if not isinstance(src, str) or not isinstance(dst, str):
                continue
            if et == 'tls':
                self.counts['tls'] += 1
                self.on_tls(ev, src, dst)
            elif et == 'flow':
                self.counts['flow'] += 1
                self.on_flow(ev, src, dst)
            elif et == 'dns':
                self.counts['dns'] += 1
                self.on_dns(ev, src)

    def on_tls(self, ev, src, dst):
        tls = ev.get('tls') if isinstance(ev.get('tls'), dict) else {}
        sni = dc.clean_text(tls.get('sni'), 253)
        if sni:
            self.sni[(src, dst)] = sni
        ja4 = tls.get('ja4')
        if isinstance(ja4, dict):
            ja4 = ja4.get('hash')
        if not isinstance(ja4, str) or not dc.is_internal(src, self.cfg) or len(ja4) > 64:
            return
        ja4 = dc.clean_text(ja4, 64)
        row = self.db.execute('SELECT hosts FROM ja4 WHERE hash=?', (ja4,)).fetchone()
        if row is None:
            self.db.execute('INSERT INTO ja4 VALUES (?,?,?,1)', (ja4, self.now, self.now))
            self.host(src).new_ja4 += 1
            if not self.learning and not domain_ok(sni, self.cfg):
                self.new_ja4.append((ja4, src, sni))
        else:
            self.db.execute('UPDATE ja4 SET last=? WHERE hash=?', (self.now, ja4))

    def on_flow(self, ev, src, dst):
        if not dc.is_internal(src, self.cfg) or in_allow(src, self.cfg) or in_allow(dst, self.cfg):
            return
        flow = ev.get('flow') if isinstance(ev.get('flow'), dict) else {}
        start = epoch(flow.get('start')) or epoch(ev.get('timestamp')) or self.now
        dport = ev.get('dest_port') if isinstance(ev.get('dest_port'), int) else 0
        proto = dc.clean_text(ev.get('proto'), 10)
        bout = flow.get('bytes_toserver') if isinstance(flow.get('bytes_toserver'), int) else 0
        bin_ = flow.get('bytes_toclient') if isinstance(flow.get('bytes_toclient'), int) else 0
        external = not dc.is_internal(dst, self.cfg)
        self.host(src).add_flow(dst, dport, bout, bin_, external)
        if external:
            key = (src, dst, dport, proto)
            row = self.db.execute('SELECT ts FROM pairs WHERE src=? AND dst=? AND dport=? AND proto=?',
                                  key).fetchone()
            ts = json.loads(row[0]) if row else []
            if start not in ts:
                ts.append(start)
            ts = sorted(t for t in ts if t > self.now - BEACON_WINDOW)[-64:]
            self.db.execute('INSERT OR REPLACE INTO pairs VALUES (?,?,?,?,?,?,?)',
                            key + (json.dumps(ts), self.sni.get((src, dst), ''), self.now))
            self.touched_pairs.add(key)
            day = day_of(start)
            self.db.execute('INSERT INTO hostday VALUES (?,?,?,?) ON CONFLICT(host, day) DO UPDATE SET '
                            'bytes_out=bytes_out+excluded.bytes_out, bytes_in=bytes_in+excluded.bytes_in',
                            (src, day, bout, bin_))
            self.db.execute('INSERT INTO hostdst VALUES (?,?,?,?) ON CONFLICT(host, dst, day) DO UPDATE SET '
                            'bytes=bytes+excluded.bytes', (src, dst, day, bout))
        else:
            self.db.execute('INSERT OR REPLACE INTO fan VALUES (?,?,?,?)', (src, dst, dport, start))
            self.touched_fan.add(src)

    def on_dns(self, ev, src):
        if not dc.is_internal(src, self.cfg) or in_allow(src, self.cfg):
            return
        for name in dns_names(ev):
            name = dc.clean_text(name, 253).lower()
            self.host(src).add_dns(name)
            base, sub = split_domain(name)
            if not base or not sub or domain_ok(base, self.cfg):
                continue
            self.db.execute('INSERT OR REPLACE INTO dnsq VALUES (?,?,?,?)', (src, base, sub[:200], self.now))
            self.touched_dns.add((src, base))

    # ---- detect
    def detect_beacons(self):
        for key in self.touched_pairs:
            src, dst, dport, proto = key
            if dport in BEACON_SKIP_PORTS:
                continue
            ts, sni = self.db.execute('SELECT ts, sni FROM pairs WHERE src=? AND dst=? AND dport=? AND proto=?',
                                      key).fetchone()
            ts = json.loads(ts)
            if len(ts) < BEACON_MIN_CONN or domain_ok(sni, self.cfg):
                continue
            gaps = [b - a for a, b in zip(ts, ts[1:]) if b - a >= 1]
            if len(gaps) < BEACON_MIN_CONN - 1:
                continue
            med = statistics.median(gaps)
            if not BEACON_MIN_GAP <= med <= BEACON_MAX_GAP:
                continue
            mad = statistics.median(abs(g - med) for g in gaps)
            rcv = 1.4826 * mad / med
            if rcv > BEACON_MAX_RCV:
                continue
            self.host(src).beacon_pairs += 1
            score = 60 + min(20, len(ts)) + (BEACON_MAX_RCV - rcv) * 200
            action = None
            if self.cfg['mode'] == 'suggest' and score >= 85:
                action, _ = dc.validate_action({'type': 'block_ip', 'ip': dst,
                                                'ttl_hours': self.cfg['block_ttl_hours']}, self.cfg)
            self.findings.append(finding(
                ('beacon', src, dst, dport),
                'Beacon-like traffic: %s -> %s:%d every ~%ds' % (src, dst, dport, int(med)),
                2, score,
                {'detector': 'beacon', 'src_ip': src, 'dest_ip': dst, 'dest_port': dport, 'proto': proto,
                 'sni': sni, 'connections': len(ts), 'interval_s': int(med),
                 'jitter_pct': round(rcv * 100, 1)},
                action))

    def detect_exfil(self):
        """Today's upload against the host's own SLIDING baseline (last
        baseline_days days, so it follows gradual change) - but never above
        the long-term (120-day) median, so a slow drip cannot raise the bar."""
        if self.learning:
            return
        window = self.cfg.get('baseline_days', 30)
        rows = self.db.execute('SELECT host, bytes_out FROM hostday WHERE day=?', (self.today,)).fetchall()
        for host, bout in rows:
            if bout < EXFIL_MIN_BYTES:
                continue
            past = self.db.execute(
                'SELECT h.day, h.bytes_out FROM hostday h WHERE h.host=? AND h.day<? AND h.day>=? AND NOT EXISTS '
                '(SELECT 1 FROM exfil_flag f WHERE f.host=h.host AND f.day=h.day) ORDER BY h.day',
                (host, self.today, day_of(self.now - 120 * 86400))).fetchall()
            logs = [math.log10(b + 1) for _d, b in past]
            recent = [math.log10(b + 1) for d, b in past if d >= day_of(self.now - window * 86400)]
            if len(recent) < min(self.cfg['learning_days'], 7):
                continue
            mean = statistics.fmean(recent)
            ref = min(mean, statistics.median(logs))
            std = max(statistics.pstdev(recent), 0.15)
            z = (math.log10(bout + 1) - ref) / std
            if z < EXFIL_Z:
                continue
            self.db.execute('INSERT OR IGNORE INTO exfil_flag VALUES (?,?)', (host, self.today))
            top = self.db.execute('SELECT dst, bytes FROM hostdst WHERE host=? AND day=? ORDER BY bytes DESC '
                                  'LIMIT 3', (host, self.today)).fetchall()
            self.findings.append(finding(
                ('exfil', host, self.today),
                'Unusual upload volume from %s: %d MB today (normal ~%d MB)' % (
                    host, bout // 1000000, int(10 ** ref) // 1000000),
                2, 60 + min(40, z * 8),
                {'detector': 'exfil', 'src_ip': host, 'bytes_out_mb': bout // 1000000,
                 'baseline_mb': int(10 ** ref) // 1000000, 'zscore': round(z, 1), 'baseline_days': len(recent),
                 'top_destinations': ['%s (%d MB)' % (d, b // 1000000) for d, b in top]}))

    def detect_dns(self):
        for src, base in self.touched_dns:
            subs = [r[0] for r in self.db.execute(
                'SELECT sub FROM dnsq WHERE src=? AND base=? AND ts>? LIMIT 2000',
                (src, base, self.now - DNS_WINDOW)).fetchall()]
            if len(subs) < DNS_MIN_UNIQUE:
                continue
            avg_len = sum(len(s) for s in subs) / len(subs)
            avg_ent = sum(entropy(s) for s in subs) / len(subs)
            if avg_len < DNS_MIN_LEN or avg_ent < DNS_MIN_ENTROPY:
                continue
            self.findings.append(finding(
                ('dns', src, base),
                'Possible DNS tunnelling: %s -> %d random-looking names under %s' % (src, len(subs), base),
                2, 60 + min(25, len(subs) / 20) + min(15, (avg_ent - DNS_MIN_ENTROPY) * 15),
                {'detector': 'dns', 'src_ip': src, 'domain': base, 'unique_names_1h': len(subs),
                 'avg_label_length': round(avg_len, 1), 'avg_entropy_bits': round(avg_ent, 2),
                 'examples': [s[:60] + '.' + base for s in subs[:3]]}))

    def detect_scans(self):
        since = self.now - SCAN_WINDOW
        for src in self.touched_fan:
            hosts = self.db.execute('SELECT COUNT(DISTINCT dst) FROM fan WHERE src=? AND ts>?',
                                    (src, since)).fetchone()[0]
            if hosts >= SCAN_MIN_HOSTS:
                self.findings.append(finding(
                    ('sweep', src), 'Possible host sweep / lateral movement from %s: %d internal hosts in 15 min'
                    % (src, hosts), 2, 60 + min(40, hosts / 10),
                    {'detector': 'scan', 'type': 'sweep', 'src_ip': src, 'internal_hosts_15m': hosts}))
            row = self.db.execute('SELECT dst, COUNT(DISTINCT dport) c FROM fan WHERE src=? AND ts>? '
                                  'GROUP BY dst ORDER BY c DESC LIMIT 1', (src, since)).fetchone()
            if row and row[1] >= SCAN_MIN_PORTS:
                self.findings.append(finding(
                    ('portscan', src, row[0]), 'Possible port scan: %s -> %s, %d ports in 15 min'
                    % (src, row[0], row[1]), 2, 60 + min(40, row[1] / 25),
                    {'detector': 'scan', 'type': 'ports', 'src_ip': src, 'dest_ip': row[0], 'ports_15m': row[1]}))

    def detect_ja4(self):
        for ja4, src, sni in self.new_ja4[:50]:
            self.findings.append(finding(
                ('ja4', ja4), 'New TLS client fingerprint from %s%s' % (src, (' to ' + sni) if sni else ''),
                3, 45, {'detector': 'ja4', 'src_ip': src, 'ja4': ja4, 'sni': sni}))

    def hot_hosts(self):
        """Hosts in a pending or approved finding of the last 24 h, or in one
        of this run: their vectors are never used for training. A finding an
        administrator REJECTED (false positive) does not count - that
        behaviour is normal and the next model should learn it."""
        hot = set()
        since = self.now - 86400
        items = dc.read_json(dc.STORE, {'items': []}).get('items', [])
        rejected = {s['id'] for s in items if s.get('status') == 'rejected'}
        for f in [s for s in items if s.get('status') in ('pending', 'approved') and s.get('time', 0) >= since] \
                + [f for f in self.findings if f['id'] not in rejected]:
            facts = f.get('facts') or {}
            for k in ('src_ip', 'dest_ip'):
                if isinstance(facts.get(k), str):
                    hot.add(facts[k])
            for ip in facts.get('dest_ips') or []:
                if isinstance(ip, str):
                    hot.add(ip)
        return hot

    def score_model(self):
        self_learn = self.cfg.get('scorer_source', 'self') == 'self'
        chall_v, chall = 0, None
        if self_learn:
            reg = baseline.registry()
            forest = baseline.champion(reg)
            chall_v, chall = baseline.challenger(reg)
            state = ('self-learned v%d' % reg['champion']) if forest else 'learning baseline'
            if chall:
                state += ', v%d in shadow' % chall_v
        else:
            forest, state = load_scorer()
        dc.update_meta(scorer=state)
        rows, vectors = [], {}
        n = champ_hits = chall_hits = 0
        for ip, h in self.hosts.items():
            if not h.flows and not h.dns_queries:
                continue
            vec = features.vector(h, self.now)
            rows.append([ip] + vec)
            vectors[ip] = vec
            if forest is not None:
                s = forest.score(vec)
                hit = forest.flag(vec)
                if hit:
                    self.findings.append(finding(
                        ('model', ip), 'Unusual behaviour for %s (model score %.2f)' % (ip, s),
                        3, 50 + (s - forest.threshold) * 200,
                        {'detector': 'model', 'src_ip': ip, 'model_score': round(s, 3),
                         'threshold': round(forest.threshold, 3), 'model': state,
                         'zscore_max': round(forest.zmax(vec), 1),
                         'top_features': forest.explain(vec)}))
                if chall is not None:
                    n += 1
                    champ_hits += hit
                    chall_hits += chall.flag(vec)
        if self_learn and vectors:
            baseline.record(list(vectors.items()), self.hot_hosts(), self.now)
            for f in self.findings:
                ip = (f.get('facts') or {}).get('src_ip')
                if ip in vectors:
                    baseline.add_incident(f['id'], ip, vectors[ip], self.now)
        if chall is not None and n:
            baseline.shadow_update(chall_v, n, champ_hits, chall_hits)
        if self.cfg['collect_features'] and rows:
            export_features(rows, self.now)

    def prune(self):
        self.db.execute('DELETE FROM pairs WHERE last<?', (self.now - BEACON_WINDOW,))
        self.db.execute('DELETE FROM dnsq WHERE ts<?', (self.now - DNS_WINDOW,))
        self.db.execute('DELETE FROM fan WHERE ts<?', (self.now - SCAN_WINDOW,))
        old = day_of(self.now - 120 * 86400)
        self.db.execute('DELETE FROM hostday WHERE day<?', (old,))
        self.db.execute('DELETE FROM exfil_flag WHERE day<?', (old,))
        self.db.execute('DELETE FROM ja4 WHERE last<?', (self.now - 90 * 86400,))
        self.db.execute('DELETE FROM hostdst WHERE day<?', (day_of(self.now - 3 * 86400),))


def domain_ok(name, cfg):
    return bool(name) and dc.domain_allowed(name, cfg)


def export_features(rows, now):
    os.makedirs(FEATURE_DIR, mode=0o750, exist_ok=True)
    path = os.path.join(FEATURE_DIR, 'features-%s.csv' % day_of(now))
    new = not os.path.exists(path)
    if not new and os.path.getsize(path) > MAX_FEATURE_FILE:
        return
    with open(path, 'a', newline='') as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(['time', 'host'] + list(features.FEATURES))
        for r in rows:
            w.writerow([now, r[0]] + ['%.6g' % v for v in r[1:]])


def open_db():
    os.makedirs(dc.STATE, mode=0o750, exist_ok=True)
    db = sqlite3.connect(DB, timeout=30)
    db.executescript(SCHEMA)
    return db


def run(cfg, now=None):
    now = int(time.time()) if now is None else now
    meta = dc.read_json(dc.META, {})
    if not meta.get('anomaly_started'):
        dc.update_meta(anomaly_started=now)
    events = dc.read_eve('anomaly', ('flow', 'dns', 'tls'), cfg['max_events'], 256 * 1024 * 1024)
    # tls before flow, so a flow can carry the SNI seen in the same run
    events.sort(key=lambda e: 0 if e.get('event_type') == 'tls' else 1)
    db = open_db()
    try:
        r = Run(cfg, db, now)
        r.ingest(events)
        r.detect_beacons()
        r.detect_exfil()
        r.detect_dns()
        r.detect_scans()
        r.detect_ja4()
        r.score_model()
        r.prune()
        db.commit()
    finally:
        db.close()

    import triage
    triage.explain_top(r.findings, cfg, 'anomaly')
    with dc.locked():
        added = dc.merge_suggestions(r.findings)
        meta = dc.read_json(dc.META, {})
        seen = meta.get('anomaly_seen', {})
        for k, v in r.counts.items():
            seen[k] = seen.get(k, 0) + v
        meta.update(last_anomaly=now, anomaly_seen=seen, anomaly_learning=r.learning)
        dc.write_json(dc.META, meta)
    if events:
        dc.log('anomaly: %d events, %d findings (%d new)%s' % (
            len(events), len(r.findings), added, ', learning' if r.learning else ''))
    return r.findings


def status():
    cfg = dc.load_config()
    meta = dc.read_json(dc.META, {})
    started = meta.get('anomaly_started')
    left = 0
    if started:
        left = max(0, int((started + cfg['learning_days'] * 86400 - time.time()) / 86400 + 0.999))
    seen = meta.get('anomaly_seen', {})
    hints = []
    for t in ('flow', 'dns', 'tls'):
        if cfg['anomaly_enabled'] and meta.get('last_anomaly') and not seen.get(t):
            hints.append('no %s events in eve.json yet: enable %s logging in Services: Intrusion Detection' % (t, t))
    _f, scorer = load_scorer()
    print(json.dumps({'status': 'ok', 'enabled': cfg['anomaly_enabled'], 'learning_days_left': left,
                      'last_run': meta.get('last_anomaly', 0), 'events_seen': seen,
                      'scorer': scorer, 'hints': hints}))
    return 0


def main(argv):
    if len(argv) > 1 and argv[1] == 'status':
        return status()
    cfg = dc.load_config()
    if not cfg['enabled'] or not cfg['anomaly_enabled']:
        return 0
    with dc.run_once('anomaly') as ok:
        if ok:
            run(cfg)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
