"""
Self-learned baseline and concept drift (baseline.py): initial 30-day
learning, storage and pinning, drift detection, challenger training, shadow
evaluation, promotion (auto and approved), the canary poisoning guard,
flagged-host exclusion, host cap, re-baseline and rollback.
"""

import json
import os
import random
import shutil
import time
import unittest

from test_durgai import run_cli, write_conf  # noqa: F401 (sets env)

import anomaly  # noqa: E402
import baseline  # noqa: E402
import durgai_common as dc  # noqa: E402
import features  # noqa: E402
import suggestions  # noqa: E402
import test_phases as tp  # noqa: E402

DAY = 86400
T0 = (int(time.time()) // DAY) * DAY - 60 * DAY   # UTC midnight: day boundaries do not depend on the time the tests run
NB = len(features.FEATURES) - 3          # behaviour features (without the 3 time features)


def normal(rnd, shift=0.0, scale=1.0):
    return [rnd.gauss(2 + shift if i == 0 else 2, 0.3 * scale) for i in range(NB)]


def attack(rnd):
    v = [rnd.gauss(2, 0.3) for _ in range(NB)]
    v[3] = 9.0 + rnd.gauss(0, 0.1)   # bytes_out
    v[5] = 0.99                       # out_ratio
    return v


def feed(day, rnd, n=120, gen=normal, hosts=60, flagged=(), **kw):
    t = T0 + day * DAY + 3600 * 10
    rows = [('10.0.0.%d' % rnd.randrange(1, hosts + 1), gen(rnd, **kw) + features.time_features(t))
            for _ in range(n)]
    baseline.record(rows, set(flagged), t, rnd)


def conf(**anomaly_kw):
    write_conf(mode='suggest', backend='none')
    c = dc.read_json(os.environ['DURGAI_CONF'], {})
    c['anomaly'] = dict({'enabled': '1', 'baseline_days': '30', 'retrain_days': '7', 'shadow_days': '3',
                         'promote': 'auto', 'scorer_source': 'self'}, **anomaly_kw)
    dc.write_json(os.environ['DURGAI_CONF'], c)
    return dc.load_config()


def at(day):
    return T0 + day * DAY + 3600 * 4


class TestBaseline(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(baseline.DIR, ignore_errors=True)
        for f in (dc.STORE, dc.META):
            if os.path.exists(f):
                os.unlink(f)
        self.rnd = random.Random(7)
        self.cfg = conf()

    def learn(self, days=30):
        for d in range(days):
            feed(d, self.rnd)
        return baseline.maintain(self.cfg, at(days))

    # ---- learning and storage
    def test_learns_only_after_baseline_period(self):
        for d in range(29):
            feed(d, self.rnd)
        reg = baseline.maintain(self.cfg, at(29))
        self.assertEqual(reg.get('champion', 0), 0)
        self.assertEqual(baseline.status(self.cfg, at(29))['phase'], 'learning')
        feed(29, self.rnd)
        reg = baseline.maintain(self.cfg, at(30))
        self.assertEqual(reg['champion'], 1)
        self.assertEqual(reg['history'][-1]['event'], 'trained+activated')
        forest = baseline.champion()
        self.assertIsNotNone(forest)
        # normal traffic scores below the threshold, an attack above it
        rnd = random.Random(99)
        t = at(30)
        normal_hits = sum(forest.flag(normal(rnd) + features.time_features(t)) for _ in range(2000)) / 2000
        self.assertLess(normal_hits, 0.03)                    # budget at "normal" sensitivity is ~0.5 %
        attacks = [attack(rnd) + features.time_features(t) for _ in range(50)]
        self.assertTrue(all(forest.flag(a) for a in attacks))
        # the forest alone misses this narrow (2-feature) pattern; the z-score companion catches it
        self.assertLess(sum(forest.score(a) >= forest.threshold for a in attacks), 50)

    def test_tampered_model_is_ignored(self):
        self.learn()
        with open(baseline.model_path(1), 'ab') as fh:
            fh.write(b' ')
        self.assertIsNone(baseline.champion())

    # ---- data hygiene
    def test_flagged_hosts_excluded_and_host_cap(self):
        rnd = random.Random(1)
        for d in range(3):
            feed(d, rnd, n=100, flagged={'10.0.0.1', '10.0.0.2'}, hosts=2)   # all flagged
            feed(d, rnd, n=100, hosts=60)
            t = T0 + d * DAY + 3600 * 11
            baseline.record([('10.9.9.9', normal(rnd) + features.time_features(t)) for _ in range(300)], set(), t, rnd)
        con = baseline.db()
        rows, days = baseline.training_rows(con, 0, baseline.day_of(at(3)), random.Random(2))
        hosts = [h for (h,) in con.execute('SELECT host FROM fv WHERE flagged=1').fetchall()]
        con.close()
        self.assertEqual(days, 3)
        self.assertTrue(hosts and set(hosts) <= {'10.0.0.1', '10.0.0.2'})
        self.assertLessEqual(len(rows), 300 + 300)
        # 10.9.9.9 sent 900 of the 1200 clean rows but may keep at most 20 % of the training set
        con = baseline.db()
        raw = con.execute('SELECT COUNT(*) FROM fv WHERE flagged=0').fetchone()[0]
        con.close()
        self.assertEqual(raw, 1200)
        self.assertLess(len(rows), 700)

    def test_reservoir_caps_a_day(self):
        old = baseline.PER_DAY_CAP
        baseline.PER_DAY_CAP = 50
        try:
            for _ in range(5):
                feed(0, self.rnd, n=40)
            con = baseline.db()
            n, seen = (con.execute('SELECT COUNT(*) FROM fv').fetchone()[0],
                       con.execute('SELECT seen FROM dayseen').fetchone()[0])
            con.close()
            self.assertEqual((n, seen), (50, 200))
        finally:
            baseline.PER_DAY_CAP = old

    # ---- drift and adaptation
    def drift_to_challenger(self, gen=normal, **kw):
        self.cfg = conf(retrain_days='30')            # no scheduled retrain: only drift triggers
        self.learn()
        for d in range(30, 37):
            feed(d, self.rnd, gen=gen, **kw)
        reg = baseline.maintain(self.cfg, at(37))
        return reg

    def test_drift_triggers_challenger_then_auto_promotion(self):
        reg = self.drift_to_challenger(shift=1.5)
        self.assertGreater(reg['last_drift']['psi_max'], baseline.PSI_DRIFT)
        self.assertEqual(reg['last_drift']['top'][0]['feature'], features.FEATURES[0])
        self.assertEqual(reg['challenger'], 2)
        self.assertIn('drift', reg['versions']['2']['reason'])
        # shadow: the old model flags the new normal constantly, the challenger does not
        baseline.shadow_update(2, 1000, 400, 6)
        reg = baseline.maintain(self.cfg, at(38))
        self.assertEqual(reg['champion'], 1)                 # shadow period not over yet
        reg = baseline.maintain(self.cfg, at(40))
        self.assertEqual((reg['champion'], reg['challenger']), (2, 0))
        self.assertEqual(reg['history'][-1]['event'], 'promoted')

    def test_noisy_challenger_rejected(self):
        self.drift_to_challenger(shift=1.5)
        baseline.shadow_update(2, 1000, 5, 200)
        reg = baseline.maintain(self.cfg, at(38))
        self.assertEqual((reg['champion'], reg['challenger']), (1, 0))
        self.assertIn('noisy', reg['history'][-1]['detail'])

    def test_canary_blocks_poisoned_challenger(self):
        self.cfg = conf(retrain_days='30')
        self.learn()
        # an incident an administrator approved: its vector becomes a canary
        rnd = random.Random(5)
        sid = dc.suggestion_id('anomaly', 'exfil-case')
        with dc.locked():
            dc.merge_suggestions([{'id': sid, 'kind': 'anomaly', 'source': 'local', 'severity': 2, 'score': 80,
                                   'title': 'exfil', 'facts': {'src_ip': '10.0.0.66'}, 'action': None}])
        for _ in range(5):
            baseline.add_incident(sid, '10.0.0.66', attack(rnd) + features.time_features(at(30)), at(30))
        run_cli(suggestions, 'approve', sid, 'analyst')
        # a slow, stealthy attacker makes the attack pattern common and unflagged
        for d in range(30, 37):
            feed(d, self.rnd, n=80)
            feed(d, self.rnd, n=60, gen=lambda r: attack(r))
        reg = baseline.maintain(self.cfg, at(37))
        self.assertEqual(reg['challenger'], 2)
        baseline.shadow_update(2, 1000, 300, 6)
        reg = baseline.maintain(self.cfg, at(40))
        self.assertEqual(reg['champion'], 1, 'the poisoned model must not become the baseline')
        self.assertIn('confirmed incidents', reg['history'][-1]['detail'])

    def test_sustained_drift_raises_a_finding(self):
        self.cfg = conf(retrain_days='30')
        self.learn()
        for d in range(30, 40):
            feed(d, self.rnd, shift=1.5)
        for d in (37, 38, 39):
            reg = baseline.maintain(self.cfg, at(d))
            if reg.get('challenger'):
                baseline.drop_challenger(reg, 'test', at(d))      # keep it drifting
                baseline.save_registry(reg)
        items = dc.read_json(dc.STORE, {'items': []})['items']
        self.assertTrue(any(s['facts'].get('detector') == 'drift' for s in items))

    def test_approve_mode(self):
        self.drift_to_challenger(shift=1.5)
        self.cfg = conf(retrain_days='30', promote='approve')
        baseline.shadow_update(2, 1000, 400, 6)
        reg = baseline.maintain(self.cfg, at(40))
        self.assertEqual(reg['champion'], 1)
        sug = [s for s in dc.read_json(dc.STORE, {})['items'] if s['kind'] == 'model_update']
        self.assertEqual(len(sug), 1)
        self.assertEqual(sug[0]['action'], {'type': 'promote_model', 'version': 2})
        res = run_cli(suggestions, 'approve', sug[0]['id'], 'admin1')
        self.assertEqual(res['status'], 'ok', res)
        self.assertEqual(baseline.registry()['champion'], 2)

    def test_reject_model_update_drops_challenger(self):
        self.drift_to_challenger(shift=1.5)
        self.cfg = conf(retrain_days='30', promote='approve')
        baseline.shadow_update(2, 1000, 400, 6)
        baseline.maintain(self.cfg, at(40))
        sid = [s for s in dc.read_json(dc.STORE, {})['items'] if s['kind'] == 'model_update'][0]['id']
        run_cli(suggestions, 'reject', sid, 'admin1')
        reg = baseline.registry()
        self.assertEqual((reg['champion'], reg['challenger']), (1, 0))

    # ---- planned change and recovery
    def test_rebaseline_waits_for_new_data(self):
        self.learn()
        baseline.rebaseline('admin1', at(31))
        for d in range(31, 36):
            feed(d, self.rnd, n=300, shift=2)
        reg = baseline.maintain(self.cfg, at(36))
        self.assertEqual((reg['champion'], reg['challenger']), (1, 0))   # < 7 days of new data
        for d in range(36, 39):
            feed(d, self.rnd, n=300, shift=2)
        reg = baseline.maintain(self.cfg, at(39))
        self.assertEqual(reg['challenger'], 2)
        self.assertIn('since re-baseline', reg['versions']['2']['reason'])

    def test_rollback(self):
        reg = self.drift_to_challenger(shift=1.5)
        baseline.shadow_update(2, 1000, 400, 6)
        baseline.maintain(self.cfg, at(40))
        self.assertEqual(baseline.registry()['champion'], 2)
        res = baseline.rollback('admin1', at(41))
        self.assertEqual(res['status'], 'ok')
        self.assertEqual(baseline.registry()['champion'], 1)
        self.assertEqual(baseline.rollback('admin1', at(41))['status'], 'error')   # nothing older


class TestAnomalyFeedsBaseline(unittest.TestCase):
    def setUp(self):
        tp.reset()
        self.cfg = conf()

    def test_samples_recorded_and_finding_hosts_flagged(self):
        now = int(time.time())
        lines = [tp.flow('10.0.0.5', '203.0.113.80', 443, now - 3000 + i * 60) for i in range(40)]   # beacon
        lines += [tp.flow('10.0.0.%d' % h, '198.51.100.%d' % h, 443, now - 100) for h in range(10, 20)]
        tp.eve(lines)
        anomaly.run(self.cfg, now)
        con = baseline.db()
        rows = dict(con.execute('SELECT host, flagged FROM fv').fetchall())
        inc = con.execute('SELECT host FROM incident').fetchall()
        con.close()
        self.assertEqual(rows['10.0.0.5'], 1)            # beaconing host: never trained on
        self.assertEqual(rows['10.0.0.12'], 0)
        self.assertEqual(inc, [('10.0.0.5',)])          # its vector kept as a canary candidate
        self.assertEqual(dc.read_json(dc.META, {})['scorer'], 'learning baseline')


if __name__ == '__main__':
    unittest.main()
