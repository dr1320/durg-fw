"""
Phase 2-4 tests: anomaly detectors, the Isolation Forest scorer (parity with
scikit-learn when it is installed), the rule assistant and validator, and the
configuration auditor.
"""

import base64
import importlib.util
import contextlib
import datetime
import io
import json
import os
import random
import stat
import sys
import threading
import time
import unittest
import xml.etree.ElementTree as ET

from test_durgai import TMP, MockLlama, UnixHTTPServer, run_cli, write_conf  # noqa: F401 (sets env)

import anomaly  # noqa: E402
import audit  # noqa: E402
import durgai_common as dc  # noqa: E402
import features  # noqa: E402
import iforest  # noqa: E402
import rule_assistant  # noqa: E402
import rules  # noqa: E402
import suggestions  # noqa: E402

TOOLS = os.path.join(os.path.dirname(__file__), '..', 'tools')
sys.path.insert(0, os.path.abspath(TOOLS))

CONFIG = """<?xml version="1.0"?>
<opnsense>
  <system>
    <ssh><enabled>enabled</enabled><permitrootlogin>1</permitrootlogin><passwordauth>1</passwordauth></ssh>
    <webgui><protocol>http</protocol><session_timeout>0</session_timeout></webgui>
    <timeservers>0.opnsense.pool.ntp.org</timeservers>
    <group><name>admins</name><member>0,2000</member></group>
    <user><name>root</name><uid>0</uid></user>
    <user><name>apiuser</name><uid>2000</uid><apikeys><item><key>x</key></item></apikeys></user>
    <authserver><name>Local Database</name><type>local</type></authserver>
  </system>
  <interfaces>
    <wan><enable>1</enable><descr>WAN</descr></wan>
    <lan><enable>1</enable><descr>LAN</descr></lan>
    <opt1><enable>1</enable><descr>GUEST</descr></opt1>
    <opt2><descr>unused</descr></opt2>
  </interfaces>
  <filter>
    <rule><type>pass</type><interface>wan</interface><source><any/></source><destination><any/></destination><descr>temp test</descr></rule>
  </filter>
  <nat>
    <rule><interface>wan</interface><source><any/></source><destination><port>3389</port></destination><descr>rdp</descr></rule>
  </nat>
  <OPNsense>
    <Firewall><Alias><aliases><alias><name>nas_hosts</name><type>host</type></alias></aliases></Alias></Firewall>
    <Syslog><destinations/></Syslog>
    <IDS><general><enabled>0</enabled><ips>0</ips></general></IDS>
  </OPNsense>
</opnsense>
"""


def write_config(text=CONFIG):
    with open(os.environ['DURGAI_CONFIG_XML'], 'w') as fh:
        fh.write(text)


def reset():
    import shutil
    shutil.rmtree(os.path.join(dc.STATE, 'baseline'), ignore_errors=True)
    for f in (dc.STORE, dc.BLOCKS, dc.META, anomaly.DB, os.path.join(dc.STATE, 'state', 'anomaly.cursor'),
              anomaly.SCORER, anomaly.SCORER_PIN, os.environ['DURGAI_EVE']):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(f)


def ts(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f+0000')


def flow(src, dst, dport, start, out=1000, inn=1000, proto='TCP'):
    return json.dumps({'timestamp': ts(start + 1), 'event_type': 'flow', 'src_ip': src, 'dest_ip': dst,
                       'dest_port': dport, 'proto': proto,
                       'flow': {'start': ts(start), 'bytes_toserver': out, 'bytes_toclient': inn}}) + '\n'


def dnsq(src, name, t):
    return json.dumps({'timestamp': ts(t), 'event_type': 'dns', 'src_ip': src, 'dest_ip': '10.0.0.1',
                       'dns': {'version': 3, 'type': 'request', 'queries': [{'rrname': name, 'rrtype': 'A'}]}}) + '\n'


def tls(src, dst, ja4, sni, t):
    return json.dumps({'timestamp': ts(t), 'event_type': 'tls', 'src_ip': src, 'dest_ip': dst,
                       'tls': {'sni': sni, 'ja4': ja4}}) + '\n'


def eve(lines):
    with open(os.environ['DURGAI_EVE'], 'a') as fh:
        fh.writelines(lines)


def kinds(findings):
    return {f['facts']['detector'] for f in findings}


# =================================================================== phase 2
class TestAnomaly(unittest.TestCase):
    def setUp(self):
        reset()
        write_conf(mode='suggest', backend='none')
        cfg = dc.read_json(os.environ['DURGAI_CONF'], {})
        cfg['anomaly'] = {'enabled': '1', 'learning_days': '7', 'max_events': '200000',
                          'allow_domains': 'durg-fw.com', 'allow_nets': '10.9.0.0/16'}
        dc.write_json(os.environ['DURGAI_CONF'], cfg)
        self.cfg = dc.load_config()
        self.now = int(time.time())

    def test_beacon_detected_and_blockable(self):
        rnd = random.Random(1)
        eve([flow('10.0.0.5', '203.0.113.80', 443, self.now - 3000 + i * 60 + rnd.uniform(-1, 1)) for i in range(40)])
        found = anomaly.run(self.cfg, self.now)
        b = [f for f in found if f['facts']['detector'] == 'beacon']
        self.assertEqual(len(b), 1)
        self.assertEqual(b[0]['facts']['interval_s'], 60)
        self.assertEqual(b[0]['action'], {'type': 'block_ip', 'ip': '203.0.113.80', 'ttl_hours': 24})

    def test_irregular_ntp_and_allowlisted_are_quiet(self):
        rnd = random.Random(2)
        lines = [flow('10.0.0.5', '198.51.100.1', 443, self.now - 3000 + rnd.uniform(0, 3000)) for _ in range(40)]
        lines += [flow('10.0.0.5', '198.51.100.2', 123, self.now - 3000 + i * 64, proto='UDP') for i in range(40)]
        lines += [flow('10.9.1.1', '198.51.100.3', 443, self.now - 3000 + i * 60) for i in range(40)]
        lines += [tls('10.0.0.6', '198.51.100.4', 't13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb', 'updates.durg-fw.com', self.now)]
        lines += [flow('10.0.0.6', '198.51.100.4', 443, self.now - 3000 + i * 60) for i in range(40)]
        eve(lines)
        self.assertEqual(kinds(anomaly.run(self.cfg, self.now)), set())

    def test_dns_tunnel(self):
        rnd = random.Random(3)
        alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789'
        names = [''.join(rnd.choice(alphabet) for _ in range(40)) + '.t.evil-example.net' for _ in range(80)]
        names += ['www.example.com'] * 50 + ['mail%d.example.org' % i for i in range(70)]
        eve([dnsq('10.0.0.7', n, self.now) for n in names])
        d = [f for f in anomaly.run(self.cfg, self.now) if f['facts']['detector'] == 'dns']
        self.assertEqual(len(d), 1)
        self.assertEqual(d[0]['facts']['domain'], 'evil-example.net')
        self.assertIsNone(d[0]['action'])

    def test_scans(self):
        lines = [flow('10.0.0.8', '10.0.1.%d' % i, 445, self.now - 100) for i in range(1, 80)]
        lines += [flow('10.0.0.9', '10.0.2.2', p, self.now - 100) for p in range(1000, 1150)]
        eve(lines)
        found = [f['facts'].get('type') for f in anomaly.run(self.cfg, self.now) if f['facts']['detector'] == 'scan']
        self.assertEqual(sorted(found), ['ports', 'sweep'])

    def test_ja4_only_after_learning(self):
        eve([tls('10.0.0.5', '198.51.100.9', 't13d_first', 'a.example', self.now)])
        self.assertEqual(kinds(anomaly.run(self.cfg, self.now)), set())     # learning
        dc.update_meta(anomaly_started=self.now - 8 * 86400)
        eve([tls('10.0.0.5', '198.51.100.9', 't13d_first', 'a.example', self.now),
             tls('10.0.0.5', '198.51.100.9', 't13d_second', 'b.example', self.now)])
        found = [f for f in anomaly.run(self.cfg, self.now) if f['facts']['detector'] == 'ja4']
        self.assertEqual([f['facts']['ja4'] for f in found], ['t13d_second'])

    def test_exfil_against_baseline(self):
        dc.update_meta(anomaly_started=self.now - 30 * 86400)
        db = anomaly.open_db()
        for d in range(1, 11):
            day = anomaly.day_of(self.now - d * 86400)
            db.execute('INSERT INTO hostday VALUES (?,?,?,?)', ('10.0.0.5', day, 50_000_000 + d * 1_000_000, 10))
        db.commit()
        db.close()
        eve([flow('10.0.0.5', '203.0.113.99', 443, self.now - 600, out=3_000_000_000)])
        e = [f for f in anomaly.run(self.cfg, self.now) if f['facts']['detector'] == 'exfil']
        self.assertEqual(len(e), 1)
        self.assertGreaterEqual(e[0]['facts']['zscore'], 3)
        self.assertIn('203.0.113.99', e[0]['facts']['top_destinations'][0])

    def test_split_domain(self):
        self.assertEqual(anomaly.split_domain('a.b.example.co.in'), ('example.co.in', 'a.b'))
        self.assertEqual(anomaly.split_domain('x.example.com.'), ('example.com', 'x'))
        self.assertEqual(anomaly.split_domain('com'), (None, None))


class TestScorer(unittest.TestCase):
    def setUp(self):
        reset()

    def test_rejects_malformed(self):
        good = {'type': 'iforest', 'features': list(features.FEATURES), 'max_samples': 4, 'threshold': 0.6,
                'medians': [0] * len(features.FEATURES), 'mads': [1] * len(features.FEATURES),
                'trees': [{'l': [1, -1, -1], 'r': [2, -1, -1], 'f': [0, 0, 0], 't': [0.5, 0, 0], 'n': [4, 2, 2]}]}
        iforest.Forest(good, features.FEATURES)
        for bad in ({'features': ['x']}, {'threshold': 1.5},
                    {'trees': [{'l': [1, -1], 'r': [5, -1], 'f': [0, 0], 't': [0, 0], 'n': [2, 1]}]},
                    {'trees': [{'l': [0], 'r': [0], 'f': [0], 't': [0], 'n': [1]}]}):
            d = dict(good, **bad)
            with self.assertRaises((iforest.ScorerError, KeyError, ValueError)):
                f = iforest.Forest(d, features.FEATURES)
                f.score([0.0] * len(features.FEATURES))

    @unittest.skipUnless(importlib.util.find_spec('sklearn'), 'scikit-learn not installed')
    def test_parity_with_sklearn_and_pin(self):
        import numpy as np
        from sklearn.ensemble import IsolationForest
        import importlib
        train = importlib.import_module('train-anomaly')
        rng = np.random.default_rng(0)
        X = rng.normal(size=(3000, len(features.FEATURES)))
        model = IsolationForest(n_estimators=50, max_samples=256, random_state=0).fit(X)
        data = train.export(model, X, 0.995)
        forest = iforest.Forest(data, features.FEATURES)
        Y = rng.normal(size=(200, len(features.FEATURES))) * 2
        ref = -model.score_samples(Y)
        ours = np.array([forest.score(list(y)) for y in Y])
        self.assertLess(float(np.max(np.abs(ref - ours))), 1e-6)

        # pinned scorer is used by the anomaly run; a tampered one is ignored
        os.makedirs(dc.MODELS, exist_ok=True)
        raw = json.dumps(data).encode()
        with open(anomaly.SCORER, 'wb') as fh:
            fh.write(raw)
        with open(anomaly.SCORER_PIN, 'w') as fh:
            fh.write(__import__('hashlib').sha256(raw).hexdigest())
        f, state = anomaly.load_scorer()
        self.assertEqual(state, 'loaded')
        with open(anomaly.SCORER, 'ab') as fh:
            fh.write(b' ')
        f, state = anomaly.load_scorer()
        self.assertIsNone(f)
        self.assertIn('pin', state)


# =================================================================== phase 3
class TestRules(unittest.TestCase):
    def setUp(self):
        write_config()
        self.ctx = dc.config_context()

    def rule(self, **kw):
        r = {'action': 'block', 'interface': 'opt1', 'direction': 'in', 'ipprotocol': 'inet',
             'protocol': 'any', 'source_net': 'opt1', 'source_port': '', 'destination_net': 'lan',
             'destination_port': '', 'log': True, 'description': 'guest to lan'}
        r.update(kw)
        return r

    def test_out_rule_from_own_network_becomes_in(self):
        r, w = rules.validate_rule(self.rule(direction='out'), self.ctx)
        self.assertEqual(r['direction'], 'in')
        self.assertTrue(any('Direction changed' in x for x in w), w)
        r, w = rules.validate_rule(self.rule(direction='out', source_net='any'), self.ctx)
        self.assertEqual(r['direction'], 'out')                 # not from its own network: left alone

    def test_schema_bounds_free_text(self):
        self.assertEqual(rules.LLM_SCHEMA['properties']['explanation']['maxLength'], 300)
        self.assertEqual(rules.LLM_SCHEMA['properties']['questions']['maxItems'], 3)

    def test_context(self):
        self.assertEqual(set(self.ctx['interfaces']), {'wan', 'lan', 'opt1'})   # opt2 not enabled
        self.assertIn('nas_hosts', self.ctx['aliases'])

    def test_valid_and_normalised(self):
        r, w = rules.validate_rule(self.rule(protocol='TCP', destination_net='nas_hosts',
                                             destination_port='873', source_net='10.20.1.5'), self.ctx)
        self.assertEqual((r['destination_net'], r['destination_port'], r['source_net']), ('nas_hosts', '873', '10.20.1.5'))
        self.assertEqual(w, [])

    def test_refusals(self):
        for bad in ({'interface': 'opt2'}, {'destination_net': 'made_up_alias'}, {'destination_port': '22'},
                    {'protocol': 'TCP', 'destination_port': '99999'}, {'description': '<script>'},
                    {'action': 'allow'}, {'extra': 1}, {'source_net': '10.0.0.0/33'}):
            with self.assertRaises(rules.RuleError, msg=str(bad)):
                rules.validate_rule(self.rule(**bad), self.ctx)

    def test_warnings(self):
        _, w = rules.validate_rule(self.rule(action='pass', interface='wan', source_net='any', destination_net='any'),
                                   self.ctx)
        self.assertTrue(any('ANY internet' in x for x in w))
        self.assertTrue(any('management' in x for x in w) or any('every protocol' in x for x in w))


class TestAssistant(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs(os.path.dirname(dc.SOCKET), exist_ok=True)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(dc.SOCKET)
        cls.srv = UnixHTTPServer(dc.SOCKET, MockLlama)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.created = os.path.join(TMP, 'created.json')
        fake = os.path.join(TMP, 'rule_create')
        with open(fake, 'w') as fh:
            fh.write('#!/bin/sh\ncp "$1" %s\necho \'{"status":"ok","uuid":"u-1"}\'\n' % cls.created)
        os.chmod(fake, stat.S_IRWXU)
        suggestions.RULE_CREATE = fake

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        os.unlink(dc.SOCKET)

    def setUp(self):
        reset()
        write_config()
        write_conf(mode='suggest', backend='local')

    def test_draft_and_create_disabled(self):
        MockLlama.rule_reply = {'rule': {'action': 'block', 'interface': 'opt1', 'direction': 'in',
                                         'ipprotocol': 'inet', 'protocol': 'any', 'source_net': 'opt1',
                                         'source_port': '', 'destination_net': 'lan', 'destination_port': '',
                                         'log': True, 'description': 'guest to lan'},
                                'explanation': 'Blocks guests from the LAN.', 'questions': []}
        req = 'block the guest VLAN from reaching the LAN'
        b64 = base64.urlsafe_b64encode(req.encode()).decode().rstrip('=')
        res = run_cli(rule_assistant, 'draft', b64, 'root')
        self.assertEqual(res['status'], 'ok', res)
        self.assertIn('schema', MockLlama.seen[-1]['response_format'])
        self.assertIn('opt1 (GUEST)', MockLlama.seen[-1]['messages'][1]['content'])
        r = run_cli(suggestions, 'approve', res['id'], 'root')
        self.assertEqual(r['status'], 'ok', r)
        self.assertIn('DISABLED', r['message'])
        self.assertEqual(json.load(open(self.created))['destination_net'], 'lan')

    def test_cut_off_explanation_ends_at_a_sentence(self):
        MockLlama.rule_reply = {'rule': {'action': 'block', 'interface': 'opt1', 'direction': 'in',
                                         'ipprotocol': 'inet', 'protocol': 'any', 'source_net': 'opt1',
                                         'source_port': '', 'destination_net': 'lan', 'destination_port': '',
                                         'log': True, 'description': 'guest to lan'},
                                'explanation': 'Blocks guests from the LAN. The rule is evaluated on the gu',
                                'questions': []}
        b64 = base64.urlsafe_b64encode(b'block guests from lan').decode().rstrip('=')
        res = run_cli(rule_assistant, 'draft', b64, 'root')
        self.assertEqual(res['explanation'], 'Blocks guests from the LAN.')

    def test_invented_alias_is_refused(self):
        MockLlama.rule_reply = {'rule': {'action': 'pass', 'interface': 'lan', 'direction': 'in',
                                         'ipprotocol': 'inet', 'protocol': 'TCP', 'source_net': 'lan',
                                         'source_port': '', 'destination_net': 'all_servers',
                                         'destination_port': '22', 'log': True, 'description': 'x'},
                                'explanation': '', 'questions': ['Which servers?']}
        b64 = base64.urlsafe_b64encode(b'let lan ssh to all servers').decode()
        res = run_cli(rule_assistant, 'draft', b64, 'root')
        self.assertEqual(res['status'], 'error')
        self.assertEqual(res['questions'], ['Which servers?'])

    def test_rule_revalidated_at_approval(self):
        MockLlama.rule_reply = {'rule': {'action': 'block', 'interface': 'opt1', 'direction': 'in',
                                         'ipprotocol': 'inet', 'protocol': 'any', 'source_net': 'nas_hosts',
                                         'source_port': '', 'destination_net': 'any', 'destination_port': '',
                                         'log': True, 'description': 'y'}, 'explanation': '', 'questions': []}
        res = run_cli(rule_assistant, 'draft', base64.urlsafe_b64encode(b'block nas hosts on guest').decode(), 'root')
        self.assertEqual(res['status'], 'ok')
        write_config(CONFIG.replace('<name>nas_hosts</name>', '<name>renamed</name>'))   # alias gone
        r = run_cli(suggestions, 'approve', res['id'], 'root')
        self.assertEqual(r['status'], 'error')
        self.assertIn('refused', r['message'])

    def test_bad_input(self):
        self.assertEqual(run_cli(rule_assistant, 'draft', 'not base64 !', 'root')['status'], 'error')
        self.assertEqual(run_cli(rule_assistant, 'draft', 'YWJj', 'ro ot')['status'], 'error')


# =================================================================== phase 4
class TestAudit(unittest.TestCase):
    def setUp(self):
        reset()
        write_conf(mode='suggest')
        self.cfg = dc.load_config()

    def checks(self):
        return {f['facts']['check'] for f in audit.run(self.cfg, ET.fromstring(CONFIG_NOW[0]))}

    def test_findings_and_resolution(self):
        CONFIG_NOW[0] = CONFIG
        found = self.checks()
        for c in ('ssh_root', 'ssh_password', 'ssh_all_ifaces', 'gui_http', 'gui_timeout', 'console_menu',
                  'mfa_missing', 'apikey_noexpiry_apiuser', 'apikey_admin_apiuser', 'syslog_remote',
                  'ntp_public', 'ids_off', 'wan_any_any', 'wan_mgmt', 'wan_nolog', 'nat_risky', 'ai_block_rule'):
            self.assertIn(c, found)
        # fix SSH root login -> that finding resolves itself, the rest stay pending
        CONFIG_NOW[0] = CONFIG.replace('<permitrootlogin>1</permitrootlogin>', '')
        self.assertNotIn('ssh_root', self.checks())
        store = {s['facts']['check']: s['status'] for s in dc.read_json(dc.STORE, {})['items']}
        self.assertEqual(store['ssh_root'], 'resolved')
        self.assertEqual(store['gui_http'], 'pending')
        # broken again -> reopened
        CONFIG_NOW[0] = CONFIG
        self.checks()
        store = {s['facts']['check']: s['status'] for s in dc.read_json(dc.STORE, {})['items']}
        self.assertEqual(store['ssh_root'], 'pending')

    def test_clean_config_is_quiet(self):
        CONFIG_NOW[0] = """<opnsense><system>
          <ssh><enabled>enabled</enabled><interfaces>lan</interfaces></ssh>
          <webgui><protocol>https</protocol><session_timeout>20</session_timeout><authmode>TOTP</authmode></webgui>
          <disableconsolemenu>1</disableconsolemenu><timeservers>10.0.0.1</timeservers>
          <authserver><name>TOTP</name><type>totp</type></authserver></system>
          <interfaces><wan><enable>1</enable></wan><lan><enable>1</enable></lan></interfaces>
          <filter><rule><type>block</type><interface>wan</interface><source><network>durg_ai_block</network></source>
            <destination><any/></destination><log/></rule></filter>
          <OPNsense><Firewall><Alias><aliases><alias><name>durg_ai_block</name><type>external</type></alias>
          </aliases></Alias></Firewall><Syslog><destinations><destination><enabled>1</enabled>
          <transport>tls4</transport></destination></destinations></Syslog>
          <IDS><general><enabled>1</enabled><ips>1</ips></general></IDS></OPNsense></opnsense>"""
        self.assertEqual(self.checks(), set())


CONFIG_NOW = [CONFIG]

if __name__ == '__main__':
    unittest.main()
