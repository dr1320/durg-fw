#!/usr/local/bin/python3
"""
Copyright (C) 2026 DURG Networks
All rights reserved. BSD 2-Clause.

"Explain with AI" on the Intrusion Detection alert details: the GUI sends the
alert's fields, base64url-encoded JSON, and gets back a short explanation.
Read-only: nothing is stored as a suggestion and nothing changes. The alert
fields are attacker-influenced; only the listed fields are kept, each is
cleaned and length-limited, and they reach the model as data (llm.explain).

  explain.py alert <base64url json>
"""

import base64
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import durgai_common as dc  # noqa: E402
import llm  # noqa: E402

B64_RE = re.compile(r'^[A-Za-z0-9_\-]{4,4000}={0,2}$')
FIELDS = ('timestamp', 'alert', 'alert_sid', 'alert_action', 'proto', 'src_ip', 'src_port', 'dest_ip',
          'dest_port', 'in_iface', 'app_proto', 'direction', 'category', 'severity',
          'flow.pkts_toserver', 'flow.pkts_toclient', 'flow.bytes_toserver', 'flow.bytes_toclient', 'flow.start',
          'http.hostname', 'http.url', 'http.http_user_agent', 'http.http_method', 'http.status',
          'tls.sni', 'tls.subject', 'tls.issuerdn', 'tls.version', 'dns.query', 'dns.rrname', 'dns.rrtype')
RULES_DIR = '/usr/local/etc/suricata/rules'
# metadata keys of the signature that help the explanation (ET / DURG rule metadata)
RULE_META = ('signature_severity', 'confidence', 'attack_target', 'mitre_tactic_name', 'mitre_technique_name',
             'durg_category', 'durg_app', 'deployment', 'affected_product')
SID_RE = re.compile(r'^[0-9]{1,10}$')


def facts_from(raw):
    out = {}
    if not isinstance(raw, dict):
        return out
    for f in FIELDS:
        v = raw.get(f)
        if isinstance(v, (str, int, float)) and str(v).strip() != '':
            out[f] = dc.clean_text(str(v), 200)
    return out


def rule_facts(sid, rules_dir=RULES_DIR):
    """Facts about the signature itself, from the installed rule files (vendor data, not traffic): class type,
    severity, confidence, target, MITRE tactic/technique, DURG category/app. Empty when not found."""
    sid = str(sid or '')
    if not SID_RE.match(sid) or not os.path.isdir(rules_dir):
        return {}
    needle = 'sid:%s;' % sid
    for name in sorted(os.listdir(rules_dir)):
        if not name.endswith('.rules'):
            continue
        try:
            with open(os.path.join(rules_dir, name), errors='replace') as fh:
                for line in fh:
                    if needle in line and not line.lstrip().startswith('#'):
                        return _parse_rule(line, name)
        except OSError:
            continue
    return {}


def _parse_rule(line, name):
    out = {'rule.set': name[:-6]}
    m = re.search(r'classtype:\s*([^;]+);', line)
    if m:
        out['rule.classtype'] = m.group(1).strip()
    m = re.search(r'metadata:\s*([^;]+);', line)
    if m:
        seen = {}
        for item in m.group(1).split(','):
            kv = item.strip().split(None, 1)
            if len(kv) == 2 and kv[0] in RULE_META and kv[0] not in seen:
                seen[kv[0]] = kv[1]
        for k, v in seen.items():
            out['rule.' + k] = v
    return {k: dc.clean_text(str(v), 120) for k, v in out.items()}


def main(argv):
    if len(argv) != 3 or argv[1] != 'alert' or not B64_RE.match(argv[2]):
        print(json.dumps({'status': 'error', 'message': 'usage'}))
        return 0
    try:
        raw = json.loads(base64.urlsafe_b64decode(argv[2] + '=' * (-len(argv[2]) % 4)).decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        print(json.dumps({'status': 'error', 'message': 'bad request encoding'}))
        return 0
    cfg = dc.load_config()
    if not cfg['enabled']:
        print(json.dumps({'status': 'error', 'message': 'DURG AI is disabled (AI: Settings)'}))
        return 0
    if not llm.available(cfg):
        print(json.dumps({'status': 'error', 'message': 'no language model available (AI: Settings)'}))
        return 0
    facts = facts_from(raw)
    facts.update(rule_facts(facts.get('alert_sid')))
    if 'alert' not in facts:
        print(json.dumps({'status': 'error', 'message': 'no alert signature in the request'}))
        return 0
    with dc.run_once('explain') as ok:
        if not ok:
            print(json.dumps({'status': 'error', 'message': 'the model is busy with another explanation; try again'}))
            return 0
        text = llm.explain(cfg, 'alert', facts)
    if not text:
        print(json.dumps({'status': 'error', 'message': 'the model gave no answer'}))
        return 0
    print(json.dumps({'status': 'ok', 'explanation': text, 'model_text': True}))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
