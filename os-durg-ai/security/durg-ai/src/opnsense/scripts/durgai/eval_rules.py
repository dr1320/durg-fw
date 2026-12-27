#!/usr/local/bin/python3
"""
Copyright (C) 2026 DURG Networks
All rights reserved. BSD 2-Clause.

Rule-assistant accuracy test. Runs the fixed requests in eval_rules.json
through the same path as the GUI (model draft -> intent check -> validator)
against a FIXED test context (interfaces lan/wan/opt1/opt2 and three aliases),
so results do not depend on this unit's configuration and nothing is stored
as a suggestion or changes the firewall.

Two scores are kept:
  final       - what the administrator sees (model + intent check + validator)
  model only  - the model's raw draft through the validator alone

  eval_rules.py start    run in the background (one at a time)
  eval_rules.py status   last / current result (JSON)
  eval_rules.py run      run in the foreground (used by start, and by the build test)
"""

import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import durgai_common as dc  # noqa: E402
import rule_assistant  # noqa: E402
import rules  # noqa: E402

CASES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'eval_rules.json')
RESULT = os.path.join(dc.STATE, 'eval.json')
MAX_FAILURES = 40


def load_cases():
    with open(CASES) as fh:
        data = json.load(fh)
    c = data['context']
    ctx = {'interfaces': dict(c['interfaces']), 'aliases': set(c['aliases']), 'gui_port': c.get('gui_port', '443')}
    return ctx, data['cases']


def matches(rule, expect):
    """-> list of fields that differ."""
    bad = []
    for k, want in expect.items():
        got = rule.get(k) if rule else None
        ok = got in want if isinstance(want, list) else got == want
        if not ok:
            bad.append(k)
    return bad


def model_name():
    try:
        with open(os.path.join(dc.MODELS, 'active.sha256')) as fh:
            sha = fh.read().split()[0]
        with open(os.path.join(dc.MODELS, sha + '.manifest')) as fh:
            kv = dict(line.strip().split('=', 1) for line in fh if '=' in line)
        return '%s %s' % (kv.get('name', '?'), kv.get('version', ''))
    except (OSError, IndexError, ValueError):
        return 'unknown'


def write(res):
    dc.write_json(RESULT, res)


def run():
    cfg = dc.load_config()
    if not cfg['enabled']:
        return {'status': 'error', 'message': 'DURG AI is disabled'}
    ctx, cases = load_cases()
    res = {'status': 'running', 'started': int(time.time()), 'finished': 0, 'model': model_name(),
           'total': len(cases), 'done': 0, 'passed': 0, 'passed_model_only': 0,
           'companion_expected': sum(1 for c in cases if c.get('companion')), 'companion_ok': 0,
           'corrected': 0, 'errors': 0, 'avg_seconds': 0, 'failures': []}
    write(res)
    secs = 0.0
    for case in cases:
        t0 = time.time()
        out = rule_assistant.make_draft(case['request'], cfg, ctx)
        secs += time.time() - t0
        res['done'] += 1
        if out.get('status') != 'ok':
            res['errors'] += 1
            bad, got = ['(no rule: %s)' % dc.clean_text(out.get('message'), 120)], None
        else:
            got = out['rule']
            bad = matches(got, case['expect'])
            if out.get('notes'):
                res['corrected'] += 1
            want_comp = bool(case.get('companion'))
            if want_comp and 'companion' in out:
                res['companion_ok'] += 1
            elif want_comp:
                bad.append('(no block-the-rest rule)')
            elif 'companion' in out:
                bad.append('(unexpected block-the-rest rule)')
            try:
                raw, _w = rules.validate_rule(dict(out.get('model_rule') or {}), ctx)
                if not matches(raw, case['expect']):
                    res['passed_model_only'] += 1
            except rules.RuleError:
                pass
        if not bad:
            res['passed'] += 1
        elif len(res['failures']) < MAX_FAILURES:
            res['failures'].append({'request': case['request'], 'fields': bad,
                                    'got': {k: got.get(k) for k in case['expect']} if got else None,
                                    'expected': case['expect']})
        res['avg_seconds'] = round(secs / res['done'], 1)
        write(res)
    res['status'] = 'done'
    res['finished'] = int(time.time())
    write(res)
    dc.log('rule assistant test: %d/%d passed (model only %d), model %s' %
           (res['passed'], res['total'], res['passed_model_only'], res['model']))
    return res


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ''
    if cmd == 'status':
        print(json.dumps(dc.read_json(RESULT, {'status': 'none'})))
    elif cmd == 'start':
        with dc.run_once('eval') as ok:
            if not ok:
                print(json.dumps({'status': 'error', 'message': 'a test is already running'}))
                return 0
        subprocess.Popen([sys.executable, os.path.abspath(__file__), 'run'], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        print(json.dumps({'status': 'ok', 'message': 'started'}))
    elif cmd == 'run':
        with dc.run_once('eval') as ok:
            if not ok:
                print(json.dumps({'status': 'error', 'message': 'a test is already running'}))
                return 0
            print(json.dumps(run()))
    else:
        print(json.dumps({'status': 'error', 'message': 'usage: eval_rules.py start | status | run'}))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
