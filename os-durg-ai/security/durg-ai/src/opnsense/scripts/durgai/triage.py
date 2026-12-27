#!/usr/local/bin/python3
"""
Copyright (C) 2026 DURG Networks
All rights reserved. BSD 2-Clause.

Phase 1 - alert triage: read new Suricata alerts from eve.json, group them,
score the groups deterministically, and ask the model for a short plain-text
explanation of the top groups.

The model only ever writes the "explanation" text. Whether a suggestion
carries an action is decided by score_group()/propose_action() below - code
that can be reviewed and tested - never by model output.
"""

import math
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import durgai_common as dc  # noqa: E402
import llm  # noqa: E402

LLM_BUDGET = 200          # seconds per run, so a run never overlaps the next
SEV_BASE = {1: 60, 2: 35, 3: 15, 4: 5}


def is_app_detection(a):
    """Layer 7 application detection (DURG-FW application rules): a policy event that the
    status summary, the reports and the per-application Alert/Block setting handle, not a threat."""
    md = a.get('metadata')
    if isinstance(md, dict) and ('durg_app' in md or 'durg_category' in md):
        return True
    sig = str(a.get('signature') or '')
    return sig.startswith('DURG-FW APP ') or sig.startswith('OPN_')


def group_alerts(alerts):
    groups = {}
    for ev in alerts:
        a = ev.get('alert')
        if not isinstance(a, dict) or is_app_detection(a):
            continue
        try:
            sid = int(a.get('signature_id', 0))
            sev = int(a.get('severity', 3))
        except (TypeError, ValueError):
            continue
        src = dc.clean_text(ev.get('src_ip'), 64)
        key = (sid, src)
        g = groups.get(key)
        if g is None:
            g = groups[key] = {
                'sid': sid,
                'signature': dc.clean_text(a.get('signature'), 200),
                'category': dc.clean_text(a.get('category'), 100),
                'severity': min(max(sev, 1), 4),
                'src_ip': src,
                'dest_ips': [],
                'dest_ports': [],
                'proto': dc.clean_text(ev.get('proto'), 10),
                'app_proto': dc.clean_text(ev.get('app_proto'), 20),
                'actions': [],
                'count': 0,
                'first': dc.clean_text(ev.get('timestamp'), 40),
                'last': '',
            }
        g['count'] += 1
        g['last'] = dc.clean_text(ev.get('timestamp'), 40)
        dst = dc.clean_text(ev.get('dest_ip'), 64)
        if dst and dst not in g['dest_ips'] and len(g['dest_ips']) < 20:
            g['dest_ips'].append(dst)
        port = ev.get('dest_port')
        if isinstance(port, int) and port not in g['dest_ports'] and len(g['dest_ports']) < 20:
            g['dest_ports'].append(port)
        act = dc.clean_text(a.get('action'), 10)
        if act and act not in g['actions']:
            g['actions'].append(act)
    return list(groups.values())


def score_group(g):
    """0-100. Deliberately simple and explainable."""
    score = SEV_BASE.get(g['severity'], 5)
    score += min(25, 6 * math.log2(g['count'] + 1))
    score += min(10, 2 * len(g['dest_ips']))
    if 'blocked' in g['actions']:
        score -= 10                      # already dropped by IPS
    return int(max(0, min(100, round(score))))


def propose_action(g, score, cfg):
    if cfg['mode'] != 'suggest':
        return None
    if g['severity'] != 1 or score < 80 or g['actions'] == ['blocked']:
        return None
    action, _why = dc.validate_action(
        {'type': 'block_ip', 'ip': g['src_ip'], 'ttl_hours': cfg['block_ttl_hours']}, cfg)
    return action


def explain_top(suggestions, cfg, kind):
    """Ask the model about the highest-scoring suggestions that have no
    explanation yet. Shared by triage and anomaly detection."""
    if cfg['max_explain'] <= 0 or not llm.available(cfg):
        return
    store = dc.read_json(dc.STORE, {'items': []})
    explained = {s['id'] for s in store.get('items', []) if s.get('explanation')}
    deadline = time.monotonic() + LLM_BUDGET
    todo = sorted((s for s in suggestions if s['id'] not in explained and not s.get('explanation')),
                  key=lambda s: s['score'], reverse=True)[:cfg['max_explain']]
    for s in todo:
        if time.monotonic() > deadline:
            break
        text = llm.explain(cfg, kind, s['facts'])
        if text:
            s['explanation'] = text


def run(cfg):
    alerts = dc.read_eve('alerts', ('alert',), cfg['max_alerts'])
    groups = group_alerts(alerts)
    suggestions = []
    for g in groups:
        score = score_group(g)
        suggestions.append({
            'id': dc.suggestion_id('alert_group', g['sid'], g['src_ip']),
            'kind': 'alert_group',
            'source': 'local',
            'severity': g['severity'],
            'score': score,
            'title': g['signature'] or ('SID %d' % g['sid']),
            'facts': g,
            'action': propose_action(g, score, cfg),
        })
    explain_top(suggestions, cfg, 'alert_group')
    with dc.locked():
        added = dc.merge_suggestions(suggestions)
        meta = dc.read_json(dc.META, {})
        meta['last_triage'] = int(time.time())
        dc.write_json(dc.META, meta)
    if alerts:
        dc.log('triage: %d alerts, %d groups, %d new suggestions' % (len(alerts), len(groups), added))
    return added


def main():
    cfg = dc.load_config()
    if not cfg['enabled']:
        return 0
    with dc.run_once('triage') as ok:
        if ok:
            run(cfg)
    return 0


if __name__ == '__main__':
    sys.exit(main())
