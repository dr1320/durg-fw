#!/usr/local/bin/python3
"""
Copyright (C) 2026 DURG Networks
All rights reserved. BSD 2-Clause.

The only code path that changes anything on the firewall.

  suggestions.py list | summary | show <id>
  suggestions.py approve <id> <user> | reject <id> <user>
  suggestions.py sync          expire approved blocks, re-assert active ones

Approve re-validates the action against the CURRENT settings (mode, protected
networks, limits) - a suggestion that was valid when created but no longer
is, is refused. Action types: block_ip (pf table, with expiry) and create_rule
(a DISABLED firewall rule via rule_create.php).
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import durgai_common as dc  # noqa: E402

PFCTL = '/sbin/pfctl'
RULE_CREATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'rule_create.php')
ID_RE = re.compile(r'^[a-f0-9]{16,64}$')
USER_RE = re.compile(r'^[A-Za-z0-9._@\-]{1,64}$')
LIST_FIELDS = ('id', 'time', 'kind', 'severity', 'score', 'title', 'status', 'source')


def out(obj):
    print(json.dumps(obj))
    return 0


def items():
    return dc.read_json(dc.STORE, {'items': []}).get('items', [])


def pf(table, verb, addrs):
    if not addrs:
        return True, ''
    proc = subprocess.run([PFCTL, '-t', table, '-T', verb] + list(addrs),
                          capture_output=True, text=True, timeout=30)
    return proc.returncode == 0, (proc.stderr or '').strip()


def alias_exists(name):
    root = dc.config_root()
    if root is None:
        return False
    for alias in root.iter('alias'):
        if alias.findtext('name') == name and alias.findtext('type') == 'external':
            return True
    return False


# ------------------------------------------------------------------ queries
def cmd_list(kind=None):
    rows = []
    for s in items():
        if kind and s.get('kind') != kind:
            continue
        row = {k: s.get(k, '') for k in LIST_FIELDS}
        row['action'] = dc.action_summary(s.get('action'))
        rows.append(row)
    return out({'status': 'ok', 'items': rows})


def cmd_show(sid):
    if not ID_RE.match(sid or ''):
        return out({'status': 'error', 'message': 'invalid id'})
    for s in items():
        if s.get('id') == sid:
            return out({'status': 'ok', 'item': s})
    return out({'status': 'error', 'message': 'not found'})


def cmd_summary():
    all_items = items()
    pending = [s for s in all_items if s.get('status') == 'pending']
    top = sorted(pending, key=lambda s: s.get('score', 0), reverse=True)[:5]
    now = int(time.time())
    blocks = dc.read_json(dc.BLOCKS, {}).get('blocks', {})
    meta = dc.read_json(dc.META, {})
    return out({
        'status': 'ok',
        'pending': len(pending),
        'active_blocks': sum(1 for b in blocks.values() if b.get('expires', 0) > now),
        'last_triage': meta.get('last_triage', 0),
        'last_fetch': meta.get('last_fetch', 0),
        'last_audit': meta.get('last_audit', 0),
        'audit_open': meta.get('audit_open', 0),
        'pending_by_kind': {k: sum(1 for s in pending if s.get('kind') == k) for k in dc.KINDS},
        'top': [{k: s.get(k, '') for k in ('id', 'severity', 'title', 'status')} for s in top],
    })


# ---------------------------------------------------------------- decisions
def cmd_decide(verb, sid, user):
    if not ID_RE.match(sid or ''):
        return out({'status': 'error', 'message': 'invalid id'})
    if not USER_RE.match(user or ''):
        return out({'status': 'error', 'message': 'invalid user'})
    cfg = dc.load_config()
    with dc.locked():
        store = dc.read_json(dc.STORE, {'items': []})
        s = next((x for x in store.get('items', []) if x.get('id') == sid), None)
        if s is None:
            return out({'status': 'error', 'message': 'not found'})
        if s.get('status') != 'pending':
            return out({'status': 'error', 'message': 'already %s' % s.get('status')})

        warning = ''
        if verb == 'approve' and s.get('action'):
            if not cfg['enabled'] or (cfg['mode'] != 'suggest' and s['action'].get('type') != 'promote_model'):
                return out({'status': 'error', 'message': 'actions need Mode = Suggest'})
            action, why = dc.validate_action(s['action'], cfg)
            if action is None:
                dc.audit('REFUSED approve of %s by %s: %s' % (sid, user, why))
                return out({'status': 'error', 'message': 'refused: %s' % why})
            ok, msg = apply_action(action, sid, user, cfg)
            if not ok:
                dc.audit('FAILED approve of %s by %s: %s' % (sid, user, msg))
                return out({'status': 'error', 'message': msg})
            if action['type'] in ('create_rule', 'promote_model'):
                warning = msg
            elif not alias_exists(cfg['block_alias']):
                warning = ('IP added to table %s, but no External alias of that name exists: '
                           'create it and a block rule, or nothing is blocked.' % cfg['block_alias'])

        if verb == 'reject' and s.get('kind') == 'model_update':
            import baseline
            reg = baseline.registry()
            baseline.drop_challenger(reg, user, int(time.time()))
            baseline.save_registry(reg)
        s['status'] = 'approved' if verb == 'approve' else 'rejected'
        s['decided_by'] = user
        s['decided_at'] = int(time.time())
        dc.write_json(dc.STORE, store)

    dc.audit('%s suggestion %s (%s) by %s%s' % (
        s['status'].upper(), sid, dc.clean_text(s.get('title'), 120), user,
        (': ' + dc.action_summary(s.get('action'))) if verb == 'approve' and s.get('action') else ''))
    res = {'status': 'ok', 'result': s['status']}
    if warning:
        res['message'] = warning
    return out(res)


def apply_action(action, sid, user, cfg):
    """Caller holds the lock. -> (ok, message)"""
    if action['type'] == 'create_rule':
        return create_rule(action['rule'])
    if action['type'] == 'promote_model':
        import baseline
        reg = baseline.registry()
        ok, msg = baseline.promote(reg, action['version'], user, int(time.time()))
        if ok:
            baseline.save_registry(reg)
        return ok, msg
    if action['type'] != 'block_ip':
        return False, 'unknown action type'
    data = dc.read_json(dc.BLOCKS, {'blocks': {}})
    blocks = data.setdefault('blocks', {})
    now = int(time.time())
    active = {ip: b for ip, b in blocks.items() if b.get('expires', 0) > now}
    if action['ip'] not in active and len(active) >= cfg['max_blocks']:
        return False, 'maximum active blocks (%d) reached' % cfg['max_blocks']
    ok, err = pf(cfg['block_alias'], 'add', [action['ip']])
    if not ok:
        return False, 'pfctl failed: %s' % dc.clean_text(err, 200)
    blocks[action['ip']] = {'expires': now + 3600 * action['ttl_hours'], 'id': sid, 'by': user, 'at': now}
    dc.write_json(dc.BLOCKS, data)
    return True, ''


def create_rule(rule):
    """The rule is created DISABLED by rule_create.php (MVC filter model)."""
    with tempfile.NamedTemporaryFile('w', dir=dc.STATE, prefix='.rule-', suffix='.json', delete=False) as fh:
        json.dump(rule, fh)
        path = fh.name
    try:
        proc = subprocess.run([RULE_CREATE, path], capture_output=True, text=True, timeout=60)
    finally:
        os.unlink(path)
    try:
        res = json.loads(proc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return False, 'rule_create failed: %s' % dc.clean_text(proc.stderr, 200)
    if res.get('status') != 'ok':
        return False, dc.clean_text(res.get('message', 'rule_create failed'), 300)
    return True, ('Rule created DISABLED (description "DURG AI draft: ..."). Review it in Firewall: Rules '
                  'and enable it there.')


def cmd_sync():
    cfg = dc.load_config()
    now = int(time.time())
    with dc.locked():
        data = dc.read_json(dc.BLOCKS, {'blocks': {}})
        blocks = data.setdefault('blocks', {})
        expired = [ip for ip, b in blocks.items() if b.get('expires', 0) <= now]
        # an address that became protected since approval is released too
        released = [ip for ip, b in blocks.items() if ip not in expired and dc.ip_ok_to_block(ip, cfg)]
        for ip in expired + released:
            del blocks[ip]
        pf(cfg['block_alias'], 'delete', expired + released)
        if cfg['enabled']:
            pf(cfg['block_alias'], 'add', list(blocks))
        else:
            pf(cfg['block_alias'], 'delete', list(blocks))
        dc.write_json(dc.BLOCKS, data)
    for ip in expired:
        dc.audit('block of %s expired' % ip)
    for ip in released:
        dc.audit('block of %s released: address is now protected' % ip)
    return 0


def main(argv):
    if len(argv) < 2:
        return out({'status': 'error', 'message': 'usage'})
    cmd = argv[1]
    if cmd == 'list':
        return cmd_list(argv[2] if len(argv) == 3 and argv[2] in dc.KINDS else None)
    if cmd == 'summary':
        return cmd_summary()
    if cmd == 'show' and len(argv) == 3:
        return cmd_show(argv[2])
    if cmd in ('approve', 'reject') and len(argv) == 4:
        return cmd_decide(cmd, argv[2], argv[3])
    if cmd == 'sync':
        return cmd_sync()
    return out({'status': 'error', 'message': 'usage'})


if __name__ == '__main__':
    sys.exit(main(sys.argv))
