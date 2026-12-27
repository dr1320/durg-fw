"""
Copyright (C) 2026 DURG Networks
All rights reserved. BSD 2-Clause.

Shared helpers for the DURG AI scripts: configuration, the locked suggestion
store, eve.json reading, config.xml access, action validation and syslog.

Trust model
-----------
* Everything read from eve.json, and everything a model writes, is untrusted.
  It is cleaned with clean_text() before it is stored, and the GUI renders it
  as text only.
* Actions are produced only by deterministic code (triage/anomaly scoring),
  by the rule assistant's strict validator (rules.py) or by a signed remote
  bundle, and only the action types in ACTION_TYPES exist.
* An action is applied only by suggestions.py approve, after re-validation
  against the configuration as it is at that moment.
"""

import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import syslog
import tempfile
import time
import xml.etree.ElementTree as ET

CONF = os.environ.get('DURGAI_CONF', '/usr/local/etc/durgai/durgai.json')
STATE = os.environ.get('DURGAI_STATE', '/var/db/durg-ai')
EVE = os.environ.get('DURGAI_EVE', '/var/log/suricata/eve.json')
CONFIG_XML = os.environ.get('DURGAI_CONFIG_XML', '/conf/config.xml')
STORE = os.path.join(STATE, 'suggestions.json')
BLOCKS = os.path.join(STATE, 'blocks.json')
META = os.path.join(STATE, 'meta.json')
LOCK = os.path.join(STATE, '.lock')
SOCKET = os.path.join(STATE, 'run', 'llama.sock')
MODELS = os.path.join(STATE, 'models')

MAX_STORE = 2000
ACTION_TYPES = ('block_ip', 'create_rule', 'promote_model')
KINDS = ('alert_group', 'anomaly', 'rule_draft', 'config_audit', 'model_update')
_CTRL = re.compile(r'[\x00-\x08\x0b-\x1f\x7f-\x9f  ‪-‮⁦-⁩]')


def log(msg, prio=syslog.LOG_NOTICE, facility=syslog.LOG_DAEMON):
    syslog.openlog('durg-ai', 0, facility)
    syslog.syslog(prio, clean_text(msg, 900))


def audit(msg):
    """Approvals and rejections go to the auth facility, which the DURG-FW
    kit forwards to the TLS syslog collector."""
    log(msg, syslog.LOG_NOTICE, syslog.LOG_AUTH)


def clean_text(value, limit=500):
    """Untrusted text -> single safe line: no control or bidi characters,
    bounded length. It is still rendered as text (never HTML) in the GUI."""
    if value is None:
        return ''
    text = _CTRL.sub(' ', str(value))
    text = re.sub(r'\s+', ' ', text).strip()
    return text[:limit]


def _nets(value):
    nets = []
    for n in str(value or '').split(','):
        n = n.strip()
        if n:
            try:
                nets.append(ipaddress.ip_network(n, strict=False))
            except ValueError:
                pass
    return nets


def load_config():
    try:
        with open(CONF) as fh:
            cfg = json.load(fh)
    except (OSError, ValueError):
        cfg = {}
    g = cfg.get('general') or {}
    loc = cfg.get('local') or {}
    rem = cfg.get('remote') or {}
    act = cfg.get('actions') or {}
    ano = cfg.get('anomaly') or {}
    aud = cfg.get('audit') or {}

    def num(d, k, dflt):
        try:
            return int(d.get(k, dflt))
        except (TypeError, ValueError):
            return dflt

    domains = [d.strip().lower().strip('.') for d in str(ano.get('allow_domains', '')).split(',')
               if re.match(r'^[A-Za-z0-9.\-]{1,253}$', d.strip())]
    return {
        'enabled': str(g.get('enabled', '0')) == '1',
        'mode': g.get('mode', 'view') if g.get('mode') in ('view', 'suggest') else 'view',
        'backend': g.get('backend', 'none') if g.get('backend') in ('local', 'remote', 'none') else 'none',
        'language': g.get('language', 'en') if g.get('language') in ('en', 'hi') else 'en',
        'max_alerts': num(g, 'max_alerts', 5000),
        'max_explain': num(g, 'max_explain', 10),
        'max_tokens': num(loc, 'max_tokens', 200),
        'url': str(rem.get('url', '')),
        'ca': str(rem.get('ca', '')),
        'client_cert': str(rem.get('client_cert', '')),
        'signing_pubkey': str(rem.get('signing_pubkey', '')),
        'block_alias': str(act.get('block_alias', 'durg_ai_block')),
        'block_ttl_hours': num(act, 'block_ttl_hours', 24),
        'max_blocks': num(act, 'max_blocks', 500),
        'protected_nets': _nets(act.get('protected_nets', '')),
        'anomaly_enabled': str(ano.get('enabled', '0')) == '1',
        'learning_days': num(ano, 'learning_days', 7),
        'max_events': num(ano, 'max_events', 200000),
        'collect_features': str(ano.get('collect_features', '0')) == '1',
        'allow_nets': _nets(ano.get('allow_nets', '')),
        'allow_domains': domains,
        'audit_enabled': str(aud.get('enabled', '0')) == '1',
        'scorer_source': ano.get('scorer_source', 'self') if ano.get('scorer_source') in ('self', 'pack') else 'self',
        'baseline_days': min(max(num(ano, 'baseline_days', 30), 7), 120),
        'retrain_days': min(max(num(ano, 'retrain_days', 7), 1), 60),
        'shadow_days': min(max(num(ano, 'shadow_days', 3), 1), 30),
        'promote': ano.get('promote', 'auto') if ano.get('promote') in ('auto', 'approve') else 'auto',
        'sensitivity': ano.get('sensitivity', 'normal') if ano.get('sensitivity') in ('low', 'normal', 'high') else 'normal',
    }


def is_internal(ip, cfg):
    """Internal = inside the "Never block" networks."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in cfg['protected_nets'])


def domain_allowed(name, cfg):
    name = (name or '').lower().rstrip('.')
    return any(name == d or name.endswith('.' + d) for d in cfg['allow_domains'])


# -------------------------------------------------------------------- store
@contextlib.contextmanager
def locked():
    os.makedirs(STATE, mode=0o750, exist_ok=True)
    with open(LOCK, 'a') as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


@contextlib.contextmanager
def run_once(name):
    """Non-blocking per-job lock: yields False if a previous run is busy."""
    os.makedirs(STATE, mode=0o750, exist_ok=True)
    with open(os.path.join(STATE, '.%s.lock' % name), 'a') as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def read_json(path, default):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def write_json(path, data):
    """Atomic write, mode 0600."""
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o750, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix='.tmp-')
    try:
        with os.fdopen(fd, 'w') as fh:
            json.dump(data, fh, separators=(',', ':'))
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def update_meta(**kw):
    with locked():
        meta = read_json(META, {})
        meta.update(kw)
        write_json(META, meta)
        return meta


def suggestion_id(*parts):
    return hashlib.sha256('\x1f'.join(str(p) for p in parts).encode()).hexdigest()[:24]


def merge_suggestions(new_items):
    """Insert or refresh suggestions (caller holds the lock). A pending
    suggestion with the same id is refreshed; decided ones are kept as they
    are, so a rejected finding does not come back as pending (rejecting an
    audit finding = accepting the risk). A "resolved" one that is reported
    again is reopened."""
    store = read_json(STORE, {'items': []})
    items = {s['id']: s for s in store.get('items', []) if isinstance(s, dict) and 'id' in s}
    now = int(time.time())
    added = 0
    for s in new_items:
        old = items.get(s['id'])
        if old is None:
            s.setdefault('status', 'pending')
            s.setdefault('time', now)
            items[s['id']] = s
            added += 1
        elif old.get('status') == 'pending':
            old.update({k: v for k, v in s.items() if k not in ('status', 'time')})
            old['last_seen'] = now
        elif old.get('status') == 'resolved':
            # fixed earlier, back again: reopen
            s.update(status='pending', time=now)
            items[s['id']] = s
            added += 1
    _save_items(store, items)
    return added


def resolve_missing(kind, source, current_ids, by):
    """Mark pending suggestions of one kind/source that are no longer
    reported as resolved (caller holds the lock). Used by the auditor: a
    finding that is fixed closes itself."""
    store = read_json(STORE, {'items': []})
    items = {s['id']: s for s in store.get('items', []) if isinstance(s, dict) and 'id' in s}
    n = 0
    for s in items.values():
        if (s.get('kind') == kind and s.get('source') == source and s.get('status') == 'pending'
                and s['id'] not in current_ids):
            s.update(status='resolved', decided_by=by, decided_at=int(time.time()))
            n += 1
    _save_items(store, items)
    return n


def _save_items(store, items):
    ordered = sorted(items.values(), key=lambda x: x.get('time', 0), reverse=True)
    pending = [s for s in ordered if s.get('status') == 'pending']
    decided = [s for s in ordered if s.get('status') != 'pending']
    store['items'] = (pending + decided)[:MAX_STORE]
    write_json(STORE, store)


# ----------------------------------------------------------------- eve.json
def read_eve(cursor_name, event_types, limit, max_bytes=64 * 1024 * 1024):
    """Events of the given types appended to eve.json since the last call
    with this cursor. Handles rotation: a new inode, a file shorter than the
    saved offset, or different first bytes (inodes are reused) all restart
    from the beginning. A partial last line is left for the next call."""
    cursor = os.path.join(STATE, 'state', cursor_name + '.cursor')
    cur = read_json(cursor, {})
    try:
        st = os.stat(EVE)
    except OSError:
        return []
    needles = [('"event_type":"%s"' % t).encode() for t in event_types] + \
              [('"event_type": "%s"' % t).encode() for t in event_types]
    events = []
    with open(EVE, 'rb') as fh:
        hlen = cur.get('hlen', 256) if isinstance(cur.get('hlen'), int) else 256
        head = hashlib.sha256(fh.read(hlen)).hexdigest()
        same = cur.get('ino') == st.st_ino and cur.get('head') == head and cur.get('off', 0) <= st.st_size
        if not same or hlen < 256:
            fh.seek(0)
            hlen = min(256, st.st_size)
            head = hashlib.sha256(fh.read(hlen)).hexdigest()
        offset = cur.get('off', 0) if same else 0
        fh.seek(offset)
        read = 0
        while len(events) < limit and read < max_bytes:
            line = fh.readline()
            if not line or not line.endswith(b'\n'):
                break
            read += len(line)
            offset = fh.tell()
            if not any(n in line for n in needles):
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if isinstance(ev, dict) and ev.get('event_type') in event_types:
                events.append(ev)
    write_json(cursor, {'ino': st.st_ino, 'head': head, 'hlen': hlen, 'off': offset})
    return events


# --------------------------------------------------------------- config.xml
def config_root():
    try:
        return ET.parse(CONFIG_XML).getroot()
    except (OSError, ET.ParseError):
        return None


def config_context(root=None):
    """Interfaces and aliases as they are in the running configuration."""
    root = config_root() if root is None else root
    ctx = {'interfaces': {}, 'aliases': set(), 'gui_port': '443'}
    if root is None:
        return ctx
    ifs = root.find('interfaces')
    if ifs is not None:
        for el in ifs:
            if el.find('enable') is not None or el.tag in ('wan', 'lan'):
                ctx['interfaces'][el.tag] = clean_text(el.findtext('descr') or el.tag.upper(), 64)
    for alias in root.iter('alias'):
        name = alias.findtext('name')
        if name:
            ctx['aliases'].add(name)
    # the web GUI port, for requests about the GUI (rules.apply_intent)
    port = (root.findtext('system/webgui/port') or '').strip()
    proto = (root.findtext('system/webgui/protocol') or 'https').strip()
    ctx['gui_port'] = port if re.match(r'^[0-9]{1,5}$', port) else ('80' if proto == 'http' else '443')
    return ctx


# ------------------------------------------------------------------ actions
def ip_ok_to_block(ip, cfg):
    """None if the address may be blocked, otherwise the reason it may not."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return 'not an IP address'
    if (addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_link_local
            or addr.is_reserved):
        return 'special-purpose address'
    for net in cfg['protected_nets']:
        if addr.version == net.version and addr in net:
            return 'inside protected network %s' % net
    return None


def validate_action(action, cfg, ctx=None):
    """Return (clean_action, None) or (None, reason). Used when a suggestion
    is created and again at approval time."""
    if action is None:
        return None, None
    if not isinstance(action, dict) or action.get('type') not in ACTION_TYPES:
        return None, 'unknown action type'
    if action['type'] == 'block_ip':
        if set(action) - {'type', 'ip', 'ttl_hours'}:
            return None, 'unexpected action fields'
        ip = str(action.get('ip', ''))
        why = ip_ok_to_block(ip, cfg)
        if why:
            return None, why
        ttl = action.get('ttl_hours', cfg['block_ttl_hours'])
        if not isinstance(ttl, int) or isinstance(ttl, bool) or not 1 <= ttl <= 720:
            return None, 'ttl_hours must be 1-720'
        return {'type': 'block_ip', 'ip': str(ipaddress.ip_address(ip)), 'ttl_hours': ttl}, None
    if action['type'] == 'promote_model':
        v = action.get('version')
        if set(action) - {'type', 'version'} or not isinstance(v, int) or isinstance(v, bool) or v < 1:
            return None, 'bad promote_model action'
        return {'type': 'promote_model', 'version': v}, None
    if action['type'] == 'create_rule':
        import rules  # local module; imported lazily to keep the dependency one-way
        if set(action) - {'type', 'rule'}:
            return None, 'unexpected action fields'
        try:
            rule, _warnings = rules.validate_rule(action.get('rule'), config_context() if ctx is None else ctx)
        except rules.RuleError as exc:
            return None, str(exc)
        return {'type': 'create_rule', 'rule': rule}, None
    return None, 'unknown action type'


def action_summary(action):
    if not action:
        return ''
    if action.get('type') == 'block_ip':
        return 'block %s for %dh' % (action['ip'], action['ttl_hours'])
    if action.get('type') == 'promote_model':
        return 'make model v%d the baseline' % action['version']
    if action.get('type') == 'create_rule':
        r = action['rule']
        return 'create disabled rule: %s %s %s -> %s %s' % (
            r['action'], r['interface'], r['source_net'], r['destination_net'], r.get('destination_port') or '')
    return action.get('type', '')
