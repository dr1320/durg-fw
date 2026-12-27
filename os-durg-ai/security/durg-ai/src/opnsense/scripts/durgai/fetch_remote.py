#!/usr/local/bin/python3
"""
Copyright (C) 2026 DURG Networks
All rights reserved. BSD 2-Clause.

Pull signed suggestions from the internal DURG AI server.

The firewall only makes OUTBOUND requests (mutual TLS); the server has no API
key, no SSH and no way to change anything here. A bundle is accepted only if

  * the TLS server certificate verifies against the configured CA,
  * bundle.json.sig is a valid signature of bundle.json by the pinned key,
  * it is newer than the last accepted bundle and not expired (no replay),
  * every field passes the strict schema below.

Actions in an accepted bundle still need an administrator's approval, and are
re-validated against local settings (protected networks) at that moment.

Bundle format (version 1):
  {"version": 1, "node": "ai-1", "issued": <unix>, "expires": <unix>,
   "suggestions": [{"id": "<hex>", "kind": "alert_group|anomaly|rule_draft|config_audit",
                    "severity": 1-4, "score": 0-100, "title": "...", "explanation": "...",
                    "facts": {...}, "action": null | {"type": "block_ip", "ip": "...", "ttl_hours": N},
                    "draft": "rule text, rule_draft only"}]}
  rule_draft suggestions may instead (or also) carry
  {"type": "create_rule", "rule": {...rules.FIELDS...}}, validated by rules.py
  against this unit's interfaces and aliases and created DISABLED on approval.
"""

import base64
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import durgai_common as dc  # noqa: E402

CONFIG_XML = dc.CONFIG_XML
TLS_DIR = os.path.join(dc.STATE, 'tls')
MAX_BUNDLE = 4 * 1024 * 1024
MAX_SIG = 4096
CLOCK_SKEW = 300
HEX_RE = re.compile(r'^[a-f0-9]{16,64}$')
NODE_RE = re.compile(r'^[A-Za-z0-9._\-]{1,64}$')
KEY_RE = re.compile(r'^[A-Za-z0-9_]{1,40}$')


class BundleError(Exception):
    pass


# ------------------------------------------------------------------- schema
def _int(v, lo, hi, what):
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        raise BundleError('%s out of range' % what)
    return v


def _str(v, limit, what, required=True):
    if v is None and not required:
        return ''
    if not isinstance(v, str) or len(v) > limit:
        raise BundleError('%s must be a string of at most %d characters' % (what, limit))
    return dc.clean_text(v, limit)


def _facts(v):
    if v is None:
        return {}
    if not isinstance(v, dict) or len(v) > 50:
        raise BundleError('facts must be an object with at most 50 keys')
    clean = {}
    for k, val in v.items():
        if not isinstance(k, str) or not KEY_RE.match(k):
            raise BundleError('bad facts key')
        if isinstance(val, bool) or val is None:
            raise BundleError('bad facts value')
        if isinstance(val, int):
            clean[k] = val
        elif isinstance(val, str):
            clean[k] = dc.clean_text(val, 300)
        elif isinstance(val, list) and len(val) <= 20 and all(
                isinstance(x, (str, int)) and not isinstance(x, bool) for x in val):
            clean[k] = [x if isinstance(x, int) else dc.clean_text(x, 100) for x in val]
        else:
            raise BundleError('bad facts value for %s' % k)
    return clean


def validate_bundle(b, cfg, last_issued, now=None):
    now = int(time.time()) if now is None else now
    if not isinstance(b, dict) or set(b) - {'version', 'node', 'issued', 'expires', 'suggestions'}:
        raise BundleError('unexpected top-level keys')
    if b.get('version') != 1:
        raise BundleError('unsupported bundle version')
    node = b.get('node')
    if not isinstance(node, str) or not NODE_RE.match(node):
        raise BundleError('bad node name')
    issued = _int(b.get('issued'), 0, 2 ** 40, 'issued')
    expires = _int(b.get('expires'), 0, 2 ** 40, 'expires')
    if issued > now + CLOCK_SKEW:
        raise BundleError('issued in the future (check NTP on both ends)')
    if expires <= now:
        raise BundleError('bundle expired')
    if issued <= last_issued:
        return None                       # already seen (or a replay of an older one)
    sugg = b.get('suggestions')
    if not isinstance(sugg, list) or len(sugg) > 500:
        raise BundleError('suggestions must be a list of at most 500')

    allowed = {'id', 'kind', 'severity', 'score', 'title', 'explanation', 'facts', 'action', 'draft'}
    result = []
    for s in sugg:
        if not isinstance(s, dict) or set(s) - allowed:
            raise BundleError('unexpected suggestion keys')
        sid = s.get('id')
        if not isinstance(sid, str) or not HEX_RE.match(sid):
            raise BundleError('bad suggestion id')
        kind = s.get('kind')
        if kind not in dc.KINDS:
            raise BundleError('bad kind')
        item = {
            'id': dc.suggestion_id('remote', node, sid),
            'kind': kind,
            'source': 'remote:' + node,
            'severity': _int(s.get('severity'), 1, 4, 'severity'),
            'score': _int(s.get('score', 0), 0, 100, 'score'),
            'title': _str(s.get('title'), 200, 'title'),
            'facts': _facts(s.get('facts')),
            'action': None,
        }
        expl = _str(s.get('explanation'), 2000, 'explanation', required=False)
        if expl:
            item['explanation'] = expl
        action_in = s.get('action')
        if kind == 'rule_draft':
            # a structured rule (create_rule, validated like the assistant's drafts) and/or
            # multi-line text for an administrator to apply by hand
            draft = s.get('draft')
            if draft is not None:
                if not isinstance(draft, str) or len(draft) > 4000:
                    raise BundleError('draft text: at most 4000 characters')
                item['facts']['draft'] = '\n'.join(dc.clean_text(line, 300) for line in draft.splitlines()[:80])
            if action_in is not None and (not isinstance(action_in, dict) or action_in.get('type') != 'create_rule'):
                raise BundleError('a rule draft can only carry a create_rule action')
            if action_in is None and draft is None:
                raise BundleError('rule_draft needs a create_rule action or draft text')
        elif isinstance(action_in, dict) and action_in.get('type') == 'create_rule':
            raise BundleError('create_rule actions belong to rule_draft suggestions')
        if action_in is not None:
            action, why = dc.validate_action(action_in, cfg)
            if action is None:
                # drop the action, keep the finding visible
                item['facts']['action_refused'] = why
            else:
                item['action'] = action if cfg['mode'] == 'suggest' else None
        result.append(item)
    return issued, result


# -------------------------------------------------------------- transport
def _pem_from_config(tag, refid):
    root = ET.parse(CONFIG_XML).getroot()
    for el in root.iter(tag):
        if el.findtext('refid') == refid:
            crt = el.findtext('crt') or ''
            prv = el.findtext('prv') or ''
            return (base64.b64decode(crt).decode() if crt else '',
                    base64.b64decode(prv).decode() if prv else '')
    raise BundleError('%s %s not found in the configuration' % (tag, refid))


def _write_secret(path, text):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as fh:
        fh.write(text)


def tls_context(cfg):
    ca_pem, _ = _pem_from_config('ca', cfg['ca'])
    crt, key = _pem_from_config('cert', cfg['client_cert'])
    if not ca_pem or not crt or not key:
        raise BundleError('CA or client certificate/key missing')
    _write_secret(os.path.join(TLS_DIR, 'ca.pem'), ca_pem)
    _write_secret(os.path.join(TLS_DIR, 'client.pem'), crt)
    _write_secret(os.path.join(TLS_DIR, 'client.key'), key)
    ctx = ssl.create_default_context(cafile=os.path.join(TLS_DIR, 'ca.pem'))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(os.path.join(TLS_DIR, 'client.pem'), os.path.join(TLS_DIR, 'client.key'))
    return ctx


def fetch(url, ctx, limit):
    req = urllib.request.Request(url, headers={'User-Agent': 'durg-ai/0.2'})
    with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise BundleError('%s larger than %d bytes' % (url, limit))
    return data


def verify_signature(data, sig, pubkey_pem):
    os.makedirs(dc.STATE, mode=0o750, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dc.STATE) as tmp:
        paths = {}
        for name, content in (('data', data), ('sig', sig), ('pub', pubkey_pem.encode())):
            paths[name] = os.path.join(tmp, name)
            with open(paths[name], 'wb') as fh:
                fh.write(content)
        proc = subprocess.run(['openssl', 'dgst', '-sha256', '-verify', paths['pub'],
                               '-signature', paths['sig'], paths['data']],
                              capture_output=True, timeout=30,
                              env={'PATH': '/usr/bin:/bin:/usr/local/bin'})
        return proc.returncode == 0


def main():
    cfg = dc.load_config()
    if not cfg['enabled'] or cfg['backend'] != 'remote':
        return 0
    meta = dc.read_json(dc.META, {})
    try:
        ctx = tls_context(cfg)
        base = cfg['url'].rstrip('/')
        data = fetch(base + '/v1/bundle.json', ctx, MAX_BUNDLE)
        sig = fetch(base + '/v1/bundle.json.sig', ctx, MAX_SIG)
        if not verify_signature(data, sig, cfg['signing_pubkey']):
            raise BundleError('bad signature')
        res = validate_bundle(json.loads(data), cfg, meta.get('last_issued', 0))
    except (BundleError, OSError, ValueError, ssl.SSLError, ET.ParseError) as exc:
        dc.log('fetch refused: %s' % exc, prio=dc.syslog.LOG_WARNING)
        return 1
    with dc.locked():
        meta = dc.read_json(dc.META, {})
        meta['last_fetch'] = int(time.time())
        added = 0
        if res is not None:
            issued, suggestions = res
            added = dc.merge_suggestions(suggestions)
            meta['last_issued'] = issued
        dc.write_json(dc.META, meta)
    if res is not None:
        dc.log('fetch: bundle accepted, %d new suggestions' % added)
    return 0


if __name__ == '__main__':
    sys.exit(main())
