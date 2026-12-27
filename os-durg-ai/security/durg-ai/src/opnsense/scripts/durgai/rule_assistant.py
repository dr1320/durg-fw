#!/usr/local/bin/python3
"""
Copyright (C) 2026 DURG Networks
All rights reserved. BSD 2-Clause.

Phase 3 - rule assistant: an administrator describes a firewall rule in plain
language, the model fills in the rule JSON (its output is constrained to
rules.LLM_SCHEMA), rules.validate_rule() checks every field against the
running configuration, and the result is stored as a pending "rule_draft"
suggestion. Approving it creates the rule DISABLED (rule_create.php); an
administrator enables it in Firewall: Rules after a last look.

  rule_assistant.py draft <base64url request> <user>

The request arrives base64url-encoded so free text never passes through the
configd command line.
"""

import base64
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import durgai_common as dc  # noqa: E402
import llm  # noqa: E402
import rules  # noqa: E402

B64_RE = re.compile(r'^[A-Za-z0-9_\-]{4,1400}={0,2}$')
USER_RE = re.compile(r'^[A-Za-z0-9._@\-]{1,64}$')
MAX_REQUEST = 600

SYSTEM = (
    "You turn a firewall administrator's request into exactly ONE firewall rule for an "
    "OPNsense-based firewall, as JSON matching the given schema. "
    "interface must be one of the interface keys listed. source_net and destination_net are "
    "'any', an interface key (that interface's network), an interface key followed by 'ip' "
    "(that interface's own address), a listed alias name, or an IP address / CIDR. Ports are "
    "'' (any), a number, a range like 8000-8080, or a listed alias, and only with protocol TCP, "
    "UDP or TCP/UDP. Rules are evaluated on the interface where traffic ENTERS: to control "
    "traffic from the LAN to the internet use interface lan, direction in. "
    "Never invent alias names. Keep the rule as narrow as the request allows. If the request is "
    "ambiguous, still give the safest rule and put what is unclear into 'questions'. "
    "'explanation' says in one or two sentences what the rule does. description is a short "
    "label without < or >. "
    "Example: 'block outbound telnet from LAN' is interface lan, direction in, protocol TCP, "
    "source_net lan, source_port '', destination_net any, destination_port 23 (the service port "
    "is the DESTINATION port; the source port is almost always '')."
    " 'allow' or 'permit' means action pass; 'block' or 'deny' means action block. For 'allow X only', "
    "draft the pass rule for X (a separate block rule for the rest is added automatically). "
    "The firewall's own address on an interface is the interface key followed by 'ip', for example lanip."
)


def context_text(ctx):
    ifs = ', '.join('%s (%s)' % (k, v) for k, v in sorted(ctx['interfaces'].items()))
    aliases = ', '.join(sorted(ctx['aliases'])[:200]) or '(none)'
    return 'Interfaces: %s\nAliases: %s' % (ifs, aliases)


def parse_reply(text):
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        m = re.search(r'\{.*\}', text, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except ValueError:
                return None
    return None


def make_draft(request, cfg, ctx):
    """Model draft -> intent check -> strict validator. Stores nothing (also used by the
    accuracy test, eval_rules.py). -> result dict, status 'ok' or 'error'."""
    if not llm.available(cfg):
        return {'status': 'error', 'message': 'no language model available (AI: Settings)'}
    user_msg = '%s\n\nRequest: %s' % (context_text(ctx), request)
    reply = llm.chat(cfg, [{'role': 'system', 'content': SYSTEM}, {'role': 'user', 'content': user_msg}],
                     max_tokens=max(cfg['max_tokens'], 600), schema=rules.LLM_SCHEMA, timeout=120)
    data = parse_reply(reply)
    if not isinstance(data, dict) or not isinstance(data.get('rule'), dict):
        return {'status': 'error', 'message': 'the model did not return a rule; rephrase the request'}
    questions = [dc.clean_text(q, 200) for q in data.get('questions') or [] if isinstance(q, str)][:5]
    explanation = dc.clean_text(data.get('explanation'), 600)
    if explanation and explanation[-1] not in '.!?':
        # the schema bounds its length; end at the last full sentence
        cut = max(explanation.rfind('. '), explanation.rfind('! '), explanation.rfind('? '))
        explanation = explanation[:cut + 1] if cut > 0 else explanation + '...'
    raw, notes, only = rules.apply_intent(request, dict(data['rule']), ctx)
    try:
        rule, warnings = rules.validate_rule(raw, ctx)
    except rules.RuleError as exc:
        return {'status': 'error', 'message': 'the draft was refused: %s' % exc, 'questions': questions}
    if notes:
        # the model's explanation describes ITS draft; after a correction the table is what counts
        explanation = (explanation + ' ' if explanation else '') + \
            '(Corrected by the intent check - see the notes; the table shows the final rule.)'
    result = {'status': 'ok', 'rule': rule, 'warnings': warnings, 'notes': notes, 'questions': questions,
              'explanation': explanation, 'model_rule': data['rule']}
    if only:
        comp = rules.companion_block(rule, request)
        if comp is not None:
            try:
                crule, cwarn = rules.validate_rule(comp, ctx)
                result['companion'] = {'rule': crule, 'warnings': cwarn}
            except rules.RuleError:
                pass
    return result


def draft(request, user, cfg, ctx=None):
    ctx = dc.config_context() if ctx is None else ctx
    res = make_draft(request, cfg, ctx)
    if res.get('status') != 'ok':
        return res
    rule = res['rule']
    action = {'type': 'create_rule', 'rule': rule}
    sid = dc.suggestion_id('rule_draft', user, request, json.dumps(rule, sort_keys=True))
    items = [{
        'id': sid,
        'kind': 'rule_draft',
        'source': 'assistant',
        'severity': 4,
        'score': 0,
        'title': dc.clean_text('Rule draft: %s' % request, 200),
        'explanation': res['explanation'],
        'facts': {'request': request, 'requested_by': user, 'warnings': res['warnings'],
                  'notes': res['notes'], 'questions': res['questions']},
        'action': action,
    }]
    out = {'status': 'ok', 'id': sid, 'rule': rule, 'warnings': res['warnings'], 'notes': res['notes'],
           'questions': res['questions'], 'explanation': res['explanation']}
    if 'companion' in res:
        crule = res['companion']['rule']
        caction = {'type': 'create_rule', 'rule': crule}
        cid = dc.suggestion_id('rule_draft', user, request, 'companion', json.dumps(crule, sort_keys=True))
        items.append({
            'id': cid,
            'kind': 'rule_draft',
            'source': 'assistant',
            'severity': 4,
            'score': 0,
            'title': dc.clean_text('Rule draft (block the rest): %s' % request, 200),
            'explanation': 'Blocks the traffic the allow rule does not cover ("only" in the request). '
                           'Create it AFTER the allow rule, so it sits below it.',
            'facts': {'request': request, 'requested_by': user, 'warnings': res['companion']['warnings'],
                      'companion_of': sid},
            'action': caction,
        })
        out['companion'] = {'id': cid, 'rule': crule, 'warnings': res['companion']['warnings']}
    with dc.locked():
        dc.merge_suggestions(items)
    for it in items:
        dc.audit('rule draft %s requested by %s: %s' % (it['id'], user, dc.action_summary(it['action'])))
    return out


def main(argv):
    if len(argv) != 4 or argv[1] != 'draft' or not B64_RE.match(argv[2]) or not USER_RE.match(argv[3]):
        print(json.dumps({'status': 'error', 'message': 'usage'}))
        return 0
    try:
        request = base64.urlsafe_b64decode(argv[2] + '=' * (-len(argv[2]) % 4)).decode('utf-8')
    except (ValueError, UnicodeDecodeError):
        print(json.dumps({'status': 'error', 'message': 'bad request encoding'}))
        return 0
    request = dc.clean_text(request, MAX_REQUEST)
    cfg = dc.load_config()
    if not cfg['enabled']:
        print(json.dumps({'status': 'error', 'message': 'DURG AI is disabled'}))
        return 0
    if len(request) < 5:
        print(json.dumps({'status': 'error', 'message': 'describe the rule you need'}))
        return 0
    print(json.dumps(draft(request, argv[3], cfg)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
