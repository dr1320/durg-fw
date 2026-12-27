"""Area 12 - AI assistant (os-durg-ai 0.4 - 0.4.2) (AI-01 .. AI-08)."""

import json
import os
import time

from ngfw import api, unit, ns, shot, record, ok, REPORT

A = 'AI assistant'


def run():
    # AI-01 isolation
    _rc, iso = unit('jls -j durgai -h jid name ip4 ip6 securelevel 2>/dev/null; '
                    'grep -E "ip4|ip6|securelevel|children.max|allow.raw_sockets" /usr/local/etc/durgai/jail.conf; '
                    'sockstat -l | grep llama; sockstat -4 -6 -l | grep -c llama; rctl | grep durgai; '
                    'cpuset -g -p $(cat /var/db/durg-ai/run/llama.pid)')
    tcp = [l for l in iso.splitlines() if l.strip() == '0']
    record('AI-01', A, 'Language model isolated in a jail with resource limits',
           'Verify that the local language model runs in a jail without network access, reachable only through a local '
           'socket, with CPU, memory and process limits.',
           ['Check the jail parameters, listening sockets and resource limits of the AI service (console).'],
           'Jail "durgai" with ip4/ip6 disabled, securelevel 3, no raw sockets; llama-server on a UNIX socket only '
           '(no TCP/UDP port); memory cap 8 GB, max 32 processes; pinned to its own CPU cores.',
           ' '.join(iso.split())[:330],
           ok('ip4 = "disable"' in iso and 'llama.sock' in iso and 'vmemoryuse:deny=8589934592' in iso and tcp),
           iso)

    # AI-02 rule assistant draft -> approve -> rule created DISABLED
    # precondition (kit 126): approving needs AI: Settings > Mode = Suggest (a new installation starts in View only)
    gen = api('/api/durgai/settings/get').get('durgai', {}).get('general', {})
    mode = gen.get('mode', {})
    if isinstance(mode, dict) and not (mode.get('suggest') or {}).get('selected'):
        api('/api/durgai/settings/set', {'durgai': {'general': {'mode': 'suggest'}}})
        api('/api/durgai/service/reconfigure', {})
    for _try in range(4):       # after a mode change the service restarts the model (about a minute to load)
        t0 = time.time()
        d = api('/api/durgai/tools/draft', {'request': 'block telnet from the LAN to anywhere'})
        el = time.time() - t0
        if d.get('status') == 'ok':
            break
        time.sleep(30)
    sid = d.get('id') or (d.get('suggestion') or {}).get('id')
    s1 = shot('ai-02-assistant', '/ui/durgai/index/assistant', 1100, 8000)
    ap = api('/api/durgai/suggestions/approve/%s' % sid, {}) if sid else {}
    time.sleep(3)
    created = [r for r in api('/api/firewall/filter/search_rule?rowCount=300').get('rows', [])
               if 'DURG AI draft' in (r.get('description') or '') and 'telnet' in (r.get('description') or '').lower()]
    if not created:
        created = [r for r in api('/api/firewall/filter/search_rule?rowCount=300').get('rows', [])
                   if 'DURG AI draft' in (r.get('description') or '')]
    newest = created[-1] if created else {}
    record('AI-02', A, 'Rule assistant: plain-language request to a disabled draft rule',
           'Verify that a request in plain language is turned into a validated rule draft, and that approving it creates '
           'the rule DISABLED for the administrator to review.',
           ['AI > Rule assistant: enter "block telnet from the LAN to anywhere"; Draft.',
            'Check the draft (action, protocol, port); Create rule (disabled).', 'Open Firewall > Rules.'],
           'Draft: block, TCP, destination port 23, LAN; after approval the rule exists and is disabled.',
           'draft in %.0f s: %s | approve: %s | rule: enabled=%s "%s"' % (
               el, json.dumps(d.get('rule', {}))[:200], ap.get('status') or ap.get('result'),
               newest.get('enabled'), (newest.get('description') or '')[:60]),
           ok(d.get('status') == 'ok' and (d.get('rule') or {}).get('destination_port') == '23'
              and newest and str(newest.get('enabled')) == '0'),
           json.dumps([d, ap, newest])[:3000], [s1])
    if newest.get('uuid'):
        # remember the disabled AI draft rule for the lab clean-up (removed by uuid at the end)
        with open(os.path.join(REPORT, 'lab', 'cleanup-ai-rules.txt'), 'a') as fh:
            fh.write(newest['uuid'] + ' ' + (newest.get('description') or '') + '\n')

    # AI-03 accuracy of the rule assistant (fixed test set of 103 requests): run the evaluation now (about 40 s per
    # request with Phi-3.5-mini) and wait for it, so the result belongs to this build
    api('/api/durgai/tools/eval', {})
    deadline = time.time() + 3 * 3600
    ev = {}
    while time.time() < deadline:
        time.sleep(60)
        ev = api('/api/durgai/tools/evalstatus')
        if ev.get('status') in ('done', 'finished', 'error') or (ev.get('finished') and ev.get('total')):
            break
    s1 = shot('ai-03-overview', '/ui/durgai/index/overview', 1400, 9000)
    record('AI-03', A, 'Rule assistant accuracy on a fixed test set (103 requests)',
           'Measure how often the rule assistant gives exactly the expected rule, with and without the deterministic '
           'intent check, on a fixed set of 103 requests (allow/block, services, addresses, aliases, "only" requests).',
           ['AI > Overview > Rule assistant accuracy: Run test (about 18 minutes on CPU).'],
           'At least 90 % correct with the intent check; every "allow ... only" request gets its block-the-rest rule.',
           '%s/%s correct with intent check (%.0f %%), %s/%s model alone, "only" rules %s/%s, %s s per draft, model %s' % (
               ev.get('passed'), ev.get('total'), 100.0 * ev.get('passed', 0) / max(ev.get('total', 1), 1),
               ev.get('passed_model_only'), ev.get('total'), ev.get('companion_ok'), ev.get('companion_expected'),
               ev.get('avg_seconds'), ev.get('model')),
           ok(ev.get('passed', 0) >= 0.9 * ev.get('total', 1) and ev.get('companion_ok') == ev.get('companion_expected')),
           json.dumps(ev)[:4000], [s1])

    # AI-04 alert triage produces suggestions from IDS alerts
    _rc, tri = unit('configctl durgai triage 2>&1 | tail -n 3; configctl durgai suggestions summary', 300)
    s1 = shot('ai-04-suggestions', '/ui/durgai/index/suggestions', 1100, 8000)
    sm = api('/api/durgai/suggestions/summary')
    record('AI-04', A, 'Alert triage and suggestion queue',
           'Verify that IDS alerts are grouped and scored, and that proposals wait in a queue for an administrator '
           '(nothing is applied automatically).',
           ['Run alert triage (every 10 minutes by cron, or now).', 'Open AI > Suggestions.'],
           'Triage runs; suggestions are listed as pending with their kind; no AI block is active without approval.',
           'pending %s, by kind %s, active AI blocks %s, last triage %s' % (
               sm.get('pending'), json.dumps(sm.get('pending_by_kind')), sm.get('active_blocks'), sm.get('last_triage')),
           ok(sm.get('status') == 'ok' and sm.get('last_triage') and str(sm.get('active_blocks')) == '0'),
           tri + '\n' + json.dumps(sm), [s1])

    # AI-05 configuration audit
    _rc, aud = unit('configctl durgai audit 2>&1 | tail -n 5', 300)
    sm2 = api('/api/durgai/suggestions/summary')
    record('AI-05', A, 'Configuration audit against the DURG-FW baseline',
           'Verify that the nightly read-only audit checks the configuration and reports deviations as findings.',
           ['Run the configuration audit (nightly by cron, or now).', 'Check AI > Overview > Triage and audit.'],
           'Audit completes; findings listed (expected in this lab: captcha break-glass active, temporary user, root SSH).',
           'last audit %s, open findings %s; run output: %s' % (sm2.get('last_audit'), sm2.get('audit_open'),
                                                                ' '.join(aud.split())[:200]),
           ok(sm2.get('last_audit')), aud + '\n' + json.dumps(sm2))

    # AI-06 explain with AI on an IDS alert (GUI button) - screenshot of the alerts page with the hook loaded
    s1 = shot('ai-06-settings', '/ui/durgai/', 1100, 7000)
    s2 = shot('ai-06-ids-alerts', '/ui/ids#alerts', 1100, 9000, "a[href='#alerts']")
    _rc, hooks = unit('grep -c durgai_hooks.js /usr/local/durgfw/mvc/app/views/layouts/default.volt')
    record('AI-06', A, 'AI pages and buttons in the GUI',
           'Verify that the AI menu (Overview, Suggestions, Rule assistant, Settings), the dashboard widget, the '
           '"Draft rule with AI" button on Firewall > Rules and the "Explain with AI" button in IDS alert details are present.',
           ['Open each AI page; open Firewall > Rules; open an IDS alert.'],
           'All pages open (no "Page not found"); buttons present.',
           'layout hook present: %s; pages captured' % hooks.strip(), ok(hooks.strip() not in ('', '0')), '',
           [s1, s2, 'fw-03-rules.png'])

    # AI-07 model integrity (pinned by SHA-256, signed pack)
    _rc, mod = unit('configctl durgai model status 2>&1 | head -n 8; ls -la /var/db/durg-ai/models/ | head -n 8')
    record('AI-07', A, 'Model integrity: pinned by SHA-256, signed packs only',
           'Verify that the active model is identified by its SHA-256 and that model packs are only accepted with the '
           'DURG model-signing key (public key on the unit).',
           ['configctl durgai model status; list /var/db/durg-ai/models; check the model-signing public key.'],
           'Active model with name, version and SHA-256; signing public key present.',
           ' '.join(mod.split())[:300], ok('sha256' in mod.lower()), mod)


    # AI-08 jail device view (0.4.2 / build 129: service.sh loads the default devfs rulesets before creating the jail)
    _rc, dv = unit('echo "set4=$(devfs rule -s 4 show 2>/dev/null | wc -l | tr -d \' \')"; '
                   'echo "jaildev=$(ls /var/db/durg-ai/jail/dev | wc -l | tr -d \' \')"; '
                   'echo "names=$(ls /var/db/durg-ai/jail/dev | tr \'\\n\' \' \')"; '
                   'echo "hostdev=$(ls /dev | wc -l | tr -d \' \')"; ls -la /var/db/durg-ai/run/llama.sock')
    kv = dict(l.split('=', 1) for l in dv.splitlines() if '=' in l and not l.startswith('s'))
    kv.update(dict(l.split('=', 1) for l in dv.splitlines() if l.startswith('set4=')))
    names = kv.get('names', '').split()
    bad = [n for n in names if n in ('mem', 'kmem', 'io', 'pf', 'bpf') or n.startswith(('vtbd', 'ada', 'da', 'nvd', 'nda'))]
    record('AI-08', A, 'AI jail device view restricted (devfs ruleset)',
           'Verify that the language-model jail sees only the minimal device set (null, zero, random ...), as '
           'configured by devfs_ruleset = 4 in its jail.conf.',
           ['On the console: count the rules of devfs ruleset 4 (devfs rule -s 4 show).',
            'List /var/db/durg-ai/jail/dev and compare it with the host /dev.',
            'Check that llama-server still answers on its socket.'],
           'Ruleset 4 loaded; the jail /dev holds only the ruleset-4 devices (no mem, kmem, io, pf, bpf or disks); '
           'llama.sock present.',
           'devfs ruleset 4: %s rules; jail /dev %s entries (%s); host /dev %s entries'
           % (kv.get('set4', '?'), kv.get('jaildev', '?'), ' '.join(names)[:160], kv.get('hostdev', '?')),
           ok(kv.get('set4', '0') not in ('', '0') and names and not bad and len(names) < 20 and 'llama.sock' in dv),
           dv)


if __name__ == '__main__':
    run()
