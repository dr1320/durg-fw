"""Area 2 - Intrusion detection / prevention and application control (IDS-01 .. IDS-08)."""

import json
import re
import os
import time

from ngfw import api, unit, ns, shot, record, ok, REPORT

A = 'Intrusion detection and prevention'
INET = '203.0.113.10'
LAB = os.path.join(REPORT, 'lab')


def alerts(sid=None, since=None, n=4000):
    """Recent alerts from eve.json on the unit (optionally one signature id), newest last."""
    cmd = 'tail -n %d /var/log/suricata/eve.json | grep \'"event_type":"alert"\'' % n
    if sid:
        cmd += ' | grep \'"signature_id":%d,\'' % sid
    _rc, out = unit(cmd + ' | tail -n 20')
    res = []
    for line in out.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if since and e.get('timestamp', '') < since:
            continue
        res.append(e)
    return res


def now():
    return unit('date +%Y-%m-%dT%H:%M:%S')[1].strip()


def brief(e):
    a = e.get('alert', {})
    return '%s %s:%s -> %s:%s sid %s "%s" action=%s' % (e.get('timestamp', '')[:19], e.get('src_ip'), e.get('src_port'),
                                                       e.get('dest_ip'), e.get('dest_port'), a.get('signature_id'),
                                                       a.get('signature'), a.get('action'))


def lab_servers():
    with open(os.path.join(LAB, 'www', 'uid.html'), 'w') as fh:
        fh.write('uid=0(root) gid=0(root) groups=0(root)\n')
    if not os.path.exists(os.path.join(LAB, 'tls.pem')):
        os.system('openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=lab.example" '
                  '-keyout %s/tls.key -out %s/tls.pem >/dev/null 2>&1' % (LAB, LAB))
    rc, out = ns('inet', 'ss -ltn | grep -c ":443 "')
    if out.strip() == '0':
        os.system('setsid ip netns exec inet openssl s_server -quiet -accept 443 -www -cert %s/tls.pem -key %s/tls.key '
                  '>/dev/null 2>&1 </dev/null &' % (LAB, LAB))
        time.sleep(2)


def ids_on_lan():
    """Precondition (kit 126): the IDS must watch the LAN, where clients are seen before NAT. Builds up to 125 left
    the upstream default (WAN only) after installation; durg-features.php now adds LAN at first boot."""
    g = api('/api/ids/settings/get').get('ids', {}).get('general', {})
    sel = [k for k, v in (g.get('interfaces') or {}).items() if isinstance(v, dict) and v.get('selected')]
    if 'lan' in sel:
        return sel
    api('/api/ids/settings/set', {'ids': {'general': {'interfaces': ','.join(sorted(set(sel + ['lan'])))}}})
    api('/api/ids/service/reconfigure', {})
    for _ in range(60):                       # a large rule set takes a minute or two to load
        time.sleep(5)
        rc, log = unit('grep -h "Engine started" /var/log/suricata/latest.log | tail -n 1')
        if api('/api/ids/service/status').get('status') == 'running' and log and now_s() - log_ts(log) < 600:
            break
    return sel + ['lan']


def now_s():
    return time.time()


def log_ts(line):
    import datetime
    m = re.search(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d)', line)
    return datetime.datetime.fromisoformat(m.group(1)).timestamp() if m else 0


def run():
    lab_servers()
    print('IDS interfaces:', ids_on_lan())

    # IDS-01 engine up, signatures loaded
    st = api('/api/ids/service/status')
    _rc, log = unit('grep -h "Engine started" /var/log/suricata/latest.log | tail -n 1; '
                    'ps -axo pid,rss,etime,command | grep "[s]uricata" | head -n 1')
    rs = api('/api/ids/settings/list_rulesets').get('rows', [])
    en = [r['description'] for r in rs if r.get('enabled') == '1']
    s1 = shot('ids-01-settings', '/ui/ids', 1000, 8000)
    record('IDS-01', A, 'IDS engine running with signature sets loaded',
           'Verify that the intrusion detection engine runs and has the enabled signature sets loaded.',
           ['Open Security > Intrusion Detection > Administration.', 'Check the service status and the enabled rule sets.',
            'Check the engine log for "Engine started".'],
           'Service running; enabled sets include ET open, abuse.ch and the DURG app-control and anti-phishing sets.',
           'Status %s; %d of %d rule sets enabled; engine log: %s' % (st.get('status'), len(en), len(rs),
                                                                       log.replace('\n', ' | ')[:300]),
           ok(st.get('status') == 'running' and len(en) > 10 and 'Engine started' in log), '\n'.join(en) + '\n' + log, [s1])

    # IDS-02 attack-response signature
    t0 = now()
    ns('lanc', 'curl -s -m 5 http://%s/uid.html' % INET)
    time.sleep(6)
    al = alerts(2100498, t0)
    record('IDS-02', A, 'Detection of an attack response (signature 2100498)',
           'Verify that a known malicious pattern in traffic is detected and logged with source, destination and signature.',
           ['From LAN client 192.168.1.100 download http://203.0.113.10/uid.html, whose content looks like the output of '
            '"id" run as root on a compromised host ("uid=0(root)").',
            'Open Intrusion Detection > Alerts.'],
           'Alert "GPL ATTACK_RESPONSE id check returned root" (sid 2100498) with the two addresses.',
           ('%d alert(s): %s' % (len(al), brief(al[-1]))) if al else 'no alert',
           ok(len(al) > 0), '\n'.join(brief(e) for e in al))

    # IDS-03 port scan from LAN to internet host
    t0 = now()
    ns('lanc', 'nmap -sS -T4 -Pn --max-retries 0 -p 1-2000 %s >/dev/null 2>&1; nmap -sV -T4 -Pn -p 80 %s >/dev/null 2>&1'
       % (INET, INET), 300)
    time.sleep(8)
    al = [e for e in alerts(None, t0, 20000) if 'SCAN' in e.get('alert', {}).get('signature', '')]
    record('IDS-03', A, 'Detection of network scanning',
           'Verify that port scanning and service fingerprinting from an internal host are detected.',
           ['From the LAN client run an nmap SYN scan (ports 1-2000) and a version scan (-sV) against 203.0.113.10.',
            'Check the alerts.'],
           'One or more "ET SCAN" alerts naming the scanning host.',
           ('%d scan alert(s), e.g. %s' % (len(al), brief(al[-1]))) if al else 'no scan alert',
           ok(len(al) > 0) if al else 'FAIL', '\n'.join(brief(e) for e in al[-8:]))

    # IDS-04 application control by TLS name and DNS
    t0 = now()
    ns('lanc', 'curl -sk -m 5 --resolve www.youtube.com:443:%s https://www.youtube.com/ -o /dev/null; '
               'curl -sk -m 5 --resolve www.facebook.com:443:%s https://www.facebook.com/ -o /dev/null; '
               'dig +tries=1 +time=1 @%s www.youtube.com >/dev/null 2>&1' % (INET, INET, INET), 60)
    time.sleep(8)
    al = [e for e in alerts(None, t0, 20000) if 'DURG-FW APP' in e.get('alert', {}).get('signature', '')]
    apps = sorted({e['alert']['signature'] for e in al})
    record('IDS-04', A, 'Application identification (YouTube, Facebook) by TLS name and DNS',
           'Verify that the DURG application-control signatures identify applications in encrypted traffic (TLS SNI) '
           'and in DNS queries.',
           ['From the LAN client open https://www.youtube.com/ and https://www.facebook.com/ (lab server answers).',
            'Send a DNS query for www.youtube.com.', 'Check alerts for "DURG-FW APP".'],
           'Alerts for YouTube (TLS and DNS) and Facebook (TLS) with category metadata.',
           '%d alert(s): %s' % (len(al), '; '.join(apps)),
           ok(any('YouTube (TLS' in a for a in apps) and any('Facebook' in a for a in apps)
              and any('YouTube (DNS' in a for a in apps)),
           '\n'.join(brief(e) for e in al[-10:]))

    # IDS-05 alerts page with detail + AI explain button (screenshot)
    s1 = shot('ids-05-alerts', '/ui/ids#alerts', 1100, 9000, "a[href='#alerts']")
    q = api('/api/ids/service/query_alerts', {'current': 1, 'rowCount': 10, 'searchPhrase': ''})
    rows = q.get('rows', []) if isinstance(q, dict) else []
    record('IDS-05', A, 'Alerts shown in the GUI',
           'Verify that alerts are listed in the GUI with time, source, destination and signature, and can be searched.',
           ['Open Intrusion Detection > Alerts.'],
           'The alerts of IDS-02..IDS-04 are listed.',
           '%d alert rows returned by the alerts view (first: %s)' % (len(rows), (rows[0].get('alert') if rows else '-')),
           ok(len(rows) > 0), json.dumps(rows[:3])[:1500], [s1])

    # IDS-06 IPS mode: drop the attack response inline
    general = api('/api/ids/settings/get')['ids']['general']
    old_mode = [k for k, v in general['mode'].items() if v.get('selected') == 1][0]
    pol = api('/api/ids/settings/add_policy', {'policy': {
        'enabled': '1', 'prio': '1', 'action': 'alert', 'new_action': 'drop',
        'rulesets': ','.join(k for k, v in api('/api/ids/settings/get_policy')['policy']['rulesets'].items()
                             if v.get('value') == 'emerging-attack_response.rules'),
        'description': 'NGFWTEST drop attack responses'}})
    api('/api/ids/settings/set', {'ids': {'general': {'mode': 'netmap'}}})
    api('/api/ids/service/reconfigure', {})
    time.sleep(60)
    st = api('/api/ids/service/status')
    t0 = now()
    rc, out = ns('lanc', 'curl -s -m 8 http://%s/uid.html; echo rc=$?; curl -s -m 5 -o /dev/null -w "%%{http_code}" http://%s/'
                 % (INET, INET), 30)
    time.sleep(6)
    al = alerts(2100498, t0)
    dropped = [e for e in al if e.get('alert', {}).get('action') == 'blocked']
    s1 = shot('ids-06-policy', '/ui/ids#policies', 900, 8000, "a[href='#policies']")
    record('IDS-06', A, 'Inline prevention (IPS mode) blocks the malicious response',
           'Verify that in IPS mode a signature with action "drop" stops the traffic, not only alerts, and normal '
           'traffic still flows.',
           ['Intrusion Detection > Policies: add policy "drop" for the attack-response rule set.',
            'Administration: set mode to IPS (inline, netmap); Apply.',
            'From the LAN client download http://203.0.113.10/uid.html, then the normal page /.'],
           'The malicious download is cut off (no uid=0 content), the alert shows action "blocked"; the normal page loads.',
           'Service %s; download output: %s; alerts: %s' % (st.get('status'), out.replace('\n', ' ')[:120],
                                                              (brief(dropped[-1]) if dropped else
                                                               (brief(al[-1]) if al else 'none'))),
           ok(st.get('status') == 'running' and 'uid=0' not in out and len(dropped) > 0 and out.endswith('200')),
           json.dumps(pol) + '\n' + out + '\n' + '\n'.join(brief(e) for e in al), [s1])

    # revert to detection mode, remove policy
    if pol.get('uuid'):
        api('/api/ids/settings/del_policy/' + pol['uuid'], {})
    api('/api/ids/settings/set', {'ids': {'general': {'mode': old_mode}}})
    api('/api/ids/service/reconfigure', {})
    time.sleep(45)

    # IDS-07 the AI explains an alert (A3) - API path used by the "Explain with AI" button
    al = alerts(2100498)
    facts = {}
    if al:
        e = al[-1]
        facts = {'alert': e['alert'].get('signature'), 'alert_sid': str(e['alert'].get('signature_id')),
                 'src_ip': e.get('src_ip'), 'dest_ip': e.get('dest_ip'), 'dest_port': str(e.get('dest_port')),
                 'proto': e.get('proto'), 'app_proto': e.get('app_proto', ''), 'category': e['alert'].get('category', '')}
    t1 = time.time()
    r = api('/api/durgai/tools/explain', {'alert': json.dumps(facts)}) if facts else {}
    el = time.time() - t1
    record('IDS-07', A, 'AI explanation of an IDS alert',
           'Verify that the on-box AI explains an alert in plain language (advice only, no action).',
           ['Open an alert in Intrusion Detection > Alerts and click "Explain with AI".'],
           'A short explanation within about 30 s; no rule or block is created by it.',
           'status %s after %.0f s: %s' % (r.get('status'), el, str(r.get('explanation', r.get('message', '')))[:400]),
           ok(r.get('status') == 'ok' and len(str(r.get('explanation', ''))) > 40), json.dumps(r)[:3000])

    # IDS-08 signature update source (offline signed packs)
    _rc, upd = unit('ls -la /usr/local/etc/suricata/rules/*.rules | wc -l; '
                    'stat -f "%Sm %N" /usr/local/etc/suricata/rules/emerging-scan.rules '
                    '/usr/local/etc/suricata/rules/durg-appcontrol.rules; ls /usr/local/sbin | grep -i sigpack')
    record('IDS-08', A, 'Signature sets present and dated',
           'Verify that the signature sets are installed and show when they were last updated.',
           ['Intrusion Detection > Download: check the list of rule sets and their dates.'],
           'All enabled sets present with a date; updates come from signed packs (online or offline).',
           upd.replace('\n', ' | ')[:300], ok('emerging-scan' in upd), upd)


if __name__ == '__main__':
    run()
