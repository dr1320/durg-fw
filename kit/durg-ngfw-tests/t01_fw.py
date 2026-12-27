"""Area 1 - Stateful firewall, aliases, NAT (FW-01 .. FW-16)."""

import json
import time

from ngfw import api, unit, ns, shot, record, ok, save_log

A = 'Firewall and NAT'
LANC, INET, WANIP = '192.168.1.100', '203.0.113.10', '203.0.113.2'
TAG = 'NGFWTEST'


def add_rule(top=True, **kw):
    r = {'enabled': '1', 'action': 'pass', 'quick': '1', 'interface': 'lan', 'direction': 'in', 'ipprotocol': 'inet',
         'protocol': 'any', 'source_net': 'any', 'destination_net': 'any', 'log': '1',
         'description': TAG + ' rule'}
    r.update(kw)
    res = api('/api/firewall/filter/add_rule', {'rule': r})
    u = res.get('uuid')
    if u and top and r['interface'] == 'lan':
        # like dragging the new rule above "Default allow LAN to any rule" in the GUI
        api('/api/firewall/filter/move_rule_before/%s/%s' % (u, default_lan()), {})
    return u, res


def default_lan():
    for row in api('/api/firewall/filter/search_rule?rowCount=200').get('rows', []):
        if row.get('description') == 'Default allow LAN to any rule':
            return row['uuid']
    return ''


def _pfhash():
    return unit('pfctl -sr | md5; pfctl -s nat | md5')[1]


def apply(what='filter'):
    """Apply and wait until pf has really loaded the new rule set (max 40 s)."""
    before = _pfhash()
    api('/api/firewall/%s/apply' % what, {})
    for _ in range(20):
        time.sleep(2)
        if _pfhash() != before:
            time.sleep(1)
            return True
    return False


def cleanup():
    for row in api('/api/firewall/filter/search_rule?searchPhrase=' + TAG).get('rows', []):
        if TAG in (row.get('description') or ''):
            api('/api/firewall/filter/del_rule/' + row['uuid'], {})
    for row in api('/api/firewall/d_nat/search_rule').get('rows', []):
        if TAG in (row.get('descr') or row.get('description') or '') or (row.get('target') == LANC):
            api('/api/firewall/d_nat/del_rule/' + row['uuid'], {})
    for row in api('/api/firewall/alias/search_item').get('rows', []):
        if row.get('name', '').startswith('ngfwtest'):
            api('/api/firewall/alias/del_item/' + row['uuid'], {})
    api('/api/firewall/alias/reconfigure', {})
    apply()
    api('/api/firewall/d_nat/apply', {})


def filterlog(grep, n=400):
    _rc, out = unit('tail -n %d /var/log/filter/latest.log | grep -E %s | tail -n 5' % (n, json.dumps(grep)))
    return out


def curl(nsname, url, t=5):
    rc, out = ns(nsname, 'curl -s -m %d -o /dev/null -w "%%{http_code}" %s' % (t, url))
    return out.strip() or '000'


def run():
    cleanup()

    # FW-01 default deny on WAN
    rc1, p = ns('inet', 'ping -c 2 -W 2 %s' % WANIP)
    code = curl('inet', 'http://%s/' % WANIP, 4)
    log = filterlog('vtnet1.*block.*%s' % INET)
    record('FW-01', A, 'Default deny of unsolicited inbound traffic on WAN',
           'Verify that the firewall drops all unsolicited traffic arriving on the WAN interface and logs it.',
           ['From the internet host 203.0.113.10 ping the WAN address 203.0.113.2.',
            'From the same host open http://203.0.113.2/ (web GUI port).',
            'Check Firewall > Log Files > Live View for the blocked packets.'],
           'No reply to ping, HTTP times out, both are logged as "block" on WAN by the default deny rule.',
           'Ping: %s. HTTP result code %s (000 = no answer). Log entries: %d.' % (
               '0 replies' if rc1 != 0 else 'replies received', code, len([x for x in log.splitlines() if x])),
           ok(rc1 != 0 and code == '000' and 'block' in log), p + '\n\n' + log)

    # FW-02 LAN to internet allowed by the default LAN rule, outbound NAT
    code = curl('lanc', 'http://%s/' % INET)
    _rc, srvlog = ns('inet', 'ss -tn state time-wait "( sport = :80 )" | tail -n 3')
    _rc, nat = unit('pfctl -s nat | grep -E "^nat on vtnet1" | head -3')
    record('FW-02', A, 'LAN clients reach the internet through outbound NAT',
           'Verify that LAN hosts reach external hosts and leave with the WAN address (automatic outbound NAT).',
           ['From LAN client 192.168.1.100 open http://203.0.113.10/.',
            'On the internet server, check the source address of the connection.',
            'Check Firewall > NAT > Outbound (automatic rules).'],
           'HTTP 200; the server sees the firewall WAN address 203.0.113.2, not the LAN address.',
           'HTTP %s. Server-side connections: %s. NAT rules: %s' % (code, srvlog.replace('\n', ' | ')[-200:],
                                                                   nat.replace('\n', ' | ')),
           ok(code == '200' and WANIP in srvlog and LANC not in srvlog and 'nat on vtnet1' in nat),
           srvlog + '\n' + nat)

    # FW-03 block rule by destination + logging with description
    u, res = add_rule(action='block', destination_net=INET, protocol='TCP', destination_port='8080',
                      description=TAG + ' block LAN to 203.0.113.10:8080')
    apply()
    c8080, c80 = curl('lanc', 'http://%s:8080/' % INET, 4), curl('lanc', 'http://%s/' % INET)
    time.sleep(2)
    log = unit('grep -F ",%s,%s," /var/log/filter/latest.log | grep -F ",block," | grep -F ",8080," | tail -n 3' % (LANC, INET))[1]
    s1 = shot('fw-03-rules', '/ui/firewall/filter', 1000, 7000)
    record('FW-03', A, 'Block rule for one destination port',
           'Verify that an administrator-defined block rule drops matching traffic only, and logs it.',
           ['Firewall > Rules > LAN: add rule Block, TCP, destination 203.0.113.10 port 8080, log on; Apply.',
            'From LAN client open http://203.0.113.10:8080/ and http://203.0.113.10/.',
            'Check the live log for the block entry.'],
           'Port 8080 blocked (no answer) and logged; port 80 still allowed (200).',
           'Port 8080: %s, port 80: %s; log lines: %d.' % (c8080, c80, len([x for x in log.splitlines() if x])),
           ok(u and c8080 == '000' and c80 == '200' and log), json.dumps(res) + '\n' + log, [s1])

    # FW-04 reject returns RST immediately
    api('/api/firewall/filter/set_rule/' + u, {'rule': {'action': 'reject'}})
    apply()
    t0 = time.time()
    rc, out = ns('lanc', 'curl -s -m 5 http://%s:8080/ ; echo rc=$?' % INET)
    el = time.time() - t0
    record('FW-04', A, 'Reject action answers immediately',
           'Verify that "reject" refuses the connection at once (TCP reset) instead of silently dropping it.',
           ['Change the rule from FW-03 to action Reject; Apply.', 'Open http://203.0.113.10:8080/ from the LAN client.'],
           'Connection refused within 1 second (curl exit code 7).',
           'curl %s after %.2f s.' % (out.strip().splitlines()[-1], el), ok('rc=7' in out and el < 2), out)
    api('/api/firewall/filter/del_rule/' + u, {})

    # FW-05 host alias + port alias
    a1 = api('/api/firewall/alias/add_item', {'alias': {'enabled': '1', 'name': 'ngfwtest_hosts', 'type': 'host',
                                                        'content': INET, 'description': TAG}})
    a2 = api('/api/firewall/alias/add_item', {'alias': {'enabled': '1', 'name': 'ngfwtest_ports', 'type': 'port',
                                                        'content': '8080\n5201', 'description': TAG}})
    api('/api/firewall/alias/reconfigure', {})
    u, _r = add_rule(action='block', protocol='TCP', destination_net='ngfwtest_hosts', destination_port='ngfwtest_ports',
                     description=TAG + ' block alias hosts/ports')
    apply()
    c8080, c80 = curl('lanc', 'http://%s:8080/' % INET, 4), curl('lanc', 'http://%s/' % INET)
    _rc, iperf = ns('lanc', 'iperf3 -c %s -t 1 -4 2>&1 | tail -2' % INET, 30)
    _rc, tbl = unit('pfctl -t ngfwtest_hosts -T show')
    s1 = shot('fw-05-aliases', '/ui/firewall/alias', 900, 7000)
    record('FW-05', A, 'Host and port aliases in a rule',
           'Verify that named host and port aliases can be used in rules and are loaded as pf tables.',
           ['Firewall > Aliases: add host alias ngfwtest_hosts = 203.0.113.10 and port alias ngfwtest_ports = 8080, 5201.',
            'Add a LAN block rule TCP to ngfwtest_hosts : ngfwtest_ports; Apply.',
            'Test port 8080, 5201 (iperf3) and 80 from the LAN client.'],
           'Ports 8080 and 5201 blocked, port 80 allowed; the alias table contains 203.0.113.10.',
           '8080: %s, 80: %s, iperf3: %s; table: %s' % (c8080, c80, iperf.replace('\n', ' ')[-90:], tbl.strip()),
           ok(a1.get('result') == 'saved' and a2.get('result') == 'saved' and c8080 == '000' and c80 == '200'
              and INET in tbl and 'Connection refused' not in iperf and 'receiver' not in iperf),
           json.dumps([a1, a2]) + '\n' + iperf + '\n' + tbl, [s1])
    api('/api/firewall/filter/del_rule/' + u, {})
    apply()

    # FW-06 rule order: first match wins (quick)
    u1, _ = add_rule(action='pass', protocol='TCP', destination_net=INET, destination_port='8080',
                     description=TAG + ' order pass 8080')
    u2, _ = add_rule(action='block', protocol='TCP', destination_net=INET, destination_port='8080',
                     description=TAG + ' order block 8080')   # placed just above the default rule = below u1
    apply()
    first = curl('lanc', 'http://%s:8080/' % INET, 4)
    api('/api/firewall/filter/move_rule_before/%s/%s' % (u2, u1), {})
    apply()
    second = curl('lanc', 'http://%s:8080/' % INET, 4)
    record('FW-06', A, 'Rule order: the first matching rule wins',
           'Verify that rules are evaluated top-down and the first match decides.',
           ['Add pass rule (position 1) and block rule (position 2) for TCP 203.0.113.10:8080; test.',
            'Drag the block rule above the pass rule; Apply; test again.'],
           'First test allowed (200), second test blocked (000).',
           'pass first: %s; block first: %s' % (first, second), ok(first == '200' and second == '000'))
    for x in (u1, u2):
        api('/api/firewall/filter/del_rule/' + x, {})
    apply()

    # FW-07 port forward (destination NAT) + associated rule
    dn = api('/api/firewall/d_nat/add_rule', {'rule': {
        'disabled': '0', 'interface': 'wan', 'ipprotocol': 'inet', 'protocol': 'tcp',
        'destination': {'network': 'wanip', 'port': '8443'}, 'target': LANC, 'local-port': '8000', 'log': '1',
        'pass': 'pass', 'descr': TAG + ' forward WAN 8443 to LAN web'}})
    apply('d_nat')
    uw = None
    code = curl('inet', 'http://%s:8443/' % WANIP, 5)
    _rc, rdr = unit('pfctl -s nat | grep "^rdr" | grep -F 192.168.1.100 | head -3')
    s1 = shot('fw-07-portforward', '/ui/firewall/d_nat', 900, 7000)
    record('FW-07', A, 'Port forward (destination NAT) to an internal server',
           'Verify that a published service on the WAN address is forwarded to an internal host.',
           ['Firewall > NAT > Port Forward: WAN, TCP, destination WAN address port 8443 -> 192.168.1.100:8000,',
            'filter rule association "pass"; Apply.',
            'From the internet host open http://203.0.113.2:8443/.'],
           'The internal web page (192.168.1.100) is returned; the redirect rule is active in pf.',
           'HTTP %s; pf: %s; API: %s' % (code, rdr.replace('\n', ' | ')[:200], json.dumps(dn)[:150]),
           ok(code == '200' and 'rdr' in rdr), json.dumps(dn) + '\n' + rdr, [s1])

    # FW-08 anti-spoofing
    _rc, out = ns('inet', 'hping3 -c 3 -S -p 80 -a 192.168.1.55 %s 2>&1 | tail -n 3' % WANIP, 30)
    time.sleep(2)
    log = unit('grep -F ",192.168.1.55,203.0.113.2," /var/log/filter/latest.log | grep -F ",block," | tail -n 3')[1]
    record('FW-08', A, 'Anti-spoofing: LAN addresses arriving on WAN are dropped',
           'Verify that packets on WAN carrying an internal (LAN) source address are dropped and logged.',
           ['From the internet host send 3 TCP SYN packets to 203.0.113.2 with forged source 192.168.1.55 (hping3 -a).',
            'Check the live log.'],
           'Packets dropped by the anti-spoofing rule, logged on WAN.',
           'Log entries: %d' % len([x for x in log.splitlines() if x]), ok(bool(log)), out + '\n' + log)

    # FW-09 port scan from WAN shows nothing open
    _rc, scan = ns('inet', 'nmap -Pn -T4 --max-retries 1 -p 1-1024,8443,8000,3128,5201 %s 2>&1 | tail -n 12' % WANIP, 300)
    opened = [x for x in scan.splitlines() if '/tcp' in x and ' open' in x]
    record('FW-09', A, 'External port scan finds only published services',
           'Verify the WAN exposes nothing except the deliberately forwarded port.',
           ['From the internet host run nmap -Pn against 203.0.113.2, ports 1-1024 plus 3128, 5201, 8000, 8443.'],
           'Only 8443/tcp (forward from FW-07) is open; everything else filtered.',
           'Open ports: %s' % (', '.join(x.split()[0] for x in opened) or 'none'),
           ok([x.split()[0] for x in opened] == ['8443/tcp']), scan)
    if dn.get('uuid'):
        api('/api/firewall/d_nat/del_rule/' + dn['uuid'], {})
    api('/api/firewall/d_nat/apply', {})
    apply()

    # FW-10 state table and live log in the GUI
    ns('lanc', 'curl -s -m 3 -o /dev/null http://%s/' % INET)
    st = api('/api/diagnostics/firewall/query_states', {'current': 1, 'rowCount': 50, 'searchPhrase': INET})
    rows = st.get('rows', []) if isinstance(st, dict) else []
    s1 = shot('fw-10-states', '/ui/diagnostics/firewall/states', 900, 7000)
    s2 = shot('fw-10-livelog', '/ui/diagnostics/firewall/log', 1000, 9000)
    record('FW-10', A, 'State table and live log viewers',
           'Verify that the administrator can see active connections (states) and the live firewall log.',
           ['Open a connection from the LAN client to 203.0.113.10.', 'Open Firewall > Diagnostics > States.',
            'Open Firewall > Log Files > Live View.'],
           'The connection is listed in the state table; the live log shows recent pass/block entries.',
           '%d state(s) found for 203.0.113.10.' % len(rows), ok(len(rows) > 0), json.dumps(rows[:3])[:1500],
           [s1, s2])

    # FW-11 rule hit counters / statistics
    stats = api('/api/firewall/filter_util/rule_stats')
    record('FW-11', A, 'Rule statistics (evaluations, packets, bytes)',
           'Verify that per-rule counters are available for auditing.',
           ['Call Firewall > Rules statistics (API /api/firewall/filter_util/rule_stats).'],
           'Counters returned for the active rules.',
           'Rules with counters: %d' % len((stats or {}).get('stats', {}) if isinstance(stats, dict) else 0),
           ok(isinstance(stats, dict) and len(stats.get('stats', {})) > 0), json.dumps(stats)[:1500])

    # FW-12 config change is versioned (audit trail)
    hist = api('/api/core/backup/backups/this')
    items = hist.get('items', []) if isinstance(hist, dict) else []
    descr = ' | '.join(str(i.get('description', ''))[:60] for i in items[:5])
    s1 = shot('fw-12-history', '/ui/core/backup/history/this', 900, 7000)
    record('FW-12', A, 'Every configuration change is versioned with user and time',
           'Verify that firewall changes create configuration revisions that name the user (audit trail, roll-back).',
           ['Make the changes of FW-03..FW-07.', 'Open System > Configuration > History.'],
           'One revision per change, showing user labadmin, time and the page used; any revision can be restored or compared.',
           'Latest revisions: %s' % descr, ok(len(items) > 3 and 'labadmin' in json.dumps(items[:5])),
           json.dumps(items[:8])[:2500], [s1])

    cleanup()


if __name__ == '__main__':
    run()
