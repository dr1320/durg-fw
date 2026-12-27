"""Area 16 - System services and tools: certificates, OpenVPN, captive portal, NTP, DHCP reservation, cron,
packet capture, NetFlow, service monitor, boot snapshots, tunables (SVC-01 .. SVC-11). Kit 128."""

import json
import os
import re
import subprocess
import time

import ngfw
from ngfw import api, unit, ns, shot, record, ok

A = 'System services and tools'
INET = '203.0.113.10'
LANC = '192.168.1.100'
TAG = 'NGFWTEST'
NTPQ = '/tmp/ngfw-ntpq.py'
MGMT = '192.168.100.1'      # the administrator's workstation (test laptop): exempt from the portal


def refid(kind, uuid):
    item = api('/api/trust/%s/get/%s' % (kind, uuid)).get(kind, {})
    return item.get('refid', '')


CP_CLEANUP = r'''cat > /tmp/cpoff.php <<'P'
<?php
require_once('script/load_phalcon.php');
$m = new \DurgFW\CaptivePortal\CaptivePortal();
foreach ($m->zones->zone->iterateItems() as $uuid => $z) {
    if (strpos((string)$z->description, 'NGFWTEST') !== false) { $m->zones->zone->del($uuid); }
}
$m->serializeToConfig(); \DurgFW\Core\Config::getInstance()->save();
P
php /tmp/cpoff.php; rm -f /tmp/cpoff.php; configctl captiveportal restart >/dev/null; configctl filter reload >/dev/null'''


def run():
    # SVC-01 certificate authority and server certificate made on the unit
    ca = api('/api/trust/ca/add', {'ca': {'action': 'internal', 'descr': TAG + ' lab CA', 'key_type': 'prime256v1',
                                          'digest': 'sha256', 'lifetime': '825', 'country': 'IN', 'state': 'Delhi',
                                          'city': 'New Delhi', 'organization': 'DURG NGFW',
                                          'commonname': 'NGFWTEST lab CA'}})
    caref = refid('ca', ca.get('uuid', '')) if ca.get('uuid') else ''
    crt = api('/api/trust/cert/add', {'cert': {'action': 'internal', 'descr': TAG + ' VPN server', 'caref': caref,
                                               'cert_type': 'server_cert', 'key_type': 'prime256v1', 'digest': 'sha256',
                                               'lifetime': '397', 'country': 'IN', 'organization': 'DURG NGFW',
                                               'commonname': 'vpn.lab.example', 'altnames_dns': 'vpn.lab.example',
                                               'private_key_location': 'firewall'}})
    certref = refid('cert', crt.get('uuid', '')) if crt.get('uuid') else ''
    detail = api('/api/trust/cert/get/%s' % crt.get('uuid', 'x')).get('cert', {})
    s1 = shot('svc-01-certs', '/ui/trust/cert', 800, 6000)
    record('SVC-01', A, 'Certificate authority and certificates made on the unit',
           'Verify that an internal CA and a server certificate signed by it can be created (used by VPN and the GUI).',
           ['System > Trust > Authorities: add internal CA (EC P-256, SHA-256, 825 days).',
            'System > Trust > Certificates: add internal server certificate signed by that CA (vpn.lab.example).'],
           'Both are stored with a reference; the certificate names the CA as issuer and is valid.',
           'CA: %s (%s) | certificate: %s (%s), valid %s - %s' % (ca.get('result'), caref or '-', crt.get('result'),
                                                                certref or '-', detail.get('valid_from', '-'),
                                                                detail.get('valid_to', '-')),
           ok(bool(caref) and bool(certref)), json.dumps([ca, crt])[:2000], [s1])

    # SVC-02 OpenVPN server instance (TLS, certificate from SVC-01)
    vpnid = api('/api/openvpn/instances/get').get('instance', {}).get('vpnid', '')   # the GUI form pre-fills it
    ov = api('/api/openvpn/instances/add', {'instance': {
        'vpnid': vpnid, 'enabled': '1', 'role': 'server', 'dev_type': 'tun', 'proto': 'udp', 'port': '11940', 'topology': 'subnet',
        'server': '10.99.0.0/24', 'cert': certref, 'ca': caref, 'verify_client_cert': 'require', 'cert_depth': '1',
        'description': TAG + ' road warrior'}})
    api('/api/openvpn/service/reconfigure', {})
    time.sleep(8)
    _rc, sock = unit('sockstat -4 -l | grep -E "openvpn.*11940" | head -n 2; ifconfig | grep -E "^ovpns" | head -n 2')
    s1 = shot('svc-02-openvpn', '/ui/openvpn/instances', 800, 6000)
    record('SVC-02', A, 'OpenVPN server instance (TLS, certificate-based)',
           'Verify that an OpenVPN server instance starts with the configured certificate and listens on its port.',
           ['VPN > OpenVPN > Instances: server, UDP 11940, tun, subnet 10.99.0.0/24, certificate and CA from SVC-01, '
            'client certificate required; Apply.', 'Check the listening socket and the tunnel device.'],
           'openvpn listens on UDP 11940; device ovpns<n> exists. (Client connection not tested: no OpenVPN client in the lab.)',
           'save: %s | %s' % (ov.get('result'), ' '.join(sock.split())[:220] or 'not listening'),
           ok(ov.get('result') == 'saved' and '11940' in sock and 'ovpns' in sock), json.dumps(ov) + '\n' + sock, [s1])
    if ov.get('uuid'):
        api('/api/openvpn/instances/del/' + ov['uuid'], {})
        api('/api/openvpn/service/reconfigure', {})
    for kind, r in (('cert', crt), ('ca', ca)):
        if r.get('uuid'):
            api('/api/trust/%s/del/%s' % (kind, r['uuid']), {})

    # SVC-03 captive portal (click-through) on LAN
    z = {}
    try:
        z = api('/api/captiveportal/settings/add_zone', {'zone': {
            'enabled': '1', 'interfaces': 'lan', 'authservers': '', 'idletimeout': '0', 'hardtimeout': '0',
            'concurrentlogins': '1', 'allowedAddresses': MGMT, 'description': TAG + ' guest portal'}})
        api('/api/captiveportal/service/reconfigure', {})
        for _i in range(30):          # wait until the portal web server answers (slower when IDS/proxy are busy)
            time.sleep(3)
            _rc, up = ns('lanc', 'curl -s -m 3 -o /dev/null -w "%{http_code}" http://192.168.1.1:8000/')
            if up.startswith(('200', '302')):
                break
        time.sleep(3)
        zid = api('/api/captiveportal/settings/get_zone/' + z.get('uuid', 'x')).get('zone', {}).get('zoneid', '0')
        # start from a clean state: no session left for the LAN client from an earlier run
        for se in (api('/api/captiveportal/session/list/%s' % zid) or []):
            if isinstance(se, dict) and se.get('sessionId') and se.get('ipAddress') == LANC:
                api('/api/captiveportal/session/disconnect/%s' % zid, {'sessionId': se['sessionId']})
        time.sleep(2)
        _rc, before = ns('lanc', 'curl -s -m 6 -o /dev/null -w "%%{http_code} %%{redirect_url}" http://%s/' % INET)
        _rc, logon = ns('lanc', 'curl -sk -m 8 -X POST -d "user=&password=" https://192.168.1.1:8000/api/captiveportal/access/logon/%s/ || '
                                'curl -s -m 8 -X POST -d "user=&password=" http://192.168.1.1:8000/api/captiveportal/access/logon/%s/' % (zid, zid))
        time.sleep(3)
        _rc, after = ns('lanc', 'curl -s -m 6 -o /dev/null -w "%%{http_code}" http://%s/' % INET)
        sess = api('/api/captiveportal/session/list/%s' % zid)
        s1 = shot('svc-03-portal', '/ui/captiveportal', 800, 6000)
        record('SVC-03', A, 'Captive portal (guest access with click-through login)',
               'Verify that a captive portal zone redirects unauthenticated LAN clients to the login page and lets them '
               'through after login.',
               ['Services > Captive Portal > Administration: zone on LAN, no authentication server (click-through), '
                'allowed address 192.168.100.1 (administrator workstation, so management is not captured); Apply.',
                'From the LAN client open http://203.0.113.10/; log in on the portal; open the page again.'],
               'Before login: redirect (302) to the portal on port 8000; after login: 200; one session listed.',
               'before: %s | logon: %s | after: %s | sessions: %s' % (before.strip()[:90], logon.strip()[:80], after.strip(),
                                                                      len(sess) if isinstance(sess, list) else json.dumps(sess)[:80]),
               ok(before.startswith('302') and after.startswith('200')), json.dumps(z) + '\n' + logon, [s1])
    finally:
        # remove the zone over SSH as well: if the portal ever captured the management session, the API is unreachable
        unit(CP_CLEANUP)
        time.sleep(4)

    # SVC-04 NTP service: the unit serves time to LAN clients
    with open(NTPQ, 'w') as fh:
        fh.write("import socket,struct,sys,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(4)\n"
                 "s.sendto(b'\\x1b'+47*b'\\0',(sys.argv[1],123))\nd=s.recv(48)\nt=struct.unpack('!12I',d)[10]-2208988800\n"
                 "print('stratum',d[1],'offset_s',round(t-time.time(),1))\n")
    _rc, ntp = ns('lanc', 'python3 %s 192.168.1.1 2>&1' % NTPQ)
    _rc, srv = unit('sockstat -4 -l | grep -E ":123 " | head -n 2')
    m = re.search(r'stratum (\d+) offset_s (-?[\d.]+)', ntp)
    record('SVC-04', A, 'Time service (NTP) for LAN clients',
           'Verify that the unit answers NTP requests from the LAN with a correct time.',
           ['Services > Network Time: server on LAN (factory setting).', 'From the LAN client send an NTP request to 192.168.1.1.'],
           'Answer with a stratum below 16 and an offset of a few seconds at most.',
           '%s | %s' % (ntp.strip(), ' '.join(srv.split())[:120]),
           ok(bool(m) and int(m.group(1)) < 16 and abs(float(m.group(2))) < 5), ntp + '\n' + srv)

    # SVC-05 DHCP reservation (fixed address for a known MAC)
    subprocess.run('ip netns add dhcpr 2>/dev/null; ip link add dr0 type veth peer name dr-br 2>/dev/null; '
                   'ip link set dr0 address 02:44:47:00:00:77; ip link set dr0 netns dhcpr; ip link set dr-br master virbr1 up; ip -n dhcpr link set dr0 up; '
                   'ip -n dhcpr link set lo up; rm -f /tmp/dhcpr.leases /tmp/dhcpr.pid', shell=True)
    _rc, mac = ns('dhcpr', 'cat /sys/class/net/dr0/address')
    mac = mac.strip()
    h = api('/api/dnsmasq/settings/add_host', {'host': {'host': 'ngfwtest-fixed', 'ip': '192.168.1.77', 'hwaddr': mac,
                                                       'descr': TAG + ' fixed address'}})
    api('/api/dnsmasq/service/reconfigure', {})
    time.sleep(10)
    with open('/tmp/dhcpr.conf', 'w') as fh:
        fh.write('reject 192.168.100.1;\ntimeout 30;\n')
    _rc, out = ns('dhcpr', 'dhclient -1 -s 192.168.1.1 -cf /tmp/dhcpr.conf -lf /tmp/dhcpr.leases -pf /tmp/dhcpr.pid dr0 '
                           '>/dev/null 2>&1; ip -4 addr show dr0 | grep inet', 90)
    if '192.168.1.77' not in out:
        # the client may have been faster than the DHCP server reload: release and ask again, as a user would reconnect
        time.sleep(10)
        _rc, out = ns('dhcpr', 'dhclient -r -cf /tmp/dhcpr.conf -lf /tmp/dhcpr.leases -pf /tmp/dhcpr.pid dr0 >/dev/null 2>&1; '
                               'ip -4 addr flush dev dr0; dhclient -1 -s 192.168.1.1 -cf /tmp/dhcpr.conf -lf /tmp/dhcpr.leases '
                               '-pf /tmp/dhcpr.pid dr0 >/dev/null 2>&1; ip -4 addr show dr0 | grep inet', 90)
    record('SVC-05', A, 'DHCP reservation (fixed address for a known device)',
           'Verify that a client with a reserved MAC address always receives its fixed address.',
           ['Services > Dnsmasq DNS & DHCP > Hosts: ngfwtest-fixed, MAC of the test client, 192.168.1.77; Apply.',
            'Connect the client and request an address.'],
           'The client receives 192.168.1.77.',
           'MAC %s -> %s' % (mac, ' '.join(out.split())[:100] or 'no address'),
           ok('192.168.1.77' in out), json.dumps(h) + '\n' + out)
    subprocess.run('ip netns exec dhcpr dhclient -r -cf /tmp/dhcpr.conf -lf /tmp/dhcpr.leases -pf /tmp/dhcpr.pid dr0 '
                   '>/dev/null 2>&1; ip link del dr-br 2>/dev/null; ip netns del dhcpr', shell=True)
    if h.get('uuid'):
        api('/api/dnsmasq/settings/del_host/' + h['uuid'], {})
        api('/api/dnsmasq/service/reconfigure', {})

    # SVC-06 cron job
    actions = api('/api/cron/settings/get_job').get('job', {}).get('command', {})
    cmd = next((k for k in actions if 'alias' in k.lower() or 'firmware' in k.lower()), next(iter(actions), ''))
    j = api('/api/cron/settings/add_job', {'job': {'enabled': '1', 'minutes': '43', 'hours': '4', 'days': '*',
                                                   'months': '*', 'weekdays': '*', 'who': 'root', 'command': cmd,
                                                   'description': TAG + ' nightly job'}})
    api('/api/cron/service/reconfigure', {})
    time.sleep(2)
    _rc, tab = unit('cat /var/cron/tabs/* 2>/dev/null | grep -E "^43[[:space:]]+4[[:space:]]" | head -n 2')
    record('SVC-06', A, 'Scheduled job (cron)',
           'Verify that an administrator can schedule a system task.',
           ['System > Settings > Cron: add job at 04:43 every day, command "%s"; Apply.' % cmd],
           'The job appears in the system crontab.',
           'save: %s | crontab: %s' % (j.get('result'), ' '.join(tab.split())[:160] or '-'),
           ok(j.get('result') == 'saved' and tab.startswith('43') and cmd.split()[0] in tab), json.dumps(j) + '\n' + tab)
    if j.get('uuid'):
        api('/api/cron/settings/del_job/' + j['uuid'], {})
        api('/api/cron/service/reconfigure', {})

    # SVC-07 packet capture from the GUI
    pc = api('/api/diagnostics/packet_capture/set', {'packetcapture': {'settings': {
        'interface': 'vtnet1', 'promiscuous': '0', 'fam': 'ip', 'protocol_not': '0', 'protocol': 'ICMP',
        'port_not': '0', 'count': '10', 'description': TAG + ' capture'}}})
    jid = pc.get('uuid') or pc.get('id') or pc.get('jobid') or ''
    if jid:
        api('/api/diagnostics/packet_capture/start/' + jid, {})
    time.sleep(2)
    ns('inet', 'ping -c 4 -W 1 203.0.113.2 >/dev/null')
    time.sleep(3)
    view = api('/api/diagnostics/packet_capture/view/' + jid) if jid else {}
    if jid:
        api('/api/diagnostics/packet_capture/stop/' + jid, {})
        api('/api/diagnostics/packet_capture/remove/' + jid, {})
    txt = json.dumps(view)
    record('SVC-07', A, 'Packet capture from the GUI',
           'Verify that the administrator can capture packets on an interface and view them.',
           ['Interfaces > Diagnostics > Packet Capture: WAN, ICMP, 10 packets; Start.',
            'Ping the WAN address from the internet host; view the capture.'],
           'The capture shows the ICMP echo packets from 203.0.113.10.',
           'job %s | ICMP from 203.0.113.10 in view: %s' % (jid or '-', '203.0.113.10' in txt),
           ok(bool(jid) and '203.0.113.10' in txt), json.dumps(pc) + '\n' + txt[:1500])

    # SVC-08 NetFlow / traffic accounting
    nf_before = api('/api/diagnostics/netflow/getconfig')
    api('/api/diagnostics/netflow/setconfig', {'netflow': {'capture': {'interfaces': 'lan', 'version': 'v9',
                                                                       'targets': ''}, 'collect': {'enable': '1'},
                                                           'activeTimeout': '60', 'inactiveTimeout': '15'}})
    api('/api/diagnostics/netflow/reconfigure', {})
    time.sleep(5)
    ns('lanc', 'curl -s -m 5 -o /dev/null http://%s/big.bin' % INET)
    time.sleep(5)
    st = api('/api/diagnostics/netflow/status')
    cache = api('/api/diagnostics/netflow/cache_stats')
    record('SVC-08', A, 'NetFlow traffic accounting',
           'Verify that NetFlow capture can be enabled on an interface and collects flows locally (Reporting > Insight).',
           ['Reporting > NetFlow: listen on LAN, version 9, local capture on; Apply.', 'Generate traffic from the LAN client.'],
           'NetFlow status active; the flow cache shows entries for the LAN interface.',
           'status: %s | cache: %s' % (json.dumps(st)[:120], json.dumps(cache)[:160]),
           ok('active' in json.dumps(st).lower() and bool(cache)), json.dumps([nf_before, st, cache])[:2000])
    api('/api/diagnostics/netflow/setconfig', {'netflow': {'capture': {'interfaces': ''}, 'collect': {'enable': '0'}}})
    api('/api/diagnostics/netflow/reconfigure', {})

    # SVC-09 service monitor (Monit) and service overview
    mst = api('/api/monit/status/get/xml')
    svc = api('/api/core/service/search', {'current': 1, 'rowCount': 200})
    rows = svc.get('rows', [])
    running = [r.get('name') for r in rows if r.get('running') in (1, '1', True)]
    s1 = shot('svc-09-services', '/ui/core/service', 900, 6000)
    record('SVC-09', A, 'Service overview and service monitor',
           'Verify that the administrator sees the state of every service and that the monitor reports them.',
           ['System > Diagnostics > Services: list.', 'Services > Monit > Status.'],
           'Services listed with their state; the core services run.',
           '%d services, running: %s | monit: %s' % (len(rows), ', '.join(sorted(map(str, running)))[:200],
                                                    json.dumps(mst)[:80]),
           ok(len(rows) > 5 and any('unbound' in str(n) for n in running)), json.dumps(rows)[:1500], [s1])

    # SVC-10 boot environment snapshots (ZFS)
    sup = api('/api/core/snapshots/is_supported')
    sn = api('/api/core/snapshots/add', {'name': 'ngfwtest-snap', 'note': TAG + ' before change'})
    time.sleep(2)
    lst = api('/api/core/snapshots/search', {'current': 1, 'rowCount': 50})
    names = [r.get('name') for r in lst.get('rows', [])]
    _rc, bectl = unit('bectl list 2>/dev/null | head -n 6')
    record('SVC-10', A, 'Boot environment snapshots (roll back the whole system)',
           'Verify that a snapshot of the installed system can be taken before a change (ZFS boot environments).',
           ['System > Snapshots: add "ngfwtest-snap".', 'Check the list.'],
           'Snapshots supported; the new boot environment is listed.',
           'supported: %s | add: %s | list: %s' % (json.dumps(sup)[:60], json.dumps(sn)[:60], ', '.join(map(str, names))[:160]),
           ok('ngfwtest-snap' in names or 'ngfwtest-snap' in bectl), json.dumps([sup, sn]) + '\n' + bectl)
    for r in lst.get('rows', []):
        if r.get('name') == 'ngfwtest-snap' and r.get('uuid'):
            ngfw.CREATED.add(r['uuid'])           # made by this test (matched by its name)
            api('/api/core/snapshots/del/' + r['uuid'], {})
    unit('bectl destroy -F ngfwtest-snap 2>/dev/null; true')

    # SVC-11 system tunable
    tn = api('/api/core/tunables/add_item', {'sysctl': {'tunable': 'net.inet.tcp.keepidle', 'value': '3600000',
                                                         'descr': TAG + ' keepalive 1 h'}})
    api('/api/core/tunables/reconfigure', {})
    time.sleep(2)
    _rc, val = unit('sysctl -n net.inet.tcp.keepidle')
    record('SVC-11', A, 'System tunable (kernel setting)',
           'Verify that a kernel tunable set in the GUI is applied.',
           ['System > Settings > Tunables: net.inet.tcp.keepidle = 3600000; Apply.'],
           'sysctl returns 3600000.',
           'save: %s | sysctl: %s' % (tn.get('result'), val.strip()),
           ok(val.strip() == '3600000'), json.dumps(tn))
    if tn.get('uuid'):
        api('/api/core/tunables/del_item/' + tn['uuid'], {})
        api('/api/core/tunables/reconfigure', {})
    unit('sysctl net.inet.tcp.keepidle=7200000 >/dev/null 2>&1; true')


if __name__ == '__main__':
    run()
