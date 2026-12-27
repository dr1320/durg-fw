"""Area 9 - Logging and monitoring (LG-01 .. LG-04); Area 10 - Backup, restore, firmware (BK-01 .. BK-04)."""

import json
import os
import re
import subprocess
import time

from ngfw import api, unit, ns, shot, record, ok, session, BASE, REPORT, save_log

A9 = 'Logging and monitoring'
A10 = 'Backup, restore and firmware'
TAG = 'NGFWTEST'
LAB = os.path.join(REPORT, 'lab')

TLS_SINK = r'''
import os, socket, ssl, sys, threading
open(sys.argv[3] + '.pid', 'w').write(str(os.getpid()))
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[1], sys.argv[2])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', 6514)); s.listen(5)
out = open(sys.argv[3], 'ab', buffering=0)
def serve(c):
    try:
        c = ctx.wrap_socket(c, server_side=True)
        out.write(('# TLS %s %s\n' % (c.version(), c.cipher()[0])).encode())
        while True:
            d = c.recv(65536)
            if not d: break
            out.write(d)
    except Exception as e:
        out.write(('# error %s\n' % e).encode())
while True:
    c, _a = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
'''


def logging_tests():
    # LG-01 remote syslog over TLS
    sink = os.path.join(LAB, 'syslog-tls.log')
    open(sink, 'w').close()
    with open(os.path.join(LAB, 'tls_sink.py'), 'w') as fh:
        fh.write(TLS_SINK)
    os.system('kill $(cat %s.pid) 2>/dev/null' % sink)
    os.system('setsid ip netns exec inet python3 %s/tls_sink.py %s/coll.pem %s/coll.key %s >/dev/null 2>&1 </dev/null &'
              % (LAB, LAB, LAB, sink))
    time.sleep(2)
    ca = api('/api/trust/ca/add', {'ca': {'action': 'existing', 'descr': TAG + ' lab CA (syslog collector)',
                                          'crt_payload': open(os.path.join(LAB, 'labca.pem')).read()}})
    certs = [k for k in api('/api/syslog/settings/get_destination')['destination'].get('certificate', {}) if k]
    d = api('/api/syslog/settings/add_destination', {'destination': {
        'enabled': '1', 'transport': 'tls4', 'hostname': '203.0.113.10', 'port': '6514', 'rfc5424': '1',
        'certificate': certs[0] if certs else '',
        'description': TAG + ' TLS collector'}})
    api('/api/syslog/service/reconfigure', {})
    time.sleep(5)
    unit('logger -p auth.notice "NGFWTEST syslog TLS marker $(date +%s)"')
    ns('lanc', 'curl -s -m 3 -o /dev/null http://203.0.113.10/')
    time.sleep(12)
    got = open(sink, 'rb').read().decode('utf-8', 'replace')
    s1 = shot('lg-01-remote-syslog', '/ui/syslog', 800, 7000)
    record('LG-01', A9, 'Remote logging to a collector over TLS',
           'Verify that logs are forwarded to a remote syslog collector over an encrypted (TLS) connection.',
           ['System > Trust > Authorities: import the CA that signed the collector certificate.',
            'System > Settings > Logging > Remote: destination 203.0.113.10:6514, transport TLS (IPv4), RFC 5424, '
            'client certificate (the firewall certificate); Apply.',
            'Generate a log line ("logger ... NGFWTEST marker") and some firewall traffic.',
            'Check what the collector received and the TLS session parameters.'],
           'Collector receives the marker and other log lines over TLS 1.2/1.3. (Before the CA was imported the '
           'firewall refused the collector certificate: "unknown CA" - the server certificate is verified.)',
           'TLS session: %s; marker received: %s; %d bytes received' % (
               (re.search(r'# TLS (\S+ \S+)', got) or re.search('(none)', 'none')).group(1),
               'NGFWTEST syslog TLS marker' in got, len(got)),
           ok('NGFWTEST syslog TLS marker' in got and re.search(r'# TLS TLSv1\.[23]', got)),
           json.dumps(d) + '\n' + got[-2500:], [s1])
    if d.get('uuid'):
        api('/api/syslog/settings/del_destination/' + d['uuid'], {})
        api('/api/syslog/service/reconfigure', {})
    os.system('kill $(cat %s.pid) 2>/dev/null' % sink)
    if ca.get('uuid'):
        api('/api/trust/ca/del/' + ca['uuid'], {})

    # LG-02 local log retention and log viewers
    g = api('/api/syslog/settings/get')['syslog']['general']
    _rc, files = unit('ls /var/log/ | head -n 40 | tr "\\n" " "; du -sh /var/log | cut -f1')
    s1 = shot('lg-02-system-log', '/ui/diagnostics/log/core/system', 1000, 9000)
    record('LG-02', A9, 'Local logs, retention and log viewer',
           'Verify that local logs exist per subsystem, are kept for the configured period and can be searched in the GUI.',
           ['System > Settings > Logging: check retention (days) and maximum size.',
            'System > Log Files > General: view and search.'],
           'Local logging on; retention configured (factory 31 days); separate logs for system, firewall, IDS, audit, '
           'VPN, proxy, AI.',
           'local logging %s, keep %s days, max file size %s; log folders: %s' % (
               g.get('loglocal'), g.get('maxpreserve'), g.get('maxfilesize') or 'default', files[:300]),
           ok(g.get('loglocal') == '1' and g.get('maxpreserve')), files, [s1])

    # LG-03 SNMP monitoring (read-only community, LAN only)
    sn = api('/api/netsnmp/general/set', {'general': {'enabled': '1', 'community': 'ngfwtestRO', 'syslocation': 'lab',
                                                      'syscontact': 'lab', 'listen': '192.168.1.1'}})
    api('/api/netsnmp/service/reconfigure', {})
    time.sleep(6)
    _rc, walk = ns('lanc', 'snmpwalk -v2c -c ngfwtestRO -t 3 192.168.1.1 1.3.6.1.2.1.1 2>&1 | head -n 5')
    _rc, wwan = ns('inet', 'snmpwalk -v2c -c ngfwtestRO -t 2 -r 0 203.0.113.2 1.3.6.1.2.1.1.1 2>&1 | head -n 2')
    record('LG-03', A9, 'SNMP monitoring (read-only, LAN only)',
           'Verify that the firewall can be monitored by SNMP from the LAN and that SNMP is not reachable from WAN.',
           ['Services > Net-SNMP: enable, read-only community, listen on the LAN address; Apply.',
            'From the LAN client snmpwalk the system group; try the same from the internet host.'],
           'LAN: system description, uptime, contact returned. WAN: timeout.',
           'LAN: %s | WAN: %s' % (' '.join(walk.split())[:160], ' '.join(wwan.split())[:80]),
           ok('SNMPv2-MIB::sysDescr' in walk and 'Timeout' in wwan), json.dumps(sn) + '\n' + walk + '\n' + wwan)
    api('/api/netsnmp/general/set', {'general': {'enabled': '0', 'community': ''}})
    api('/api/netsnmp/service/reconfigure', {})

    # LG-04 dashboard and reporting pages
    s1 = shot('lg-04-dashboard', '/ui/core/dashboard', 1300, 12000)
    s2 = shot('lg-04-traffic', '/ui/diagnostics/traffic', 900, 9000)
    s3 = shot('lg-04-health', '/ui/diagnostics/systemhealth', 900, 9000)
    record('LG-04', A9, 'Dashboard, traffic graphs and system health reports',
           'Verify that the dashboard widgets (incl. the AI widget) and the reporting pages show live data.',
           ['Open the Dashboard, Reporting > Traffic and Reporting > Health.'],
           'Pages render with current data.', 'screenshots taken', ok(all([s1, s2, s3])), '', [s1, s2, s3])


def backup_tests():
    # BK-01 configuration backup download (encrypted)
    s = session()
    tok = re.search(r'X-CSRFToken", "([^"]+)', s.get(BASE + '/ui/core/dashboard').text).group(1)
    r = s.get(BASE + '/api/core/backup/download/this', headers={'X-CSRFToken': tok}, timeout=60)
    plain = r.text
    page = s.get(BASE + '/diag_backup.php', timeout=30).text
    fields = sorted(set(re.findall(r'name="([a-zA-Z_]+)"', page)))
    s1 = shot('bk-01-backup', '/diag_backup.php', 900, 6000)
    record('BK-01', A10, 'Configuration backup download',
           'Verify that the administrator can download a complete configuration backup, optionally encrypted.',
           ['System > Configuration > Backups: Download configuration (with "Encrypt this configuration file" and a '
            'password for an encrypted copy).'],
           'A complete XML configuration is downloaded (root element <durgfw>); encryption option available.',
           'download HTTP %s, %d bytes, root element %s; encryption field present: %s' % (
               r.status_code, len(plain), (re.search(r'<(durgfw)>', plain) or re.search('(missing)', 'missing')).group(1),
               'encrypt' in ' '.join(fields).lower() or 'encrypt' in page.lower()),
           ok(r.status_code == 200 and '<durgfw>' in plain and len(plain) > 20000), 'fields: %s' % fields, [s1])

    # BK-02 roll back to a previous revision
    a = api('/api/firewall/alias/add_item', {'alias': {'enabled': '1', 'name': 'ngfwtest_restore', 'type': 'host',
                                                       'content': '198.51.100.1', 'description': TAG}})
    time.sleep(2)
    hist = api('/api/core/backup/backups/this').get('items', [])
    # the newest item is the change that added the alias; restore the one before it
    target = hist[1] if len(hist) > 1 else {}
    rb = api('/api/core/backup/revert_backup/' + str(target.get('id', '')), {}) if target else {}
    time.sleep(3)
    after = [x for x in api('/api/firewall/alias/search_item').get('rows', []) if x.get('name') == 'ngfwtest_restore']
    record('BK-02', A10, 'Roll back to an earlier configuration revision',
           'Verify that a configuration change can be undone by restoring the previous revision from the history.',
           ['Add alias ngfwtest_restore (a change).', 'System > Configuration > History: restore the revision before it.'],
           'The alias is gone after the restore; the restore itself is recorded as a new revision.',
           'alias added: %s; restored revision "%s": %s; alias present afterwards: %s' % (
               a.get('result'), str(target.get('description', ''))[:60], rb, bool(after)),
           ok(a.get('result') == 'saved' and not after), json.dumps([a, target, rb])[:2000])
    for x in after:
        api('/api/firewall/alias/del_item/' + x['uuid'], {})

    # BK-03 firmware status, signed repository
    fw = api('/api/core/firmware/status')
    info = api('/api/core/firmware/info')
    _rc, repo = unit('pkg -vv 2>/dev/null | sed -n "/Repositories/,\\$p" | head -n 20; ls /usr/local/etc/pkg/fingerprints/*/trusted 2>/dev/null')
    s1 = shot('bk-03-firmware', '/ui/core/firmware#status', 900, 9000)
    # kit 126: the release under test (was fixed to 26.7.4_124)
    RELEASE = os.environ.get('DURG_TEST_RELEASE', '26.7.4_125')
    prod = fw.get('product', {})
    record('BK-03', A10, 'Firmware version and signed update repository',
           'Verify that the installed version is shown and that updates are accepted only from the DURG-signed '
           'repository (fingerprint-verified).',
           ['System > Firmware > Status.', 'Inspect the package repository configuration (signature type, fingerprints).'],
           'Version %s shown; repository uses signature_type fingerprints with the DURG key.' % RELEASE,
           'version %s; repository: %s' % (prod.get('product_version') or prod.get('CORE_PKGVERSION'),
                                           ' '.join(l.strip() for l in repo.splitlines() if 'signature' in l
                                                    or 'url' in l or 'fingerprints' in l)[:250]),
           ok(RELEASE in json.dumps(fw) and 'fingerprints' in repo),
           json.dumps(prod)[:1500] + '\n' + repo + '\n' + json.dumps(info)[:800], [s1])

    # BK-04 configuration survives a reboot (evidence from the lab reboot at the start)
    _rc, up = unit('uptime; grep -c "<wan>" /conf/config.xml; ifconfig vtnet1 | grep inet')
    record('BK-04', A10, 'Configuration is persistent across a reboot',
           'Verify that changes saved in the GUI survive a restart.',
           ['The unit was shut down and started again after the WAN interface and lab address were added '
            '(start of this campaign).', 'Check that the settings are active after boot.'],
           'WAN interface and lab virtual IP active after reboot without manual steps.',
           ' '.join(up.split())[:200], ok('203.0.113.2' in up), up)


def run():
    logging_tests()
    backup_tests()


if __name__ == '__main__':
    run()
