"""Area 3 - Web proxy, URL filtering, gateway antivirus (WEB-01 .. WEB-06)."""

import hashlib
import json
import os
import time

from ngfw import api, unit, ns, shot, record, ok, REPORT

A = 'Web proxy, URL filtering and antivirus'
INET = '203.0.113.10'
WWW = os.path.join(REPORT, 'lab', 'www')
ICAP = 'icap://[::1]:1344/avscan'


def proxy(**forward):
    f = {'interfaces': 'lan', 'transparentMode': '1', 'addACLforInterfaceSubnets': '1',
         'icap': {'enable': '1', 'RequestURL': ICAP, 'ResponseURL': ICAP}}
    f.update(forward)
    r = api('/api/proxy/settings/set', {'proxy': {'general': {'enabled': '1'}, 'forward': f}})
    api('/api/proxy/service/reconfigure', {})
    api('/api/firewall/filter/apply', {})
    time.sleep(12)
    return r


def curl(url, extra='', t=15):
    _rc, out = ns('lanc', 'curl -s -m %d %s -o /tmp/lanc.out -w "%%{http_code} %%{size_download}" %s; echo; '
                          'head -c 4000 /tmp/lanc.out | tr -s " \\n" " " | head -c 600' % (t, extra, url), t + 10)
    first, _, body = out.partition('\n')
    return first.strip(), body


def lab_dns():
    have = json.dumps(api('/api/unbound/settings/search_host_override'))
    for h in ('lab-blocked', 'lab-ok'):
        if '"%s"' % h not in have:
            api('/api/unbound/settings/add_host_override', {'host': {'enabled': '1', 'hostname': h, 'domain': 'example',
                                                                     'rr': 'A', 'server': INET,
                                                                     'description': 'NGFWTEST lab name'}})
    api('/api/unbound/service/reconfigure', {})
    time.sleep(4)


def transparent_nat():
    """The port forward an administrator adds for transparent HTTP (Web Proxy help: 'add a NAT rule')."""
    for row in api('/api/firewall/d_nat/search_rule').get('rows', []):
        if 'NGFWTEST transparent' in (row.get('descr') or ''):
            return row['uuid']
    r = api('/api/firewall/d_nat/add_rule', {'rule': {
        'disabled': '0', 'interface': 'lan', 'ipprotocol': 'inet', 'protocol': 'tcp',
        'source': {'network': 'lan'}, 'destination': {'network': 'any', 'port': '80'},
        'target': '127.0.0.1', 'local-port': '3128', 'pass': 'pass', 'log': '1',
        'descr': 'NGFWTEST transparent HTTP to proxy'}})
    api('/api/firewall/d_nat/apply', {})
    time.sleep(6)
    return r.get('uuid')


def run():
    lab_dns()
    r = proxy()
    nat = transparent_nat()
    st = api('/api/proxy/service/status')
    code, _b = curl('http://%s/' % INET)
    _rc, alog = unit('tail -n 3 /var/log/squid/access.log')
    _rc, rdr = unit('pfctl -s nat | grep "^rdr" | grep -E "3128|3129" | head -3')
    s1 = shot('web-01-proxy', '/ui/proxy', 1000, 7000)
    record('WEB-01', A, 'Transparent web proxy on the LAN',
           'Verify that web traffic from the LAN is transparently sent through the proxy and logged.',
           ['Services > Web Proxy > Administration: enable the proxy, LAN interface, transparent HTTP proxy, '
            'ICAP to the local antivirus (c-icap/ClamAV); Apply.',
            'Firewall > NAT > Port Forward: LAN, TCP, any -> port 80, redirect to 127.0.0.1:3128 (transparent proxy rule).',
            'From LAN client 192.168.1.100 open http://203.0.113.10/ without any proxy setting.',
            'Check the proxy access log.'],
           'Page loads (200); the request appears in the proxy access log; a redirect rule to the proxy port exists.',
           'Proxy %s; HTTP %s; redirect: %s; access log: %s' % (st.get('status'), code, rdr.replace('\n', ' | ')[:150],
                                                               alog.splitlines()[-1][:160] if alog else '-'),
           ok(st.get('status') == 'running' and code.startswith('200') and INET in alog and '3128' in rdr),
           json.dumps(r) + '\n' + rdr + '\n' + alog, [s1])

    # WEB-02 explicit proxy + blacklist
    r = proxy(acl={'blackList': 'lab-blocked.example'})
    for _i in range(9):     # the proxy reloads its access lists in the background
        code_b, body_b = curl('http://lab-blocked.example/')
        if code_b.startswith('403'):
            break
        time.sleep(10)
    code_ok, _ = curl('http://lab-ok.example/')
    code_x, _ = curl('http://lab-blocked.example/', '-x http://192.168.1.1:3128')
    record('WEB-02', A, 'Domain blocking (URL filter) in the proxy',
           'Verify that a blocked domain is refused with a block page, in transparent and explicit proxy mode, while '
           'other sites still work.',
           ['Web Proxy > Forward Proxy > Access Control List: add lab-blocked.example to the blacklist; Apply.',
            'From the LAN client open http://lab-blocked.example/ (transparent) and again via proxy 192.168.1.1:3128.',
            'Open http://lab-ok.example/ (not blocked).'],

           'Blocked domain: HTTP 403 with the proxy error page (both modes); other site: 200.',
           'blocked (transparent) %s, (explicit) %s; other %s; page text: %s' % (code_b, code_x, code_ok, body_b[:160]),
           ok(code_b.startswith('403') and code_x.startswith('403') and code_ok.startswith('200')),
           json.dumps(r) + '\n' + body_b)
    proxy(acl={'blackList': ''})

    # WEB-03 EICAR blocked, clean file passes
    code_v, body_v = curl('http://%s/eicar.com' % INET)
    code_c, _ = curl('http://%s/index.html' % INET)
    time.sleep(2)
    _rc, clog = unit('tail -n 30 /var/log/c-icap/server.log 2>/dev/null | grep -i "virus\\|eicar" | tail -n 3; '
                     'tail -n 40 /var/log/clamav/clamd.log 2>/dev/null | grep -i "eicar\\|FOUND" | tail -n 3')
    record('WEB-03', A, 'Gateway antivirus blocks a virus download (EICAR)',
           'Verify that a file containing a virus signature is blocked by the proxy antivirus (c-icap + ClamAV) and '
           'clean files are delivered.',
           ['With the proxy and ICAP enabled, download http://203.0.113.10/eicar.com (industry standard test virus) '
            'from the LAN client.', 'Download http://203.0.113.10/index.html.'],
           'EICAR replaced by a virus-found page (HTTP 403 or a block page, no EICAR string); clean file 200.',
           'EICAR: %s, body: %s | clean: %s | AV log: %s' % (code_v, body_v[:200], code_c,
                                                           clog.replace('\n', ' | ')[:200] or '-'),
           ok('EICAR-STANDARD-ANTIVIRUS-TEST-FILE' not in body_v and code_c.startswith('200')
              and (code_v.startswith('403') or 'virus' in body_v.lower())), body_v + '\n' + clog)

    # WEB-04 large clean download integrity through proxy + AV
    big = os.path.join(WWW, 'big.bin')
    want = hashlib.sha256(open(big, 'rb').read()).hexdigest()
    t0 = time.time()
    _rc, out = ns('lanc', 'curl -s -m 120 http://%s/big.bin | sha256sum' % INET, 150)
    el = time.time() - t0
    got = out.split()[0] if out else ''
    record('WEB-04', A, 'Large clean download passes through proxy and antivirus unchanged',
           'Verify that a 20 MB clean binary file is delivered complete and unmodified.',
           ['Download http://203.0.113.10/big.bin (20 MB random data) from the LAN client through the transparent proxy.',
            'Compare SHA-256 with the original.'],
           'Same SHA-256; time recorded.',
           'sha256 match: %s; %.1f s (%.1f MB/s)' % (got == want, el, 20 / el if el else 0), ok(got == want),
           'want %s\ngot  %s' % (want, got))

    # WEB-05 antivirus engine and signatures
    _rc, av = unit('ls -la /var/db/clamav/ 2>/dev/null | grep -E "cvd|cld"; sockstat -l | grep clamd | grep -v stream | head -1; sockstat -l | grep c-icap | grep -v stream | head -1')
    s1 = shot('web-05-clamav', '/ui/clamav', 900, 7000)
    record('WEB-05', A, 'Antivirus engine running with signature databases',
           'Verify that the ClamAV engine and ICAP service run and signature databases are present.',
           ['Open Services > ClamAV and Services > C-ICAP.', 'Check the signature files (main, daily, bytecode).'],
           'clamd and c-icap listening; main/daily/bytecode databases present.',
           av.replace('\n', ' | ')[:300], ok('clamd' in av and ('c-icap' in av or 'c_icap' in av) and ('main' in av and 'daily' in av)),
           av, [s1])

    # turn the proxy off again (lab default)
    if nat:
        api('/api/firewall/d_nat/del_rule/' + nat, {})
        api('/api/firewall/d_nat/apply', {})
    api('/api/proxy/settings/set', {'proxy': {'general': {'enabled': '0'}, 'forward': {'transparentMode': '0',
                                                                                     'icap': {'enable': '0'}}}})
    api('/api/proxy/service/reconfigure', {})
    api('/api/firewall/filter/apply', {})


if __name__ == '__main__':
    run()
