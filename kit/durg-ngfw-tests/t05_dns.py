"""Area 5 - DNS resolver, DNS blocklist, DHCP (DNS-01 .. DNS-04)."""

import json
import os
import subprocess
import time

from ngfw import api, unit, ns, shot, record, ok

A = 'DNS and DHCP'


def dig(name, server='192.168.1.1', t='A'):
    _rc, out = ns('lanc', 'dig +tries=1 +time=3 @%s %s %s | grep -E "status:|^%s"' % (server, name, t, name.split('.')[0]))
    return out


def run():
    # DNS-01 resolver answers LAN clients; local host records
    out = dig('lab-ok.example')
    s1 = shot('dns-01-unbound', '/ui/unbound/overrides', 900, 7000)
    record('DNS-01', A, 'DNS resolver serves LAN clients, with local host records',
           'Verify that the built-in resolver (Unbound) answers LAN clients and serves administrator-defined host records.',
           ['Services > Unbound DNS > Overrides: host lab-ok.example -> 203.0.113.10 (lab record).',
            'From LAN client 192.168.1.100 query 192.168.1.1 for lab-ok.example.'],
           'NOERROR with A 203.0.113.10.', ' '.join(out.split())[:200],
           ok('NOERROR' in out and '203.0.113.10' in out), out, [s1])

    # DNS-02 DNS blocklist with a custom domain
    bl = api('/api/unbound/settings/add_dnsbl', {'blocklist': {
        'enabled': '1', 'type': '', 'blocklists': 'lab-ads.example', 'nxdomain': '0', 'address': '0.0.0.0',
        'description': 'NGFWTEST custom DNS block'}})
    api('/api/unbound/service/dnsbl', {})
    api('/api/unbound/service/reconfigure', {})
    time.sleep(8)
    blocked, okname = dig('lab-ads.example'), dig('lab-ok.example')
    s1 = shot('dns-02-blocklist', '/ui/unbound/dnsbl', 900, 7000)
    record('DNS-02', A, 'DNS blocklist (DNS filtering)',
           'Verify that a domain on the DNS blocklist is not resolved for LAN clients, while other names still are.',
           ['Services > Unbound DNS > Blocklist: add a blocklist entry with the custom domain lab-ads.example '
            '(answer 0.0.0.0); Apply.', 'From the LAN client query lab-ads.example and lab-ok.example.'],
           'lab-ads.example answers 0.0.0.0 (or NXDOMAIN); lab-ok.example still answers 203.0.113.10.',
           'blocked: %s | other: %s' % (' '.join(blocked.split())[:120], ' '.join(okname.split())[:120]),
           ok(('0.0.0.0' in blocked or 'NXDOMAIN' in blocked) and '203.0.113.10' in okname),
           json.dumps(bl) + '\n' + blocked + '\n' + okname, [s1])
    if bl.get('uuid'):
        api('/api/unbound/settings/del_dnsbl/' + bl['uuid'], {})
        api('/api/unbound/service/dnsbl', {})
        api('/api/unbound/service/reconfigure', {})

    # DNS-03 resolver is not an open resolver from WAN
    _rc, out = ns('inet', 'dig +tries=1 +time=3 @203.0.113.2 lab-ok.example | grep -E "status:|timed out|refused"')
    record('DNS-03', A, 'Resolver not reachable from the internet',
           'Verify that the DNS resolver does not answer queries arriving on WAN (no open resolver).',
           ['From the internet host query 203.0.113.2 for lab-ok.example.'],
           'No answer (timeout) - blocked by the WAN default deny.', ' '.join(out.split())[:200],
           ok('NOERROR' not in out), out)

    # DNS-04 DHCP lease to a new LAN client (separate namespace, rejects the lab bridge's own DHCP server)
    subprocess.run('ip netns add dhcpc 2>/dev/null; ip link add dh0 type veth peer name dh-br 2>/dev/null; '
                   'ip link set dh0 netns dhcpc; ip link set dh-br master virbr1 up; ip -n dhcpc link set dh0 up; '
                   'ip -n dhcpc link set lo up', shell=True)
    # no lease from an earlier run: dhclient would ask for that address again (INIT-REBOOT) and the lab
    # bridge's own server may confirm it - "reject" only covers new offers
    subprocess.run('[ -f /tmp/dhcpc-lab.pid ] && kill "$(cat /tmp/dhcpc-lab.pid)" 2>/dev/null; '
                   'rm -f /tmp/dhcpc-lab.leases /tmp/dhcpc-lab.pid; ip -n dhcpc -4 addr flush dev dh0 2>/dev/null', shell=True)
    with open('/tmp/dhcpc-lab.conf', 'w') as fh:
        fh.write('reject 192.168.100.1;\ntimeout 30;\n')
    _rc, out = ns('dhcpc', 'dhclient -1 -v -s 192.168.1.1 -cf /tmp/dhcpc-lab.conf -lf /tmp/dhcpc-lab.leases -pf /tmp/dhcpc-lab.pid dh0 '
                           '2>&1 | tail -n 4; ip -4 addr show dh0 | grep inet; ip route | grep default', 90)
    leases = api('/api/dnsmasq/leases/search')
    s1 = shot('dns-04-leases', '/ui/dnsmasq/leases', 800, 7000)
    record('DNS-04', A, 'DHCP server hands out an address from the LAN pool',
           'Verify that a new LAN client gets an IPv4 address, gateway and DNS from the DHCP server.',
           ['Services > Dnsmasq DNS & DHCP: range 192.168.1.100-199 on LAN (factory setting).',
            'Connect a new client on the LAN and request an address (dhclient, sent to 192.168.1.1: the lab bridge also '
            'runs the hypervisor\'s own DHCP server, which answers faster).', 'Check the leases page.'],
           'Address in 192.168.1.100-199, default gateway 192.168.1.1; lease listed.',
           ' '.join(out.split())[:250], ok('192.168.1.1' in out and 'inet 192.168.1.1' in out), out + '\n' +
           json.dumps(leases)[:1500], [s1])
    subprocess.run('ip netns exec dhcpc dhclient -r -cf /tmp/dhcpc-lab.conf -lf /tmp/dhcpc-lab.leases '
                   '-pf /tmp/dhcpc-lab.pid dh0 >/dev/null 2>&1; ip link del dh-br 2>/dev/null; ip netns del dhcpc',
                   shell=True)


if __name__ == '__main__':
    run()
