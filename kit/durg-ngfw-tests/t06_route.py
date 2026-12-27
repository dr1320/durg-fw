"""Area 6 - Routing (static, BGP with FRR), gateway monitoring, traffic shaping (RT-01 .. RT-05)."""

import json
import os
import re
import time

from ngfw import api, unit, ns, shot, record, ok

A = 'Routing and traffic shaping'
INET = '203.0.113.10'
TAG = 'NGFWTEST'
FRR = '/tmp/frr-lab'
FRR_CONF = """frr defaults traditional
hostname lab-isp
log file %s/frr.log
!
router bgp 65002
 bgp router-id 203.0.113.10
 no bgp ebgp-requires-policy
 neighbor 203.0.113.2 remote-as 65001
 !
 address-family ipv4 unicast
  network 10.88.0.0/24
  neighbor 203.0.113.2 activate
 exit-address-family
!
""" % FRR


def iperf(extra=''):
    _rc, out = ns('lanc', 'iperf3 -c %s -t 5 -4 -J %s' % (INET, extra), 60)
    try:
        j = json.loads(out)
        return round(j['end']['sum_received']['bits_per_second'] / 1e6, 1)
    except (ValueError, KeyError):
        return None


def run():
    # RT-01 gateway monitoring
    gw = api('/api/routes/gateway/status')
    s1 = shot('rt-01-gateways', '/ui/routing/configuration', 800, 7000)
    item = (gw.get('items') or [{}])[0]
    record('RT-01', A, 'Gateway with health monitoring',
           'Verify that the WAN gateway is defined and monitored (status, delay, loss).',
           ['System > Gateways: gateway LAB_WAN_GW 203.0.113.10 on WAN, default gateway, monitoring on.'],
           'Gateway listed as Online with delay/loss figures.',
           'LAB_WAN_GW: %s, delay %s, loss %s' % (item.get('status_translated'), item.get('delay'), item.get('loss')),
           ok(item.get('status_translated') == 'Online'), json.dumps(gw), [s1])

    # RT-02 static route via a second gateway
    ns('inet', 'ip addr add 203.0.113.20/24 dev inet0 2>/dev/null; ip link add lab77 type dummy 2>/dev/null; '
               'ip addr add 10.77.0.1/24 dev lab77 2>/dev/null; ip link set lab77 up')
    g2 = api('/api/routing/settings/add_gateway', {'gateway_item': {
        'name': 'LAB_R2', 'interface': 'wan', 'ipprotocol': 'inet', 'gateway': '203.0.113.20', 'defaultgw': '0',
        'disabled': '0', 'descr': TAG + ' second router'}})
    api('/api/routing/settings/reconfigure', {})
    rt = api('/api/routes/routes/add_route', {'route': {'network': '10.77.0.0/24', 'gateway': 'LAB_R2',
                                                        'descr': TAG + ' static route', 'disabled': '0'}})
    api('/api/routes/routes/reconfigure', {})
    time.sleep(5)
    _rc, table = unit('netstat -rn -f inet | grep -E "^10\\.77"')
    _rc, ping = ns('lanc', 'ping -c 3 -W 2 10.77.0.1 | tail -n 2')
    s1 = shot('rt-02-routes', '/ui/routes', 800, 7000)
    record('RT-02', A, 'Static route through a second gateway',
           'Verify that a static route sends a remote network to the chosen next hop.',
           ['System > Gateways: add LAB_R2 = 203.0.113.20 on WAN.',
            'System > Routes > Configuration: 10.77.0.0/24 via LAB_R2; Apply.',
            'Check the routing table; ping 10.77.0.1 from the LAN client.'],
           'Routing table shows 10.77.0.0/24 via 203.0.113.20; ping replies.',
           'route: %s | ping: %s' % (' '.join(table.split()), ping.replace('\n', ' ')[:100]),
           ok('203.0.113.20' in table and ' 0% packet loss' in ping), json.dumps([g2, rt]) + '\n' + table, [s1])
    if rt.get('uuid'):
        api('/api/routes/routes/del_route/' + rt['uuid'], {})
        api('/api/routes/routes/reconfigure', {})
    if g2.get('uuid'):
        api('/api/routing/settings/del_gateway/' + g2['uuid'], {})
        api('/api/routing/settings/reconfigure', {})
    ns('inet', 'ip link del lab77; ip addr del 203.0.113.20/24 dev inet0')

    # RT-03 BGP with FRR (lab ISP = FRR on the internet host)
    os.makedirs(FRR, exist_ok=True)
    os.system('chown -R frr:frr %s 2>/dev/null' % FRR)
    with open(FRR + '/frr.conf', 'w') as fh:
        fh.write(FRR_CONF)
    os.system('chown -R frr:frr %s' % FRR)
    ns('inet', 'ip link add lab88 type dummy 2>/dev/null; ip addr add 10.88.0.1/24 dev lab88 2>/dev/null; '
               'ip link set lab88 up; '
               '/usr/libexec/frr/zebra -d -u frr -g frr -f {d}/frr.conf -i {d}/zebra.pid -z {d}/zserv.api '
               '--vty_socket {d} >/dev/null 2>&1; sleep 1; '
               '/usr/libexec/frr/bgpd -d -u frr -g frr -f {d}/frr.conf -i {d}/bgpd.pid -z {d}/zserv.api '
               '--vty_socket {d} >/dev/null 2>&1; true'.format(d=FRR), 30)
    api('/api/quagga/general/set', {'general': {'enabled': '1'}})
    nb = api('/api/quagga/bgp/add_neighbor', {'neighbor': {'enabled': '1', 'address': INET, 'remoteas': '65002',
                                                           'description': TAG + ' lab ISP'}})
    api('/api/quagga/bgp/set', {'bgp': {'enabled': '1', 'asnumber': '65001', 'routerid': '203.0.113.2'}})
    fw = api('/api/firewall/filter/add_rule', {'rule': {
        'enabled': '1', 'action': 'pass', 'quick': '1', 'interface': 'wan', 'direction': 'in', 'ipprotocol': 'inet',
        'protocol': 'TCP', 'source_net': INET, 'destination_net': 'wanip', 'destination_port': '179', 'log': '1',
        'description': TAG + ' BGP from lab ISP'}})
    api('/api/firewall/filter/apply', {})
    api('/api/quagga/service/reconfigure', {})
    summ = ''
    for _i in range(12):
        time.sleep(10)
        _rc, summ = unit('vtysh -c "show ip bgp summary" 2>/dev/null | grep -E "203.0.113.10|BGP router"; '
                         'vtysh -c "show ip route 10.88.0.0/24" 2>/dev/null | head -n 4')
        if re.search(r'203\.0\.113\.10 .* 1 +[0-9]+ ', summ) or 'via 203.0.113.10' in summ:
            break
    _rc, kern = unit('netstat -rn -f inet | grep -E "^10\\.88"')
    _rc, ping = ns('lanc', 'ping -c 3 -W 2 10.88.0.1 | tail -n 2')
    s1 = shot('rt-03-bgp', '/ui/quagga/diagnostics/bgpsummary', 800, 9000)
    record('RT-03', A, 'Dynamic routing: BGP session and learned route (FRR)',
           'Verify that the firewall establishes an eBGP session with a neighbour and installs the learned prefix.',
           ['Routing > General: enable. Routing > BGP: enable, AS 65001, router ID 203.0.113.2; neighbour '
            '203.0.113.10 remote AS 65002.', 'Firewall: WAN rule TCP 179 from 203.0.113.10; Apply.',
            'The neighbour (lab ISP, FRR) announces 10.88.0.0/24.', 'Check BGP summary, the route and ping 10.88.0.1.'],
           'Session Established (1 prefix received); 10.88.0.0/24 via 203.0.113.10 in the kernel table; ping replies.',
           'BGP: %s | kernel: %s | ping: %s' % (' '.join(summ.split())[:260], ' '.join(kern.split()),
                                                ping.replace('\n', ' ')[:80]),
           ok('203.0.113.10' in kern and ' 0% packet loss' in ping), json.dumps([nb, fw]) + '\n' + summ, [s1])
    # tear down BGP
    if nb.get('uuid'):
        api('/api/quagga/bgp/del_neighbor/' + nb['uuid'], {})
    api('/api/quagga/bgp/set', {'bgp': {'enabled': '0'}})
    api('/api/quagga/general/set', {'general': {'enabled': '0'}})
    api('/api/quagga/service/reconfigure', {})
    if fw.get('uuid'):
        api('/api/firewall/filter/del_rule/' + fw['uuid'], {})
        api('/api/firewall/filter/apply', {})
    ns('inet', 'kill $(cat %s/bgpd.pid) $(cat %s/zebra.pid) 2>/dev/null; ip link del lab88' % (FRR, FRR))

    # RT-04 traffic shaper limits a host to 5 Mbit/s
    before = iperf('-R')
    p = api('/api/trafficshaper/settings/add_pipe', {'pipe': {'enabled': '1', 'bandwidth': '5', 'bandwidthMetric': 'Mbit',
                                                              'mask': 'none', 'description': TAG + ' 5 Mbit pipe'}})
    r = api('/api/trafficshaper/settings/add_rule', {'rule': {
        'enabled': '1', 'sequence': '1', 'interface': 'wan', 'proto': 'ip', 'source': 'any',
        'destination': '192.168.1.100', 'direction': 'in', 'target': p.get('uuid', ''),
        'description': TAG + ' download limit 192.168.1.100'}})
    api('/api/trafficshaper/service/reconfigure', {})
    time.sleep(5)
    after = iperf('-R')
    s1 = shot('rt-04-shaper', '/ui/trafficshaper', 800, 7000)
    record('RT-04', A, 'Traffic shaping: bandwidth limit for a host',
           'Verify that a shaper pipe limits the download bandwidth of one LAN host.',
           ['Firewall > Shaper > Pipes: 5 Mbit/s. Rules: WAN, in, destination 192.168.1.100 -> pipe; Apply.',
            'Measure the download rate with iperf3 before and after.'],
           'Without the rule the rate is far above 5 Mbit/s; with the rule it is at most about 5.5 Mbit/s.',
           'before: %s Mbit/s, after: %s Mbit/s' % (before, after),
           ok(before and after and after <= 5.6 and before > 20), json.dumps([p, r]), [s1])
    if r.get('uuid'):
        api('/api/trafficshaper/settings/del_rule/' + r['uuid'], {})
    if p.get('uuid'):
        api('/api/trafficshaper/settings/del_pipe/' + p['uuid'], {})
    api('/api/trafficshaper/service/reconfigure', {})


if __name__ == '__main__':
    run()
