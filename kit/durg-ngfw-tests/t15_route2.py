"""Area 15 - Advanced routing: OSPF (FRR), policy-based routing, gateway group failover, routing diagnostics
(RT-05 .. RT-08). Kit 128.

Lab: a second router "inet2" (network namespace on the WAN bridge, 203.0.113.20) next to the internet host
"inet" (203.0.113.10). Both answer on 10.44.0.1 with a page naming themselves, so a test can see which
router the firewall used."""

import json
import os
import re
import time

from ngfw import api, unit, ns, shot, record, ok
from t01_fw import apply as pf_apply, default_lan

A = 'Routing and traffic shaping'
INET = '203.0.113.10'
R2 = '203.0.113.20'
R1B = '203.0.113.21'          # second address of "inet", a separate gateway for the failover test
TAG = 'NGFWTEST'
FRR = '/tmp/frr-lab-ospf'
OSPF_CONF = """frr defaults traditional
hostname lab-r2
log file %s/frr.log
!
interface inet2r0
 ip ospf hello-interval 2
 ip ospf dead-interval 8
!
router ospf
 ospf router-id 203.0.113.20
 network 203.0.113.0/24 area 0.0.0.0
 redistribute connected
!
""" % FRR


def sh(cmd):
    return os.system(cmd + ' >/dev/null 2>&1')


def lab_up():
    """second router inet2 on the WAN bridge; both routers serve 10.44.0.1 with their own name"""
    sh('ip netns add inet2')
    sh('ip link add inet2r0 type veth peer name inet2-br')
    sh('ip link set inet2r0 netns inet2')
    sh('ip link set inet2-br master virbr-dwan up')
    ns('inet2', 'ip addr add %s/24 dev inet2r0; ip link set inet2r0 up; ip link set lo up; '
                'ip route add 192.168.1.0/24 via 203.0.113.2; '
                'ip link add lab44 type dummy; ip addr add 10.44.0.1/24 dev lab44; ip link set lab44 up; '
                'ip link add lab66 type dummy; ip addr add 10.66.0.1/24 dev lab66; ip link set lab66 up' % R2)
    ns('inet', 'ip addr add %s/24 dev inet0; ip link add lab44 type dummy; ip addr add 10.44.0.1/24 dev lab44; '
               'ip link set lab44 up' % R1B)
    for name in ('inet', 'inet2'):
        d = '/tmp/ngfw-who-%s' % name
        os.makedirs(d, exist_ok=True)
        with open(d + '/index.html', 'w') as fh:
            fh.write('router %s\n' % name)
        sh('cd %s && setsid ip netns exec %s python3 -m http.server 8044 --bind 10.44.0.1 </dev/null &' % (d, name))
    time.sleep(2)


def lab_down():
    for name in ('inet', 'inet2'):
        _rc, pids = ns(name, 'true')
        for p in os.popen('ip netns pids %s 2>/dev/null' % name).read().split():
            try:
                c = open('/proc/%s/cmdline' % p).read()
            except OSError:
                continue
            if '10.44.0.1' in c or 'frr-lab-ospf' in c:
                sh('kill %s' % p)
    ns('inet', 'ip link del lab44; ip addr del %s/24 dev inet0' % R1B)
    sh('ip netns del inet2')
    sh('ip link del inet2-br')


def who():
    _rc, out = ns('lanc', 'curl -s -m 4 http://10.44.0.1:8044/')
    return out.strip()


def add_gw(name, addr, monitor=True):
    r = api('/api/routing/settings/add_gateway', {'gateway_item': {
        'name': name, 'interface': 'wan', 'ipprotocol': 'inet', 'gateway': addr, 'defaultgw': '0', 'disabled': '0',
        'monitor_disable': '0' if monitor else '1', 'monitor': addr, 'interval': '1', 'descr': TAG + ' ' + name}})
    return r


def lan_rule(gateway, descr):
    # a new gateway or group is offered to rules a few seconds after it is saved: retry like a user would
    res = {}
    for _i in range(10):
        res = api('/api/firewall/filter/add_rule', {'rule': {
            'enabled': '1', 'action': 'pass', 'quick': '1', 'interface': 'lan', 'direction': 'in', 'ipprotocol': 'inet',
            'protocol': 'any', 'source_net': 'lan', 'destination_net': '10.44.0.0/24', 'gateway': gateway, 'log': '1',
            'description': TAG + ' ' + descr}})
        if res.get('uuid'):
            break
        time.sleep(3)
    return res


def move_first(uuid):
    # like dragging the new rule above "Default allow LAN to any rule" in the GUI
    if uuid:
        api('/api/firewall/filter/move_rule_before/%s/%s' % (uuid, default_lan()), {})


def run():
    lab_up()
    try:
        _run()
    finally:
        lab_down()


def _run():
    # RT-05 OSPF adjacency and learned route
    os.makedirs(FRR, exist_ok=True)
    with open(FRR + '/frr.conf', 'w') as fh:
        fh.write(OSPF_CONF)
    sh('chown -R frr:frr %s' % FRR)
    ns('inet2', '/usr/libexec/frr/zebra -d -u frr -g frr -f {d}/frr.conf -i {d}/zebra.pid -z {d}/zserv.api '
                '--vty_socket {d} >/dev/null 2>&1; sleep 1; /usr/libexec/frr/ospfd -d -u frr -g frr -f {d}/frr.conf '
                '-i {d}/ospfd.pid -z {d}/zserv.api --vty_socket {d} >/dev/null 2>&1; true'.format(d=FRR), 30)
    api('/api/quagga/general/set', {'general': {'enabled': '1', 'fwrules': '1'}})
    api('/api/quagga/ospfsettings/set', {'ospf': {'enabled': '1', 'routerid': '203.0.113.2'}})
    net = api('/api/quagga/ospfsettings/add_network', {'network': {'enabled': '1', 'ipaddr': '203.0.113.0',
                                                                   'netmask': '24', 'area': '0.0.0.0'}})
    itf = api('/api/quagga/ospfsettings/add_interface', {'interface': {'enabled': '1', 'interfacename': 'wan',
                                                                       'area': '0.0.0.0', 'hellointerval': '2',
                                                                       'deadinterval': '8', 'networktype': 'broadcast'}})
    api('/api/quagga/service/reconfigure', {})
    apply_res = api('/api/firewall/filter/apply', {})
    nbr, rt = '', ''
    for _i in range(15):
        time.sleep(6)
        _rc, nbr = unit('vtysh -c "show ip ospf neighbor" 2>/dev/null | grep -E "203.0.113.20"')
        _rc, rt = unit('netstat -rn -f inet | grep -E "^10\\.66"')
        if 'Full' in nbr and R2 in rt:
            break
    _rc, ping = ns('lanc', 'ping -c 3 -W 2 10.66.0.1 | tail -n 2')
    s1 = shot('rt-05-ospf', '/ui/quagga/diagnostics/ospfoverview', 800, 9000)
    record('RT-05', A, 'Dynamic routing: OSPF adjacency and learned route (FRR)',
           'Verify that the firewall forms an OSPF adjacency on WAN and installs a prefix announced by the neighbour.',
           ['Routing > General: enable (with automatic firewall rules). Routing > OSPF: enable, router ID 203.0.113.2, '
            'network 203.0.113.0/24 area 0, interface WAN (hello 2 s, dead 8 s).',
            'The neighbour router 203.0.113.20 (FRR) redistributes 10.66.0.0/24.',
            'Check the neighbour state, the routing table and ping 10.66.0.1 from the LAN client.'],
           'Neighbour 203.0.113.20 in state Full; 10.66.0.0/24 via 203.0.113.20; ping replies.',
           'neighbour: %s | route: %s | ping: %s' % (' '.join(nbr.split())[:120], ' '.join(rt.split()),
                                                     ping.replace('\n', ' ')[:80]),
           ok('Full' in nbr and R2 in rt and ' 0% packet loss' in ping), json.dumps([net, itf, apply_res]) + '\n' + nbr, [s1])
    for u, p in ((net.get('uuid'), 'del_network'), (itf.get('uuid'), 'del_interface')):
        if u:
            api('/api/quagga/ospfsettings/%s/%s' % (p, u), {})
    api('/api/quagga/ospfsettings/set', {'ospf': {'enabled': '0'}})
    api('/api/quagga/general/set', {'general': {'enabled': '0'}})
    api('/api/quagga/service/reconfigure', {})
    api('/api/firewall/filter/apply', {})

    # RT-06 policy-based routing: one destination network through a chosen gateway
    g1 = add_gw('NGFWTEST_R1B', R1B)
    g2 = add_gw('NGFWTEST_R2', R2)
    api('/api/routing/settings/reconfigure', {})
    time.sleep(8)
    default_path = who()
    pr = lan_rule('NGFWTEST_R2', 'policy route 10.44.0.0/24 via R2')
    move_first(pr.get('uuid', ''))
    pf_apply()
    _rc, rto = unit('pfctl -sr | grep -F "route-to" | grep -F "%s" | head -n 1' % R2)
    policy_path = who()
    record('RT-06', A, 'Policy-based routing (rule with a gateway)',
           'Verify that a firewall rule can send matching traffic through a chosen gateway, regardless of the routing table.',
           ['System > Gateways: NGFWTEST_R2 = 203.0.113.20 on WAN.',
            'Firewall > Rules > LAN (first): pass LAN to 10.44.0.0/24, gateway NGFWTEST_R2; Apply.',
            'From the LAN client open http://10.44.0.1:8044/ (each router answers with its own name).'],
           'Without the rule the default route answers ("router inet"); with it, "router inet2"; pf rule has route-to 203.0.113.20.',
           'default: %s | policy: %s | pf: %s' % (default_path or '-', policy_path or '-', ' '.join(rto.split())[:150]),
           ok(policy_path == 'router inet2' and R2 in rto), json.dumps([g1, g2, pr]) + '\n' + rto)
    if pr.get('uuid'):
        api('/api/firewall/filter/del_rule/' + pr['uuid'], {})

    # RT-07 gateway group failover (tier 1 R1B in "inet", tier 2 R2 in "inet2")
    grp = api('/api/routing/group_settings/add', {'gateway_group': {
        'name': 'NGFWTEST_FAILOVER', 'item': 'NGFWTEST_R1B', 'item2': 'NGFWTEST_R2', 'trigger': 'down',
        'descr': TAG + ' failover group'}})
    api('/api/routing/group_settings/reconfigure', {})
    fr = lan_rule('NGFWTEST_FAILOVER', 'policy route via failover group')
    move_first(fr.get('uuid', ''))
    pf_apply()
    time.sleep(3)
    before = who()
    ns('inet', 'ip addr del %s/24 dev inet0' % R1B)          # tier-1 router fails
    status, after = '', ''
    for _i in range(12):
        time.sleep(5)
        st = api('/api/routes/gateway/status')
        status = ', '.join('%s %s' % (i.get('name'), i.get('status_translated')) for i in st.get('items', [])
                           if str(i.get('name', '')).startswith('NGFWTEST'))
        after = who()
        if after == 'router inet2':
            break
    ns('inet', 'ip addr add %s/24 dev inet0' % R1B)          # tier-1 router back
    back = ''
    for _i in range(12):
        time.sleep(5)
        back = who()
        if back == 'router inet':
            break
    s1 = shot('rt-07-gwgroups', '/ui/routing/configuration', 800, 7000)
    record('RT-07', A, 'Gateway group failover (multi-WAN)',
           'Verify that traffic sent to a gateway group moves to the tier-2 gateway when the tier-1 gateway fails, '
           'and back when it recovers.',
           ['System > Gateways: NGFWTEST_R1B 203.0.113.21 and NGFWTEST_R2 203.0.113.20, monitoring every second.',
            'System > Gateways > Group: NGFWTEST_FAILOVER, tier 1 R1B, tier 2 R2, trigger "member down".',
            'LAN rule to 10.44.0.0/24 with gateway NGFWTEST_FAILOVER.',
            'Remove 203.0.113.21 from the tier-1 router, wait, then restore it.'],
           'Before: "router inet"; after the failure: "router inet2" (R1B shown offline); after recovery: "router inet".',
           'before: %s | after failure: %s (%s) | after recovery: %s' % (before or '-', after or '-', status, back or '-'),
           ok(before == 'router inet' and after == 'router inet2' and back == 'router inet'), json.dumps([grp, fr]), [s1])
    if fr.get('uuid'):
        api('/api/firewall/filter/del_rule/' + fr['uuid'], {})
    api('/api/firewall/filter/apply', {})
    if grp.get('uuid'):
        api('/api/routing/group_settings/del/' + grp['uuid'], {})
        api('/api/routing/group_settings/reconfigure', {})
    for g in (g1, g2):
        if g.get('uuid'):
            api('/api/routing/settings/del_gateway/' + g['uuid'], {})
    api('/api/routing/settings/reconfigure', {})

    # RT-08 routing diagnostics: routing table, traceroute and ping from the GUI tools
    routes = api('/api/diagnostics/interface/get_routes')
    rows = routes if isinstance(routes, list) else routes.get('rows', routes.get('items', []))
    has_default = any((r.get('destination') == 'default') for r in rows if isinstance(r, dict))
    tr = api('/api/diagnostics/traceroute/set', {'traceroute': {'settings': {'hostname': INET, 'ipproto': 'inet',
                                                                            'protocol': 'icmp'}}})
    _rc, trc = unit('traceroute -n -w 1 -q 1 -m 4 %s 2>&1 | tail -n 3' % INET)
    s1 = shot('rt-08-routes', '/ui/diagnostics/interface/routes', 800, 6000)
    record('RT-08', A, 'Routing diagnostics (routing table, traceroute)',
           'Verify that the routing table and the traceroute tool are available to the administrator.',
           ['Interfaces > Diagnostics > Routes: show the table.', 'Interfaces > Diagnostics > Trace Route: 203.0.113.10, ICMP.'],
           'Table lists the default route via 203.0.113.10; traceroute returns the hop.',
           'routes: %d entries, default present: %s | traceroute: %s' % (len(rows), has_default,
                                                                        ' '.join(trc.split())[:160]),
           ok(has_default and tr.get('result') in ('ok', 'saved') and (' %s ' % INET) in (' ' + trc + ' ')),
           json.dumps(tr)[:2000] + '\n' + trc, [s1])


if __name__ == '__main__':
    run()
