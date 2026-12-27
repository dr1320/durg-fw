"""Area 14 - Interfaces and NAT: VLAN, loopback, virtual IP, 1:1 NAT, outbound NAT rule, URL-table alias,
interface groups (NET-01 .. NET-07). Kit 128."""

import json
import os
import time

from ngfw import api, unit, ns, shot, record, ok, REPORT
from t01_fw import apply as pf_apply, default_lan

A = 'Interfaces and NAT'
INET = '203.0.113.10'
LANC = '192.168.1.100'
TAG = 'NGFWTEST'
VIP1 = '203.0.113.30'     # outbound NAT address
VIP2 = '203.0.113.31'     # 1:1 NAT address of the LAN client


def apply_filter(what='filter'):
    # apply and wait until pf has loaded the new rule set
    pf_apply(what)


def lan_top(res):
    # like dragging a new LAN rule above "Default allow LAN to any rule" in the GUI
    if res.get('uuid'):
        api('/api/firewall/filter/move_rule_before/%s/%s' % (res['uuid'], default_lan()), {})
    return res


def nat_mode(mode):
    # Firewall > NAT > Outbound: mode (automatic / hybrid); the setting lives in the legacy config section
    unit('''php -r 'require_once("config.inc"); require_once("util.inc"); global $config; '''
         '''$config["nat"]["outbound"]["mode"]="%s"; write_config("NGFWTEST outbound NAT mode %s");' ''' % (mode, mode))


def add_vip(addr, descr):
    r = api('/api/interfaces/vip_settings/add_item', {'vip': {
        'mode': 'ipalias', 'interface': 'wan', 'network': addr + '/24', 'subnet': addr, 'subnet_bits': '24',
        'descr': TAG + ' ' + descr}})
    api('/api/interfaces/vip_settings/reconfigure', {})
    time.sleep(3)
    return r


def run():
    # NET-01 VLAN on the LAN parent
    v = api('/api/interfaces/vlan_settings/add_item', {'vlan': {'if': 'vtnet0', 'tag': '177', 'pcp': '0',
                                                                 'descr': TAG + ' VLAN 177', 'vlanif': 'vlan0.177'}})
    api('/api/interfaces/vlan_settings/reconfigure', {})
    time.sleep(3)
    _rc, ifc = unit('ifconfig vlan0.177 2>&1 | grep -E "vlan:|flags" | head -n 3')
    s1 = shot('net-01-vlan', '/ui/interfaces/vlan', 700, 6000)
    record('NET-01', A, 'VLAN interface (IEEE 802.1Q) on a physical port',
           'Verify that a VLAN device with the given tag is created on the parent interface.',
           ['Interfaces > Devices > VLAN: parent vtnet0 (LAN), tag 177, priority 0, device vlan0.177; Apply.',
            'Check the device on the unit.'],
           'Device vlan0.177 exists with vlan 177 on parent vtnet0.',
           'save: %s | %s' % (v.get('result'), ' '.join(ifc.split())[:200]),
           ok(v.get('result') == 'saved' and 'vlan: 177' in ifc and 'vtnet0' in ifc), json.dumps(v) + '\n' + ifc, [s1])
    if v.get('uuid'):
        api('/api/interfaces/vlan_settings/del_item/' + v['uuid'], {})
        api('/api/interfaces/vlan_settings/reconfigure', {})

    # NET-02 loopback device
    lo = api('/api/interfaces/loopback_settings/add_item', {'loopback': {'description': TAG + ' loopback'}})
    api('/api/interfaces/loopback_settings/reconfigure', {})
    time.sleep(2)
    _rc, lif = unit('ifconfig -l')
    record('NET-02', A, 'Loopback interface',
           'Verify that an additional loopback device can be created (e.g. as a stable router ID or service address).',
           ['Interfaces > Devices > Loopback: add; Apply.'],
           'A new device lo1 (or higher) exists.',
           'save: %s | interfaces: %s' % (lo.get('result'), lif.strip()),
           ok(lo.get('result') == 'saved' and any(x.startswith('lo') and x != 'lo0' for x in lif.split())),
           json.dumps(lo) + '\n' + lif)
    if lo.get('uuid'):
        api('/api/interfaces/loopback_settings/del_item/' + lo['uuid'], {})
        api('/api/interfaces/loopback_settings/reconfigure', {})

    # NET-03 virtual IP (IP alias) on WAN, answered to ARP/ping from the internet side
    vip1 = add_vip(VIP1, 'outbound NAT address')
    icmp = api('/api/firewall/filter/add_rule', {'rule': {
        'enabled': '1', 'action': 'pass', 'quick': '1', 'interface': 'wan', 'direction': 'in', 'ipprotocol': 'inet',
        'protocol': 'ICMP', 'source_net': INET, 'destination_net': VIP1, 'log': '1',
        'description': TAG + ' allow ping to VIP'}})
    apply_filter()
    _rc, ping = ns('inet', 'ping -c 3 -W 2 %s | tail -n 2' % VIP1)
    _rc, ifw = unit('ifconfig vtnet1 | grep "inet "')
    s1 = shot('net-03-vip', '/ui/interfaces/vip', 700, 6000)
    record('NET-03', A, 'Virtual IP address (IP alias) on WAN',
           'Verify that an additional address can be added to an interface and is reachable.',
           ['Interfaces > Virtual IPs > Settings: IP Alias, WAN, 203.0.113.30/24; Apply.',
            'WAN rule: allow ICMP from 203.0.113.10 to 203.0.113.30 (WAN is closed by default).',
            'From the internet host ping 203.0.113.30.'],
           'Address on vtnet1; ping replies.',
           'save: %s | %s | ping: %s' % (vip1.get('result'), ' '.join(ifw.split())[:200], ping.replace('\n', ' ')[:90]),
           ok(VIP1 in ifw and ' 0% packet loss' in ping), json.dumps([vip1, icmp]) + '\n' + ifw, [s1])
    if icmp.get('uuid'):
        api('/api/firewall/filter/del_rule/' + icmp['uuid'], {})

    # NET-04 outbound NAT rule: the LAN client leaves with the virtual IP (mode Hybrid: manual + automatic rules)
    nat_mode('hybrid')
    sn = api('/api/firewall/source_nat/add_rule', {'rule': {
        'enabled': '1', 'interface': 'wan', 'ipprotocol': 'inet', 'protocol': 'any', 'source_net': LANC,
        'destination_net': 'any', 'target': VIP1, 'log': '1', 'description': TAG + ' outbound NAT to VIP'}})
    apply_filter('source_nat')
    ns('lanc', 'curl -s -m 5 -o /dev/null http://%s/' % INET)
    time.sleep(1)
    _rc, seen = ns('inet', 'ss -tn state time-wait "( sport = :80 )" | tail -n 3')
    _rc, natr = unit('pfctl -s nat | grep -F "%s" | head -n 2' % VIP1)
    s1 = shot('net-04-outbound', '/ui/firewall/source_nat', 800, 6000)
    record('NET-04', A, 'Outbound NAT rule with a chosen translation address',
           'Verify that a manual outbound (source) NAT rule translates a LAN host to a chosen public address.',
           ['Firewall > NAT > Outbound: mode Hybrid (manual rules first, then the automatic ones).',
            'Firewall > NAT > Source NAT: WAN, source 192.168.1.100, translate to 203.0.113.30; Apply.',
            'From the LAN client open http://203.0.113.10/; check the source address seen by the server.'],
           'The server sees 203.0.113.30; the pf NAT rule names 203.0.113.30.',
           'server sees: %s | pf: %s' % (' '.join(seen.split()[-2:]), ' '.join(natr.split())[:180]),
           ok(VIP1 in seen and VIP1 in natr), json.dumps(sn) + '\n' + seen + '\n' + natr, [s1])
    if sn.get('uuid'):
        api('/api/firewall/source_nat/del_rule/' + sn['uuid'], {})
    nat_mode('automatic')
    apply_filter('source_nat')

    # NET-05 1:1 NAT: 203.0.113.31 <-> 192.168.1.100 (LAN web server on port 8000)
    vip2 = add_vip(VIP2, '1:1 NAT address')
    o2o = api('/api/firewall/one_to_one/add_rule', {'rule': {
        'enabled': '1', 'interface': 'wan', 'type': 'binat', 'source_net': LANC, 'destination_net': 'any',
        'external': VIP2, 'log': '1', 'description': TAG + ' 1:1 NAT LAN client'}})
    fr = api('/api/firewall/filter/add_rule', {'rule': {
        'enabled': '1', 'action': 'pass', 'quick': '1', 'interface': 'wan', 'direction': 'in', 'ipprotocol': 'inet',
        'protocol': 'TCP', 'source_net': INET, 'destination_net': LANC, 'destination_port': '8000', 'log': '1',
        'description': TAG + ' allow 1:1 NAT web'}})
    apply_filter('one_to_one')
    apply_filter()
    _rc, inb = ns('inet', 'curl -s -m 6 http://%s:8000/ | head -c 80' % VIP2)
    ns('lanc', 'curl -s -m 5 -o /dev/null http://%s/' % INET)
    time.sleep(1)
    _rc, seen2 = ns('inet', 'ss -tn state time-wait "( sport = :80 )" | tail -n 2')
    s1 = shot('net-05-onetoone', '/ui/firewall/one_to_one', 800, 6000)
    record('NET-05', A, '1:1 NAT (bidirectional) for an internal server',
           'Verify that a 1:1 NAT entry maps a public address to an internal host in both directions.',
           ['Virtual IP 203.0.113.31 on WAN.', 'Firewall > NAT > One-to-One: WAN, internal 192.168.1.100, external '
            '203.0.113.31; Apply.', 'WAN rule: allow TCP 8000 from 203.0.113.10 to 192.168.1.100.',
            'From the internet open http://203.0.113.31:8000/; from the LAN client open http://203.0.113.10/.'],
           'Inbound: the LAN web server answers; outbound: the server sees 203.0.113.31.',
           'inbound: %s | outbound seen as: %s' % (inb.strip()[:60], ' '.join(seen2.split()[-2:])),
           ok('DURG-LAB LAN web server' in inb and VIP2 in seen2), json.dumps([o2o, fr]) + '\n' + inb + '\n' + seen2, [s1])
    for u, p in ((o2o.get('uuid'), '/api/firewall/one_to_one/del_rule/'), (fr.get('uuid'), '/api/firewall/filter/del_rule/')):
        if u:
            api(p + u, {})
    api('/api/firewall/one_to_one/apply', {})
    apply_filter()
    for vv in (vip1, vip2):
        if vv.get('uuid'):
            api('/api/interfaces/vip_settings/del_item/' + vv['uuid'], {})
    api('/api/interfaces/vip_settings/reconfigure', {})

    # NET-06 URL table alias: addresses loaded from a web list, used in a block rule
    with open(os.path.join(REPORT, 'lab', 'www', 'urltable.txt'), 'w') as fh:
        fh.write(INET + '\n')
    al = api('/api/firewall/alias/add_item', {'alias': {
        'enabled': '1', 'name': 'ngfwtest_urltable', 'type': 'urltable', 'updatefreq': '1',
        'content': 'http://%s/urltable.txt' % INET, 'description': TAG + ' URL table'}})
    br = lan_top(api('/api/firewall/filter/add_rule', {'rule': {
        'enabled': '1', 'action': 'block', 'quick': '1', 'interface': 'lan', 'direction': 'in', 'ipprotocol': 'inet',
        'protocol': 'TCP', 'source_net': 'lan', 'destination_net': 'ngfwtest_urltable', 'destination_port': '8080',
        'log': '1', 'description': TAG + ' block URL-table hosts on 8080'}}))
    api('/api/firewall/alias/reconfigure', {})
    apply_filter()
    tbl = ''
    for _i in range(6):
        _rc, tbl = unit('pfctl -t ngfwtest_urltable -T show 2>&1 | head -n 5')
        if INET in tbl:
            break
        unit('configctl filter refresh_aliases >/dev/null 2>&1')
        time.sleep(5)
    _rc, c8080 = ns('lanc', 'curl -s -m 4 -o /dev/null -w "%%{http_code}" http://%s:8080/' % INET)
    record('NET-06', A, 'URL table alias (address list fetched from a web server)',
           'Verify that an alias of type URL Table loads addresses from a list on a web server and that a rule using '
           'it blocks those addresses.',
           ['Firewall > Aliases: URL Table (IPs), http://203.0.113.10/urltable.txt (lists 203.0.113.10), refresh 1 day.',
            'LAN rule: block TCP 8080 to the alias; Apply.', 'From the LAN client open http://203.0.113.10:8080/.'],
           'The alias table contains 203.0.113.10; the request is blocked (no HTTP answer).',
           'table: %s | HTTP to 8080: %s' % (' '.join(tbl.split()) or '-', c8080 or 'none'),
           ok(INET in tbl and not c8080.startswith('200')), json.dumps([al, br]) + '\n' + tbl)
    if br.get('uuid'):
        api('/api/firewall/filter/del_rule/' + br['uuid'], {})
    apply_filter()
    if al.get('uuid'):
        api('/api/firewall/alias/del_item/' + al['uuid'], {})
        api('/api/firewall/alias/reconfigure', {})

    # NET-07 interface group with a rule on the group
    gr = api('/api/firewall/group/add_item', {'group': {'ifname': 'NGFWTESTGRP', 'members': 'lan', 'nogroup': '0',
                                                        'sequence': '0', 'descr': TAG + ' interface group'}})
    api('/api/firewall/group/reconfigure', {})
    gr_rule = api('/api/firewall/filter/add_rule', {'rule': {
        'enabled': '1', 'action': 'block', 'quick': '1', 'interface': 'NGFWTESTGRP', 'direction': 'in',
        'ipprotocol': 'inet', 'protocol': 'TCP', 'source_net': 'any', 'destination_net': INET,
        'destination_port': '8080', 'log': '1', 'description': TAG + ' group rule block 8080'}})
    apply_filter()
    _rc, gif = unit('ifconfig -g NGFWTESTGRP 2>&1')
    _rc, g8080 = ns('lanc', 'curl -s -m 4 -o /dev/null -w "%%{http_code}" http://%s:8080/' % INET)
    _rc, g80 = ns('lanc', 'curl -s -m 4 -o /dev/null -w "%%{http_code}" http://%s/' % INET)
    record('NET-07', A, 'Interface group with a shared rule',
           'Verify that a rule written for an interface group applies to its member interfaces.',
           ['Firewall > Groups: NGFWTESTGRP with member LAN.', 'Rule on NGFWTESTGRP: block TCP 8080 to 203.0.113.10.',
            'From the LAN client open port 8080 and port 80.'],
           'Group contains vtnet0; port 8080 blocked, port 80 still works.',
           'members: %s | 8080: %s | 80: %s' % (gif.strip(), g8080 or 'none', g80),
           ok('vtnet0' in gif and not g8080.startswith('200') and g80.startswith('200')), json.dumps([gr, gr_rule]))
    if gr_rule.get('uuid'):
        api('/api/firewall/filter/del_rule/' + gr_rule['uuid'], {})
    apply_filter()
    if gr.get('uuid'):
        api('/api/firewall/group/del_item/' + gr['uuid'], {})
        api('/api/firewall/group/reconfigure', {})


if __name__ == '__main__':
    run()
