"""
0.4 tests: the rule assistant's intent check (rules.apply_intent), the
"allow X only" block-the-rest rule, the accuracy test data and scoring, and
the alert-explain field filter. No language model is needed.
"""

import json
import os
import unittest

from test_durgai import TMP  # noqa: F401 (sets env)

import eval_rules  # noqa: E402
import explain  # noqa: E402
import rules  # noqa: E402

CTX = {'interfaces': {'lan': 'LAN', 'wan': 'WAN', 'opt1': 'GUEST', 'opt2': 'DMZ'},
       'aliases': {'admin_hosts', 'web_servers', 'blocked_sites'}, 'gui_port': '443'}


def base(**kw):
    r = {'action': 'pass', 'interface': 'lan', 'direction': 'in', 'ipprotocol': 'inet', 'protocol': 'any',
         'source_net': 'lan', 'source_port': '', 'destination_net': 'any', 'destination_port': '',
         'log': True, 'description': 'test'}
    r.update(kw)
    return r


def final(request, **kw):
    raw, notes, only = rules.apply_intent(request, base(**kw), CTX)
    rule, _w = rules.validate_rule(raw, CTX)
    return rule, notes, only


class TestIntent(unittest.TestCase):
    def test_allow_only_dns_drafted_as_block(self):
        # the 124 finding: the model drafted "allow ... only" as a block rule
        rule, notes, only = final('allow DNS from LAN to 8.8.8.8 only', action='block', destination_net='8.8.8.8')
        self.assertEqual(rule['action'], 'pass')
        self.assertEqual((rule['protocol'], rule['destination_port']), ('TCP/UDP', '53'))
        self.assertTrue(only)
        self.assertTrue(any('pass' in n for n in notes))
        comp = rules.companion_block(rule, 'allow DNS from LAN to 8.8.8.8 only')
        self.assertEqual((comp['action'], comp['destination_net'], comp['destination_port']), ('block', 'any', '53'))
        rules.validate_rule(comp, CTX)

    def test_gui_block_too_broad(self):
        # the 124 finding: "block 10.0.0.5 from the web GUI" came back far too broad
        rule, notes, _o = final('block 10.0.0.5 from reaching the firewall web GUI', action='block', source_net='any')
        self.assertEqual(rule['source_net'], '10.0.0.5')
        self.assertEqual((rule['destination_net'], rule['protocol'], rule['destination_port']), ('lanip', 'TCP', '443'))
        self.assertGreaterEqual(len(notes), 2)

    def test_gui_port_from_config(self):
        ctx = dict(CTX, gui_port='8443')
        raw, _n, _o = rules.apply_intent('block the guest network from the web GUI', base(interface='opt1', action='block'), ctx)
        self.assertEqual(raw['destination_port'], '8443')

    def test_negative_wording_is_block(self):
        rule, _n, _o = final('do not allow the guest network to reach the LAN', interface='opt1', source_net='opt1',
                             destination_net='lan')
        self.assertEqual(rule['action'], 'block')
        rule, _n, _o = final('the guest network must not reach the DMZ', interface='opt1', source_net='opt1')
        self.assertEqual(rule['action'], 'block')

    def test_service_and_explicit_port(self):
        rule, _n, _o = final('block outbound telnet from LAN', action='block', protocol='TCP', source_port='23')
        self.assertEqual((rule['source_port'], rule['destination_port']), ('', '23'))
        rule, _n, _o = final('allow the backup server 10.20.1.5 to reach 10.20.1.9 on port 873')
        self.assertEqual((rule['protocol'], rule['destination_port']), ('TCP', '873'))
        self.assertEqual((rule['source_net'], rule['destination_net']), ('10.20.1.5', '10.20.1.9'))

    def test_ping_is_icmp(self):
        rule, _n, _o = final('allow ping from LAN to anywhere', protocol='TCP', destination_port='80')
        self.assertEqual((rule['protocol'], rule['destination_port']), ('ICMP', ''))

    def test_correct_draft_is_left_alone(self):
        r = base(action='block', protocol='TCP', destination_port='22', interface='opt1', source_net='opt1')
        raw, notes, only = rules.apply_intent('block SSH from the guest network', dict(r), CTX)
        self.assertEqual(notes, [])
        self.assertFalse(only)
        self.assertEqual(raw, r)

    def test_ambiguous_verb_not_changed(self):
        # both "allow" and "block": leave the model's choice, the admin decides
        raw, notes, _o = rules.apply_intent('block everything but allow DNS', base(action='block'), CTX)
        self.assertEqual(raw['action'], 'block')
        self.assertFalse(any('Action' in n for n in notes))

    def test_only_restricts_source(self):
        rule, _n, only = final('allow only 192.168.1.10 to use SSH to 192.168.1.2', source_net='192.168.1.10',
                               destination_net='192.168.1.2')
        self.assertTrue(only)
        comp = rules.companion_block(rule, 'allow only 192.168.1.10 to use SSH to 192.168.1.2')
        self.assertEqual((comp['source_net'], comp['destination_net']), ('lan', '192.168.1.2'))

    def test_udp_service_protocol(self):
        rule, _n, _o = final('allow syslog from 192.168.1.1 to the log server 10.0.0.50', protocol='TCP', destination_port='514')
        self.assertEqual((rule['protocol'], rule['destination_net']), ('UDP', '10.0.0.50'))
        rule, _n, _o = final('allow DNS over TCP to 10.0.0.53', protocol='TCP/UDP')
        self.assertEqual(rule['protocol'], 'TCP')

    def test_interface_network_as_source(self):
        for req, got in (('block the guest VLAN from reaching the LAN', 'any'), ('block SMB from guest to LAN', 'lan'),
                         ('the guest network must not reach the DMZ', 'any')):
            rule, _n, _o = final(req, action='block', interface='opt1', source_net=got, destination_net='lan')
            self.assertEqual(rule['source_net'], 'opt1', req)
        # WAN: "any" stays (internet sources)
        rule, _n, _o = final('allow port 1194 UDP from the internet to the firewall', interface='wan', source_net='any',
                             destination_net='wan')
        self.assertEqual((rule['source_net'], rule['destination_net']), ('any', 'wanip'))

    def test_interface_name_and_host_mask(self):
        rule, _w = rules.validate_rule(base(destination_net='dmz', source_net='10.10.10.5/32'), CTX)
        self.assertEqual((rule['destination_net'], rule['source_net']), ('opt2', '10.10.10.5'))

    def test_from_to_addresses_settle_both_sides(self):
        rule, _n, _o = final('allow rsync from 192.168.1.40 to 192.168.1.41', source_net='lanip', destination_net='192.168.1.40')
        self.assertEqual((rule['source_net'], rule['destination_net']), ('192.168.1.40', '192.168.1.41'))
        rule, _n, _o = final('I want to block 10.9.9.9 from SSH into 192.168.1.2', action='block', source_net='10.9.9.9',
                             destination_net='192.168.1.2', protocol='TCP', destination_port='22')
        self.assertEqual((rule['source_net'], rule['destination_net']), ('10.9.9.9', '192.168.1.2'))

    def test_ipv6_and_named_alias(self):
        rule, _n, _o = final('allow IPv6 ping from LAN', protocol='ICMP')
        self.assertEqual((rule['ipprotocol'], rule['protocol']), ('inet6', 'IPV6-ICMP'))
        rule, _n, _o = final('allow web_servers in the DMZ to reach the internet on HTTPS', interface='opt2',
                             source_net='blocked_sites')
        self.assertEqual(rule['source_net'], 'web_servers')

    def test_subject_after_verb_is_source(self):
        rule, _n, _o = final('allow the backup server 10.20.1.5 to reach the NAS 10.20.1.9 on port 873', protocol='TCP',
                             source_net='lanip', destination_net='10.20.1.9', destination_port='873')
        self.assertEqual((rule['source_net'], rule['destination_net']), ('10.20.1.5', '10.20.1.9'))
        rule, _n, _o = final('block host 192.168.1.77 from the internet', action='block', source_net='any',
                             destination_net='192.168.1.77')
        self.assertEqual((rule['source_net'], rule['destination_net']), ('192.168.1.77', 'any'))

    def test_internet_source_enters_on_wan(self):
        rule, notes, _o = final('allow 203.0.113.10 to reach the web server 192.168.10.80 on HTTPS', protocol='TCP',
                                source_net='203.0.113.10', destination_net='192.168.10.80', destination_port='443')
        self.assertEqual(rule['interface'], 'wan')
        rule, _n, _o = final('allow 10.0.0.5 to reach 192.168.1.9 on HTTPS', source_net='10.0.0.5', destination_net='192.168.1.9')
        self.assertEqual(rule['interface'], 'lan')

    def test_rule_on_the_interface_of_the_source_network(self):
        rule, _n, _o = final('block SMB from guest to LAN', action='block', interface='lan', source_net='opt1',
                             destination_net='lan', protocol='TCP', destination_port='445')
        self.assertEqual(rule['interface'], 'opt1')
        rule, _n, _o = final('allow LAN to reach the DMZ on HTTPS', interface='lan', source_net='lan', destination_net='opt2')
        self.assertEqual(rule['interface'], 'lan')

    def test_block_alias_from_network(self):
        rule, _n, _o = final('block the alias blocked_sites from the LAN', action='block', source_net='blocked_sites')
        self.assertEqual((rule['source_net'], rule['destination_net']), ('lan', 'blocked_sites'))

    def test_two_services_one_port(self):
        rule, notes, _o = final('allow the guest network to reach the internet on HTTP and HTTPS', interface='opt1',
                                source_net='opt1', protocol='TCP', destination_port='80,443')
        self.assertIn(rule['destination_port'], ('80', '443'))
        self.assertTrue(any('port alias' in n for n in notes))

    def test_intent_output_still_validated(self):
        # a correction can never produce something the validator would not accept
        raw, _n, _o = rules.apply_intent('allow port 99999 from LAN', base(), CTX)
        with self.assertRaises(rules.RuleError):
            rules.validate_rule(raw, CTX)


class TestEval(unittest.TestCase):
    def test_cases_are_well_formed(self):
        ctx, cases = eval_rules.load_cases()
        self.assertGreaterEqual(len(cases), 100)
        for c in cases:
            self.assertTrue(c['request'])
            for k, v in c['expect'].items():
                self.assertIn(k, rules.FIELDS)
                for val in (v if isinstance(v, list) else [v]):
                    if k in ('source_net', 'destination_net'):
                        rules._net(val, ctx, k)
                    elif k == 'destination_port':
                        rules._port(val, ctx, k)

    def test_matches(self):
        self.assertEqual(eval_rules.matches({'action': 'pass', 'protocol': 'TCP'}, {'action': 'pass', 'protocol': ['TCP', 'UDP']}), [])
        self.assertEqual(eval_rules.matches({'action': 'block'}, {'action': 'pass'}), ['action'])
        self.assertEqual(eval_rules.matches(None, {'action': 'pass'}), ['action'])


class TestExplain(unittest.TestCase):
    def test_fields_filtered_and_cleaned(self):
        f = explain.facts_from({'alert': 'ET SCAN x\x00y', 'src_ip': '1.2.3.4', 'payload': 'secret', 'tls.sni': 'a' * 500})
        self.assertNotIn('payload', f)
        self.assertNotIn('\x00', f['alert'])
        self.assertLessEqual(len(f['tls.sni']), 200)
        self.assertEqual(explain.facts_from('not a dict'), {})


class TestRuleFacts(unittest.TestCase):
    def test_rule_metadata_read_by_sid(self):
        d = os.path.join(TMP, 'rules')
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, 'emerging-x.rules'), 'w') as fh:
            fh.write('# alert ip any any -> any any (msg:"old"; sid:1;)\n')
            fh.write('alert ip any any -> any any (msg:"GPL ATTACK_RESPONSE id check returned root"; content:"uid=0"; '
                     'classtype:bad-unknown; sid:2100498; rev:7; metadata:created_at 2010_09_23, confidence Medium, '
                     'signature_severity Informational, mitre_tactic_name Execution;)\n')
        f = explain.rule_facts(2100498, d)
        self.assertEqual(f['rule.classtype'], 'bad-unknown')
        self.assertEqual((f['rule.confidence'], f['rule.signature_severity']), ('Medium', 'Informational'))
        self.assertEqual(f['rule.mitre_tactic_name'], 'Execution')
        self.assertEqual(explain.rule_facts('1; rm -rf /', d), {})
        self.assertEqual(explain.rule_facts(1, d), {})   # commented-out rule is not used

    def test_flow_fields_kept(self):
        f = explain.facts_from({'alert': 'x', 'direction': 'to_server', 'flow.bytes_toserver': 105, 'flow.junk': 'n'})
        self.assertEqual((f['direction'], f['flow.bytes_toserver']), ('to_server', '105'))
        self.assertNotIn('flow.junk', f)


if __name__ == '__main__':
    unittest.main()


class TestRefine041(unittest.TestCase):
    """0.4.1: corrections for drafts of Phi-3.5-mini (the 11 misses of the 125 acceptance test)."""

    def check(self, request, want, **draft):
        raw, _n, _o = rules.apply_intent(request, base(**draft), CTX)
        for k, v in want.items():
            if isinstance(v, list):
                self.assertIn(raw.get(k), v, (request, k, raw))
            else:
                self.assertEqual(str(raw.get(k)), v, (request, k, raw))

    def test_service_from_named_interface(self):
        self.check('block VNC from the guest VLAN', {'interface': 'opt1'}, action='block', protocol='TCP', destination_port='5900')

    def test_to_the_internet_is_any(self):
        self.check('allow the LAN to reach the internet', {'destination_net': 'any'}, destination_net='wan')

    def test_internal_source_to_gui_enters_inside(self):
        self.check('block 10.0.0.5 from reaching the firewall web GUI', {'destination_net': ['lanip', 'opt1ip', 'opt2ip']},
                   action='block', interface='wan', source_net='10.0.0.5', destination_net='wanip', protocol='TCP', destination_port='443')

    def test_internal_host_cut_off_from_internet(self):
        self.check('block host 192.168.1.77 from the internet', {'interface': 'lan', 'source_net': '192.168.1.77'},
                   action='block', interface='wan', source_net='192.168.1.77')

    def test_named_hosts_not_widened(self):
        self.check('allow 192.168.1.20 to reach 10.0.0.8', {'source_net': '192.168.1.20', 'destination_net': '10.0.0.8'},
                   source_net='192.168.1.0/24', destination_net='10.0.0.0/8')

    def test_alias_as_source(self):
        self.check('allow the admin hosts alias admin_hosts to reach the web GUI', {'source_net': 'admin_hosts', 'destination_net': 'lanip'},
                   source_net='lanip', destination_net='lanip', protocol='TCP', destination_port='443')

    def test_named_interface_subject_to_gui(self):
        self.check('block the DMZ from the firewall web interface', {'interface': 'opt2', 'destination_net': 'opt2ip'},
                   action='block', interface='wan', destination_net='wanip', protocol='TCP', destination_port='443')

    def test_ping_from_internet_on_wan(self):
        self.check('block ping from the internet', {'interface': 'wan'}, action='block', interface='lan', protocol='ICMP', source_net='any')

    def test_port_from_internet_to_firewall(self):
        self.check('allow port 1194 UDP from the internet to the firewall', {'destination_net': 'wanip'},
                   interface='wan', protocol='UDP', source_net='any', destination_net='lanip', destination_port='1194')

    def test_alias_in_dmz_to_internet(self):
        self.check('allow web_servers in the DMZ to reach the internet on HTTPS', {'source_net': 'web_servers', 'interface': 'opt2'},
                   interface='opt2', protocol='TCP', source_net='opt2', destination_port='443')

    def test_interface_address_as_source_means_network(self):
        self.check('never let the DMZ reach 192.168.1.5', {'source_net': 'opt2'},
                   action='block', interface='opt2', source_net='opt2ip', destination_net='192.168.1.5')

    def test_guests_from_lan_keeps_the_draft(self):
        self.check('block guests from lan', {'interface': 'opt1', 'source_net': 'opt1', 'destination_net': 'lan'},
                   action='block', interface='opt1', source_net='opt1', destination_net='lan')
