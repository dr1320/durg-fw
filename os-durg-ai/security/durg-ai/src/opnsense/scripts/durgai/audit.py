#!/usr/local/bin/python3
"""
Copyright (C) 2026 DURG Networks
All rights reserved. BSD 2-Clause.

Phase 4 - configuration auditor. Reads /conf/config.xml and reports drift
from the DURG-FW baseline (the kit's hardening and least-privilege options,
CIS-style controls, CERT-In 5.6.5 MFA) as "config_audit" suggestions with a
deterministic remediation text. A finding that is fixed is marked resolved
on the next run. The auditor only reads; it never changes the configuration.

Every check tolerates a missing element (a different core version): it then
reports nothing rather than a false finding. Each check names the config
paths it reads - verify them against your release (README).

  audit.py          run (daily cron, or "Run audit now")
"""

import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import durgai_common as dc  # noqa: E402

PWCHECK = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'pwcheck.php')
SCORES = {1: 90, 2: 70, 3: 45, 4: 20}
MGMT_PORTS = {'22', '80', '443', '8443'}
RISKY_FORWARD_PORTS = {'22', '23', '139', '445', '1433', '3306', '3389', '5432', '5900'}
BASE = 'DURG-FW baseline'


def text(root, path):
    el = root.find(path)
    return None if el is None else (el.text or '').strip()


def present(root, path):
    return root.find(path) is not None


def port_set(value):
    out = set()
    for part in str(value or '').split(','):
        part = part.strip()
        if '-' in part:
            lo, _, hi = part.partition('-')
            if lo.isdigit() and hi.isdigit() and int(hi) - int(lo) < 70000:
                out.update(str(p) for p in range(int(lo), int(hi) + 1))
        elif part:
            out.add(part)
    return out


def _endpoint(el):
    """legacy <source>/<destination>: 'any', a network/alias, or an address"""
    if el is None or el.find('any') is not None:
        return 'any'
    for tag in ('network', 'address'):
        v = el.findtext(tag)
        if v:
            return v.strip()
    return 'any'


def filter_rules(root):
    """Legacy and MVC filter rules in one shape."""
    out = []
    flt = root.find('filter')
    if flt is not None:
        for r in flt.findall('rule'):
            dst = r.find('destination')
            out.append({
                'origin': 'legacy',
                'enabled': r.find('disabled') is None,
                'action': (r.findtext('type') or 'pass').strip(),
                'interfaces': [i.strip() for i in (r.findtext('interface') or '').split(',') if i.strip()],
                'src': _endpoint(r.find('source')),
                'dst': _endpoint(dst),
                'dport': (dst.findtext('port') if dst is not None else '') or '',
                'log': r.find('log') is not None,
                'descr': dc.clean_text(r.findtext('descr'), 100),
            })
    mvc = root.find('OPNsense/Firewall/Filter/rules')
    if mvc is not None:
        for r in mvc.findall('rule'):
            out.append({
                'origin': 'mvc',
                'enabled': (r.findtext('enabled') or '1').strip() == '1',
                'action': (r.findtext('action') or 'pass').strip(),
                'interfaces': [i.strip() for i in (r.findtext('interface') or '').split(',') if i.strip()],
                'src': (r.findtext('source_net') or 'any').strip() or 'any',
                'dst': (r.findtext('destination_net') or 'any').strip() or 'any',
                'dport': (r.findtext('destination_port') or '').strip(),
                'log': (r.findtext('log') or '0').strip() == '1',
                'descr': dc.clean_text(r.findtext('description'), 100),
            })
    return out


class Audit:
    def __init__(self, root, cfg):
        self.root = root
        self.cfg = cfg
        self.findings = []

    def add(self, check, severity, title, remedy, ref=BASE, **facts):
        facts.update(check=check, reference=ref)
        self.findings.append({
            'id': dc.suggestion_id('config_audit', check),
            'kind': 'config_audit',
            'source': 'audit',
            'severity': severity,
            'score': SCORES[severity],
            'title': title,
            'explanation': remedy,
            'facts': facts,
            'action': None,
        })

    # ---------------------------------------------------------- management
    def ssh(self):
        r = self.root
        if text(r, 'system/ssh/enabled') not in ('enabled', '1'):
            return
        if text(r, 'system/ssh/permitrootlogin') == '1':
            self.add('ssh_root', 1, 'SSH allows root login',
                     'Untick "Permit root user login" in System: Settings: Administration: Secure Shell and '
                     'use a named administrator account with a key.')
        if text(r, 'system/ssh/passwordauth') == '1':
            self.add('ssh_password', 2, 'SSH accepts passwords',
                     'Untick "Permit password login" in System: Settings: Administration: Secure Shell; use '
                     'keys only (MaxAuthTries/lockout still apply).')
        if not text(r, 'system/ssh/interfaces'):
            self.add('ssh_all_ifaces', 3, 'SSH listens on every interface',
                     'Set "Listen Interfaces" for Secure Shell to the management interface only.')

    def gui(self):
        r = self.root
        if text(r, 'system/webgui/protocol') == 'http':
            self.add('gui_http', 1, 'Web GUI is served over plain HTTP',
                     'Set Protocol to HTTPS in System: Settings: Administration. The DURG-FW image forces '
                     'HTTPS (GUI_FORCE_HTTPS=1); this unit may have been changed by hand.')
        if present(r, 'system/webgui'):
            t = text(r, 'system/webgui/session_timeout')
            if not t or not t.isdigit() or int(t) == 0 or int(t) > 60:
                self.add('gui_timeout', 3, 'Web GUI session timeout is off or longer than 60 minutes',
                         'Set "Session Timeout" (System: Settings: Administration) to 20 minutes or less.',
                         value=t or 'unset')
        if present(r, 'system/webgui/nodnsrebindcheck'):
            self.add('gui_dns_rebind', 3, 'DNS rebind check for the GUI is disabled',
                     'Untick "Disable DNS Rebinding Checks" in System: Settings: Administration.')
        if present(r, 'system/webgui/nohttpreferercheck'):
            self.add('gui_referer', 3, 'HTTP_REFERER enforcement for the GUI is disabled',
                     'Untick "Disable HTTP_REFERER enforcement check" in System: Settings: Administration.')
        if r.find('system') is not None and not present(r, 'system/disableconsolemenu'):
            self.add('console_menu', 3, 'Console menu is not password protected',
                     'Tick "Password protect the console menu" in System: Settings: Administration, so '
                     'physical or serial access needs a login.')

    def mfa(self):
        r = self.root
        totp = [a.findtext('name') for a in r.findall('system/authserver') if a.findtext('type') == 'totp']
        authmode = text(r, 'system/webgui/authmode') or ''
        if not totp:
            self.add('mfa_missing', 2, 'No two-factor (TOTP) authentication server',
                     'Create a "Local + Timebased One Time Password" server in System: Access: Servers, enrol '
                     'every administrator\'s OTP seed, then select it in System: Settings: Administration.',
                     ref='CERT-In 5.6.5')
        elif not any(t and t in authmode for t in totp):
            self.add('mfa_unused', 2, 'A TOTP server exists but the web GUI does not use it',
                     'After enrolling the administrators\' OTP seeds, select the TOTP server under '
                     'Authentication in System: Settings: Administration.', ref='CERT-In 5.6.5')

    # --------------------------------------------------------------- users
    def users(self):
        r = self.root
        admins = set()
        for g in r.findall('system/group'):
            if g.findtext('name') == 'admins':
                for m in g.findall('member'):
                    admins.update(x.strip() for x in (m.text or '').split(',') if x.strip())
        enabled = [u for u in r.findall('system/user') if u.find('disabled') is None]
        admin_users = [u.findtext('name') for u in enabled if u.findtext('uid') in admins]
        if len(admin_users) > 3:
            self.add('admin_count', 3, '%d accounts are full administrators' % len(admin_users),
                     'Keep the admins group small; give other staff a group with only the pages they need.',
                     accounts=admin_users[:20])
        for u in enabled:
            if u.find('apikeys/item') is None:
                continue
            name = dc.clean_text(u.findtext('name'), 64)
            if not (u.findtext('expires') or '').strip():
                self.add('apikey_noexpiry_' + name, 2, 'API key user "%s" has no account expiry' % name,
                         'Set "Expiration date" on the user (System: Access: Users). OPNsense API keys have no '
                         'expiry of their own; the account expiry is the control (LEAST_PRIVILEGE).', user=name)
            if u.findtext('uid') in admins:
                self.add('apikey_admin_' + name, 2, 'API key user "%s" is a full administrator' % name,
                         'Move the API user to a group with only the API endpoints it needs.', user=name)
        hits = self.default_passwords()
        if hits:
            self.add('default_password', 1, 'Default password still set for: %s' % ', '.join(hits[:10]),
                     'Change these passwords now (System: Access: Users, or console option 3 for root).',
                     users=hits[:20])

    def default_passwords(self):
        if not os.path.exists(PWCHECK):
            return []
        try:
            proc = subprocess.run([PWCHECK], capture_output=True, text=True, timeout=60)
            res = json.loads(proc.stdout.strip().splitlines()[-1])
        except (OSError, ValueError, IndexError, subprocess.SubprocessError):
            return []
        return [dc.clean_text(u, 64) for u in res.get('users', []) if isinstance(u, str)]

    # ------------------------------------------------------------- logging
    def logging(self):
        r = self.root
        dests = r.findall('OPNsense/Syslog/destinations/destination')
        if r.find('OPNsense/Syslog') is None:
            return
        on = [d for d in dests if (d.findtext('enabled') or '0') == '1']
        if not on:
            self.add('syslog_remote', 2, 'No remote syslog destination is enabled',
                     'Add a TLS destination to your log collector in System: Settings: Logging: Remote '
                     '(the kit\'s SYSLOG_TLS_HOST). Local logs are lost if the unit is compromised or /var is a RAM disk.')
        elif not any((d.findtext('transport') or '').startswith('tls') for d in on):
            self.add('syslog_cleartext', 3, 'Remote syslog is sent without TLS',
                     'Use transport TLS (tls4/tls6) for remote syslog and verify the collector certificate.')

    def ntp(self):
        servers = text(self.root, 'system/timeservers') or ''
        if 'pool.ntp.org' in servers or 'opnsense' in servers.lower():
            self.add('ntp_public', 3, 'Time is taken from public pool servers',
                     'Use your internal NTP/GPS source (DURG_NTP_MODE=airgap) or the NIC/NPL servers named in '
                     'the CERT-In directions, in System: Settings: General.', servers=servers[:200])

    def ids(self):
        r = self.root
        if r.find('OPNsense/IDS/general') is None:
            return
        if text(r, 'OPNsense/IDS/general/enabled') != '1':
            self.add('ids_off', 2, 'Intrusion detection is off',
                     'Enable it in Services: Intrusion Detection: Administration. DURG AI triage has nothing '
                     'to work with while it is off.')
        elif text(r, 'OPNsense/IDS/general/ips') != '1':
            self.add('ips_off', 3, 'Intrusion detection runs in alert-only mode',
                     'After a tuning period, enable IPS mode on boundary interfaces so drop rules take effect.')

    def snmp(self):
        r = self.root
        community = text(r, 'snmpd/rocommunity')
        nets = r.find('OPNsense/netsnmp')
        if community == 'public' or (nets is not None and any((e.text or '').strip() == 'public'
                                                               for e in nets.iter('community'))):
            self.add('snmp_public', 2, 'SNMP uses the community "public"',
                     'Use SNMPv3 with authentication, or at least a long random community, restricted to '
                     'the monitoring host.')

    # --------------------------------------------------------------- rules
    def rules(self):
        rules = filter_rules(self.root)
        wan_pass = [x for x in rules if x['enabled'] and x['action'] == 'pass' and 'wan' in x['interfaces']]
        for x in wan_pass:
            if x['src'] == 'any' and x['dst'] == 'any':
                self.add('wan_any_any', 1, 'A WAN rule passes ANY source to ANY destination',
                         'Remove or narrow this rule in Firewall: Rules: WAN: %s' % (x['descr'] or '(no description)'),
                         rule=x['descr'], origin=x['origin'])
                break
        for x in wan_pass:
            if x['src'] == 'any' and (port_set(x['dport']) & MGMT_PORTS or
                                      (not x['dport'] and x['dst'] in ('any', '(self)', 'wanip', 'This Firewall'))):
                self.add('wan_mgmt', 1, 'A WAN rule exposes management ports to any source',
                         'Restrict the source to your management network or use the Secure Access Runbook '
                         '(SSH forwarding): %s' % (x['descr'] or '(no description)'),
                         rule=x['descr'], ports=x['dport'] or 'any', origin=x['origin'])
                break
        nolog = [x for x in wan_pass if not x['log']]
        if nolog:
            self.add('wan_nolog', 3, '%d WAN pass rules are not logged' % len(nolog),
                     'Tick "Log" on rules that admit traffic from the internet, so connections reach the collector.',
                     rules=[x['descr'] for x in nolog[:10]])
        disabled = [x for x in rules if not x['enabled']]
        if len(disabled) > 25:
            self.add('disabled_rules', 4, '%d disabled firewall rules' % len(disabled),
                     'Delete rules that are no longer needed; a long disabled list hides mistakes in review.')

        nat = self.root.find('nat')
        if nat is not None:
            for x in nat.findall('rule'):
                if x.find('disabled') is not None:
                    continue
                dst = x.find('destination')
                ports = port_set(dst.findtext('port') if dst is not None else '')
                if _endpoint(x.find('source')) == 'any' and ports & RISKY_FORWARD_PORTS:
                    self.add('nat_risky', 2, 'A port forward exposes %s to any source' % ','.join(sorted(ports & RISKY_FORWARD_PORTS)),
                             'Remote-administration and database ports should not be forwarded from the internet; '
                             'use the VPN. Rule: %s' % dc.clean_text(x.findtext('descr'), 100))
                    break

        # the plugin's own block alias must be used by a rule, or approvals do nothing
        if self.cfg['mode'] == 'suggest':
            alias = self.cfg['block_alias']
            has_alias = any(a.findtext('name') == alias for a in self.root.iter('alias'))
            used = any(x['enabled'] and x['action'] in ('block', 'reject') and alias in (x['src'], x['dst'])
                       for x in rules)
            if not has_alias or not used:
                self.add('ai_block_rule', 3, 'Approved DURG AI blocks have no effect',
                         'Create the alias "%s" (type External (advanced)) and an enabled block rule on WAN '
                         'with it as source.' % alias, alias=alias, alias_exists=has_alias)

    def run(self):
        for check in (self.ssh, self.gui, self.mfa, self.users, self.logging, self.ntp, self.ids,
                      self.snmp, self.rules):
            try:
                check()
            except Exception as exc:  # noqa: BLE001 - one broken check must not hide the others
                dc.log('audit: check %s failed: %s' % (check.__name__, exc))
        return self.findings


def run(cfg, root=None):
    root = dc.config_root() if root is None else root
    if root is None:
        dc.log('audit: config.xml not readable')
        return []
    findings = Audit(root, cfg).run()
    with dc.locked():
        added = dc.merge_suggestions(findings)
        resolved = dc.resolve_missing('config_audit', 'audit', {f['id'] for f in findings}, 'audit')
        meta = dc.read_json(dc.META, {})
        meta['last_audit'] = int(time.time())
        meta['audit_open'] = len(findings)
        dc.write_json(dc.META, meta)
    dc.log('audit: %d findings (%d new, %d resolved)' % (len(findings), added, resolved))
    return findings


def main():
    cfg = dc.load_config()
    if not cfg['enabled'] or not cfg['audit_enabled']:
        print(json.dumps({'status': 'error', 'message': 'the auditor is disabled'}))
        return 0
    with dc.run_once('audit') as ok:
        if not ok:
            print(json.dumps({'status': 'error', 'message': 'an audit is already running'}))
            return 0
        findings = run(cfg)
    print(json.dumps({'status': 'ok', 'findings': len(findings)}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
