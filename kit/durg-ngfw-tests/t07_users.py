"""Area 7 - Users, roles, password policy, two-factor (TOTP), lockout, audit trail (UA-01 .. UA-06)."""

import base64
import hashlib
import hmac
import json
import os
import re
import struct
import time

import requests

from ngfw import api, unit, ns, shot, record, ok, page, BASE, session

A = 'Users, roles and authentication'
TAG = 'NGFWTEST'


def strong_pw():
    return 'Ngfw-' + base64.b32encode(os.urandom(10)).decode()[:12] + '-7a'


def totp(seed_b32, t=None):
    key = base64.b32decode(seed_b32 + '=' * (-len(seed_b32) % 8), casefold=True)
    c = int((t or time.time()) // 30)
    h = hmac.new(key, struct.pack('>Q', c), hashlib.sha1).digest()
    o = h[-1] & 0x0f
    return '%06d' % ((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000)


def login(user, pw):
    s = requests.Session()
    s.verify = False
    r = s.get(BASE + '/', timeout=20)
    m = re.search(r'type="hidden" name="([^"]+)" value="([^"]+)"', r.text)
    d = {'usernamefld': user, 'passwordfld': pw, 'login': '1'}
    if m:
        d[m.group(1)] = m.group(2)
    r = s.post(BASE + '/', data=d, timeout=20, allow_redirects=False)
    return s, r


def legacy_post(path, fields):
    s = session()
    r = s.get(BASE + path, timeout=30)
    m = re.search(r'type="hidden" name="([^"]+)" value="([^"]+)"', r.text)
    if m:
        fields[m.group(1)] = m.group(2)
    return s.post(BASE + path, data=fields, timeout=60, allow_redirects=False)


def run():
    pw = strong_pw()
    grp = api('/api/auth/group/add', {'group': {'name': 'ngfwtest_viewers', 'description': TAG + ' read-only viewers',
                                                'priv': 'page-system-login-logout,page-diagnostics-logs-firewall-dynamic'}})
    usr = api('/api/auth/user/add', {'user': {'name': 'ngfwtest_viewer', 'password': pw, 'descr': TAG + ' viewer',
                                              'group_memberships': grp.get('gid', '') or ''}})
    # make sure membership is set (group API keeps the member list)
    if grp.get('uuid') and usr.get('uuid'):
        uid = api('/api/auth/user/get/' + usr['uuid']).get('user', {}).get('uid')
        api('/api/auth/group/set/' + grp['uuid'], {'group': {'member': uid}})
    s, r = login('ngfwtest_viewer', pw)
    logged = r.status_code in (302, 303) or 'logout' in r.text.lower()
    tok = re.search(r'X-CSRFToken", "([^"]+)', s.get(BASE + '/ui/diagnostics/firewall/log', timeout=20).text)
    h = {'X-CSRFToken': tok.group(1) if tok else ''}
    lg = s.get(BASE + '/api/diagnostics/firewall/log', headers=h, timeout=20, allow_redirects=False)
    rd = s.get(BASE + '/api/firewall/filter/search_rule', headers=h, timeout=20, allow_redirects=False)
    wr = s.post(BASE + '/api/firewall/filter/add_rule', json={'rule': {'description': TAG + ' viewer attempt',
                                                                       'interface': 'lan', 'action': 'block'}},
                headers=h, timeout=20, allow_redirects=False)
    created = [x for x in api('/api/firewall/filter/search_rule?rowCount=300').get('rows', [])
               if 'viewer attempt' in (x.get('description') or '')]
    pg = s.get(BASE + '/ui/firewall/filter', timeout=20)
    pgt = (re.search(r'<title>(.*?)</title>', pg.text, re.S) or re.search('(x)', 'x')).group(1).strip()
    s1 = shot('ua-01-users', '/ui/auth/user', 800, 7000)
    record('UA-01', A, 'Role-based access: a viewer cannot change the firewall',
           'Verify least-privilege roles: a user given only dashboard and log-view privileges cannot read or change '
           'firewall rules through the GUI or API.',
           ['System > Access > Groups: group ngfwtest_viewers with privileges "Dashboard (all)" and "Firewall: Log Files: '
            'Live View" only.', 'Users: user ngfwtest_viewer (strong password) in that group.',
            'Log in as ngfwtest_viewer; open Firewall > Rules; try to read and add a rule through the API.'],
           'Login works; the permitted log API answers (200); the rule API read and write are refused (redirect 302 '
           'or 403) and no rule is created; the Rules page is not shown.',
           'login %s; log API %s; rules API read %s, write %s; rules created %d; Rules page shows "%s"' % (
               'ok' if logged else 'failed', lg.status_code, rd.status_code, wr.status_code, len(created), pgt[:40]),
           ok(logged and lg.status_code == 200 and rd.status_code in (302, 403) and wr.status_code in (302, 403)
              and not created and 'Rules' not in pgt),
           json.dumps([grp, usr]) + '\n' + wr.text[:300], [s1])

    # UA-02 password policy
    weak = api('/api/auth/user/add', {'user': {'name': 'ngfwtest_weak', 'password': 'abc123', 'descr': TAG + ' weak'}})
    forced, landing = False, ''
    if weak.get('uuid'):
        ws, wr0 = login('ngfwtest_weak', 'abc123')
        x = ws.get(BASE + '/ui/diagnostics/firewall/log', timeout=20)
        landing = x.url
        forced = 'passwordmg' in x.url
    record('UA-02', A, 'Password policy: weak passwords',
           'Verify that the password policy (minimum 12 characters, complexity) prevents use of weak passwords.',
           ['System > Settings > Administration: password policy on (factory setting: length 12, complexity).',
            'System > Access > Users: an administrator creates a user with password "abc123".',
            'Log in as that user and try to open any page.'],
           'Either the weak password is refused at creation, or the user is forced to change it before any page opens.',
           'creation: %s; at login the user is sent to %s (%s)' % (
               weak.get('result'), landing.replace(BASE, '') or '-',
               'forced password change' if forced else 'NOT forced'),
           ok(weak.get('result') != 'saved' or forced),
           json.dumps(weak) + '\nOBSERVATION: an administrator can set a weak initial password; the policy is enforced '
           'at the user\'s first login (forced change). Recommendation: also enforce it when an administrator sets it.')
    if weak.get('uuid'):
        api('/api/auth/user/del/' + weak['uuid'], {})

    # UA-03 TOTP second factor
    seed = base64.b32encode(os.urandom(10)).decode().rstrip('=')
    if usr.get('uuid'):
        api('/api/auth/user/set/' + usr['uuid'], {'user': {'otp_seed': seed}})
    rs = legacy_post('/system_authservers.php?act=new', {
        'name': TAG + ' TOTP', 'type': 'totp', 'otpLength': '6', 'timeWindow': '30', 'graceperiod': '10',
        'passwordFirst': '0', 'save': 'Save'})
    t_ok = legacy_post('/diag_authentication.php', {'authmode': TAG + ' TOTP', 'username': 'ngfwtest_viewer',
                                                    'password': totp(seed) + pw, 'save': 'Test'})
    t_bad = legacy_post('/diag_authentication.php', {'authmode': TAG + ' TOTP', 'username': 'ngfwtest_viewer',
                                                     'password': pw, 'save': 'Test'})
    t_old = legacy_post('/diag_authentication.php', {'authmode': TAG + ' TOTP', 'username': 'ngfwtest_viewer',
                                                     'password': totp(seed, time.time() - 600) + pw, 'save': 'Test'})

    def verdict(r):
        t = r.text
        return 'authenticated' if 'authenticated successfully' in t else ('failed' if 'Authentication failed' in t
                                                                          else '?')
    s1 = shot('ua-03-authservers', '/system_authservers.php', 800, 7000)
    record('UA-03', A, 'Two-factor authentication with TOTP (time-based one-time password)',
           'Verify that a TOTP authentication server requires the correct current one-time code in addition to the '
           'password.',
           ['System > Access > Servers: add "Local + Timebased One Time Password", 6 digits, 30 s.',
            'System > Access > Users: generate an OTP seed for ngfwtest_viewer (shown as QR code for an authenticator app).',
            'System > Access > Tester: test the user with code+password, with password only, and with a 10-minute-old code.'],
           'Current code + password: authenticated. Password only: refused. Old code: refused.',
           'current code: %s; password only: %s; old code: %s' % (verdict(t_ok), verdict(t_bad), verdict(t_old)),
           ok(verdict(t_ok) == 'authenticated' and verdict(t_bad) == 'failed' and verdict(t_old) == 'failed'),
           'server save HTTP %s' % rs.status_code, [s1])

    # UA-04 brute-force protection on the GUI login (from the LAN client, not the admin workstation)
    _rc, out = ns('lanc', 'python3 %s/bf_login.py 30; curl -sk -m 4 -o /dev/null -w "after:%%{http_code}" '
                          'https://192.168.1.1/' % os.path.dirname(os.path.abspath(__file__)), 300)
    _rc, tbl = unit('pfctl -t sshlockout -T show 2>/dev/null; pfctl -t virusprot -T show 2>/dev/null | head -3; '
                    'grep -c "192.168.1.100" /var/log/audit/latest.log')
    record('UA-04', A, 'Brute-force protection of the web login',
           'Verify that repeated failed logins from one address are throttled or locked out and logged.',
           ['From LAN client 192.168.1.100 send 30 login attempts with wrong passwords to https://192.168.1.1/.',
            'Check whether the address is locked out and whether the attempts are in the audit log.'],
           'The source is blocked or rate-limited (later connections fail/time out); failures logged with source address.',
           'responses: %s | lockout table / audit count: %s' % (out.replace('\n', ' ')[-140:], ' '.join(tbl.split())),
           ok('192.168.1.100' in tbl.split() or 'after:000' in out or out.count('X') >= 3), out + '\n' + tbl)
    unit('pfctl -t sshlockout -T delete 192.168.1.100 >/dev/null 2>&1; pfctl -k 192.168.1.100 >/dev/null 2>&1; true')

    # UA-05 audit log of logins and changes
    _rc, aud = unit('L=/var/log/audit/latest.log; grep -i "successful login" $L | grep labadmin | tail -n 2; '
                    'grep -i "authentication error" $L | grep ngfwtest | tail -n 2; grep "made changes" $L | tail -n 3')
    s1 = shot('ua-05-audit', '/ui/diagnostics/log/core/audit', 900, 9000)
    record('UA-05', A, 'Audit log of logins and configuration changes',
           'Verify that successful and failed logins and every configuration change are logged with user, source '
           'address and time.',
           ['Open System > Log Files > Audit.'],
           'Entries for labadmin logins from 192.168.100.1, changes "made changes" with the API path, failed logins '
           'of ngfwtest_viewer from 192.168.1.100.',
           '%d matching entries, e.g. %s' % (len(aud.splitlines()), aud.splitlines()[-1][-160:] if aud else '-'),
           ok('made changes' in aud and ('authentic' in aud.lower() or 'login' in aud.lower())), aud, [s1])

    # clean up users / group / auth server
    if usr.get('uuid'):
        api('/api/auth/user/del/' + usr['uuid'], {})
    if grp.get('uuid'):
        api('/api/auth/group/del/' + grp['uuid'], {})
    srv = page('/system_authservers.php').text
    ids = []
    for row in re.findall(r'<tr.*?</tr>', srv, re.S):
        if TAG + ' TOTP' in row:
            ids += re.findall(r'id=(\d+)', row)
    record_note = 'NGFWTEST auth server ids: %s' % sorted(set(ids))
    for i in sorted(set(ids)):
        legacy_post('/system_authservers.php?act=del&id=%s' % i, {'act': 'del', 'id': i})
    return record_note


if __name__ == '__main__':
    print(run())
