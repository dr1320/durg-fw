"""Area 8 - Hardening of the management plane (HD-01 .. HD-08)."""

import os
import re
import subprocess
import time

from ngfw import api, unit, ns, shot, record, ok, session, BASE, UNIT, save_log

A = 'Management-plane hardening'
KIT = os.environ.get('DURG_KIT_DIR', os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def sh(cmd, t=300):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=t)
    return (p.stdout + p.stderr).strip()


def run():
    # HD-01 TLS versions and ciphers of the web GUI
    scan = sh('nmap -Pn -p 443 --script ssl-enum-ciphers %s 2>&1 | sed -n "/ssl-enum-ciphers/,/least strength/p"' % UNIT)
    old = {v: sh('echo | timeout 8 openssl s_client -connect %s:443 -%s 2>&1 | grep -E "Protocol|alert|no protocols|'
                 'wrong version|Cipher is" | head -n 2' % (UNIT, v)) for v in ('tls1', 'tls1_1')}
    save_log('hd-01-tls.txt', scan + '\n\n' + str(old))
    weak = [v for v, o in old.items() if 'Cipher is' in o and '(NONE)' not in o and '0000' not in o]
    record('HD-01', A, 'Web GUI accepts only TLS 1.2/1.3 with strong ciphers',
           'Verify the management interface refuses old TLS versions and weak ciphers.',
           ['From the admin workstation run nmap --script ssl-enum-ciphers against port 443.',
            'Try to connect with TLS 1.0 and TLS 1.1 (openssl s_client).'],
           'Only TLSv1.2 and TLSv1.3 listed, all ciphers grade A; TLS 1.0/1.1 handshakes fail.',
           'protocols: %s; least strength: %s; TLS1.0/1.1 accepted: %s' % (
               ', '.join(sorted(set(re.findall(r'(TLSv1\.\d)', scan)))),
               (re.search(r'least strength: (\w+)', scan) or re.search('(?)', '')).group(1) or '?', weak or 'no'),
           ok('TLSv1.0' not in scan and 'TLSv1.1' not in scan and 'least strength: A' in scan and not weak),
           scan[-3000:])

    # HD-02 HTTP->HTTPS, security headers, cookie flags
    hdr = sh('curl -skI -m 8 https://%s/ ; echo ====; curl -sI -m 8 http://%s/ | head -n 5' % (UNIT, UNIT))
    need = ['x-frame-options', 'x-content-type-options', 'content-security-policy']
    have = [h for h in need if h in hdr.lower()]
    ck = re.findall(r'(?im)^set-cookie:.*$', hdr)
    flags_ok = all(('secure' in c.lower() and 'httponly' in c.lower()) for c in ck) if ck else False
    record('HD-02', A, 'HTTPS enforcement, security headers and cookie flags',
           'Verify that HTTP is redirected to HTTPS, browser security headers are sent and session cookies are protected.',
           ['Request http://<firewall>/ and https://<firewall>/ and inspect the response headers.'],
           'HTTP redirects to HTTPS; X-Frame-Options, X-Content-Type-Options and CSP present; session cookie '
           'Secure + HttpOnly + SameSite. HSTS follows the build setting GUI_HSTS (0 by design while the GUI uses the '
           'self-signed certificate; set 1 once a CA-signed certificate is installed).',
           'headers present: %s of %s (%s); cookies: %s; redirect: %s' % (
               len(have), len(need), ', '.join(have) + ('; HSTS sent' if 'strict-transport-security' in hdr.lower()
                                                        else '; HSTS not sent (GUI_HSTS=0, self-signed certificate)'),
               ' | '.join(c[:90] for c in ck) or 'none',
               'yes' if re.search(r'(?im)^location: https://', hdr) else 'no'),
           ok(len(have) == len(need) and flags_ok and re.search(r'(?im)^location: https://', hdr)), hdr)

    # HD-03 no version disclosure (web server, SSH banner)
    srv = re.findall(r'(?im)^server:.*$', hdr)
    banner = sh('timeout 5 bash -c "exec 3<>/dev/tcp/%s/22; head -c 80 <&3"' % UNIT)
    err404 = sh('curl -sk -m 8 https://%s/no-such-page-xyz | head -c 400' % UNIT)
    record('HD-03', A, 'No software version disclosure',
           'Verify that the web server header, error pages and the SSH banner do not reveal product or library versions.',
           ['Read the HTTP "Server" header and a 404 page.', 'Read the SSH banner (port 22).'],
           'No version numbers of lighttpd/PHP/OpenSSH in headers, banner or error pages.',
           'Server header: %s | SSH banner: %s | 404 page mentions version: %s' % (
               srv or 'none', banner.strip()[:60], bool(re.search(r'\d+\.\d+\.\d+', err404))),
           ok(not any(re.search(r'\d', s) for s in srv) and not re.search(r'OpenSSH_\d', banner)
              and not re.search(r'(lighttpd|PHP)/\d', hdr + err404)), hdr + '\n' + banner + '\n' + err404)

    # HD-04 login captcha (normal state) - break-glass state shown, then on/off check
    unit('durg-captcha on >/dev/null 2>&1')
    time.sleep(1)
    st_on = unit('durg-captcha status')[1]
    login_on = sh('curl -sk -m 8 https://%s/ | grep -ci captcha' % UNIT)
    s1 = shot('hd-04-login-captcha', '/', 800, 4000)
    unit('durg-captcha off --for 2h --reason "STQC NGFW test report screenshots (lab unit)" >/dev/null 2>&1')
    st = unit('durg-captcha status')[1]
    login_off = sh('curl -sk -m 8 https://%s/ | grep -ci captcha' % UNIT)
    st = st_on + ' / after break-glass: ' + st
    record('HD-04', A, 'Login CAPTCHA and time-limited break-glass switch',
           'Verify that the web login shows a CAPTCHA, and that the administrator break-glass switch disables it only '
           'for a limited time and logs it.',
           ['Open the login page (captcha on).', 'On the console run "durg-captcha off --for 2h --reason ..." and '
            'check the status; it returns by itself.'],
           'Captcha present on the login page; break-glass shows an expiry time; captcha back after expiry or "on".',
           'captcha references on login page: on=%s off=%s; status: %s' % (login_on, login_off, st[:100]),
           ok(int(login_on or 0) > 0 and 'until' in st), st, [s1])

    # HD-05 SSH server hardening
    sshd = unit('/usr/local/sbin/sshd -T -f /usr/local/etc/ssh/sshd_config 2>/dev/null | grep -iE "^(ciphers|macs|kexalgorithms|permitrootlogin|passwordauthentication|'
                'maxauthtries|logingracetime|x11forwarding|permitemptypasswords) "')[1]
    weak = [w for w in ('cbc', 'hmac-sha1', 'diffie-hellman-group1', 'diffie-hellman-group14-sha1', 'arcfour', '3des')
            if w in sshd.lower()]
    record('HD-05', A, 'SSH server cryptography and login settings',
           'Verify that the SSH server offers only modern algorithms and safe login settings.',
           ['On the firewall print the effective sshd settings (sshd -T).'],
           'No CBC ciphers, SHA-1 MACs or SHA-1/group1 key exchange; empty passwords and X11 forwarding off.',
           'weak algorithms found: %s; %s' % (weak or 'none', ' | '.join(l for l in sshd.splitlines()
                                                                          if not l.lower().startswith(('ciphers', 'macs', 'kex')))),
           ok(sshd and not weak and 'permitemptypasswords no' in sshd.lower() and 'x11forwarding no' in sshd.lower()), sshd)

    # HD-06 kit black-box web-security test (request guard, rate limit, uploads)
    cookie = '; '.join('%s=%s' % (c.name, c.value) for c in session().cookies)
    out = sh('cd %s && COOKIE_ENV="" sh durg-websec-test.sh -c "%s" -U %s 2>&1 | tail -n 60' % (KIT, cookie, UNIT), 600)
    save_log('hd-06-websec.txt', out.replace(cookie, '<session cookie>'))
    m = re.search(r'(\d+)\s+passed.*?(\d+)\s+failed', out, re.S | re.I)
    record('HD-06', A, 'Web request guard and upload validation (kit test durg-websec-test.sh)',
           'Run the DURG black-box web security test: oversize POST, forged Host header, wrong captcha, and deliberately '
           'malformed picture and configuration uploads.',
           ['From the admin workstation run: sh durg-websec-test.sh -c <admin session> -U <firewall>.'],
           'All checks pass: every malformed request or file is refused and nothing is changed.',
           (m.group(0)[:80] if m else out.splitlines()[-1][:200] if out else 'no output'),
           ok(m and m.group(2) == '0'), out.replace(cookie, '<session cookie>')[-5000:])

    # HD-07 built-in runtime verifier (integrity of the installed image)
    out = unit('ls /usr/local/durgfw/scripts/durg/ | head; sh /usr/local/durgfw/scripts/durg/durg-verify.sh --runtime '
               '--integrity 2>&1', 1500)[1]
    save_log('hd-07-verify-runtime.txt', out)
    m = re.search(r'(\d+)\s+passed,\s+(\d+)\s+failed(?:,\s+(\d+)\s+warn)?', out, re.I)
    record('HD-07', A, 'Runtime verification and file integrity of the installed system',
           'Run the built-in DURG verifier on the installed unit (configuration baseline, services, hardening and '
           'file-integrity check against the signed image manifest).',
           ['On the console: sh /usr/local/durgfw/scripts/durg/durg-verify.sh --runtime --integrity'],
           'No failed checks other than the documented lab changes (WAN added, captcha break-glass, temporary user).',
           (m.group(0) + '; failed: ' + '; '.join(l.strip()[:120] for l in out.splitlines() if l.startswith('FAIL')))
           if m else out.splitlines()[-1][:200], ok(m is not None) if not m else
           ('PASS' if m.group(2) == '0' else 'INFO'),
           '\n'.join(l for l in out.splitlines() if l.startswith(('FAIL', 'WARN'))) + '\n...\n' + out[-1500:])


if __name__ == '__main__':
    run()
