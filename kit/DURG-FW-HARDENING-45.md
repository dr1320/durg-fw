# DURG-FW kit 2026-10-27.45 - vulnerability report, management allowed sources, GUI TLS policy

## 1. Vulnerable-package report (report only)

`VULN_REPORT=1` (default). At the image stage the build runs `pkg audit` against the packages installed in each image tree and writes
`CACHE_DIR/vuln-report-<image>.txt`. The build log shows the result line and the first 20 entries.

* It never stops the build. A missing database, a missing `pkg`, or a tree without a package database only change the RESULT line.
* The build host is air-gapped. On a connected machine run `pkg audit -F`, carry `/var/db/pkg/vuln.xml` across and set `VULN_DB` to it
  (empty = `/var/db/pkg/vuln.xml` on the build host).
* The report says `STALE` when the file is older than `VULN_DB_MAX_AGE_DAYS` (default 14; 0 = never).
* Read it with the ASLR report before each release. Making a critical entry fail the build is a one-line change when you decide to.

## 2. Management allowed sources

`MGMT_ALLOWLIST=1` (default; needs `MGMT_RATE_TOOL=1`). Off at run time until an administrator enables it.

    durg-ratelimit allow add 10.20.0.0/24
    durg-ratelimit allow list
    durg-ratelimit enforce on [--confirm 10m]
    durg-ratelimit enforce confirm
    durg-ratelimit enforce off | enforce status

What `enforce on` does: on every interface except the LAN (the anti-lockout interface), the web GUI and SSH ports accept only the
allowed sources (pass rule, then block rule, priority 4, ahead of your own rules).

Safeguards, all covered by tests:

| Situation | Behaviour |
|---|---|
| `enforce on` with an empty list | refused |
| `enforce on` / `allow del` from an SSH address that is neither allowed nor on the LAN network | refused, tells you the `allow add` to run |
| deleting the last allowed source while enforced | refused |
| not confirmed within `--confirm` (default 10 min) | switches itself off (cron `expire-check`) |
| scan window open for all sources | restriction suspended until the window ends |
| scan window limited to some sources | those sources are allowed as well |
| LAN interface | never restricted |
| anti-lockout disabled (`noantilockout`) | no rules generated |

Rate-limit exempt sources are a separate list and do not grant access.

## 3. GUI TLS policy

`GUI_TLS_POLICY=intermediate` (default). Applies when no cipher list is chosen in System > Settings > Administration; a list chosen there still wins (floor TLS 1.2).

| Policy | Protocols | Suites | Curves |
|---|---|---|---|
| intermediate | TLS 1.2, 1.3 | ECDHE + AES-GCM / ChaCha20 | X25519, P-384, P-256 |
| modern | TLS 1.3 | AES-256-GCM, ChaCha20, AES-128-GCM | X25519, P-384, P-256 |
| nist | TLS 1.2, 1.3 | ECDHE + AES-GCM only | P-384, P-256 |
| upstream | as shipped | as shipped | none set |

All profiles make the server choose the cipher. Browsers and scanners from the last several years connect with `intermediate`; very old clients (Windows 7 era) will not. Use `modern` only when every client is current.

## What was tested here, and what was not

Tested in a sandbox: the PHP rule generator and every `durg-ratelimit` guard with a mock firewall (12 rules for 2 interfaces x 3 ports x pass/block, none when off or when a window is open); the three build edits applied to the real 26.7.4 files and repeated (idempotent); the vulnerability hook installed into the real OPNsense tools `common.sh` beside the other two hooks, run with a stub `pkg`; the three TLS profiles' exact strings against an OpenSSL 3.0 server (TLS 1.1, CBC, and for nist X25519 are refused).

Not tested (needs the real build host or an appliance): `pkg audit -r` inside a real image, pf loading the generated rules, lighttpd accepting the `Groups` option with the FreeBSD package's OpenSSL, `make plist-fix`. If lighttpd rejects `Groups`, set `GUI_TLS_POLICY=upstream` and tell me the log line.

Not done: a review of OpenVPN and IPsec default algorithms (item 5 also mentioned it).

## 4. Plugins off at first boot, and the expected-listener list (added after your answers)

You decided: no plugin runs at first boot; the listener check only warns; the list comes from a commissioned unit.

* `PLUGINS_OFF_FIRST_BOOT=1` (default). The build stops if the shipped `config.xml.sample` enables a service of FRR, Squid, FreeRADIUS, ClamAV, c-icap, ZeroTier, CrowdSec, LLDP, IDS (Suricata), ntopng or the Wazuh agent. The plugins stay installed. `durg-verify.sh` repeats the check on the image. The stock 26.7.4 sample passes.
* On a commissioned unit: `sh durg-verify.sh --save-listeners /tmp/l.allow`. It writes one `program proto port` line per non-loopback listener. Review it, change a port to `*` where a program uses random ports, then `cp /tmp/l.allow /conf/durg-listeners.allow` (`/conf` survives upgrades).
* `durg-verify.sh --runtime` then WARNs `unexpected listener: ...` for anything not in the list. No list: it prints an INFO telling you how to make one. It never FAILs.
* Tested with a fake `sockstat` (loopback skipped, tcp4/tcp6 merged, an unlisted program warns). Not yet run on FreeBSD; the `sockstat -46l` column layout is the assumption.

## 5. Upload checks (items 1 and 2 of the upload review)

**Authenticated upload tests, `durg-websec-test.sh -c 'PHPSESSID=...' -U HOST`.** The login captcha means the script cannot log in itself, so you log in with a browser and give it that session cookie (a live admin session: do not leave it in shell history on a shared host). Without `-c`/`-U` it only checks that the three upload pages do nothing without a login.
It sends bad files only, and every form is incomplete, so a correct firewall changes nothing:
* CSRF: an upload without the token must get HTTP 403.
* Picture: SVG with script named `.png`, HTML named `.jpg`, PHP named `shell.php.jpg`, an empty file and an 11 MB file must each be refused. A GIF/PHP polyglot passes the magic-byte check (known gap, no re-encode); it is reported as a WARN and is not stored.
* Restore: `shell.php.xml`, a file with no extension, `config.txt`, an empty `.xml` and a `.xml` whose root is not `<opnsense>` must each give `Rejected:`.
* Not tested live: the NTP leap-second upload (an incomplete NTP form could rewrite the NTP settings), and the positive case of a valid configuration (it would change the firewall). Both are covered by the static `durg-verify.sh` checks.
* Tested against a mock server that imitates the pages; the real pages' answer text is taken from the kit's own messages. The script is untested against a real unit.

**`durg-verify.sh` upload-surface section** (static on an image, plus one runtime check): `cgi.fix_pathinfo = 0`, `file_uploads` with `max_file_uploads <= 10`, `allow_url_fopen` and `expose_php` off, PHP run only for `.php`, no directory listing enabled, `.inc` and `.core` denied, and at run time a directory under the web root is not listed. `display_errors` is on upstream: reported as a WARN, not changed.

**One build change.** `GUI_PHP_PATHINFO_OFF=1` (default) adds `cgi.fix_pathinfo = 0` to the GUI `php.ini`. Stock core never sets it, so the verify check would otherwise always warn. It is defence in depth: no upload is stored under the web root today.

## 6. Final audit pass (kit .45)

Fixes made in the audit: verify now looks for `opnsense_ui.js`/`bootstrap.min.js` under `/usr/local/opnsense/www/js/`; the securelevel check ignores comments; the repository-URL check also reads `repositories/opnsense.xml` (26.x); the lock-out status text now shows `MGMT_BLOCK_MINUTES`; the translated `OPNsense.mo` is in the post-build file list when `GUI_MENU_NAMES=1`.

IPv6: the allow-list rules set no `ipprotocol`, so pf applies them to IPv4 and IPv6 alike (same as upstream's anti-lockout rule). No gap.

Verified (emulated build on real 26.7.4 sources, default and variant settings): 257 passed, 3 failed; the 3 are emulation artifacts (no real loader.conf, version/core, dtrace setting). All scripts pass `dash -n`.

NOT verified: real pf load of the rules, lighttpd with the TLS `Groups` setting (fallback `GUI_TLS_POLICY=upstream`), `sockstat` column layout, `pkg audit` in an image, `make plist-fix`, sassc/Volt compile, PHP gettext, hooks in a real image build, runtime-mode verify checks. Run `durg-verify.sh` on the first built unit.
