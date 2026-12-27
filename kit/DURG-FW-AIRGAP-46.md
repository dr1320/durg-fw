# DURG-FW kit 2026-11-16.46 - air-gap profile, DURG-CMS enrollment, management tunnel

For a fleet of about 150 air-gapped sites (growing to 200) managed by DURG-CMS. Phase 1 of two; the signed offline update pack is kit .47.

New files: `durg-cms-enroll.sh` (installed as `/usr/local/sbin/durg-cms-enroll`), `durg-cms-enroll.php` (its configuration half),
`durg-cms-peers.sh` (hub peer list, runs anywhere), `durg-cms-privileges.csv` (copied from the DURG-CMS kit, `sites/`).
Put all four next to `build-durg-fw.sh`. `durg-verify.sh` gains `--airgap` and `--cms`.

## 1. Two kinds of site

| | closed | isolated |
|---|---|---|
| Reach from DURG-CMS | over the WireGuard management tunnel (`MGMT_WG=1`) | none; a person visits |
| API user lifetime | `CMS_EXPIRY_DAYS` (365) | `CMS_EXPIRY_DAYS_ISOLATED` (730) |
| Tunnel key pair | made on the unit at enrollment | none |
| Enrollment file reaches HQ | over the tunnel, or by hand | by hand (USB, courier) |

## 2. The air-gap profile (`DURG_AIRGAP=1`)

Settings: `DURG_INTERNAL_NETS` (IPv4 CIDR, /8 to /32), `DURG_INTERNAL_HOSTS` (names or `.suffix`), `DURG_DNS_FORWARDERS` (IPv4,
inside the internal networks), `DURG_AIRGAP_ACCEPT` (named exceptions).

What the profile forces:

* `DURG_NTP_MODE=airgap` (a different value is overridden with a warning).
* Unbound forwards every query to `DURG_DNS_FORWARDERS` (a catch-all forwarder, `type=forward`, empty domain). With a catch-all
  forwarder Unbound does not recurse from the root servers. The system DNS servers are the same list and
  `dnsallowoverride` is switched off, so DHCP or PPP cannot replace them.
* `CMS_GROUP=1`, an enrollment certificate with its fingerprint, and no plaintext enrollment file.
* Every destination below must be empty or internal, or the build stops and lists the offenders.

| id | setting | empty means |
|---|---|---|
| dns-forwarder, ntp | `DURG_DNS_FORWARDERS`, `DURG_NTP_SERVERS` | own clock for NTP |
| pkg-mirror | `PKG_MIRROR_HOST` | (always set; the default is external) |
| dpi-rules, dlp-rules | `DPI_RULES_URL`, `DLP_RULES_URL` | follows `PKG_MIRROR_HOST` |
| suricata-rules | `SURICATA_MIRROR_URL` | **upstream** (rules.emergingthreats.net) = EXTERNAL |
| abuse-rules | `RULES_MIRROR_URL` | **upstream** (sslbl.abuse.ch) = EXTERNAL |
| app-detect | `DURG_APPDETECT_URL` | **upstream** (rulesets.opnsense.org) = EXTERNAL |
| clamav-db | `CLAMAV_MIRROR` | **upstream** (database.clamav.net) = EXTERNAL |
| syslog | `SYSLOG_TLS_HOST` | no remote destination |
| crash-reporter, news-feed | `DURG_CRASH_URL`, `DURG_NEWS_FEED_URL` | feature off |
| wg-hub | `MGMT_WG_ENDPOINT` | (only with `MGMT_WG=1`) |

Where empty means "the upstream default", the empty value is audited as the upstream host. So an air-gapped build needs your own
mirrors, or a named exception in `DURG_AIRGAP_ACCEPT` (for a service that is installed but never used). An accepted
destination is reported as a WARN in every audit; DNS and time sources cannot be accepted.

A name counts as internal at build time only if `DURG_INTERNAL_HOSTS` lists it (the build host cannot resolve internal names). The
unit resolves them again at audit time (section 3). GUI links such as `DURG_WEBSITE` and `DURG_DOCS_URL` are text, not requests,
and are not audited.

The build writes `/usr/local/etc/durg/airgap.conf` (read-only): the settings and one `dest.<id>=<value>` line per destination.

## 3. The audit: `durg-verify.sh --airgap`

    sh durg-verify.sh --airgap --runtime                       a unit, as root (reads /conf/config.xml)
    sh durg-verify.sh --airgap --root DIR [--config FILE]      an extracted image, or any config.xml
    sh durg-verify.sh --airgap --runtime --report FILE         keep the record

The installed copy is `/usr/local/opnsense/scripts/durg/durg-verify.sh`. One line per destination:
`INTERNAL`, `EXTERNAL` (FAIL), `UNRESOLVED` (WARN) or `DISABLED`, with its source in brackets. Sources read: build settings
(`airgap.conf`), the system and Unbound forwarders, whether Unbound forwards everything or recurses, NTP servers, firmware mirror,
syslog destinations, ClamAV mirror and lists, package repositories, rule-set download locations in the IDS metadata, and
model defaults that hold a URL or host name (unless the configuration overrides them). Names are resolved through the
internal DNS servers in `airgap.conf` (`host`, else `drill`). The end of the output is a record for the compliance file: date,
unit, counts, networks, RESULT. `--cms` and `--airgap` can be combined. In a full run the sections are included when
the image carries them.

Limits you should know: IPv6 literals are reported UNRESOLVED (not evaluated); an unresolvable name that is not in
`DURG_INTERNAL_HOSTS` is only a WARN, because from an air-gapped unit it cannot be reached either, but look at it; DNS block-list URLs
and the OpenVPN/IPsec peers you configure by hand are not read.

## 4. The `durg-cms` group (`CMS_GROUP=1`)

`CMS_GROUP_TIER=manage` (54 privileges) or `monitor` (6), read from `durg-cms-privileges.csv`. The build stops if any key is missing from
the release's `ACL.xml` files and lists them. The group goes into `config.xml.sample` with privileges only: no member, no
user, no API key, never `page-all`, GID 2000. All `LEAST_PRIVILEGE` assertions still pass. The privilege list and its SHA-256 are
installed read-only in `/usr/local/etc/durg/`; the tool refuses to run if the list no longer matches.

## 5. Management settings

`CMS_ADDRESS` seeds `MGMT_RATE_EXEMPT` and, with `MGMT_ALLOWLIST=1`, the allowed sources (the allow list stays off until `enforce on`).
`MGMT_WG=1` ships the hub's public key, endpoint and the tunnel network (`MGMT_WG_NET`); the unit makes its own key pair at enrollment.
Nothing secret is built into an image: no private key, API key, secret or password.

**Enrollment certificate** (`CMS_ENROLL_CERT`, `CMS_ENROLL_CERT_SHA256`). Make it on the DURG-CMS host (`durgctl enroll-keygen`, then `--show`
for the fingerprint). The build checks: one PEM certificate and no private key; RSA 2048 or more; `CA:FALSE`; `keyEncipherment`;
not expired and at least 90 days left (a warning under 2 years); fingerprint equal to the setting (case and colons ignored).
It is installed as `/usr/local/etc/durg/cms-enroll.crt`, read-only, and the log shows subject, expiry and fingerprint. The unit repeats the checks
before every enrollment. With a set certificate the fingerprint is required even outside the air-gap profile.

**Rotation.** `durgctl enroll-keygen --force` on the DURG-CMS host keeps the old pair for reading older files. Then either rebuild, or on each unit:
`durg-cms-enroll --enroll-cert FILE --fingerprint SHA256` (the fingerprint is mandatory; it must come from the DURG-CMS host by a second route
than the certificate file).

## 6. `durg-cms-enroll`

    durg-cms-enroll --tunnel-ip 10.255.0.37 [--site-type closed|isolated] [--expires YYYY-MM-DD]
    durg-cms-enroll --manifest sites.csv --site br037
    durg-cms-enroll --renew [--expires ...]      new API key and file; the old key goes after the new file exists; the tunnel key is kept
    durg-cms-enroll --revoke                     user disabled, API keys deleted
    durg-cms-enroll --status
    durg-cms-enroll --enroll-cert FILE --fingerprint SHA256
    options: --reason TEXT (goes to syslog), --ignore-cert-mismatch (kit .49: only for a CA-issued GUI certificate)

Run as root on the console or over SSH. The manifest columns are `site_id,name,location,mgmt_url,api_user_expires,hostname,tunnel_ip,site_type`;
the whole file is validated first (formats, real dates, duplicate site IDs and tunnel addresses, `mgmt_url` host = `tunnel_ip`), and nothing changes if it is
not valid. A first enrollment needs a tunnel address or a manifest row. Steps: GUI certificate must name the tunnel address (checked first; otherwise refused);
group and user (member of `durg-cms` only, random password, no shell, expiry); `durg-ratelimit exempt add` and `allow add` for `CMS_ADDRESS`; host name from the
manifest; for closed sites with `MGMT_WG=1` the unit's own WireGuard key pair and instance (`configctl wireguard configure`); API key made through the same
model call as the GUI button; both audits run and their counts recorded; the encrypted record is written. A second run of the same command changes nothing
and writes no file. Every action goes to syslog (facility auth) with who and when.

**Record**, `durg-cms-enroll/1`, one `key=value` per line, UTF-8, LF, no quoting: `format, site_id, site_type, hostname, product, version, mgmt_url, tunnel_ip,
wg_pubkey, pin_sha256, api_user, api_user_expires, group_tier, privileges_sha256, airgap_audit (pass/warn/fail), enroll_cert_sha256, key, secret, created`.
`pin_sha256` is the base64 SHA-256 of the GUI certificate's public key, the same value `sites/site-check.sh` prints. The file is
`/root/durg-cms-enroll-<site_id>-<date>.p7m` (mode 0400), made with `openssl cms -encrypt -aes256 -binary -outform DER`. A short SHA-256 (16 hex) is printed so HQ can confirm the file.
Without a certificate and with `CMS_ENROLL_PLAINTEXT=1` (never with the air-gap profile) the file is plain text, `.txt`, and the tool says so loudly.

**At HQ.** Read it with `openssl cms -decrypt -inform DER -binary -inkey cms-enroll.key -recip cms-enroll.crt -in FILE`. Hub side:
`sh durg-cms-peers.sh sites.csv --keys keys.csv` prints one `[Peer]` per closed site that has a key (`keys.csv` lines `site_id,wg_pubkey` come from the records).

## 7. A rollout of 200 sites

1. Per fleet: `durgctl enroll-keygen`; one image build with the settings above. Keep the fingerprint on paper.
2. `sites.csv` in HQ; run `durg-cms-peers.sh` (or `--manifest-check` via `durg-cms-enroll`) to catch duplicates before any unit is touched.
3. Bench or site: install, set the unit's tunnel address, `durg-cms-enroll --manifest sites.csv --site ID`.
4. Move the `.p7m` to HQ (tunnel `scp`, USB, courier); delete it from the unit. Import it; add the printed public key to the hub.
5. Yearly (closed) or every two years (isolated): `durg-cms-enroll --renew`. `durg-verify.sh --cms` warns 30 days before expiry.
6. Decommission or loss: `durg-cms-enroll --revoke` (on the unit) and remove the peer at the hub.

## 8. Tested here

On a Linux build container with real OPNsense 26.7.4 sources and the build's usual emulation (it stops at "Locating image", as before):

* Build edits applied to the 26.7.4 tree twice: identical seeds, no duplicates; a build with every new setting off is unchanged (257 passed, the same 3 emulation-only failures).
* Air-gap build failures, each clear: `pool.ntp.org`, no DNS forwarders (recursion), external syslog host, external package mirror, missing certificate, missing
  fingerprint, plaintext under the profile. A clean internal configuration passes.
* Certificate: the DURG-CMS kit's own certificate passes; a private key file, a key+cert file, a CA:TRUE certificate, an expired one, a 1024-bit one, a missing
  keyEncipherment, a fingerprint mismatch and an unspecified fingerprint each stop; under two years warns; `--enroll-cert` without `--fingerprint` is refused.
* Missing privilege key stops the build; all 54 keys exist in the 26.7.4 `ACL.xml` files.
* `durg-verify.sh --airgap` against a clean internal, an external and an unresolvable mock; the image audit of the built tree; `--cms` on the built tree.
* `durg-cms-enroll` with a mock configuration helper, `durg-ratelimit`, `wg`, `configctl`, `logger`: first enrollment (tunnel IP, manifest), repeated run (no change), `--renew`
  (new key, old removed, tunnel key kept), `--revoke`, `--status`, an isolated site, plaintext lab mode, and the refusals: no tunnel IP, unknown site, duplicate tunnel IP, bad date,
  GUI certificate without the tunnel address, no certificate, tampered certificate, tampered privilege list.
* The record decrypts with the DURG-CMS kit's key through `openssl cms -decrypt -inform DER -binary -inkey ... -recip ...`, parses, and its pin equals `site-check.sh`'s method.
* `dash -n` on every script, `php -l` on the PHP.

## 9. Not verified

Only a real 26.7.4 unit shows these. Do them on a test unit before the fleet.

* The PHP helper against the real framework: group/user/API-key/WireGuard model calls were written from the 26.7.4 source and syntax-checked, not run. Also whether
  `performValidation()` accepts an empty-shell user and the group GID, and that WireGuard needs an interface assignment before the tunnel passes traffic.
* Unbound with only a catch-all forwarder and no root hints, and the Unbound enable seed (below), at runtime. The `.45` DNS seed
  `<unboundplus version="1.0.15">` skips the upstream migration of `<unbound><enable>`; the `.46` build adds `general/enabled=1` to it. I did not confirm on a unit that
  Unbound was off before.
* `openssl cms` from FreeBSD base OpenSSL (tested with OpenSSL 3.0.13); GUI certificate coverage on a real unit; lighttpd, pf, `sockstat`, `pkg audit`, `make plist-fix` (modes of
  the read-only files rely on the core `tar` install).
* Host name change takes effect at the next reboot or when System: Settings: General is saved.
* The real build with `xmlstarlet` and `php` on the build host; the downloads for bundled signatures (the abuse.ch rule URL is patched only when signatures are bundled; the
  audit lists it until then).
* Dart Sass compile of the overlay files; IPv6 destinations; DNS block-list sources.

## Addendum: clock, chrony peer, Wireless menu

* **Clock shows 1999.** The firewall has no time source in air-gap mode unless `DURG_NTP_SERVERS` names an internal one. With none, ntpd serves its own clock (stratum 10) but cannot set it, so the clock is only as good as the VM's virtual hardware clock. Set it once from the console (shell, option 8): `date -u 202611171030.00` then `/etc/rc.d/ntpd restart`. In VMware, also turn off "Synchronize guest time with host" only if you set it by hand; leave it on if you want the host to supply the time. For a real fleet, set `DURG_NTP_SERVERS` to an internal NTP or GPS source.
* **chrony peer `0.opnsense.pool.ntp.org`.** The seed was written only when servers were named. It is now always written in air-gap mode (`127.0.0.1` placeholder, chrony disabled; ntpd is the one time daemon). It applies to new builds. On a unit already installed, change the peer in Services > Chrony or leave chrony disabled.
* **Wireless menu.** `GUI_REMOVE_WIRELESS` (empty = on when `DURG_AIRGAP=1`) removes Interfaces > Wireless. The page URL itself is not removed.
* Tested: emulated air-gap build with no NTP server: 296 passed, 3 emulation-only failures (same as before); Wireless entry gone, chrony seed `127.0.0.1`. Not tested on a real unit.

## Addendum: setting the clock (physical hardware showing 1999)

Three layers, each on by default:

1. **Installer date step** (`DURG_INSTALL_CLOCK=1`). After the keymap screen the installer asks for the date and time in UTC, pre-filled with the build date when the clock is earlier than the build. It refuses impossible dates, dates before the build, and years from 2100. "Keep" leaves the clock alone. Interactive installs only. The upstream installer has no such step; the kit adds a `durg-time` script to the installer package and calls it after the keymap line.
2. **Clock floor** (`DURG_CLOCK_FLOOR=1`). The build stamps its date into `/usr/local/etc/durg/clock-floor`. `rc.syshook.d/early/01-durg-clockfloor` moves the clock forward to that date at boot if it is earlier. It never moves the clock backwards. This covers a flat CMOS battery, where the hardware clock resets at every power-off. The date is the build date, not the real time.
3. **Console option 14, "Set date and time"** (`durg-set-time`, also `opnsense-shell settime`). `durg-set-time "2026-11-17 10:30"` sets UTC non-interactively; `--show` prints the clock and the floor. It refuses times before the build date. After changing the clock run `pluginctl -s ntpd restart`.

Real fixes for the hardware: set the BIOS clock to UTC and replace a flat CMOS battery. For a fleet, set `DURG_NTP_SERVERS` to an internal NTP or GPS source.

**Tested here:** `durg-set-time`, the floor hook and the installer step against a mocked `date` and a mocked `bsddialog` (valid, impossible, early, cancelled, non-interactive cases; leap day); the installer patch applied to the real upstream installer sources (Makefile and `opnsense.sh` edits, new file in the diff, repeat run is a no-op); the console menu edits and idempotence in the emulated full build (296 passed, 3 emulation-only failures, as before).
**Not verified:** a real install on Dell or HP hardware; that `date` writes through to the hardware clock; the rebuilt installer package (the emulated build has no installer package, so that step was exercised only through its edit function); `bsddialog` rendering of the input box on serial and VGA consoles. Not done: saving the last known time across power-offs (a "fake hardware clock"), which would give a better start time than the build date on dead-battery units.

### Time zone: IST
`DURG_TIMEZONE` already defaults to `Asia/Kolkata`, so the GUI, logs and console show IST once the clock is right. The system clock itself stays UTC (FreeBSD keeps the hardware clock in UTC; IST has no daylight saving, so the offset is a fixed +05:30). With that time zone the installer step and `durg-set-time` take the date and time **in IST** and convert to UTC (the stamp file carries `offset=19800` and `label=IST`; any other `DURG_TIMEZONE` falls back to UTC entry). Set the BIOS clock to UTC, not IST. Tested against the mocked clock: 22:30 IST stores 17:00 UTC; the installer's 09:15 IST stores 03:45 UTC; times before the build date are refused in IST.

### Time zone fallbacks (IST everywhere)
The shipped `config.xml.sample` already carries `DURG_TIMEZONE` (default `Asia/Kolkata`). Upstream also falls back to `Etc/UTC` in three places when a configuration has no time zone (`etc/inc/system.inc`, `etc/inc/config.inc`, and the first-boot wizard `InitialSetup.php`). The build now changes those three to `DURG_TIMEZONE` (exact-match edits, repeat-safe, skipped when it is `Etc/UTC`). A time zone already set in a configuration is not touched, so a unit that was installed or restored with UTC keeps UTC until it is changed under System > Settings > General > Time zone.

### Fix: installer package build failed at "make install" (date step)
The installer port stages a fixed file list (`opnsense/installer/pkg-plist`). The new `durg-time` script was not listed, so staging stopped with an orphaned-file error ("Installer: ... texts and date step" failed). The build now adds `libexec/bsdinstall/durg-time` to that `pkg-plist` (exact-match edit, repeat-safe). Checked against the real upstream `pkg-plist`; the rebuilt package is still unverified until a real build runs it.

### Fix 2: the real cause of the installer build failure
The first fix (listing `durg-time` in `pkg-plist`) was needed but was not the failure. `make_port_patch` only wrote patches for files that already exist upstream, so the new `src/durg-time.sh` never reached the port patch while the patched `src/Makefile` already listed it: `make install` stopped with nothing to install. `make_port_patch` now writes a creating patch (`--- /dev/null`) for files the kit adds. Checked: the generated patch applied to a fresh copy of the upstream installer sources gives a tree identical to the edited one. Not checked: FreeBSD `patch(1)` itself (checked with GNU patch here) and the rebuilt package.

## Upload guards (CSV import, logo, Web Proxy template)

New kit file: `durg-image-sanitizer.php` (goes next to `build-durg-fw.sh`). Settings: `GUI_UPLOAD_GUARDS`, `GUI_UPLOAD_CSV_MAX_KB` (2048), `GUI_UPLOAD_CSV_MAX_ROWS` (5000), `GUI_LOGO_MAX_KB` (512), `GUI_LOGO_MAX_PIXELS` (1000), `GUI_SQUID_TEMPLATE_UPLOAD` (0). The guards build on `GUI_HARDEN_PICTURE` and `GUI_HARDEN_UPLOADS`, which earlier kits already provide (magic-byte picture check, safe `getpic` serving, extension allow-list and empty-file check in the import dialog, config-restore gate); the build refuses `GUI_UPLOAD_GUARDS=1` without them.

| Surface | What was open | What the build now does |
|---|---|---|
| CSV imports (about 14 API endpoints, one function: `importCsv`) | Only the global 25 MB limit; whole payload parsed and validated | Server-side: size cap, no NUL bytes, valid UTF-8, no `<?php`/`<?=`, row cap, and at least one header that matches a field of the list. A direct API call gets the same checks. |
| Import dialog | Extension (csv/txt) and empty-file checks only | Adds the same size cap before anything is sent |
| System > General logo | Header-only check: `GIF89a` + anything was stored in `config.xml` untouched | Size cap, pixel cap, and the file is rebuilt: PNG chunks verified and the pixel stream rewritten, JPEG/GIF stripped of comments and metadata, nothing after the end marker survives. Pure PHP, because the image has no GD module (not in the core dependency list, and the kit adds no packages). |
| Web Proxy custom error-page template (ZIP) | No size cap; deploy script reads every entry into memory as root | Upload refused; a template already stored in a configuration is ignored; built-in pages only. Plugin sources are patched, so this needs `PLUGIN_STRATEGY=A`. |

Image rewriting: images with unusual features are refused rather than passed through (animated PNG keeps only its first frame; JPEG keeps no JFIF/EXIF header; GIF keeps frames and timing, not the looping extension). A logo over the pixel cap is refused, not resized.

**Tested here:** the sanitiser against GD-made PNG, JPEG and GIF files (pixels preserved after rewriting; trailing payload, text chunks, a payload after the compressed stream, JPEG comments and EXIF, GIF comments and application extensions all removed; bad CRC, truncated, header-only polyglots, SVG, over-size, over-pixel and a 200 MB decompression bomb refused; output accepted again unchanged in effect, 28 checks). The CSV guard text extracted from the patched controller and run with stubs (12 checks). Syntax checks (`php -l`, `node --check`) on every patched file. The emulated full build twice (296 passed, 3 emulation-only failures, as before). The new `durg-verify.sh` checks: pass on patched files, fail on upstream files.
**Not verified:** the real GUI flow and PHP memory on a unit; that the loader finds `OPNsense\Durg\ImageSanitizer` (same layout as the OpenVPN library classes); that the import dialog shows the server's error when a file has fewer than two lines (the grid lists errors against data rows); the os-squid change on a real package build; PHP `gzuncompress` limits on the image's PHP build.
Not changed: config restore (already gated by `GUI_HARDEN_CONFIG_RESTORE`), the captive template (already off), plugins other than Web Proxy (no upload endpoints found), DURG AI (source not reviewed).

## Login CAPTCHA: alphanumeric image (auditor finding)

The auditor asked for an alphanumeric CAPTCHA. Kit .35 to .46 had a maths question
(`GUI_LOGIN_CAPTCHA=1`); it is replaced, not added to. Marker in `authgui.inc` is now
`durg_captcha_v3`.

- **Image:** 6 characters, capital letters A-Z and digits 0-9, from `OPNsense\Durg\LoginCaptcha`
  (`durg-login-captcha.php`, installed as `LoginCaptcha.php`). Drawn as stroke paths in an inline
  SVG: no `<text>` element (the answer is not in the page source), no GD, no fonts, no external
  service. Per character: random rotation, scale and shift; every point jittered; crossing curves
  and dots added. A zero is drawn with a slash.
- **Check:** compared with `hash_equals()`, not case sensitive, exactly 6 letters or digits. The code
  lives only in `$_SESSION`, is valid for 5 minutes, is unset on every attempt (single use) and is
  checked before the password. A new image is made on every page load.
- **Unchanged:** the break-glass `durg-captcha off --for 2h --reason "..."`, the log line on a failed
  CAPTCHA, the lockout after 5 failed logins (`sshlockout`, `MGMT_BLOCK_MINUTES`) and the connection rate
  limit. No new lockout was needed: it already existed.
- **If the class file is missing** the page shows no image and every login fails closed; use the
  break-glass from the console. `durg-verify.sh` checks that the class file is installed.

Tested here: 2044 unit checks on the generator (200 random codes: length, alphabet, well-formed SVG,
no text element, answer absent from the SVG, case and space handling, wrong, short, long, symbol,
array, null and wide-character input; all 36 glyphs); a flow test of the exact snippet taken from the
patched `authgui.inc` (correct, wrong, expired, replay, missing field, array field); emulated build
305 passed, 3 emulation-only failures, ends at "Locating image".

Not verified: rendering in the real login page and on the browsers in use, the effect on a screen reader
user (there is no audio alternative), autoload of the class on a unit, the break-glass path with the new
check. **Limit:** an image CAPTCHA stops casual scripts, not a determined attacker with OCR. The guessing
control is the lockout; MFA (`GUI_MFA_TOTP`) is the control for stolen passwords.

## Mass assignment (auditor finding 9): strict request bodies

Read in the 26.7.4 source: `BaseField::setNodes()` copies only keys the model defines, so an extra body
field was ignored and never stored, but the request was still answered `saved`. The auditor reads that as
"extra parameter not rejected". `GUI_API_STRICT_BODY=1` (default) changes this on four controllers only:

- `auth/user`, `auth/group`, `auth/priv` and `core/hasync`: a request body that carries a field the model
  does not define fails with `result: failed` and a `validations` entry `<object>.<field>: Unknown field.`
  Nothing is saved. `auth/priv` also allows `id`, `name` and `match` (its form posts them).
- The system-managed fields `uid`, `gid`, `scope` and `pwd_changed_at` may be sent only with the value the
  record already has, so the GUI can round-trip them but a client cannot change them. On add the comparison
  is against the new record's defaults (scope `user`, empty uid).
- Checked on `addBase`, `setBase` and the generic `setAction`. Every other endpoint is unchanged, because plugin
  forms may post helper fields.
- Checked against the 26.7.4 form definitions: the user, group and HA-sync forms post model fields only.

Tested here: 12 behaviour checks of the patched helper with stubbed request and model (normal body, same
managed values, unknown field, each managed field changed, array value, control characters in a key, the
privilege extras, a controller that did not opt in, no body, scalar body); emulated build 316 passed, 3
emulation-only failures; `php -l` on every patched controller.

Not verified: the GUI add and edit dialogs for users, groups and privileges and the HA-sync page on a real unit
(whether the dialogs post the managed fields with the stored values is unconfirmed); any plugin or script
that posts extra fields to these four endpoints. **Test those dialogs before relying on this.** To switch it
off: `GUI_API_STRICT_BODY="0"`.

## Fix: false FAILs on a build with a signature bundle (IDS rule files enabled)

With the signature bundle on, the IDS seed lists every rule file (and the DLP policy) with
`<enabled>1</enabled>`. Two checks read that as "intrusion detection is on" and failed the verification step,
although `<general><enabled>` stays 0 (the images were built; only the exit status was 1):
`no plugin service is enabled in the shipped configuration (enabled: IDS)` and
`intrusion detection is not switched on by the shipped configuration`.
Fixed in `durg-verify.sh` and in the build's own pre-check: for the IDS element only
`<general><enabled>` counts, and the second check reads `//IDS/general/enabled` with xmllint instead of a
line-wide pattern (the Unbound seed's `<general><enabled>1` on the same line also matched). Tested on four
XML samples: rule files on + IDS off passes; IDS on is still caught; another plugin on is still caught.

## Fix: the USB images (serial, vga) were silently not built

Symptom: a build ends with only the DVD ISO; the log says `Reusing serial image: .../images/Build103v2/...-serial-amd64.img.sha256`
and later `WARNING: No serial .img in .../images`. Cause: the opnsense tools look for an existing image of a type
in the whole images folder, sub-folders included, and skip `make serial` / `make vga` when they find one. An
older build kept in a sub-folder (here `Build103v2`) therefore suppresses the new images. The build now stops before
the image steps when a sub-folder of the images folder holds a `*-dvd-*.iso*`, `*-serial-*.img*` or `*-vga-*.img*`
file, and prints the `mv` command. Keep older builds outside the images folder (for example `/usr/durg-releases/`).
Tested: the detection on a scratch tree (flags the sub-folder, ignores top-level files) and an emulated build.
Not verified: the tools' exact reuse rule (inferred from the log line, the tools source was not read here).
