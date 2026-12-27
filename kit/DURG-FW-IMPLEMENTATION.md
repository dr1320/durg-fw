# DURG-FW 26.7.4 – kernel, boot, firmware identity, GUI and hardening

This guide covers the release of `build-durg-fw.sh` that adds the DURG-FW
kernel, boot branding, firmware identity, GUI clean-up, security baseline,
verification and rollback. Read section 7 before the first build: nothing in
this kit has run on FreeBSD yet.

## 1. Kit contents

| File | Purpose |
|---|---|
| `build-durg-fw.sh` | Consolidated build pipeline (one script, every stage below). |
| `durg-fw.conf.sample` | Settings; copy to `/root/durg-fw.conf`. |
| `durg-verify.sh` | Automated checks of an ISO, a mounted image, or a running firewall. Read-only. |
| `durg-assets/boot/durgfw-brand.png` | Boot-menu logo for graphical consoles. **Placeholder** cropped from your brand board; replace it with the original artwork (PNG, same name). |
| `durg-audit.sh` | Unchanged from the previous release (read-only evidence collection). |

## 2. Root causes (upstream OPNsense 26.7.4, audited)

| Symptom | Where it comes from | Fix in this release |
|---|---|---|
| OPNsense art in the boot menu | Core, not FreeBSD: core installs `/boot/lua` artwork from `src/root/boot/lua`, selected by `src/etc/rc.loader.d/20-brand` (`loader_brand="opnsense"`, `loader_logo="hourglass"`). `src/etc/rc.loader` rewrites `/boot/loader.conf` from these chunks at image build and on every boot. | Core gets `gfx-durgfw.lua` (text art for text/serial consoles, PNG for graphical ones) and `20-brand` selects it. Upstream artwork is removed when nothing selects it. |
| "Welcome to FreeBSD" menu title | FreeBSD `stand/lua/drawer.lua` uses it when `loader_menu_title` is unset. | `loader_menu_title="DURG-FW Next-Generation Firewall"`. |
| "FreeBSD/amd64 EFI loader" line | `bootprog_info` in `stand/common/newvers.sh`. | Patched to `DURG-FW/amd64 ...` (base is compiled). |
| FreeBSD copyright/trademark lines at kernel start | `char copyright[]` / `char trademark[]` in `sys/sys/copyright.h`. | `KERNEL_BANNER=replace` prints "DURG-FW Next-Generation Firewall / Secure Network Infrastructure"; `vendor` prints it above the FreeBSD lines. |
| Kernel ident `SMP` | Build tools default `KERNEL=SMP`. | `DURGFW` = copy of SMP (every driver and option kept) + `ident DURGFW` + `options KDB_UNATTENDED`, checked with `config(8)`. |
| Boot line `Writing firmware settings: OPNsense` | `system_firmware_configure()` in core `src/etc/inc/system.inc` prints the configured pkg repository names. The repository is called OPNsense because `opnsense-update` (separate package) hard-codes `PRODUCT="OPNsense"` and core ships `pkg/repos/OPNsense.conf.sample` and `fingerprints/OPNsense`. | Repository renamed at its source: core repository files, fingerprint directory and every path/`pkg -r` reference, plus a patched and rebuilt `opnsense-update`. The line becomes `Writing firmware settings: DURG-FW`. |
| Firmware "Type: opnsense" | Core package name (`CORE_NAME` / tools `TYPE`). Firmware scripts read it with `opnsense-version -n`. | Core package `durg-fw`; nickname "Next-Generation Firewall"; package comment "DURG-FW Next-Generation Firewall". |
| Help menu: Documentation, User Forum, Commercial Support; Lobby: License | Core `src/opnsense/mvc/app/models/OPNsense/Core/Menu/Menu.xml` (`<Help>` with external links; License at `/ui/core/license`). | Both removed with an XML-aware edit (xmlstarlet), then validated with xmllint. Licence texts stay in `LEGAL-NOTICES.txt`. |
| Links to `http://www.durg.internal` | Not upstream. `REPLACE_UPSTREAM_LINKS=1` rewrote the three Help links to `DURG_*` URLs that pointed at a private host. | Help menu removed; pre-flight rejects private host names (`.internal`, `.local`, `.lan`, ...) in product URLs; the build fails if `durg.internal` appears anywhere in core. |

Kept on purpose: the kernel version line `FreeBSD 15.1-RELEASE-p1 ...` (the OS
type other software checks), OPNsense code namespaces, config keys, API and
page URLs, package origins, the `opnsense-*` command names and `os-*` plugin
names. These are internal identifiers, not branding; changing them breaks
compatibility.

## 3. What each new stage changes

| Stage | Files | Persists through |
|---|---|---|
| Source trace | `/var/cache/durg-fw/trace-<version>.txt`: upstream `system_firmware_configure()`, repository files and references, `opnsense-update` PRODUCT line, installer strings. | build evidence only |
| Boot menu | core `src/root/boot/lua/gfx-durgfw.lua`, `src/root/boot/images/durgfw-brand.png`, `src/etc/rc.loader.d/20-brand` (and `20-misc` if `AUTOBOOT_DELAY` is set) | core package: reboot, reinstall, core updates |
| GUI | core `.../Core/Menu/Menu.xml` | core package |
| Security baseline | core `src/etc/rc.syshook.d/early/05-durg-baseline`, `src/etc/rc.loader.d/25-durg-hardening` | core package |
| Repository name | core `src/etc/pkg/repos/DURG-FW*.conf.sample`, `src/etc/pkg/fingerprints/DURG-FW/`, references in core; ports `<origin of opnsense-update>/files/patch-durg-repository-id` | core + opnsense-update packages from your mirror |
| FreeBSD sources | `/usr/src`: `sys/amd64/conf/DURGFW`, `sys/sys/copyright.h`, `stand/common/newvers.sh`, committed locally; the upstream head is saved for the next run's reset | base and kernel sets from your mirror |
| Verification | `<images>/DURG-FW-<version>-verify.txt` | – |
| Archive | `/usr/durg-releases/DURG-FW-<version>-<time>/` (ISO, checksum, legal notices, log, trace, verify report, settings, core and src patches, port patch, optional sets, `ROLLBACK.txt`) | – |

Security baseline applied early at every boot, only for settings the kernel
provides and that are not set under System: Settings: Tunables (tunables
processed later in the boot still win):

- Unprivileged users: cannot see other users' or jailed processes, read the
  kernel message buffer, debug processes, or hard-link other users' files.
- ASLR on for 64-bit and PIE binaries; no user core dumps.
- No ICMP redirects sent or accepted (IPv4 and IPv6); no ICMP-triggered TCP resets.
- Boot tunable `security.bsd.allow_destructive_dtrace=0`.
- Kernel: `KDB_UNATTENDED` – a panic reboots instead of waiting at the debugger.

Not applied, by design: `kern.securelevel` (it blocks firewall rule reloads and
module loading) and a boot splash with `boot_mute` (it hides kernel errors).
Upstream secure defaults already in 26.7.4 stay: HTTPS-only GUI, SSH off,
private and bogon networks blocked on WAN, SYN cookies, TCP/UDP blackholing.

## 4. Settings added or changed

| Setting | Default | Notes |
|---|---|---|
| `CUSTOM_KERNEL` | 1 | Forces `BUILD_BASE=1` (several hours). Strategy A only. |
| `KERNEL_IDENT` | DURGFW | No dash: `opnsense-update` treats text after a dash in the kernel ident as a device name and would request `kernel-<ver>-amd64-<name>.txz`. |
| `KERNEL_EXTRA` | `options KDB_UNATTENDED` | `;`-separated config lines; options already set upstream are skipped. |
| `KERNEL_BANNER` | replace | `replace`, `vendor` or `off`. |
| `LOADER_BANNER` | 1 | Loader prints `DURG-FW/amd64`. |
| `BOOT_TITLE` / `BOOT_TAGLINE` | DURG-FW Next-Generation Firewall / Secure Network Infrastructure | Title max 37 characters. |
| `BOOT_BRAND_PNG` | `LOGO_SOURCE_DIR/boot/durgfw-brand.png` | Optional; text art is always present. |
| `AUTOBOOT_DELAY` | empty (upstream 3 s) | |
| `HARDENING` | 1 | |
| `GUI_REMOVE_HELP` / `GUI_REMOVE_LICENSE` | 1 / 1 | |
| `RENAME_PKG_REPO` / `PKG_REPO_ID` | 1 / DURG-FW | Strategy A only. |
| `RENAME_CORE_PACKAGE` | **1** (was 0) | Core package `durg-fw`. |
| `DURG_NICKNAME` | **Next-Generation Firewall** (was empty) | |
| `VERIFY_AFTER_BUILD`, `ARCHIVE_DIR`, `ARCHIVE_SETS` | 1, /usr/durg-releases, 0 | |

## 5. Build commands (build VM, FreeBSD 15.1 amd64, as root)

```sh
mkdir -p /root/durg-assets/boot
cp durgfw-brand.png /root/durg-assets/boot/           # your final artwork, same name
cp build-durg-fw.sh durg-verify.sh durg-audit.sh /root/   # keep durg-verify.sh next to the build script
cp durg-fw.conf.sample /root/durg-fw.conf             # then edit company, URLs, mirror, key
sh /root/build-durg-fw.sh -p                          # pre-flight only, changes nothing
sh /root/build-durg-fw.sh                             # full build
```

The first run resets `/usr/core` and `/usr/src` to upstream and compiles base
and kernel. Plan for several hours and at least 50 GB free on `/usr`. The run
stops with a clear message if the real 26.7.4 tree differs from the audited
layout (missing `20-brand`, `Menu.xml`, repository files, `SMP`, and so on).
Send the log and the trace file if that happens.

Publish to your mirror after the build: packages, and the base and kernel
sets (`base-26.7.4-amd64.txz`, `kernel-26.7.4-amd64.txz`, signed). Firewalls
keep the DURG-FW kernel and loader only while kernel and base updates come from
your mirror.

## 6. Verification

The build runs this automatically on the new ISO; the report is saved next to
the image and the build exits non-zero if a check fails.

```sh
sh /root/durg-verify.sh --iso /usr/local/opnsense/build/26.7/amd64/images/<image>.iso
```

On an installed test VM (copy the script over first):

```sh
sh durg-verify.sh --runtime              # add --integrity for pkg checksums (slow)
```

Runtime checks cover the kernel ident, the modules pf, pflog, pfsync, carp,
if_vlan, if_lagg, if_bridge, if_gre, if_gif and if_enc, pf enabled, IPsec
support, every baseline value, the repository files, the GUI answering, and
`/conf/config.xml` not world-readable.

Manual VM checks: boot the ISO with BIOS and with UEFI, and on a serial
console. Confirm the boot menu art and title, the kernel banner, the console
banner and the "Writing firmware settings: DURG-FW" line. Then install and
reboot, check the GUI menus and the firmware page, run an update check
against your mirror, and test a CARP pair if you ship HA.

## 7. Test status

**Tested in this session** (Linux container, POSIX `dash`, FreeBSD commands
stubbed; the real stage code was extracted from `build-durg-fw.sh` and run on
mock trees):

- `sh -n` on all scripts.
- Pre-flight with stubbed FreeBSD commands. Defaults pass. Six bad settings are rejected with the right message: dashed kernel ident, Strategy B with the custom kernel, `.internal` URLs (two cases), a non-PNG image, and a long title.
- Source trace: the firmware function is extracted and repository references are listed.
- Boot stage: the art file is written, the PNG copied, `20-brand` and `20-misc` edited, and upstream art removed. The text art decodes correctly.
- Security baseline: the hook skips a setting the kernel lacks and one the admin has set (13 applied, 2 skipped).
- Repository rename, on plain and template (`.sample.in`) layouts: repository keys, fingerprint paths, `pkg -r` and file-name references in PHP, shell, `+POST_INSTALL` and the Makefile are renamed. Quoted strings are reported, not changed.
- FreeBSD source stage: kernel config generation with duplicate-option detection. Both banner modes were compiled with `cc` and printed. The loader line edit, the local commit and `KERNEL=DURGFW` were checked.
- `opnsense-update` patch: generated, applied with `patch(1)` in a simulated rebuild, and the result verified.
- Verification script: 23/23 checks pass on a correct mock image. A broken one gives 6 FAIL and 1 WARN, exit 1.
- GUI XPath expressions: checked with xmllint.

**Not tested – needs your build VM:**

- The real 26.7.4 trees.
- xmlstarlet edits (not available here).
- The tools targets: `make base kernel KERNEL=DURGFW`, `make rename-base/-kernel`, `make ports-opnsense-update` and `make dvd`.
- `config(8)` on the real kernel config.
- `durg-verify.sh --iso` and `--runtime`.
- Actual boot rendering.
- Firmware updates from your mirror with the renamed repository and core package.

**Hardware-dependent:**

- The PNG logo appears only on graphical consoles (UEFI GOP, VESA). Text and serial consoles show the text art.
- The UEFI firmware's own boot-entry label is set by the installer and firmware, not by this build.
- Crypto acceleration depends on the CPU.

No driver is removed: DURGFW keeps every device of SMP.

## 8. Rollback and recovery

- **Build:** every run is archived with `ROLLBACK.txt`. To rebuild a release, set `OPN_RELEASE`, `CORE_TAG` and `DURG_REVISION` and run again; `core-patches/` and `src-patches/` show every change. `ZFS_SNAPSHOT_DATASET` snapshots the build VM before a run.
- **Firewall:**
  - `opnsense-update` keeps the previous kernel in `/boot/kernel.old`; select it in the boot menu or run `opnsense-update -kr <release>`.
  - Revert packages with `opnsense-revert -r <release> durg-fw`.
  - On ZFS installs, restore the snapshot taken before an update.
  - Configuration history stays under System: Configuration.
- **Mirror:** publish the previous release's sets again (keep them with `ARCHIVE_SETS=1`).

## 9. Residual items for the next iteration

- **Installer text:** separate upstream package; the trace file now lists every line that names OPNsense.
- **Other GUI items:** the login-page redesign from the brand board, and local documentation pages if you want Help back.
- **Crash reporter:** it still posts to the upstream crash server.
- **Other quoted "OPNsense" strings in firmware code:** listed in the trace for review.

---

## Iteration 2: installer, login page, local manual, crash reporter, remaining strings

### Where the upstream texts come from (26.7.4)

| Item | Upstream source | What the build changes |
|---|---|---|
| Installer dialogs | Separate package `opnsense-installer`, port `opnsense/installer` (repository opnsense/installer). Its bsdinstall scripts set `msg_freebsd_installer="OPNsense Installer"` and `dialog --backtitle "OPNsense Installer"`; elsewhere the product name comes from `opnsense-version -N`. | Port patch `files/patch-durg-installer-branding`, package rebuilt with `make ports-opnsense-installer`. |
| Login page | `display_login_form()` in `src/etc/inc/authgui.inc` prints the whole page (`<body class="page-login">`), not a Volt template. | One stylesheet link and one brand panel inside that function only. |
| Crash reports | `src/www/crash_reporter.php` posts with curl to `https://crash.opnsense.org/`. | The URL becomes the constant `DURG_CRASH_COLLECTOR`; empty disables sending. |
| Remaining words | PHP includes, legacy pages, scripts, forms, package descriptions. | Shared string engine (rules below). |
| Help | Iteration 1 removed the external Help menu. | Help > DURG-FW Manual opens `/durg/help/index.html` on the firewall. |

### New stages

1. **Local manual** (`GUI_LOCAL_HELP=1`): copies `durg-assets/help/` to `/usr/local/www/durg/help/`, adds Help > DURG-FW Manual to the core `Menu.xml` (opens in a new tab), adds ACL `page-durg-help` so the entry can be granted to non-admin users, and points docs/forum/www `opnsense.org` links in views, forms and legacy pages to the manual. The manual is a static page: it answers without a GUI session and holds no configuration data.
2. **Login page** (`GUI_LOGIN_BRANDING=1`): installs `durg-login.css` as `/usr/local/www/durg/login.css` plus a logo (`gui/login-logo.svg` or `.png`, else the boot PNG). The form, field names and authentication code are unchanged. The build stops if the function no longer has exactly one `</head>` and one `<body class="page-login">` line.
3. **Crash reporter** (always): eight edits to `crash_reporter.php`, each must apply exactly once or the build stops. With `DURG_CRASH_URL` empty the upload function returns without sending, the submit button is hidden and the page says sending is disabled; with a URL the prompt names the collector host. Other `crash.opnsense.org` references in core are reported.
4. **Remaining strings** (`STRINGS_CLEANUP=1`): the engine runs over core `src/` and the package scripts, and with Strategy A over the plugins built here (sources, `Makefile` comment, `pkg-descr`). The build stops if anything user-visible is left in core. The trace file lists changed files and every upstream web address still referenced.
5. **Installer** (`INSTALLER_BRANDING=1`, after the packages set exists): finds the package that ships `/usr/libexec/bsdinstall/` files, extracts its port, runs the engine, writes the port patch, rebrands the port comment and description, rebuilds, and checks the rebuilt package. Script names (`opnsense-ufs`, `opnsense-zfs`), paths and pool names stay.

The iteration-1 opnsense-update rebuild now also rebrands that port's comment and description. At the start of every run, stale `files/patch-durg-*` port patches are removed and port/plugin files changed by the previous run are restored with git.

### String engine rules

Replaced: `OPNsense` as a word in text, strings, dialogs, messages, help texts and descriptions (a following `®`, `&reg;` or `(R)` is dropped).

Kept: comment lines and blocks; copyright and licence lines; lines that compare or match text (`==`, `!=`, `strpos`, `preg_*`, `grep`, `sed`, `awk`, `case` and similar); namespaces and class names (`OPNsense\Core\...`); config keys and exact literals (`$config['OPNsense']`, `'OPNsense'`); config paths (`OPNsense.Firewall`); XML tags (`<OPNsense>`); paths and routes (`/OPNsense/`, `OPNsense/Firewall/...`); property access (`->OPNsense`); names joined with `_ - = : @ $ %` or letters; everything lowercase (`opnsense-update`, package origins, service and socket names).

Not edited, only reported: JavaScript, CSS, configd service templates, model XML (except Menu/ACL), `*.conf` files, JSON, translations, third-party code.

`durg-verify.sh` contains the same engine (the build warns if the copies differ), so "no user-visible OPNsense words" means none outside the kept contexts above.

### Settings

| Setting | Default | Meaning |
|---|---|---|
| `INSTALLER_BRANDING` | 1 | patch and rebuild the installer package |
| `GUI_LOGIN_BRANDING` | 1 | brand-board login page |
| `LOGIN_TAGLINE` | Next-Generation Firewall | tagline in the brand panel |
| `LOGIN_POINTS` | four points, `;`-separated | bullet points in the brand panel (plain text) |
| `GUI_LOCAL_HELP` | 1 | Help menu opens the local manual |
| `DURG_CRASH_URL` | empty | crash collector (`https://...`); empty = never sent |
| `STRINGS_CLEANUP` | 1 | replace remaining user-visible words |
| `BRAND_ALLOWLIST` | empty | grep patterns the verification accepts |

### Commands

Copy the new assets next to the logos, then build as before:

    cp -R durg-assets/gui durg-assets/help /root/durg-assets/
    sh build-durg-fw.sh -c /root/durg-fw.conf -p      # pre-flight only
    sh build-durg-fw.sh -c /root/durg-fw.conf

On an installed firewall (as root):

    sh durg-verify.sh --runtime --report /root/durg-verify.txt
    DV_CRASH_URL=https://crash.example.com/submit sh durg-verify.sh --runtime   # when a collector is set
    DV_STRINGS_SCOPE=core sh durg-verify.sh --runtime                            # Strategy B (upstream plugins)

New checks: Help opens the local manual and no Help entry is external; manual installed and served with HTTP 200 (content marker, not the login page); no upstream documentation links; login CSS with the four brand colours, stylesheet link, brand panel and logo; served login page branded and without OPNsense text; crash collector constant set and no `crash.opnsense.org` anywhere; collector host resolves (runtime); installer files and product files free of user-visible OPNsense words.

### Test status

Tested in a Linux container on mock trees: string engine on PHP, XML, shell and Volt samples; manual copy and link rewriting; login insertion and refusal on an unexpected layout; crash reporter edits on the 26.7.4 lines, disabled and with a collector, and refusal on a changed file; string stage on core and a plugin; installer stage with a mock port (generated patch applied with `patch -p0`, comment rebranded, rebuilt package clean); verification `--root` 36/36 PASS, a broken image 7 FAIL with exit 1, allowlist; pre-flight validation of the new settings.

Not tested (needs the FreeBSD build host and a VM): xmlstarlet edits of `Menu.xml` and `ACL.xml`; the real `authgui.inc` and the CSS on the real login markup; PHP syntax of the patched files (run `php -l /usr/local/etc/inc/authgui.inc /usr/local/www/crash_reporter.php` on the VM); the real installer port build and `make ports-*`; lighttpd serving `/durg/` as static files; all `--runtime` checks.

### Known limits

- Kept contexts can still hold visible text, for example an exact literal `'OPNsense'` shown to users. Review the trace, change the source by hand, or accept lines through `BRAND_ALLOWLIST`.
- The new crash-reporter texts are English only.
- With Strategy B, upstream plugin packages keep their texts and upstream updates can replace the installer package.
- The login CSS uses generic selectors; adjust `durg-login.css` after looking at the page on the VM.

### Rollback

Set a feature's flag to 0 and rebuild: core is reset on every run and the previous run's port and plugin edits are restored first. Each archive in `/usr/durg-releases/` also holds `patch-durg-installer-branding` and the lists of changed files.

---

## Iteration 3: deep packet inspection (application control)

### nDPI in Suricata

Suricata's own nDPI plugin source notes that its GPLv2 glue code and the LGPLv3 nDPI library are known to be incompatible. With ntop's written permission this is settled for DURG-FW; the plugin build is described in Iteration 4 and is switched on with `DPI_NDPI=1`.

### What the build adds

1. **Ruleset `durg/app-control`** (`DPI_APPCONTROL=1`): `durg-appcontrol.xml` in `src/opnsense/scripts/suricata/metadata/rules/` registers the ruleset, which then appears under Services: Intrusion Detection: Download. Firewalls download `durg-appcontrol.rules` from `DPI_RULES_URL` (default `https://PKG_MIRROR_HOST/rules/`). The build copies the file to the cache `publish/rules/` directory and to the release archive, and warns you to publish it.
2. **Starter rules** (`durg-assets/dpi/durg-appcontrol.rules`): 196 rules for 23 applications in 9 categories, each domain matched by TLS server name, QUIC server name and DNS query (`tls.sni`, `quic.sni`, `dns.query` with `dotprefix` and `endswith`), plus one rule for QUIC to any server. Every rule carries the metadata `durg_category` and `durg_app`. SIDs 1960000-1969999 are reserved; pre-flight rejects incomplete rules, duplicate SIDs and SIDs outside the range.
3. **Suricata version gate** (`SURICATA_MIN_VERSION=8.0.7`): after the packages set exists, the build stops if its Suricata package is older. Suricata 8.0.7 (September 2026) fixed 67 vulnerabilities and Suricata 7 is end of life.
4. **ntopng** (`DPI_NTOPNG=1`): adds `os-redis` and `os-ntopng` to `EXTRA_PLUGINS`.
5. **Manual**: a new "Application control" section (`/durg/help/index.html#dpi`), which is also the ruleset's documentation link.

### Using it on a firewall

Enable `durg/app-control` on the Download tab and download it; the rules only log at first. To block, turn on IPS mode (network cards with netmap support, hardware offloading off under Interfaces: Settings) and add a Policy with action Drop for the ruleset, narrowed by `durg_category` or `durg_app`. Block the categories `encrypted-dns` and `protocol` (QUIC) too: applications using DNS over HTTPS, Encrypted Client Hello or fixed IP addresses are otherwise not recognised by name.

### Settings

| Setting | Default | Meaning |
|---|---|---|
| `DPI_APPCONTROL` | 1 | register the application-control ruleset |
| `DPI_RULES_URL` | `https://PKG_MIRROR_HOST/rules/` | where firewalls download the rules (required with Strategy B) |
| `DPI_NTOPNG` | 0 | pre-install ntopng and Redis |
| `SURICATA_MIN_VERSION` | 8.0.7 | oldest Suricata accepted in the image |

### Verification

`durg-verify.sh` now checks that the ruleset is registered with the expected URL, that Suricata is at least `DV_SURICATA_MIN`, and with `DV_NTOPNG=1` that ntopng is present. In `--runtime` mode it also downloads the rules file from the configured URL and checks that netmap is available.

### Test status

Tested in the Linux container: rule generation and validation (196 rules accepted; duplicate SID, out-of-range SID and incomplete rule rejected); the metadata XML (well-formed, correct URL and prefix); the version gate (8.0.6_2 stops the build, 8.0.7 and 8.0.8_1 pass, a missing package warns); the verification checks, with and without the expected values (39/39 PASS, then the failures reported); pre-flight validation of the new settings.

Not tested: Suricata parsing the rules (no Suricata in the container; on the VM, check Services: Intrusion Detection: Log after downloading the ruleset); OPNsense downloading the ruleset from the mirror; selecting rules in a Policy by the `durg_*` metadata; the QUIC parser being enabled in the generated `suricata.yaml`; building `os-ntopng`; IPS throughput on your hardware.

### Known limits

- Recognition by server name: Encrypted Client Hello, DNS over HTTPS and IP-only applications avoid it, and domain lists change; maintain the rules file and republish it.
- The rules file is fetched over HTTPS from your mirror; protect that server like the firewalls, since anyone who can change the file changes what the firewalls block.
- There is an open upstream report of IPS crashes on 26.7 with a transparent bridge; test IPS on each network layout you support.

---

## Iteration 4: Suricata nDPI plugin (with ntop's written permission)

### Permission and credits

`DPI_NDPI=1` requires `DPI_NDPI_PERMISSION`, a plain-text reference to ntop's written permission (for example the letter's date and reference). The permission must come from ntop, nDPI's copyright holder; the OPNsense consent does not cover nDPI. Credits appear in:

- `LEGAL-NOTICES.txt`: Suricata (OISF, GPLv2) and nDPI (ntop, LGPLv3) with the permission reference and the trademark notice;
- the manual's Application control section;
- the Suricata package comment, which the firmware package list shows ("with nDPI by ntop");
- every alert of the nDPI rules ("DURG-FW APP (nDPI) ...");
- the release archive: the nDPI source archive under `sources/` and the port change as `patch-durg-suricata-ndpi.diff`.

From nDPI 6.0 some dissectors (TLS, QUIC, DNS, DHCP) are dual-licensed and for-profit use of them needs a commercial agreement with ntop. The build pins nDPI 4.x; before moving to a later release, check that the permission covers it.

### Why nDPI 4.12

The plugin shipped with Suricata 8.0 only builds against nDPI 4.x; nDPI 5.0 removed calls it uses (upstream pull request #16337 adds 5.0 and 6.0 support). FreeBSD's `net/ndpi` is already at 5.0 and is used by ntopng, so the build does not touch it: the Suricata port fetches nDPI `DPI_NDPI_VERSION` (default 4.12) next to Suricata, builds only libndpi, and links it into the plugin statically.

### What the build does

1. Core: the ruleset XML lists a second file, `durg-ndpi.rules` (shown as `durg/ndpi-apps`); the `suricata.yaml` template gets `plugins: - /usr/local/lib/suricata/ndpi.so`; the manual gets the credits line.
2. Packages phase, after the Suricata version check: patches the suricata port (`COMMENT`, `USE_GITHUB=nodefault`, `GH_TUPLE` for nDPI, build tools, `--enable-ndpi --with-ndpi=${WRKSRC}/ndpi`, `PLIST_FILES` for the plugin, and a build hook on the first free target of pre-configure, post-patch or post-extract), runs `make makesum`, checks the nDPI archive against `DPI_NDPI_SHA256` (or prints the value to pin), checks the protocol and risk names in `durg-ndpi.rules` against that nDPI source, rebuilds with `make ports-suricata`, and stops unless the new package contains the plugin.
3. The port's `Makefile` and `distinfo` are recorded and restored with git at the start of the next run.

The build stops if the port builds without shared objects, already uses `USE_GITHUB`, defines all three hook targets, or is already patched.

### Ruleset durg/ndpi-apps

22 applications (streaming, social media, messaging, file sharing, remote access, VPN tunnels, Tor, gaming, conferencing) by `ndpi-protocol`, and 8 nDPI risks (for example self-signed certificates, obsolete TLS, clear-text credentials, suspected DGA domains). Each rule declares `requires: keyword ndpi-protocol` or `ndpi-risk`, logs once per connection (flowbits), and carries `durg_engine ndpi` next to `durg_category` and `durg_app`. SIDs 1961000-1961999.

### Settings

| Setting | Default | Meaning |
|---|---|---|
| `DPI_NDPI` | 0 | build the Suricata nDPI plugin (needs Strategy A and `DPI_APPCONTROL=1`) |
| `DPI_NDPI_PERMISSION` | empty | reference to ntop's written permission (required) |
| `DPI_NDPI_VERSION` | 4.12 | nDPI release built into the plugin (4.x only) |
| `DPI_NDPI_SHA256` | empty | expected SHA256 of the nDPI source archive |

### Verification

With `DV_NDPI=1`: the plugin file, the template entry, the `durg/ndpi-apps` registration and the nDPI credit in the legal notices. In `--runtime` mode also the active `suricata.yaml`, whether Suricata lists the `ndpi-protocol` keyword, and Suricata log lines about unknown nDPI names.

### Test status

Tested in the container with mock trees: the port patch (block placed before the first `.include`, hook chosen, files recorded), refusal of an already patched port, a wrong pinned checksum and a port built with `--disable-shared`; the name check (missing names reported); detection of the plugin in the rebuilt package; the core edits (two ruleset files, plugin entry, manual credits, refusal of a template that already has `plugins:`); the legal credits; pre-flight validation; verification with and without the plugin.

Not tested, and most likely to need adjustment on the first real build: building nDPI 4.12 with its `autogen.sh` and `configure` inside the FreeBSD 15 ports build; Suricata 8.0.7's `configure --with-ndpi` accepting that tree; linking the static libndpi into the plugin; Suricata loading the plugin; the protocol names of nDPI 4.12 (the build warns); the CPU cost of nDPI on top of Suricata. Keep the build log of the first run.
