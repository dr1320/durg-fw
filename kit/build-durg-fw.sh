#!/bin/sh
#
# build-durg-fw.sh - Build DURG-FW, a rebranded OPNsense, on FreeBSD 15.1
#
# Target : OPNsense 26.7.x (based on FreeBSD 15.1), amd64
# Host   : FreeBSD 15.1-RELEASE amd64, 16 GB RAM, 50+ GB free on /usr
#
# Usage  : sh build-durg-fw.sh [-c FILE] [-p] [-h]
#            -c FILE  settings file (default: /root/durg-fw.conf)
#            -p       pre-flight only: validate host and settings, then exit
#            -h       help
#
# Every input is a variable in section 1. Set it in the settings file
# (see durg-fw.conf.sample) or in the environment, for example:
#     PLUGIN_STRATEGY=B sh build-durg-fw.sh
# A value in the settings file wins over the same variable in the environment.
#
# Pipeline:
#   pre-flight -> host packages -> fetch sources pinned to OPN_RELEASE ->
#   align host pkg(8) -> pin core on a local DURG branch -> source trace ->
#   product identity + text rebranding -> logos/theme -> repository strategy
#   -> boot menu branding -> GUI menu cleanup -> security baseline ->
#   repository name -> local manual -> login page -> crash reporter ->
#   string cleanup -> DPI ruleset -> legal notices -> commit + version tag
#   -> FreeBSD sources (DURGFW kernel, loader and kernel banners) ->
#   base/kernel sets -> packages set -> Suricata version check ->
#   Suricata nDPI plugin -> opnsense-update and installer rebuilds -> core
#   -> plugins -> DVD
#   image -> verification -> signing -> checksum -> archive + summary
#
# Error handling: FreeBSD's /bin/sh has no 'trap ERR'. Commands go through
# run(), which records the caller's line number and the command; 'set -e'
# plus an EXIT trap print a failure banner with step, line, command and
# log file path.
#
# Licences: the GUI shows only DURG-FW and DURG_COMPANY. The upstream
# copyright notices and licence texts (OPNsense is BSD-2-Clause) are copied
# unchanged into a separate LEGAL-NOTICES.txt, which is built into the core
# package and also written next to the ISO. Comments and copyright headers
# in the sources are never modified.
#
# "VERIFY" comments mark spots that depend on upstream internals which
# can change between releases.

set -eu
# Kit version: build-durg-fw.sh and durg-verify.sh must carry the same one.
DURG_KIT_VERSION="2026-11-16.46"

# FreeBSD sh provides LINENO; keep 'set -u' safe on shells that do not
: "${LINENO:=0}"

usage() {
	cat <<'EOF'
Usage: sh build-durg-fw.sh [-c FILE] [-p] [-h]
       sh build-durg-fw.sh [-c FILE] -V [-a ARCHIVE-DIR]

  -c FILE   settings file to load (default: /root/durg-fw.conf)
  -p        pre-flight only: validate host and settings, then exit
  -V        verify only: check an archived build again with the current durg-verify.sh
            and the exact expected values that build used (its *-verify.env). Builds
            nothing and changes no image; writes <name>-verify-recheck-<date>.txt into
            the archive folder. Default: the newest archive in ARCHIVE_DIR that has one.
  -a DIR    with -V: the archive folder to check, e.g. /usr/durg-releases/DURG-FW-26.7.4_110-20261125-043513
  -h        show this help

Main inputs (settings file or environment):
  LOGO_SOURCE_DIR   logos named like upstream: default-logo.svg, icon-logo.svg ...
  DURG_COMPANY      your company, shown in the GUI footer
  PKG_MIRROR_HOST   your package mirror host name (Strategy A)
  SIGNING_PUBKEY    public half of your repository signing key (Strategy A)
  EXTRA_PLUGINS     plugins to pre-install, e.g. "os-crowdsec os-frr"
  OPN_RELEASE       upstream release to build, e.g. 26.7.4
See durg-fw.conf.sample for every option.
EOF
}

# =====================================================================
# COMMAND LINE + SETTINGS FILE
# =====================================================================
DURG_CONF="/root/durg-fw.conf"
_conf_explicit=0
PREFLIGHT_ONLY=0
VERIFY_ONLY=0
VERIFY_ONLY_DIR=""
while getopts "c:pVa:h" _opt; do
	case "${_opt}" in
	c) DURG_CONF="${OPTARG}"; _conf_explicit=1 ;;
	p) PREFLIGHT_ONLY=1 ;;
	V) VERIFY_ONLY=1 ;;
	a) VERIFY_ONLY_DIR="${OPTARG}" ;;
	h) usage; exit 0 ;;
	*) usage; exit 2 ;;
	esac
done

# An absolute path: '.' would search PATH for a bare name, and later stages
# change directory, so a relative path stops working (archive step)
case "${DURG_CONF}" in
	/*) ;;
	*) DURG_CONF="$(pwd)/${DURG_CONF#./}" ;;
esac

_conf_loaded=0
if [ -f "${DURG_CONF}" ]; then
	. "${DURG_CONF}"
	_conf_loaded=1
elif [ "${_conf_explicit}" = "1" ]; then
	echo "ERROR: settings file ${DURG_CONF} not found" >&2
	exit 2
fi

# =====================================================================
# 1. INPUTS - defaults, used when not set in the settings file/environment
# =====================================================================

# ---- Branding
: "${NEW_NAME=DURG-FW}"                      # replaces "OPNsense(R)" in GUI text
: "${NEW_NAME_NOSPACE=DURG-FW}"              # product name, default hostname, image name
: "${DURG_COMPANY=DURG-FW Project}"          # copyright holder shown in the GUI footer
: "${DURG_COPYRIGHT_YEARS=$(date +%Y)}"       # footer years, e.g. 2026 or 2025-2026
: "${DURG_EMAIL=support@durg-fw.com}"        # package maintainer address
: "${DURG_WEBSITE=https://www.durg-fw.com}"  # product website (About page)
: "${DURG_NTP_MODE=airgap}"          # airgap = no public pool, no internet time; online = use DURG_NTP_SERVERS from the internet
: "${DURG_NTP_SERVERS=}"           # time sources, by IP address when air-gapped; empty = airgap: the firewall's own clock (stratum 10); online: upstream pool
: "${DURG_NTP_MINPOLL=6}"          # shortest ntpd poll interval, 2^N s (6 = 64 s, ntpd's own default)
: "${DURG_NTP_MAXPOLL=10}"         # longest ntpd poll interval, 2^N s (10 = 17 min; upstream is 9 = 8.5 min)
# ---- Air-gap profile and DURG-CMS management (kit .46)
: "${DURG_AIRGAP=0}"               # 1 = air-gap profile: every outbound destination must be empty or internal (the build fails and lists any that are not); forces DURG_NTP_MODE=airgap; Unbound forwards everything and uses no root hints; needs CMS_GROUP=1 with an enrollment certificate
: "${GUI_REMOVE_WIRELESS=}"         # 1 = remove the Interfaces: Wireless menu (no radio hardware on an air-gapped unit); empty = 1 when DURG_AIRGAP=1, else 0
: "${DURG_CLOCK_FLOOR=1}"          # 1 = never start the clock earlier than the build date (early-boot hook + stamp) and add console menu option 14 "Set date and time" (durg-set-time). Fixes a unit that boots in 1999 (flat CMOS battery, unset BIOS clock) with no time source
: "${DURG_INSTALL_CLOCK=1}"         # 1 = add a "Date and time (UTC)" step to the installer, right after the keymap screen (interactive installs only)
: "${DURG_INTERNAL_NETS=}"         # networks that count as internal, comma or space separated IPv4 CIDR (/8 to /32), e.g. 10.0.0.0/8,192.168.0.0/16
: "${DURG_INTERNAL_HOSTS=}"        # names that count as internal: exact names or .domain suffixes, e.g. .durg.internal,ntp.lan
: "${DURG_DNS_FORWARDERS=}"        # internal DNS servers (IPv4) Unbound and the system forward everything to
: "${DURG_AIRGAP_ACCEPT=}"         # destinations that stay external on purpose (named, reported on every audit): crash-reporter news-feed app-detect pkg-mirror dpi-rules dlp-rules suricata-rules abuse-rules clamav-db syslog wg-hub
: "${CMS_GROUP=0}"                 # 1 = ship the durg-cms group (privileges only: no user, no key, never page-all) and the durg-cms-enroll command
: "${CMS_GROUP_TIER=manage}"       # manage = 62 privileges, monitor = 9 (from durg-cms-privileges.csv)
: "${CMS_API_USER=durg-cms}"       # name of the API user durg-cms-enroll creates
: "${CMS_ADDRESS=}"                # address(es) DURG-CMS connects from: added to MGMT_RATE_EXEMPT and (MGMT_ALLOWLIST=1) the management allowed sources
: "${CMS_EXPIRY_DAYS=365}"         # API user lifetime, closed sites
: "${CMS_EXPIRY_DAYS_ISOLATED=730}"  # API user lifetime, isolated sites (visited by hand)
: "${CMS_ENROLL_CERT=}"            # DURG-CMS enrollment certificate (PEM, certificate only): enrollment files are encrypted to it
: "${CMS_ENROLL_CERT_SHA256=}"     # its SHA-256 fingerprint, read on the DURG-CMS host (durgctl enroll-keygen --show)
: "${CMS_ENROLL_PLAINTEXT=0}"      # 1 = allow an unencrypted enrollment file when no certificate is installed (lab only; refused with DURG_AIRGAP=1)
: "${CMS_PRIVILEGES_CSV=}"         # durg-cms-privileges.csv from the DURG-CMS kit (default: next to this script)
: "${MGMT_WG=0}"                   # 1 = pre-seed the management tunnel to the DURG-CMS hub (the unit makes its own key at enrollment)
: "${MGMT_WG_HUB_PUBKEY=}"         # hub WireGuard public key (44 base64 characters)
: "${MGMT_WG_ENDPOINT=}"           # hub host:port
: "${MGMT_WG_NET=10.255.0.0/23}"   # management tunnel network; each unit takes its --tunnel-ip from it
: "${DURG_DOCS_URL=https://docs.durg-fw.com}"
: "${DURG_NEWS_FEED_URL=}"          # RSS 2.0 feed for the dashboard Announcements widget; empty = widget removed, no feed fetched
: "${DURG_DEFAULT_PASSWORD=drdo}"  # default root password of a new installation (also the live-media "installer" user)
: "${DURG_TIMEZONE=Asia/Kolkata}"   # default time zone of a new installation (IST, UTC+05:30)
: "${FIRMWARE_PAGE=}"                # full | plugins | off  (System: Firmware; see durg-fw.conf.sample)
if [ -z "${FIRMWARE_PAGE}" ]; then
	case "${GUI_REMOVE_FIRMWARE:-}" in 1) FIRMWARE_PAGE=off ;; 0) FIRMWARE_PAGE=full ;; *) FIRMWARE_PAGE=plugins ;; esac
fi
: "${CERT_COUNTRY=IN}"               # subject of the self-signed web GUI certificate and the Trust form defaults
: "${CERT_STATE=Delhi}"
: "${CERT_CITY=New Delhi}"
: "${CERT_ORG=DRDO}"
: "${DURG_APPDETECT_URL=}"          # mirror of the App-detect IDS rules (https://.../suricata/); empty = upstream rulesets.opnsense.org
: "${DURG_FORUM_URL=https://forum.durg-fw.com}"
: "${DURG_NICKNAME=Next-Generation Firewall}"   # shown next to the version; empty keeps upstream's
: "${DURG_PRODUCT_VERSION=}"                 # DISPLAY-ONLY DURG-FW version shown by opnsense-version / Dashboard / About / Firmware (e.g. 1.1.0). Empty keeps the build's <base>_<rev> scheme (e.g. 26.7.4_109). This changes ONLY product_version in version/core; the pkg version, product_abi and product_series stay 26.7 so updates and plugins are unaffected
: "${LOGO_SOURCE_DIR=/root/durg-assets}"     # logos; optional scss/, boot/, <theme>/ subdirs

# ---- Versions
: "${OPN_RELEASE=26.7.4}"      # upstream release; git tag used for all repositories
: "${CORE_TAG=}"               # optional core-only tag, e.g. hotfix "26.7.4_1"
: "${DURG_REVISION=1}"         # 1-99; bump for each DURG rebuild of the same release

# ---- Plugins and package repository
: "${PLUGIN_STRATEGY=A}"       # A = your own mirror, B = upstream repositories
: "${PLUGINS_SCOPE=selected}"  # Strategy A: "selected" = EXTRA_PLUGINS, "all" = every plugin
: "${EXTRA_PLUGINS=os-crowdsec os-zerotier os-frr}"   # pre-installed on the ISO
: "${PKG_MIRROR_HOST=pkg.durg-fw.com}"
: "${SIGNING_PUBKEY=/root/durg-keys/repo.pub}"
: "${SIGNING_PRIVKEY=}"        # set only to sign on this host; otherwise sign on the mirror
: "${DISTRUST_UPSTREAM_KEYS=1}"   # Strategy A: move upstream fingerprints to revoked/

# ---- Optional rebranding depth
: "${REPLACE_UPSTREAM_LINKS=0}"   # 1 = point GUI links to DURG_WEBSITE/DOCS/FORUM
: "${RENAME_CORE_PACKAGE=1}"      # 1 = core package "durg-fw" instead of "opnsense" (firmware Type)
: "${RENAME_THEME=1}"             # 1 = rename the theme folders opnsense/-dark/-auto -> NEW_THEME/-dark/-auto so the System>Settings>General Theme dropdown shows DURG-FW names, not "opnsense" (self-verifying: the build aborts if any theme reference is left pointing at "opnsense")
: "${NEW_THEME=DURGFW}"           # theme folder + /ui/themes/<name>/ URL + default <theme> in config; letters/digits/_/- only
: "${BUILD_BASE=0}"               # 1 = compile FreeBSD base+kernel; forced on by CUSTOM_KERNEL / banners

# ---- Boot, kernel, firmware identity, GUI and hardening
: "${CUSTOM_KERNEL=1}"            # 1 = compile the DURG-FW kernel (forces BUILD_BASE=1)
: "${KERNEL_IDENT=DURGFW}"        # kernel ident; no dash: opnsense-update reads a dash as a device suffix
: "${KERNEL_EXTRA=options KDB_UNATTENDED}"   # extra kernel config lines, ';'-separated, checked by config(8)
: "${KERNEL_BANNER=replace}"      # replace | vendor | off  (copyright lines printed by the kernel)
: "${LOADER_BANNER=1}"            # 1 = loader prints "DURG-FW/amd64" instead of "FreeBSD/amd64"
: "${BOOT_GFX=durgfw}"            # boot menu artwork name (loader_brand / loader_logo)
: "${BOOT_TITLE=DURG-FW Next-Generation Firewall}"   # boot menu title, at most 37 characters
: "${BOOT_TAGLINE=Secure Network Infrastructure}"     # second line of the kernel banner
: "${BOOT_BRAND_PNG=}"            # image for graphical consoles; default LOGO_SOURCE_DIR/boot/<BOOT_GFX>-brand.png
: "${AUTOBOOT_DELAY=}"            # boot menu timeout in seconds; empty keeps upstream's 3
: "${REMOVE_UPSTREAM_BOOT_ART=1}" # 1 = delete upstream boot artwork that is no longer selected
: "${QUIET_BOOT=1}"               # 1 = mute the kernel device-probe output on the console at boot (dmesg still keeps it)
: "${BOOT_FW_LABEL=${PKG_REPO_ID}}"  # name shown by "Writing firmware settings: <name>" at boot; empty keeps OPNsense
: "${HARDENING=1}"                # 1 = install the DURG-FW security baseline
: "${CIS_HARDENING=1}"             # 1 = CIS-style FreeBSD hardening profile that cannot hurt the firewall: extra sysctls, file permissions, at/cron hygiene, sshd options, login banner (see DURG-FW-CIS-FreeBSD-profile.md)
: "${CIS_BANNER=Authorized use only. All activity is monitored and logged. Unauthorized access is prohibited and will be prosecuted.}"  # pre-login banner (SSH)
: "${BOOT_LOCKDOWN=1}"             # 1 = no boot menu and the boot cannot be interrupted (recovery: installer media)
: "${SINGLE_USER_PASSWORD=1}"      # 1 = single-user mode asks for the root password (FreeBSD source, recompiles base)
: "${GUI_SECURITY_HEADERS=1}"      # 1 = web GUI security headers, no server signature, hardened PHP sessions
: "${GUI_SESSION_TIMEOUT=20}"        # web GUI idle timeout in minutes for a new installation (0 = no timeout)
: "${CONSOLE_IDLE_TIMEOUT=15}"       # CLI idle timeout in minutes: seeds system.autologout (tcsh autologout for the console shell + SSH csh sessions) and adds a timeout to the console menu prompt (0 = no CLI timeout)
: "${GUI_HSTS=0}"                    # 1 = send HTTP Strict-Transport-Security. Leave 0 while the GUI uses the self-signed certificate
: "${GUI_FORCE_HTTPS=1}"             # 1 = always serve the web GUI over HTTPS and keep the HTTP->HTTPS redirect, even if the stored protocol setting says http (self-signed cert auto-created)
: "${GUI_TLS_MIN_12=1}"              # 1 = never let the lighttpd TLS floor drop below TLS 1.2 (blocks SSLv3/TLS1.0/1.1 even with a custom cipher list); SSLv3/TLS1.0/1.1 can then never be negotiated
: "${GUI_PW_HASH_COST=11}"           # bcrypt work factor for admin/GUI password hashing (10-14); upstream default is 11. Higher = slower to brute-force and slower to log in
: "${GUI_PW_COMPLIANCE_SHA512=0}"    # 1 = SHA-512 crypt ($6$) compliance mode (FIPS/STIG) instead of bcrypt. Sets the password-policy compliance flag and ships the default hash as $6$
: "${GUI_FORCE_PW_CHANGE=1}"         # 1 = force an admin to change the password at first login. Ships a complexity/length policy the weak default fails, so shouldChangePassword() redirects to the change page until a compliant password is set
: "${GUI_PW_MIN_LENGTH=12}"          # minimum admin password length enforced when GUI_FORCE_PW_CHANGE=1 (empty = do not enforce a length)
: "${GUI_PW_COMPLEXITY=1}"           # 1 = require 3 of 4 character classes and username-not-in-password (enforced when GUI_FORCE_PW_CHANGE=1)
: "${GUI_CSP=default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:; frame-src 'self'; frame-ancestors 'self'; form-action 'self'; base-uri 'self'; object-src 'none'}"
: "${GUI_REMOVE_HELP=1}"          # 1 = remove Help: Documentation / User Forum / Commercial Support
: "${GUI_REMOVE_LICENSE=1}"       # 1 = remove Lobby: License (notices ship in LEGAL-NOTICES.txt)
: "${GUI_ENGLISH_ONLY=1}"         # 1 = English is the only selectable GUI language (patches get_locale_list() so the Language dropdown, per-user picker and setup wizard offer only English)
: "${GUI_LOGIN_CAPTCHA=1}"        # 1 = local alphanumeric image CAPTCHA (6 capital letters and digits, drawn as an SVG, no GD) on the web GUI login page (patches core login authgui.inc, installs OPNsense\Durg\LoginCaptcha): single use, valid 5 minutes, checked before the password. Needs MGMT_RATE_TOOL=1: a console admin can switch it off for a limited time with durg-captcha off --for 2h --reason "..." (the break-glass if a patch ever misbehaves). Not a substitute for MFA. TEST IN A VM before deploying
: "${ASLR_AUDIT=1}"              # 1 = ship durg-aslr-audit.sh (/usr/local/opnsense/scripts/durg/aslr-audit.sh) and audit every image tree at the image stage: which programs are PIE, RELRO, BIND_NOW, non-executable stack, stack protector. Report only; needs readelf on the build host (FreeBSD base has it)
: "${VULN_REPORT=1}"             # 1 = at the image stage run 'pkg audit' on every image's package database and keep the list of vulnerable packages in CACHE_DIR/vuln-report-<image>.txt. REPORT ONLY: the build never stops because of it (kit .45)
: "${SBOM=1}"                    # kit 143: 1 = write a Software Bill of Materials (CycloneDX 1.5 JSON: every package of the image with version, origin and licence, plus the FreeBSD base system and kernel) with durg-sbom.sh at the image stage; the DVD image's SBOM ships as <name>-<version>-sbom.cdx.json, listed in the signed SHA256SUMS. Needs VULN_REPORT=1 (same hook). A failure only warns
: "${VEX_PY_MODULES=poplib}"       # kit 143: Python modules named in a known-vulnerable package's advisory; the build lists which Python files of the image import them (Python's own module and test suite excluded) as evidence for the release advisory (durg-release-advisory.txt)
: "${TPM_CHECK=1}"               # kit 143: 1 = TPM 2.0 at boot (rc.syshook.d/early/01-durg-tpm): load the driver; with a TPM 2.0 start it when the firmware did not, run its self-test, mix 32 bytes of its random generator into the entropy pool before keys are made, and keep the result in /var/run/durg-tpm.status (verifier, durg-diag; log tag durg-tpm). Without a TPM nothing happens; it never stops the boot
: "${VULN_DB=}"                  # vulnerability database for the report: a vuln.xml (or 'pkg audit -F' database) copied to this build host - the host is air-gapped, so refresh it from a connected machine with 'pkg audit -F' and carry /var/db/pkg/vuln.xml across. Empty = the build host's /var/db/pkg/vuln.xml
: "${VULN_DB_MAX_AGE_DAYS=14}"   # the report says STALE when the database file is older than this many days (0 = never)
: "${MGMT_ALLOWLIST=1}"          # 1 = ship the management allowed-sources feature: durg-ratelimit allow add|del and enforce on|off. Default OFF at run time (nothing is blocked until an administrator runs enforce on); needs MGMT_RATE_TOOL=1 (kit .45)
: "${GUI_TLS_POLICY=intermediate}"  # web GUI TLS profile used when no cipher list is chosen in System > Settings > Administration. upstream = leave as shipped (TLS 1.2+, client cipher preference, no curve list); intermediate = TLS 1.2+1.3, ECDHE with AES-GCM or ChaCha20 only, server picks the cipher, curves X25519/P-384/P-256; modern = TLS 1.3 only; nist = TLS 1.2+1.3, AES-GCM only, P-384/P-256 only, no ChaCha20/X25519 (SP 800-52r2 style). See DURG-FW-TLS-POLICY.md (kit .45)
: "${PLUGINS_OFF_FIRST_BOOT=1}"  # 1 = the build DIES if the shipped config.xml.sample enables a plugin service (FRR, Squid, FreeRADIUS, ClamAV, c-icap, ZeroTier, CrowdSec, LLDP, Suricata/IDS, ntopng, Wazuh agent). The plugins stay installed; an administrator switches each service on at commissioning (kit .45)
: "${GUI_PHP_PATHINFO_OFF=1}"    # 1 = add cgi.fix_pathinfo = 0 to the web GUI php.ini (php-cgi runs the GUI; PHP defaults to 1, which lets /file.ext/x.php style requests resolve to an uploaded or stored file). No file upload is stored under the web root today, so this is defence in depth (kit .45)
: "${HARDEN_PORTS=1}"            # 1 = compile with PIE, RELRO and BIND_NOW: WITH_PIE/WITH_RELRO/WITH_BIND_NOW for every port this build compiles (tools make.conf) and WITH_BIND_NOW for the FreeBSD base (tools src.conf, BUILD_BASE=1), then rebuild each package of HARDEN_PORTS_LIST whose network-facing programs are not fully hardened in the upstream set. Hours of compiling (local change 2026-11-23, EAL4 AVA_VAN)
: "${RENAME_REBUILD_EXTRA=perl5 openldap26-client}"
: "${RENAME_DROP_REPO_ONLY=filterlog-go ndp-proxy-go miniupnpd mod_proxy_msrpc netflector netmap-bridge py-haproxy-cli google-api-php-client aquantia-atlantic-kmod}"   # kit .48 (RENAME_ALL): upstream-category ports that neither the core nor a pre-installed plugin uses: removed from the repository instead of rebuilt   # kit .48 (RENAME_ALL): upstream packages that carry the upstream build host name in their files; compiled here (once, then cached)
: "${HARDEN_PKG_CACHE=1}"       # kit .48: 1 = reuse a hardened package compiled by an earlier build when nothing that decides its content changed (port files, ports framework, compiler/hardening flags, FreeBSD source commit, package versions in the set); kept in CACHE_DIR/harden-pkgs and checked again before use. 0 = always compile
: "${HARDEN_PORTS_LIST=c-icap clamav php85 strongswan frr10 chrony dnsmasq lighttpd ntp openvpn freeradius3 net-snmp squid syslog-ng unbound suricata lldpd openssh-portable kea}"   # package names (as in the packages set) to rebuild hardened
: "${HARDEN_PORTS_REFS=dns/unbound=5676afd24e8bc0e5afe4056abb989d0f86db2b2e opnsense/suricata=cc8c54c5c9d640bf8fdb9e5d9d00f6413262ae9e security/openssh-portable=aa83df04fcb3a55b855d7ef8689b578801adc392}"   # origin=commit: take that port directory from this ports commit before the hardened rebuild, so it is rebuilt at the version of the upstream set (the 26.7.4 ports tag is older than the set for these: unbound 1.26.0 vs 1.26.1, suricata 8.0.6 vs 8.0.7). Restored on the next run
: "${SECURITY_PORTS_REFS=}"     # kit 135: origin=commit for SECURITY updates: take that port directory from this ports commit and ALWAYS rebuild the package of the set built from that origin (also a library that is "already hardened"), so a package with a published advisory (pkg audit) ships at the fixed version. A master port that a slave includes (security/krb5-122 for security/krb5, databases/mysql84-server for databases/mysql84-client) is listed as well; an origin with no package in the set is only overlaid. Applied after HARDEN_PORTS_REFS (wins for the same origin). Built one at a time in the LISTED order before the other hardened packages: list a library before the ports that need it to build (expat before brotli: cmake needs expat). Needs HARDEN_PORTS=1. Restored on the next run
: "${HARDEN_PORTS_STRICT=0}"     # 1 = the build FAILS when a rebuilt package still has a network-facing program that is not PIE + RELRO + BIND_NOW + NX; 0 = warn and list it
: "${ASLR_AUDIT_STRICT=0}"       # 1 = the build FAILS when a network-facing program (web server, PHP, proxy, IPS, VPN, DNS, routing ...) is not fully hardened. Leave 0 until the report has been read: ports packages are not always built PIE
: "${GUI_PRUNE_LANGUAGES=1}"      # 1 = delete every non-English translation catalog (/usr/local/share/locale/<lang>/, all packages) from each image tree, on top of GUI_ENGLISH_ONLY. kit .49: the packages that ship those catalogs (durgfw-lang, gettext-runtime ...) are repacked without them before the image is made, so the package database lists exactly what is installed and "pkg check -s -a" passes. Needs GUI_ENGLISH_ONLY=1
: "${GUI_MENU_NAMES=1}"           # 1 = rename the left menu (Lobby -> Command Center, Firewall -> Security Policies, ...) with an en_US gettext catalog built from LOGO_SOURCE_DIR/gui/menu-names.map (kit: durg-assets/gui/). No upstream XML is edited. Needs GUI_ENGLISH_ONLY=1 and msgfmt on the build host (pkg install gettext-tools). Privilege names in the user manager are not translated upstream and keep their old wording
: "${GUI_THEME_DURGFW=1}"        # 1 = DURG-FW colours (navy, blue, orange accent) for the light and dark themes, compiled from LOGO_SOURCE_DIR/theme/ (kit: durg-assets/theme/). Needs Dart Sass ("sass", installed with npm by the build if missing) on the build host. The auto theme follows the two
: "${GUI_THEME_LAYOUT=1}"         # 1 = restyled layout: navy left sidebar (expanded mode), header shadow, page titles, rounded controls with a blue focus ring. CSS only, no template is changed; needs GUI_THEME_DURGFW=1. The icon-only sidebar keeps its upstream look
: "${GUI_THEME_ICONS=1}"          # 1 = outline icons (Material Design Icons, Apache 2.0) for the ~160 Font Awesome / glyphicon classes the core GUI uses, as CSS masks in the theme stylesheet. Class names are unchanged, so no template is touched; classes not listed (plugins) keep their Font Awesome glyph. Needs GUI_THEME_DURGFW=1
: "${GUI_THEME_PATTERNS=1}"       # 1 = firewall-console patterns: breadcrumb trail above the page title (one small block added to layouts/default.volt), flat tabs with an orange underline, tinted status pills, banner-style notices, dense tables with a tinted header, outlined secondary buttons, visible keyboard focus. Needs GUI_THEME_DURGFW=1
: "${GUI_THEME_FONT=1}"           # 1 = Inter (SIL OFL 1.1, Latin subset, ~70 kB) instead of Source Sans Pro in the GUI; needs GUI_THEME_DURGFW=1. Credit goes into LEGAL-NOTICES.txt
: "${GUI_MAX_UPLOAD_MB=25}"       # largest request body the web GUI and the captive portal API accept, in MB (1-200; 0 = leave the upstream 200 MB). Applied to lighttpd and PHP, so an unauthenticated client cannot send 200 MB. 16 is far above any legitimate GUI upload
: "${GUI_HTTP_REDIRECT=1}"        # 1 = fixed HTTP->HTTPS redirect: the target is never taken from the Host header, it is sent as a temporary 302 and also to requests without a Host header. 0 = upstream behaviour
: "${GUI_HTTP_REDIRECT_HOST=}"    # host name or IP address put in that redirect. Empty = the address the listener is bound to, else the firewall's own name; SET IT to the name or address your operators use when the GUI listens on all interfaces
: "${GUI_CAPTIVE_TEMPLATE_UPLOAD=0}" # 0 = disable the captive portal custom template (ZIP) upload; only the built-in default template exists. 1 = upstream behaviour (the ZIP has no extension or size checks)
: "${GUI_HARDEN_PICTURE=1}"       # 1 = harden the System>General "Picture" pipeline (system_general.php): accept only genuine PNG/JPEG/GIF (magic-byte check, rejects SVG/HTML), and serve it with a bytes-derived Content-Type + attachment disposition + nosniff so a crafted "picture" cannot render as an active document (closes stored-XSS via ?getpic=)
: "${GUI_HARDEN_CONFIG_RESTORE=1}" # 1 = add a fail-closed validation gate to System>Configuration>Backups restore (diag_backup.php conffile upload): require a single .xml extension (reject double/missing extensions + NUL), non-empty, <=16MB, and a well-formed <opnsense> document (LIBXML_NONET, no XXE) BEFORE any config is applied. Upstream has no extension/MIME check at all; this blocks malicious/blank files from reaching the restore pipeline
: "${GUI_HARDEN_UPLOADS=1}"        # 1 = harden the remaining upload surfaces: the NTP leap-second file (services_ntpd.php - validate plain-text NIST format; reject empty/binary/oversize before storing in config) and the shared MVC grid "import" dialog (opnsense_ui.js SimpleFileUploadDlg - reject empty files and non-CSV/TXT extensions before reading). Covers NAT/rules/categories/shaper/Kea/users imports centrally; server-side per-field model validation stays the authoritative control
: "${GUI_API_STRICT_BODY=1}"       # 1 = the user, group, privilege and HA-sync API endpoints reject request fields the model does not define (upstream ignores them but answers "saved") and refuse changes to uid, gid, scope and pwd_changed_at. All other endpoints stay as upstream. TEST the GUI user, group and privilege dialogs (add, edit) on a unit
: "${GUI_UPLOAD_GUARDS=1}"        # 1 = server-side upload guards on top of the GUI_HARDEN_* ones: CSV imports (every grid "Import": size, row count, text/UTF-8 only, no program code, header must match the list) and the System>General logo (size, pixel size, and the file is REBUILT by a pure-PHP sanitiser: nothing hidden after the image data, no comments/metadata, no trailing bytes). Needs GUI_HARDEN_PICTURE=1 and GUI_HARDEN_UPLOADS=1 for the logo and dialog parts
: "${GUI_UPLOAD_CSV_MAX_KB=2048}"  # largest CSV import accepted, in kB (64-20480); also checked in the import dialog
: "${GUI_UPLOAD_CSV_MAX_ROWS=5000}" # most data rows in one CSV import (100-200000)
: "${GUI_LOGO_MAX_KB=512}"        # largest System>General logo, in kB (16-4096; upstream 10240)
: "${GUI_LOGO_MAX_PIXELS=1000}"   # largest logo width and height, in pixels (16-4096)
: "${GUI_REQUEST_GUARD=1}"         # kit .48 (build 115): 1 = one upload and request guard for the web pages AND the API (OPNsense\Durg\UploadGuard from durg-upload-guard.php): file names (one allow-listed extension, no double or executable extension anywhere, no control/right-to-left characters, no path, no hidden or trailing-dot names), content (empty/null, size, NUL bytes, UTF-8, PHP/script/DOCTYPE/ENTITY), ZIP templates (zip-slip, absolute paths, symlinks, encryption, ZIP64, zip bombs, data after the archive), PEM certificate/key/CRL fields, SSH authorized keys; every API body: size cap, NUL (raw and \u0000), UTF-8, JSON object only, no empty payload on set/add/import/upload calls; unauthenticated API calls all get the same 401 (no endpoint enumeration)
: "${GUI_SQUID_TEMPLATE_UPLOAD=0}" # 0 = disable the Web Proxy custom error-page template (ZIP) upload and ignore any stored one: only the built-in error pages are used. 1 = upstream behaviour. Needs PLUGIN_STRATEGY=A (plugin sources are patched)
: "${GUI_HARDEN_CRON_PARAMS=1}"    # 1 = tighten Cron job "parameters" validation (Cron.xml): upstream allows ANY character (Mask /^(.){1,1023}$/s) so markup/control bytes like <b>test</b> are stored. Restrict to printable chars excluding < > and control codes (blocks markup/script at save; does not break real cron args). Note: it is not XSS today (grid renders as text) nor command injection (command is a configd-actions allow-list), and unknown/extra JSON keys are already discarded by the model
: "${GUI_HARDEN_DESC_FIELD=1}"     # 1 = tighten the base DescriptionField validator CENTRALLY (one edit covers the ~37 models whose "Description" uses it: firewall rules, NAT, categories, aliases, cron, ...). Upstream allows any character (/^(.){1,255}$/); restrict to 1-255 printable chars excluding < > and control codes so HTML tags cannot be stored in any description. Trade-off: a literal < or > in a description (e.g. "A -> B") is rejected - set 0 to keep upstream behaviour
: "${GUI_HARDEN_PW_SAVEMSG=1}"     # 1 = fix a user-controlled printf format string (CWE-134) in system_usermanager_passwordmg.php: upstream uses sprintf(gettext($_GET['savemsg']), $username); this pins the format to the only legitimate message so the request value is never used as a format. Low impact (htmlspecialchars-wrapped) but removes a recurring scanner finding
: "${GUI_HARDEN_LIVELOG_XSS=1}"    # 1 = fix a stored XSS in the Dashboard "Live Log" widget (www/js/widgets/LiveLog.js): upstream renders each raw log line with jQuery .html(), so a crafted string logged by the system (a DNS query, username, User-Agent, etc.) executes in the admin's browser. Render it with .text() instead - log lines are plain text, so nothing is lost (CWE-79)
: "${GUI_MFA_TOTP=0}"             # 1 = pre-create a "Local + TOTP" (two-factor) authentication server in the shipped config (OWASP A07 / CERT-In 5.6.5). It is NOT auto-enforced: a TOTP server rejects users with no OTP seed (Auth/TOTP.php), so forcing it before the admin enrols would lock the sole admin out. Commissioning: enrol root's OTP seed, then set Authentication=Local+TOTP in System>Settings>Administration. OFF by default (touches the login path) - TEST IN A VM first; console menu option 3 resets root as recovery
# ---- Extended security hardening (kit .27)
: "${PKG_PIN_STRICT=1}"           # 1 = Strategy A: the build DIES unless the image trusts ONLY your own package-repository key (SIGNING_PUBKEY present, every upstream fingerprint revoked, no upstream pkg host left in core). A unit built this way cannot be updated from, or tricked into trusting, the public OPNsense mirrors. 0 = warn only
: "${IMAGE_SIGN=1}"               # 1 = write <name>-<ver>-SHA256SUMS covering every image + the legal notices + the core integrity spec, and sign it when IMAGE_SIGN_KEY is set. Lets a unit/operator PROVE an image is yours (openssl dgst -verify). Secure Boot (UEFI shim/db signing) is NOT part of this - see durg-fw.conf.sample
: "${IMAGE_SIGN_KEY=}"            # PEM private key (RSA or EC) to sign the manifest with. Keep it OFFLINE: leave empty on the build host and sign the manifest on the offline machine (the build prints the exact command). Never put this key in the image or the repo
: "${IMAGE_SIGN_PUBKEY=}"         # PEM public key; when set together with IMAGE_SIGN_KEY the build verifies its own signature, and the key is published beside the images
: "${UPDATE_SIGN_PUBKEY=${IMAGE_SIGN_PUBKEY}}" # kit .56: PEM public key installed on every unit as /usr/local/etc/durg/update-signing.pub; units then REQUIRE offline firmware update packs whose SHA256SUMS is signed with the matching key (durg-updatepack.sh -i). Empty = packs are checked by their set signatures only (the repository key, as online updates)
: "${MODULE_BLACKLIST_EXTRA=linux linux64 linux_common linprocfs linsysfs vmm nmdm sound ng_ubt ubt cuse}"   # kernel modules the boot loader must never load, appended to FreeBSD's own list (drm drm2 radeonkms i915kms amdgpu). None is used by a firewall; empty = leave FreeBSD's default list. Boot-time only: it does not stop an administrator running kldload by hand
: "${DNS_HIDE_IDENTITY=1}"         # 1 = seed Unbound with hideidentity + hideversion (id.server / hostname.bind / version.bind queries get no answer) in config.xml.sample. Nessus 35371/72779/87872. 0 = leave Unbound at its defaults
: "${SSH_HARDEN=1}"               # 1 = ship /usr/local/etc/ssh/sshd_config.d/10-durg-hardening.conf (MaxAuthTries 3, LoginGraceTime 30, no agent/remote forwarding, strong ciphers/MACs). sshd reads drop-ins first, so they override the GUI-generated options. Local forwarding stays ON (ssh -L is the supported way to reach the GUI, see the Secure Access Runbook). Root login and password login are OFF unless an administrator enables them
: "${MGMT_IFACES=}"               # e.g. "lan": bind the web GUI and sshd to these interface(s) only (comma-separated, wan/lan only - they must exist in the shipped config). Empty = unchanged (all interfaces; the anti-lockout rule still applies). A wrong value makes the GUI unreachable: console menu option 2 resets it
: "${MGMT_CONN_RATE=120/10}"        # <connections>/<seconds>: pf rate limit on NEW TCP connections per source address to the management ports (web GUI, SSH) on the anti-lockout interface. A source that exceeds it is added to the sshlockout table - blocked from the management ports only (not from the network), expiring after an hour (alias setting) - and its states are flushed. Normal use is a few connections per second; empty = no rate limit. Recovery from a false positive: pfctl -t sshlockout -T flush
: "${MGMT_BLOCK_MINUTES=10}"      # how long a source stays blocked from the management ports after it exceeds the rate limit or fails 5 logins (table sshlockout): 1-1440 minutes. Upstream is 60. The block never touches the rest of the network. Early release: durg-ratelimit unlock or pfctl -t sshlockout -T flush
: "${MGMT_RATE_TOOL=1}"           # 1 = ship durg-ratelimit (scan windows, runtime rate, exempt sources, unlock, login-captcha break-glass), make the anti-lockout rate limit read its state from config.xml, and add a one-minute cron check that ends expired windows. 0 = the fixed MGMT_CONN_RATE only
: "${MGMT_SCAN_MAX_HOURS=12}"       # longest a scan window (or a captcha switch-off) may be opened for; 1-72. durg-ratelimit scan-window --for is always required and never open-ended
: "${MGMT_RATE_EXEMPT=}"           # comma or space separated IPv4/IPv6 addresses or networks that are never rate-limited on the management ports (jump hosts, a fixed scanner). Empty = none. Changed later with: durg-ratelimit exempt add|del
: "${AUDITD=1}"                   # 1 = enable FreeBSD kernel audit (auditd) at every boot for logins, authentication/authorisation and administrative events; trail in /var/audit, rotated at 2M, capped at 128M, never halts the machine when full
: "${SYSLOG_TLS_HOST=}"           # collector host name or IPv4 address. When set, a TLS syslog destination (transport tls4) is shipped enabled, forwarding SYSLOG_TLS_FACILITY. The collector's CA must be in System > Trust > Authorities; the server certificate is verified (peer-verify). Empty = no remote destination shipped (configure it at commissioning)
: "${SYSLOG_TLS_PORT=6514}"        # collector TLS port (RFC 5425 default 6514)
: "${SYSLOG_TLS_FACILITY=auth,authpriv,security}"   # facilities forwarded; auth/authpriv carry logins, config changes (the "audit" program) and lockouts
: "${INTEGRITY_BASELINE=1}"       # 1 = ship the durg-integrity tool (mtree baseline of the GUI/code trees; first boot records it, later boots and a daily scheduled task compare it) and publish a release spec of the core-owned files beside the images so a unit can be checked against the build, not just against itself
: "${CRYPTO_SELFTEST=1}"        # kit 136 (EAL4 FPT_TST_EXT.1): known-answer and pairwise self-tests of the OpenSSL library (SHA-2, HMAC, AES-CBC/GCM, RSA, ECDSA, DRBG) at every boot BEFORE any service starts (rc.syshook.d/early/02-durg-selftest); on failure the unit starts no service and powers off. On demand: configctl durg selftest
: "${SYSLOG_TLS_REVOCATION=1}"  # kit 136 (EAL4 FIA_X509_EXT.1): every TLS log destination names the CA of its server and "Require revocation check" (default on): syslog-ng trusts only that CA, and only together with a current CRL of it (System > Trust > Revocation), so a revoked, unknown or unverifiable server certificate - or a missing/expired CRL - refuses the connection (fail closed). A CRL change reconfigures syslog
: "${RESET_KEYWIPE=1}"         # kit 137 (EAL4 FCS_CKM.4): "Reset to factory defaults" also destroys the private keys OUTSIDE /conf (web GUI key, IPsec, OpenVPN, syslog TLS, FreeRADIUS, unbound control, WireGuard ...): durg-keywipe overwrites and deletes them before /conf is wiped. Package files are never touched
: "${UNIT_RADIUS_CERTS=1}"      # kit 137 (AVA): the FreeRADIUS certificates are made at image build (package post-install) and were the same on every unit; they are made anew on each unit once (first boot, after an update, after a factory reset): rc.syshook.d/early/28-durg-unitcerts
: "${RNG_HEALTHTEST=1}"         # kit 137 (EAL4 FCS_RBG_EXT.1): NIST SP 800-90B health tests (repetition count, adaptive proportion) of the kernel entropy sources on: loader tunable kern.random.nist_healthtest_enabled=1
: "${LEAST_PRIVILEGE=1}"          # 1 = build-time assertions that the shipped configuration enables no remote-admin shortcut (SSH off, no root/password SSH, no API keys, SSH lockout and rate-limit rules not disabled) and that the pre-installed plugin list is reported; durg-verify.sh --runtime then audits API-key users (named ACL group + account expiry)
# ---- Signature bundle (kit .28)
: "${BUNDLE_SIGNATURES=1}"        # 1 = ship CURRENT Suricata rules and ClamAV databases inside the installer images (fetched and checked at build time by durg-sigpack.sh), so a new unit has valid signatures before it ever reaches a network. Later updates: SSH push (durg-sigpack.sh --push) or your own mirror
: "${BUNDLE_SURICATA=1}"          # 1 = bundle the Emerging Threats Open rules (the rule files in SURICATA_RULESETS) and enable those rule sets in the shipped configuration. Intrusion detection itself stays OFF until an operator switches it on
: "${BUNDLE_CLAMAV=1}"            # 1 = bundle the ClamAV databases (main, daily, bytecode; about 300 MB). Only when os-clamav is in EXTRA_PLUGINS
: "${SURICATA_RULESETS=all}"  # default = a perimeter-firewall selection (malware, exploit, phishing, scan, web server, ...); all = every rule file in et-open.xml; or a space-separated list of rule files, e.g. "emerging-malware.rules drop.rules"
: "${BUNDLE_ABUSE_CH=sslbl feodo}"  # abuse.ch rule sets to bundle: names from "sslbl feodo urlhaus threatfox", or "none". urlhaus and threatfox need a free Auth-Key (ABUSE_CH_TOKEN_FILE)
: "${ABUSE_CH_TOKEN_FILE=}"       # file whose first line is your abuse.ch Auth-Key (https://auth.abuse.ch/). Read only by durg-sigpack.sh, never printed, never stored in the image or the configuration
: "${SURICATA_JA4=1}"           # 1 = JA4 TLS fingerprints always on in suricata.yaml: computed for every TLS flow (app-layer ja4-fingerprints: yes) and written to the eve "tls" event (upstream logs JA4 there only with the "extended" option or a custom field list). Rules can match them with ja4.hash
BUNDLE_COMMUNITY=none           # option removed 2026-11-24: the DURG application-control rules cover application detection (the OPNsense community rules only doubled the alerts)
: "${BUNDLE_EXTRA_RULESETS=ptopen antiphishing agentic}"  # extra rule sets bundled from archives: ptopen (Positive Technologies PT Open, from ptrules.com), antiphishing (julioliraup Antiphishing: rules + phishing domain/IP datasets), or "none". Their OPNsense metadata is copied into the core so the rule manager lists and keeps them. Later updates on a unit: durg-sigpack.sh --push or your own mirror (local change 2026-11-24)
: "${EXTRA_RULESETS_DIR=}"       # directory holding archives you downloaded yourself in a browser: ptopen.rules.tar.gz from https://ptrules.com/files/ (that host refuses automated downloads, and the kit never disguises itself). Needed for ptopen unless SIGNATURE_SRC_DIR holds it
: "${RULES_MIRROR_URL=}"          # your own mirror for LATER updates of the abuse.ch and community rule files: an https:// directory ending in / that serves them under their OPNsense names (abuse.ch.sslblacklist.rules, opnsense.mail.rules, ...). The build patches sslbl.xml and opnsense.xml and leaves the files in CACHE_DIR/publish/rules/
: "${SURICATA_MIRROR_URL=}"       # your own mirror for LATER rule updates: an https:// directory ending in / that serves emerging.rules.tar.gz and version.txt. The build patches et-open.xml to use it and leaves the files to publish in CACHE_DIR/publish/suricata/. Empty = the firewalls update from rules.emergingthreats.net
: "${CLAMAV_MIRROR=}"             # your own mirror for LATER ClamAV updates: a host name or https:// URL that serves main.cvd, daily.cvd, bytecode.cvd. Seeded as the ClamAV 'database mirror'; files to publish are left in CACHE_DIR/publish/clamav/. Empty = database.clamav.net
: "${CLAMAV_FRESHCLAM=0}"         # 1 = switch the ClamAV signature updater (freshclam) ON in the shipped configuration. Leave 0 on a network with no route to a mirror
: "${SIGNATURE_SRC_DIR=}"         # build with NO internet: a directory holding emerging.rules.tar.gz, version.txt, main.cvd, daily.cvd, bytecode.cvd (get them with durg-sigpack.sh on a connected machine)
: "${SIGNATURES_REQUIRED=1}"      # 1 = the build FAILS when the signatures cannot be fetched or do not verify (an image that says "bundled" and is not is worse than no build). 0 = warn and build without them
: "${PORTS_DISABLE_VULN_CHECK=1}"  # 1 = pass DISABLE_VULNERABILITIES=yes to ports make(1). OPNsense's own build tools always do this: the ports pkg-audit (vuln.xml) marks opnsense-* ports "vulnerable" (and fails hard when vuln.xml is corrupt/truncated - "Invalid end of XML / cannot process vulnxml"), which otherwise aborts 'make clean extract/package'. Set 0 only if you maintain a clean, current vuln.xml and want the audit enforced
: "${RENAME_PKG_REPO=1}"          # 1 = rename the pkg repository OPNsense -> PKG_REPO_ID (Strategy A)
: "${PKG_REPO_ID=DURG-FW}"
: "${VERIFY_AFTER_BUILD=1}"       # 1 = check the finished image with durg-verify.sh
: "${ARCHIVE_DIR=/usr/durg-releases}"   # every build is archived here for rollback
: "${RENAME_ALL=1}"               # kit .48: 1 = complete rename of the OPNsense identifiers in core, shipped plugins, the update/installer/lang/pam ports and the image paths of the build tools: OPNsense -> DurgFW, opnsense -> durgfw (namespaces, /usr/local/durgfw, config root <durgfw>, durgfw-* commands and packages). Copyright lines, licence texts and opnsense.org/github links stay (BSD-2-Clause). Old config.xml files need durgfw-importer. 0 = identifiers kept (visible texts are rebranded either way)
: "${ALLOW_SAME_VERSION=0}"       # 1 = build a version that is already archived (same DURG_REVISION) again. 0 = stop at once: raise DURG_REVISION for a new release, or check the old build with -V
: "${ARCHIVE_SETS=0}"             # 1 = also keep the sets (hard links; space on /usr)

# ---- Installer images and console
: "${IMAGE_TYPES=dvd serial vga}" # which installer images to build; space-separated subset of: dvd serial vga. dvd=ISO (optical/raw), serial=USB .img (installer on serial console), vga=USB .img (installer on monitor). The USB .img files carry a GPT EFI System Partition so they boot from a USB stick on UEFI (a raw-written DVD ISO often does not, and the firmware falls through to PXE)
: "${CONSOLE_DUAL=0}"             # 1 = the INSTALLED system uses a dual (serial + video) console: boot_multicons/boot_serial/comconsole_speed/console written to core src/etc/rc.loader.d/20-misc. This is independent of the installer-media console (which the opnsense tools set per image type). 0 = leave upstream (video) default
: "${CONSOLE_SPEED=115200}"       # serial console speed (bits/s); used for comconsole_speed on the installed system AND passed to the tools as COMSPEED so the installer images use the same speed
: "${CONSOLE_MODE=uefi}"          # uefi|bios - selects the video half of the dual console: uefi -> console="comconsole,efi" (UEFI framebuffer), bios -> console="comconsole,vidconsole" (legacy VGA text). Your hardware is UEFI, so keep uefi

# ---- Installer, login page, local manual, crash reporter, remaining strings
: "${INSTALLER_BRANDING=1}"       # 1 = patch and rebuild the installer package (bsdinstall scripts)
: "${GUI_LOGIN_BRANDING=1}"       # 1 = brand-board login page (LOGO_SOURCE_DIR/gui/durg-login.css)
: "${LOGIN_TAGLINE=Next-Generation Firewall}"
: "${LOGIN_POINTS=Stateful firewall and NAT;Site-to-site and remote-access VPN;High availability with CARP;Signed updates from your own mirror}"
: "${GUI_LOCAL_HELP=1}"           # 1 = Help menu opens the local manual; upstream doc links point to it
: "${DURG_CRASH_URL=}"            # crash report collector, https://...; empty = sending disabled
: "${GUI_HIDE_LIB_VERSIONS=1}"   # 1 = the JavaScript/CSS libraries the GUI and captive portal serve (jQuery, Bootstrap family, Chart.js, d3, nvd3, moment, luxon, Tabulator, Font Awesome ...) no longer announce their version: banner versions and runtime VERSION constants are emptied, jquery-<x.y.z>.min.js becomes jquery.min.js, the unused captive-portal jQuery 1.x is removed; copyright and licence lines stay (local change 2026-11-23)
: "${HIDE_SERVICE_VERSIONS=1}"   # 1 = network services do not announce their software version: SSH banner "SSH-2.0-OpenSSH" (no number, no FreeBSD-openssh-portable addendum, no HPN tag; openssh-portable is rebuilt, needs HARDEN_PORTS=1), captive-portal web server sends no Server name, Squid suppresses its version and the Via header by default, SNMP sysDescr and the LLDP system description read ${NEW_NAME} (local change 2026-11-24)
: "${GUI_DISPLAY_ERRORS=0}"      # 0 = PHP does not print errors into GUI pages (display_errors off; they still go to /var/lib/php/tmp/PHP_errors.log and the crash reporter); 1 = upstream behaviour (errors shown in the page, lab use) (local change 2026-11-24)
: "${GUI_ASSET_RENAME=1}"         # 1 = rename the GUI's web assets and page ids/classes opnsense* -> durgfw* (/ui/js/opnsense.js -> durgfw.js, ...): the names web scanners identify the upstream product by; needs PLUGIN_STRATEGY=A and STRINGS_CLEANUP=1
: "${STRINGS_CLEANUP=1}"          # 1 = replace remaining user-visible OPNsense words (core, plugins built here)
: "${WPAD_REBRAND=1}"             # 1 = rebrand the proxy WPAD/PAC template comment (served unauthenticated at /wpad.dat, else leaks "OPNsense"); rides the STRINGS_CLEANUP pass
: "${WPAD_DISABLE=1}"             # 1 = deny /wpad.dat (and wpad.da / proxy.pac) at the web GUI: the PAC file is never served, removing the unauthenticated proxy auto-config surface. Set 0 only if this deployment actually uses Squid WPAD auto-config
: "${BRAND_ALLOWLIST=}"           # optional file of grep patterns the verification accepts

# ---- Deep packet inspection (Suricata application control)
: "${COMPONENTS=1}"                # kit .51: 1 = the operator chooses the components in the installer (IDS/IPS profile, Layer 7 application detection, antivirus, AI): installer step durg-features, applied once at first boot, console option 15 "Change components" and durg-features on the command line. Everything stays installed; off means stopped
: "${IDS_MPM_DEFAULT=ac-ks}"       # kit .51: default Suricata pattern matcher (IDS model default). ac needs several GB more with a large rule set (26.7.4_121: out of memory at 7 GB); ac-ks | ac | hs (hs only with a Hyperscan build)
: "${RULES_LIBRARY=1}"            # kit .51: 1 = keep a read-only copy of every shipped rule file in /usr/local/share/durg/rules-library; only ENABLED rule sets are installed for Suricata, and a set switched off is never deleted (air-gapped units switch it on again without a download)
: "${GUI_FUNCTIONAL_NAMES=1}"   # kit .52: 1 = the web GUI shows what a service does, not the software behind it (Unbound DNS -> DNS Resolver, ClamAV -> Antivirus, Squid -> Web Proxy, ...): menus, page titles, service names, widgets, privilege names, labels and help texts (durg-gui-names.py). Code, paths, packages, processes and logs keep their names. VPN protocol names (IPsec, OpenVPN, WireGuard) stay
: "${AI_ASSIST=0}"                 # kit .51: 1 = ship os-durg-ai (installed, OFF unless chosen in the installer): triage, anomaly detection, rule assistant, config audit
: "${AI_PLUGIN_SRC=}"              # unpacked os-durg-ai/security/durg-ai; default LOGO_SOURCE_DIR/ai/durg-ai
: "${AI_MODEL_SIGNING_PUBKEY=}"    # model-signing.pub (public key only); required with AI_ASSIST=1
: "${AI_MODEL_PACK=}"              # signed language-model pack (tools/make-model-pack.sh) shipped IN the image at /usr/local/share/durgai/packs; loaded at first boot when the operator chooses the language model. Empty = no model in the image
: "${AI_RACCT=1}"                  # 1 = kern.racct.enable=1 at boot (the AI jail's memory cap needs it)
: "${DPI_APPCONTROL=1}"           # 1 = ship the DURG-FW Application Control ruleset (LOGO_SOURCE_DIR/dpi/)
: "${DPI_RULES_URL=}"             # https directory the firewalls download it from; empty = https://PKG_MIRROR_HOST/rules/
: "${DPI_NTOPNG=0}"               # 1 = pre-install ntopng (nDPI traffic visibility) with Redis
: "${SURICATA_MIN_VERSION=8.0.7}" # oldest Suricata the image may ship; empty = no check
: "${PHP_MIN_VERSION=8.5.12}"     # oldest php85 the image may ship; the build DIES if the packages set has an older PHP. 8.5.12 is the confirmed PHP2Shell fix for the 8.5 branch (CVE-2026-109618 OOM/multipart + CVE-2026-109619 session.upload_progress use-after-free; php.net 21 Oct 2026). You MUST update lang/php85 in your ports tree to 8.5.12+ and rebuild the packages set, or the build correctly refuses to ship a vulnerable PHP. Set "" only to knowingly accept an unpatched PHP
: "${REBUILD_PHP=0}"              # 1 = when the packages set holds a php85 older than PHP_MIN_VERSION, take lang/php85 from PHP_PORTS_REF in the ports git and REBUILD php85 and its extension packages (slave ports of lang/php85, so they must match it). Takes a while (one php build per extension) and needs the build host to reach the ports git remote
: "${PHP_PORTS_REF=origin/master}" # git ref in PORTSDIR that lang/php85 is taken from (branch, tag or commit); must hold php85 >= PHP_MIN_VERSION. Only lang/php85 is taken, not the rest of the ports tree
: "${PHP_PKG_CACHE=1}"             # kit 134: 1 = reuse the php85 packages compiled by an earlier build while nothing that decides them changed (the port directories, lang/php85 from PHP_PORTS_REF, the ports make.conf, the other packages of the set); 0 = compile them every time
: "${DPI_NDPI=0}"                 # 1 = build Suricata's nDPI plugin (ndpi-protocol / ndpi-risk rule keywords)
: "${DPI_NDPI_PERMISSION=}"       # reference to ntop's written permission (required with DPI_NDPI=1)
: "${DPI_NDPI_VERSION=4.12}"      # nDPI release built into the plugin (Suricata 8.0 builds against 4.x)
: "${DPI_NDPI_SHA256=}"           # optional: expected SHA256 of the nDPI source archive

# ---- Data loss prevention (kit .31): DURG-FW DLP kit for Suricata and ClamAV
: "${DLP_RULES=0}"                # 1 = ship the DURG-FW DLP ruleset (58 Suricata rules, sids 1900001-1900158, all "alert"); needs DLP_KIT_DIR and the three zone lists below
: "${DLP_CLAMAV=0}"               # 1 = also ship clamav/durg-dlp-markings.yar (markings inside Office and PDF files, used by c-icap and Rspamd); needs os-clamav in EXTRA_PLUGINS
: "${DLP_KIT_DIR=${LOGO_SOURCE_DIR}/dlp}"   # the unpacked DLP kit (rules/, clamav/, tools/, tests/, run-tests.sh ...)
: "${DLP_RULES_URL=}"             # https directory the firewalls download durg-dlp.rules from; empty = ${DPI_RULES_URL}dlp/
: "${DLP_SECRET_NET=}"            # CIDR list (comma or space separated, IPv4/IPv6) of the networks cleared to SECRET, e.g. "10.10.0.0/16"
: "${DLP_RESTRICTED_NET=}"        # CIDR list: networks cleared to RESTRICTED / CONFIDENTIAL
: "${DLP_UNCLASS_NET=}"           # CIDR list: unclassified networks
: "${DLP_HTTP_BODY_LIMIT=32mb}"   # Suricata http request-body-limit (the upstream 100kb inspects too little of an upload); an upstream value that is larger is kept
: "${DLP_STREAM_DEPTH=32mb}"      # Suricata stream.reassembly.depth (upstream 1mb); an upstream value that is larger is kept
: "${DLP_TEST=1}"                 # 1 = the kit's tests must pass (build dies on a failure); warn = report only; 0 = skip the tests (the rule lint always runs)

# ---- Where prebuilt sets come from
: "${PACKAGES_SOURCE=auto}"       # auto | prefetch | mint | build
: "${SETS_MIRROR=https://pkg.opnsense.org}"
: "${RSYNC_MIRROR=rsync://mirror.level66.network/opnsense-dist}"

# ---- Offline build: no internet on the build host (DURG-FW-OFFLINE.md)
: "${OFFLINE=0}"                  # 1 = build with NO internet, from a bundle made by durg-offline-bundle.sh on a connected build host: git mirrors, packages/base/kernel/distfiles sets, host packages, Dart Sass, signatures, vuln.xml. Nothing is downloaded; a step that would need the internet stops the build and names what is missing from the bundle
: "${OFFLINE_DIR=/usr/durg-offline}"   # the unpacked bundle (holds BUNDLE-INFO)
: "${OFFLINE_VERIFY=1}"           # 1 = check every bundle file against the bundle's SHA256SUMS before building (minutes for a large bundle); 0 = skip

# ---- Build host behaviour
: "${RUN_CORE_TESTS=1}"           # run core regression tests (non-fatal)
: "${COMPRESS_ISO=0}"             # 1 = also produce a .bz2 image
: "${MIN_FREE_GB=50}"
: "${ZFS_SNAPSHOT_DATASET=}"      # e.g. "zroot/usr"; empty = no snapshot
: "${RESET_CORE=1}"               # 1 = discard previous edits in /usr/core
: "${FORCE=0}"                    # 1 = continue on a non-15.x host (unsupported)
: "${CACHE_DIR=/var/cache/durg-fw}"
: "${LOGFILE=/var/log/durg-fw-build-$(date +%Y%m%d-%H%M%S).log}"

# =====================================================================
# DERIVED VALUES (do not edit)
# =====================================================================
FREEBSD_EXPECTED="15.1"
FBSD_MAJOR="${FREEBSD_EXPECTED%%.*}"
ARCH="$(uname -p)"
OPN_SERIES="$(printf '%s' "${OPN_RELEASE}" | cut -d. -f1-2)"
CORE_REF="${CORE_TAG:-${OPN_RELEASE}}"
CORE_PKG_NAME="$(printf '%s' "${NEW_NAME_NOSPACE}" | tr '[:upper:]' '[:lower:]')"
UPSTREAM_PKG_HOST="pkg.opnsense.org"
UPSTREAM_CORE_BRANCH="stable/${OPN_SERIES}"   # VERIFY: tools' default COREBRANCH
DURG_CORE_BRANCH="durg/${OPN_SERIES}"

TOOLS_REPO="https://github.com/opnsense/tools"
TOOLSDIR="/usr/tools"
COREDIR="/usr/core"
PLUGINSDIR="/usr/plugins"
PORTSDIR="/usr/ports"
SRCDIR="/usr/src"
THEMES_ROOT="${COREDIR}/src/opnsense/www/themes"
THEME_DIR="${THEMES_ROOT}/opnsense"
FIRMWARE_TPL_DIR="${COREDIR}/src/opnsense/service/templates/OPNsense/System/Firmware"

# Ports vulnerability-audit bypass: expanded unquoted into the ports make(1)
# invocations below. When PORTS_DISABLE_VULN_CHECK=0 it is empty (audit enforced).
if [ "${PORTS_DISABLE_VULN_CHECK}" = "1" ]; then
	PORTS_VULN_FLAG="DISABLE_VULNERABILITIES=yes"
else
	PORTS_VULN_FLAG=""
fi
LOCK_DIR="/var/run/durg-fw-build.lock"
PKGSET_LIST="${CACHE_DIR}/pkgset.lst"
REBRAND_SED="${CACHE_DIR}/rebrand.sed"
VISIBLE_SED="${CACHE_DIR}/visible.sed"
LEGAL_NAME="LEGAL-NOTICES.txt"
LEGAL_REL="src/opnsense/legal/${LEGAL_NAME}"          # in the core source tree
LEGAL_TARGET="/usr/local/opnsense/legal/${LEGAL_NAME}"  # on the firewall; VERIFY
LEGAL_COPY=""
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
VERIFY_SCRIPT="${SCRIPT_DIR}/durg-verify.sh"
SIGPACK_SCRIPT="${SCRIPT_DIR}/durg-sigpack.sh"
RENAME_SCRIPT="${SCRIPT_DIR}/durg-rename.sh"     # kit .48: complete rename engine
CORE_TREE="opnsense"                              # src/<this> in the core tree; durgfw after the rename step
ASLR_SCRIPT="${SCRIPT_DIR}/durg-aslr-audit.sh"
CMS_ENROLL_SCRIPT="${SCRIPT_DIR}/durg-cms-enroll.sh"
CLOCKFLOOR_SCRIPT="${SCRIPT_DIR}/durg-clockfloor.sh"
IMAGESAN_SCRIPT="${SCRIPT_DIR}/durg-image-sanitizer.php"
UPLOADGUARD_SCRIPT="${SCRIPT_DIR}/durg-upload-guard.php"
SELFTEST_SCRIPT="${SCRIPT_DIR}/durg-selftest.php"   # kit 136: cryptographic self-tests (CRYPTO_SELFTEST)
KEYWIPE_SCRIPT="${SCRIPT_DIR}/durg-keywipe.sh"      # kit 137: key destruction on factory reset (RESET_KEYWIPE)
UNITCERTS_HOOK="${SCRIPT_DIR}/durg-unitcerts.sh"    # kit 137: per-unit FreeRADIUS certificates (UNIT_RADIUS_CERTS)
ASSETVER_SCRIPT="${SCRIPT_DIR}/durg-asset-versions.pl"   # GUI_HIDE_LIB_VERSIONS: library versions in served JS/CSS
LOGINCAP_SCRIPT="${SCRIPT_DIR}/durg-login-captcha.php"
SETTIME_SCRIPT="${SCRIPT_DIR}/durg-set-time.sh"
INSTALLER_TIME_SCRIPT="${SCRIPT_DIR}/durg-installer-time.sh"
FEATURES_SCRIPT="${SCRIPT_DIR}/durg-features.sh"        # kit .51: component switches (installer, console, first boot)
ROOTPASS_SCRIPT="${SCRIPT_DIR}/durg-rootpass.sh"        # kit .53: installer step "root password" (required, policy-checked)
FEATURES_PHP="${SCRIPT_DIR}/durg-features.php"
GUI_NAMES_TOOL="${SCRIPT_DIR}/durg-gui-names.py"
CMS_ENROLL_PHP="${SCRIPT_DIR}/durg-cms-enroll.php"
CMS_GUI_DIR="${SCRIPT_DIR}/durg-cms-gui"     # kit .47: the System: DURG-CMS page
SRC_BASE_FILE="${CACHE_DIR}/src.upstream-head"   # /usr/src HEAD before the DURG-FW commit
TRACE_FILE="${CACHE_DIR}/trace.txt"               # renamed per version once it is known
VERIFY_STATUS="not run"
VERIFY_REPORT=""
VERIFY_ENV=""
ARCHIVE_PATH=""
_png_target=""
_port=""
BUILD_BASE_FORCED=0
if [ "${CUSTOM_KERNEL}" = "1" ] || [ "${LOADER_BANNER}" = "1" ] || [ "${KERNEL_BANNER}" != "off" ]; then
	if [ "${BUILD_BASE}" != "1" ]; then
		BUILD_BASE=1
		BUILD_BASE_FORCED=1
	fi
fi
DURG_WEB_DIR="/durg"                              # static DURG-FW files below /usr/local/www
LOCAL_HELP_URL="${DURG_WEB_DIR}/help/index.html"
BRAND_AWK="${CACHE_DIR}/durg-brand.awk"
PRODUCT_FILES="${CACHE_DIR}/product-files.txt"    # core + pre-installed plugin files, for verification
INSTALLER_FILES="${CACHE_DIR}/installer-files.txt"
PLUGINS_MODIFIED="${CACHE_DIR}/plugins-modified.txt"
PORTS_MODIFIED="${CACHE_DIR}/ports-modified.txt"
TOOLS_MODIFIED="${CACHE_DIR}/tools-modified.txt"
PLUGINS_BRANCH_FILE="${CACHE_DIR}/plugins-branch.txt"   # branch /usr/plugins was on before the DURG-FW commit
PLUGINS_BRANCH_ARG=""
# Passed to the tools steps after the packages set is ready (core, plugins,
# image): if such a step runs a ports pass, it only checks pkg, which is in
# every set, instead of rebuilding every package missing from the set.
QUIET_PORTSLIST="ports-mgmt/pkg"
QUIET_PORTSENV="DEPEND=no MISMATCH=no PRUNE=no"
DPI_RULES_FILE="durg-appcontrol.rules"
_dpi_url_default=0
if [ -z "${DPI_RULES_URL}" ]; then
	DPI_RULES_URL="https://${PKG_MIRROR_HOST}/rules/"
	_dpi_url_default=1
fi
DLP_RULES_FILE="durg-dlp.rules"
DLP_HASHLIST_FILE="durg-registered-docs.sha256"
DLP_YARA_FILE="durg-dlp-markings.yar"
_dlp_url_default=0
if [ -z "${DLP_RULES_URL}" ]; then
	DLP_RULES_URL="${DPI_RULES_URL}dlp/"
	_dlp_url_default=1
fi
DLP_TEST_RESULT="not run"
SURICATA_VERSION=""
DPI_NDPI_RULES_FILE="durg-ndpi.rules"
NDPI_PLUGIN="/usr/local/lib/suricata/ndpi.so"
_sur_port=""
_ndpi_src=""
if [ "${DPI_NTOPNG}" = "1" ]; then
	for _p in os-redis os-ntopng; do
		case " ${EXTRA_PLUGINS} " in
		*" ${_p} "*) ;;
		*) EXTRA_PLUGINS="${EXTRA_PLUGINS} ${_p}" ;;
		esac
	done
fi
_inst_name=""
_inst_port=""

# Branding goes to opnsense/tools on the make command line instead of
# editing /usr/tools/config/*, which 'make update' would conflict with.
#   NAME : product name for images and sets
#   TYPE : name of the core package (only when RENAME_CORE_PACKAGE=1)
# COREBRANCH is added later: tools refuses to build core from a branch it
# does not expect, and our edits live on the local DURG branch.
MAKE_ARGS="SETTINGS=${OPN_SERIES} NAME=${NEW_NAME_NOSPACE}"
if [ "${RENAME_CORE_PACKAGE}" = "1" ]; then
	MAKE_ARGS="${MAKE_ARGS} TYPE=${CORE_PKG_NAME}"
fi
MIRRORS_ARG="MIRRORS=${SETS_MIRROR%/}"
BUILD_ARGS="${MAKE_ARGS}"

# =====================================================================
# LOGGING + ERROR HANDLING
# =====================================================================
CURRENT_STEP="initialisation"
LAST_LINE="unknown"
LAST_CMD="(none)"
TEE_PID=""
BUILD_STAMP=""
HAVE_LOCK=0
NEW_FILES=0
DURG_VERSION="(not set)"
ISO=""
CHECKSUM=""

log()  { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
warn() { printf '[%s] WARNING: %s\n' "$(date '+%H:%M:%S')" "$*"; }
step() { CURRENT_STEP="$*"; printf '\n======== %s ========\n' "$*"; }

# die <line> <message>
# host_distfiles_guard - the build tools stage /usr/ports through unionfs and must empty its distfiles
# directory; files the host downloaded there cannot be removed through unionfs ("Operation not
# supported", build 125). Move them to the cache before every tools step.
host_distfiles_guard() {
	_hdg="${PORTSDIR:-/usr/ports}/distfiles"
	[ -d "${_hdg}" ] || return 0
	[ -n "$(ls -A "${_hdg}" 2>/dev/null)" ] || return 0
	mkdir -p "${CACHE_DIR}/host-distfiles"
	warn "host downloads in ${_hdg} moved to ${CACHE_DIR}/host-distfiles (they would break the tools' stage)"
	cp -Rp "${_hdg}/." "${CACHE_DIR}/host-distfiles/" || die $LINENO "cannot copy ${_hdg} to ${CACHE_DIR}/host-distfiles"
	rm -rf "${_hdg}"
}

die() {
	LAST_LINE="$1"; shift
	LAST_CMD="$*"
	printf 'ERROR: %s\n' "$*"
	exit 1
}

# run <caller-line> <command...>  - records line/command, aborts on failure
run() {
	_line="$1"; shift
	LAST_LINE="${_line}"
	LAST_CMD="$*"
	log "[line ${_line}] \$ $*"
	"$@" || { _rc=$?; log "command exited with status ${_rc}"; exit "${_rc}"; }
}

# try_run <caller-line> <command...>  - like run(), but returns the status
try_run() {
	_line="$1"; shift
	LAST_LINE="${_line}"
	LAST_CMD="$*"
	log "[line ${_line}] \$ $*"
	if "$@"; then
		return 0
	else
		_rc=$?
		warn "command exited with status ${_rc} (non-fatal)"
		return "${_rc}"
	fi
}

on_exit() {
	_rc=$?
	set +e
	trap - EXIT
	if [ "${_rc}" -ne 0 ]; then
		cat <<EOF

########################################################################
#
#   !!!!!!!!!!!!!!!   DURG-FW BUILD FAILED   !!!!!!!!!!!!!!!
#
#   Exit status   : ${_rc}
#   Failed step   : ${CURRENT_STEP}
#   Script line   : ${LAST_LINE}
#   Command       : ${LAST_CMD}
#
#   Full log      : ${LOGFILE}
#   Quick look    : tail -n 100 ${LOGFILE}
#   Re-run        : fix the cause, then run the script again
#
########################################################################
EOF
	fi
	[ -n "${BUILD_STAMP}" ] && rm -f "${BUILD_STAMP}"
	[ "${HAVE_LOCK}" = "1" ] && rmdir "${LOCK_DIR}" 2>/dev/null
	if [ -n "${TEE_PID}" ]; then
		# close the pipe so tee flushes and exits cleanly
		exec >/dev/null 2>&1
		wait "${TEE_PID}"
	fi
	exit "${_rc}"
}
# verify_renamed <in> <out> - durg-verify.sh for a renamed image: only paths, namespaces, model
# references, commands and the config root change. Its brand checks (the word OPNsense must not
# be visible) and the string engine stay exactly as they are.
verify_renamed() {
	sed -E '/^#--- durg-brand.awk begin/,/^#--- durg-brand.awk end/!{
s#/opnsense/OPNsense/#/durgfw/DurgFW/#g
s#/usr/local/opnsense#/usr/local/durgfw#g
s#src/opnsense/#src/durgfw/#g
s#(^|[^A-Za-z])opnsense/(mvc|scripts|service|www|version|data|legal|site-python|changelog)#\1durgfw/\2#g
s#/OPNsense/#/DurgFW/#g
s#/OPNsense([^A-Za-z]|$)#/DurgFW\1#g
s#//OPNsense#//DurgFW#g
s#OPNsense\\#DurgFW\\#g
s#OPNsense\.([A-Z])#DurgFW.\1#g
s#([\"'"'"' (=:])/opnsense/#\1/durgfw/#g
s#([\"'"'"' (=:])/opnsense([\"'"'"' )]|$)#\1/durgfw\2#g
s#<(/?)opnsense>#<\1durgfw>#g
s#opnsense-([a-z])#durgfw-\1#g
s#pam_opnsense#pam_durgfw#g
s#([a-z])\.opnsense\.d#\1.durgfw.d#g
s#opnsense\.(subr|cnf|conf)#durgfw.\1#g
s#LC_MESSAGES/OPNsense\.mo#LC_MESSAGES/DurgFW.mo#g
s#sudoers\.d/opnsense#sudoers.d/durgfw#g
s#opnsense_download_hash#durgfw_download_hash#g
s#opnsense\.rules#durgfw.rules#g
s#([/ "'"'"'])opnsense\.xml#\1durgfw.xml#g
s#fingerprints/OPNsense#fingerprints/DurgFW#g
s#:-OPNsense\}#:-DurgFW}#g
s#:-opnsense\}#:-durgfw}#g
}' "$1" | sed -E '
# no literal upstream name in the shipped checker: patterns match it as O[P]Nsense, the awk
# engine joins "OPN" "sense" at run time, comments name "the upstream product"
/^#--- durg-brand.awk begin/,/^#--- durg-brand.awk end/{
/^[[:space:]]*#/{
s/OPNsense/the upstream product/g
s/opnsense/the upstream product/g
}
s/"OPNsense/"OPN" "sense/g
s/OPNsense/O[P]Nsense/g
}
/^#--- durg-brand.awk begin/,/^#--- durg-brand.awk end/!{
s/^([[:space:]]*#.*)OPNsense/\1the upstream product/
s/^([[:space:]]*#.*)OPNsense/\1the upstream product/
s/^([[:space:]]*#.*)opnsense/\1the upstream product/
s/(#[[:space:]].*)OPNsense/\1the upstream product/
s/(#[[:space:]].*)opnsense/\1the upstream product/
s/OPNsense/O[P]Nsense/g
s/OPNSENSE/O[P]NSENSE/g
s/opnsense/o[p]nsense/g
s/Opnsense/O[p]nsense/g
}' > "$2" && chmod 0755 "$2"
}

# ---- -V: verify only (kit .48). No build log, no lock, no change to any image or set.
if [ "${VERIFY_ONLY}" = "1" ]; then
	[ "$(id -u)" -eq 0 ] || { echo "ERROR: -V must run as root (the ISO is attached read-only with mdconfig)" >&2; exit 2; }
	[ -f "${VERIFY_SCRIPT}" ] || { echo "ERROR: ${VERIFY_SCRIPT} not found" >&2; exit 2; }
	_vo_dir="${VERIFY_ONLY_DIR%/}"
	if [ -z "${_vo_dir}" ]; then
		for _d in $(ls -td "${ARCHIVE_DIR}/${NEW_NAME_NOSPACE}"-*/ 2>/dev/null); do
			if ls "${_d}"*-verify.env >/dev/null 2>&1; then _vo_dir="${_d%/}"; break; fi
		done
	fi
	if [ -z "${_vo_dir}" ] || [ ! -d "${_vo_dir}" ]; then
		echo "ERROR: no archived build with a *-verify.env in ${ARCHIVE_DIR} - name one with -a DIR" >&2
		exit 2
	fi
	_vo_env="$(ls "${_vo_dir}"/*-verify.env 2>/dev/null | head -n 1 || true)"
	_vo_iso="$(ls "${_vo_dir}"/*-dvd-*.iso 2>/dev/null | head -n 1 || true)"
	[ -f "${_vo_env}" ] || { echo "ERROR: ${_vo_dir} has no *-verify.env (builds before kit .48 do not write one)" >&2; exit 2; }
	[ -f "${_vo_iso}" ] || { echo "ERROR: ${_vo_dir} has no DVD ISO to check" >&2; exit 2; }
	_vo_name="$(basename "${_vo_env}" -verify.env)"
	_vo_report="${_vo_dir}/${_vo_name}-verify-recheck-$(date +%Y%m%d-%H%M%S).txt"
	echo "Verify only (-V)"
	echo "  image           : ${_vo_iso}"
	echo "  expected values : ${_vo_env} (sha256 $(sha256 -q "${_vo_env}"))"
	echo "  checker         : ${VERIFY_SCRIPT} (sha256 $(sha256 -q "${VERIFY_SCRIPT}"))"
	# The build's file lists live in CACHE_DIR and are rewritten by every build: use the archived copies.
	_vo_rc=0
	( . "${_vo_env}"
	  [ -f "${_vo_dir}/product-files.txt" ] && DV_PRODUCT_FILES="${_vo_dir}/product-files.txt"
	  [ -f "${_vo_dir}/installer-files.txt" ] && DV_INSTALLER_FILES="${_vo_dir}/installer-files.txt"
	  export DV_PRODUCT_FILES DV_INSTALLER_FILES
	  _vo_sc="${VERIFY_SCRIPT}"
	  if [ "${DV_RENAMED:-0}" = "1" ]; then
	  	_vo_sc="$(mktemp /tmp/durg-verify-renamed.XXXXXX)"; verify_renamed "${VERIFY_SCRIPT}" "${_vo_sc}"
	  fi
	  exec sh "${_vo_sc}" --iso "${_vo_iso}" --report "${_vo_report}" ) || _vo_rc=$?
	echo "  report          : ${_vo_report}"
	tail -n 1 "${_vo_report}" 2>/dev/null | sed 's/^/  /' || true
	exit "${_vo_rc}"
fi

trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# /bin/sh has no process substitution, so tee is fed through a FIFO.
# tee ignores INT/TERM so Ctrl-C still gets the failure banner logged.
mkdir -p "$(dirname "${LOGFILE}")"
: > "${LOGFILE}"
LOG_FIFO="$(mktemp -u /tmp/durg-fw-log.XXXXXX)"
mkfifo -m 600 "${LOG_FIFO}"
( trap '' INT TERM; exec tee -a "${LOGFILE}" ) < "${LOG_FIFO}" &
TEE_PID=$!
exec > "${LOG_FIFO}" 2>&1
rm -f "${LOG_FIFO}"

log "DURG-FW build started - logging to ${LOGFILE}"

# =====================================================================
# HELPERS
# =====================================================================

# Escape a string for a sed replacement using '#' or '|' as delimiter
esc_hash() { printf '%s' "$1" | sed -e 's/[\\&#]/\\&/g'; }
esc_bar()  { printf '%s' "$1" | sed -e 's/[\\&|]/\\&/g'; }

# Git in core with a fixed identity for local commits and tags
dgit() {
	git -C "${COREDIR}" -c user.name="DURG-FW Build" -c user.email="${DURG_EMAIL}" "$@"
}

# tools_print <VARIABLE> - value of an opnsense/tools variable, e.g. SETSDIR
# The tools print e.g. SETSDIR="/usr/local/opnsense/build/26.7/amd64/sets":
# everything before the first / and any trailing quote or blank is removed.
tools_print() {
	(cd "${TOOLSDIR}" && make -s "print-$1" ${MAKE_ARGS} 2>/dev/null) \
		| tail -n 1 | sed -E -e 's#^[^/]*##' -e "s#[\"'[:space:]]+\$##"
}

# verify_env_write <file> DV_NAME=value ... - write the expected values for durg-verify.sh as a
# sourceable file (one quoted export per value, multi-line values kept), for the build and for -V
verify_env_write() {
	_vew_f="$1"; shift
	{
		echo "# durg-verify expected values - ${NEW_NAME_NOSPACE} ${DURG_VERSION}, written by build-durg-fw.sh $(date '+%Y-%m-%d %H:%M:%S')"
		echo "# check the image again: sh build-durg-fw.sh -V -a <archive folder of this build>"
		for _vew_kv in "$@"; do
			_vew_k="${_vew_kv%%=*}"
			_vew_v="${_vew_kv#*=}"
			case "${_vew_k}" in
				DV_[A-Z0-9_]*) ;;
				*) echo "verify_env_write: bad name '${_vew_k}'" >&2; return 1 ;;
			esac
			printf "export %s='%s'\n" "${_vew_k}" "$(printf '%s' "${_vew_v}" | sed "s/'/'\\\\''/g")"
		done
	} > "${_vew_f}"
}

# rn <text> - the same text after the complete rename (RENAME_ALL=1), else unchanged.
# For names of things inside the image (paths, packages); never for build-host paths.
rn() {
	if [ "${RENAME_ALL}" = "1" ]; then
		printf '%s' "$1" | sed -e 's/OPNsense/DurgFW/g' -e 's/OPNSense/DurgFW/g' -e 's/OPNSENSE/DURGFW/g' \
			-e 's/Opnsense/Durgfw/g' -e 's/opnsense/durgfw/g'
	else
		printf '%s' "$1"
	fi
}


# rename_port_prepare <port-dir> - the package of an OPNsense port is named durgfw-* (or *_durgfw),
# its file list and post-stage steps use the renamed names, and a post-patch hook renames the
# downloaded sources with durg-rename.sh. The download itself (GH_ACCOUNT=opnsense) is unchanged.
# The port folder is listed in rename-ports.list and restored at the start of the next run.
rename_port_prepare() {
	_rp="$1"
	[ -f "${_rp}/Makefile" ] || die $LINENO "rename_port_prepare: ${_rp} is not a port"
	if grep -qE '^PKGNAMEPREFIX=[[:space:]]*\$\{GH_ACCOUNT\}-' "${_rp}/Makefile" && grep -qE '^GH_ACCOUNT=[[:space:]]*(\$\{CATEGORIES:\[1\]\}|opnsense)[[:space:]]*$' "${_rp}/Makefile"; then
		run $LINENO sed -i '' -E 's/^PKGNAMEPREFIX=([[:space:]]*)\$\{GH_ACCOUNT\}-/PKGNAMEPREFIX=\1durgfw-/' "${_rp}/Makefile"
	elif grep -qE '^PKGNAMESUFFIX=[[:space:]]*_\$\{GH_ACCOUNT\}' "${_rp}/Makefile"; then
		run $LINENO sed -i '' -E 's/^PKGNAMESUFFIX=([[:space:]]*)_\$\{GH_ACCOUNT\}/PKGNAMESUFFIX=\1_durgfw/' "${_rp}/Makefile"
	fi
	# GH_ACCOUNT from the category (now durgfw) must still download from the upstream account
	if grep -qE '^GH_ACCOUNT=[[:space:]]*\$\{CATEGORIES:\[1\]\}' "${_rp}/Makefile"; then
		run $LINENO sed -i '' -E 's/^GH_ACCOUNT=([[:space:]]*)\$\{CATEGORIES:\[1\]\}/GH_ACCOUNT=\1opnsense/' "${_rp}/Makefile"
	fi
	# names in the Makefile's own steps, but never the download lines
	run $LINENO sed -i '' -E '/^(GH_|MASTER_SITES|PATCH_SITES|PATCHFILES|PATCH_DIST|DISTNAME|DISTFILES|DIST_SUBDIR|WRKSRC|EXTRACT_ONLY|GO_MODULE|GO_PKGNAME|CARGO_CRATES|WWW|CATEGORIES|PKGNAMEPREFIX|PKGNAMESUFFIX)/!{
s/OPNsense/DurgFW/g
s/opnsense/durgfw/g
}' "${_rp}/Makefile"
	rename_port_meta "${_rp}"
	for _rpf in pkg-plist pkg-descr; do
		[ -f "${_rp}/${_rpf}" ] || continue
		run $LINENO sed -i '' -E '/[Cc]opyright|opnsense\.org|github\.com\/opnsense/!{
s/OPNsense/DurgFW/g
s/OPNSENSE/DURGFW/g
s/opnsense/durgfw/g
}' "${_rp}/${_rpf}"
	done
	run $LINENO mkdir -p "${_rp}/scripts"
	run $LINENO cp -f "${RENAME_SCRIPT}" "${_rp}/scripts/durg-rename.sh"
	cat > "${_rp}/scripts/post-patch" <<'RNPP'
#!/bin/sh
# DURG-FW (RENAME_ALL=1): rename the OPNsense identifiers in the downloaded sources
set -e
sh "$(dirname "$0")/durg-rename.sh" "${WRKSRC}"
RNPP
	printf '%s\n' "${_rp#${PORTSDIR}/}" >> "${CACHE_DIR}/rename-ports.list"
	printf '%s\n' "${_rp}/Makefile" "${_rp}/pkg-plist" "${_rp}/scripts/post-patch" >> "${PORTS_MODIFIED}"
	log "  ${_rp#${PORTSDIR}/}: package $(make -C "${_rp}" -V PKGNAME 2>/dev/null), origin $(make -C "${_rp}" -V PKGORIGIN 2>/dev/null), sources renamed at post-patch"
}

# rename_port_meta <port-dir> - package metadata (pkg query %m %w): an upstream maintainer address
# (or the one the rename made of it, which does not exist) and an upstream project page become the
# product's own contact and web site. Recorded in PORTS_MODIFIED, restored at the start of the next run.
rename_port_meta() {
	_rm="$1"
	[ -f "${_rm}/Makefile" ] || die $LINENO "rename_port_meta: ${_rm} is not a port"
	if grep -qiE '^MAINTAINER=.*(opnsense|durgfw)' "${_rm}/Makefile"; then
		run $LINENO sed -i '' -E "s#^MAINTAINER=([[:space:]]*).*\$#MAINTAINER=\1${DURG_EMAIL}#" "${_rm}/Makefile"
	fi
	if grep -qiE '^WWW=.*(opnsense|durgfw)' "${_rm}/Makefile"; then
		run $LINENO sed -i '' -E "s#^WWW=([[:space:]]*).*\$#WWW=\1${DURG_WEBSITE%/}/#" "${_rm}/Makefile"
	fi
	# no WWW line: USE_GITHUB makes it https://github.com/<GH_ACCOUNT>/<GH_PROJECT>/ (hostwatch, pam)
	if ! grep -qE '^WWW[?:+]?=' "${_rm}/Makefile" && grep -qE '^MAINTAINER=' "${_rm}/Makefile" \
	   && make -C "${_rm}" -V WWW 2>/dev/null | grep -qiE 'opnsense|durgfw'; then
		awk -v w="WWW=		${DURG_WEBSITE%/}/" '{ print } /^MAINTAINER=/ && !d { print w; d = 1 }' "${_rm}/Makefile" > "${_rm}/Makefile.durgtmp" \
			&& mv -f "${_rm}/Makefile.durgtmp" "${_rm}/Makefile" || die $LINENO "rename_port_meta: cannot add WWW to ${_rm}/Makefile"
		log "  ${_rm#${PORTSDIR}/}: WWW=${DURG_WEBSITE%/}/ added (was the upstream GitHub page)"
	fi
	printf '%s\n' "${_rm}/Makefile" >> "${PORTS_MODIFIED}"
	make -C "${_rm}" -V WWW 2>/dev/null | grep -qiE 'opnsense|durgfw' \
		&& die $LINENO "rename_port_meta: ${_rm} still has an upstream WWW ($(make -C "${_rm}" -V WWW 2>/dev/null))"
	return 0
}

# verify_env_all <file> - every expected value of durg-verify.sh for this build (kit .48). Written
# next to the image report (and archived) and, at commit time, into the image for "durg-verify.sh --runtime"
# (values only known later in the build, such as the Suricata package version, are then empty and their
# checks are skipped on the unit).
verify_env_all() {
	verify_env_write "$1" \
		DV_RENAMED="${RENAME_ALL}" DV_PRODUCT="${NEW_NAME_NOSPACE}" DV_CORE_NAME="$( [ "${RENAME_CORE_PACKAGE}" = "1" ] && echo "${CORE_PKG_NAME}" || echo opnsense )" DV_GFX="${BOOT_GFX}" \
		DV_TITLE="${BOOT_TITLE}" \
		DV_IDENT="$( [ "${CUSTOM_KERNEL}" = "1" ] && echo "${KERNEL_IDENT}" )" \
		DV_BANNER="${KERNEL_BANNER}" DV_LOADER_BANNER="${LOADER_BANNER}" \
		DV_REPO_ID="$( [ "${RENAME_PKG_REPO}" = "1" ] && echo "${PKG_REPO_ID}" )" \
		DV_MIRROR="$( [ "${PLUGIN_STRATEGY}" = "A" ] && echo "${PKG_MIRROR_HOST}" )" \
		DV_HARDENING="${HARDENING}" DV_CIS="${CIS_HARDENING}" DV_REMOVE_HELP="${GUI_REMOVE_HELP}" DV_REMOVE_LICENSE="${GUI_REMOVE_LICENSE}" \
		DV_LOGIN="${GUI_LOGIN_BRANDING}" DV_LOCAL_HELP="${GUI_LOCAL_HELP}" DV_CRASH_URL="${DURG_CRASH_URL}" \
		DV_STRINGS="${STRINGS_CLEANUP}" DV_ALLOWLIST="${BRAND_ALLOWLIST}" \
		DV_PRODUCT_FILES="${PRODUCT_FILES}" DV_INSTALLER_FILES="${INSTALLER_FILES}" \
		DV_DPI="${DPI_APPCONTROL}" DV_DPI_RULES_URL="${DPI_RULES_URL}" DV_NTOPNG="${DPI_NTOPNG}" \
		DV_SURICATA_MIN="${SURICATA_MIN_VERSION}" DV_SURICATA_VERSION="${SURICATA_VERSION}" \
		DV_NTP_SERVERS="${DURG_NTP_SERVERS}" DV_NTP_MODE="${DURG_NTP_MODE}" DV_NTP_MINPOLL="${DURG_NTP_MINPOLL}" DV_NTP_MAXPOLL="${DURG_NTP_MAXPOLL}" DV_TIMEZONE="${DURG_TIMEZONE}" \
		DV_DEFAULT_PASSWORD="${DURG_DEFAULT_PASSWORD}" \
		DV_PW_HASH_COST="${GUI_PW_HASH_COST}" DV_PW_COMPLIANCE="${GUI_PW_COMPLIANCE_SHA512}" \
		DV_FORCE_PW_CHANGE="${GUI_FORCE_PW_CHANGE}" DV_PW_MIN_LENGTH="${GUI_PW_MIN_LENGTH}" DV_PW_COMPLEXITY="${GUI_PW_COMPLEXITY}" \
		DV_BOOT_LOCKDOWN="${BOOT_LOCKDOWN}" DV_SINGLE_USER_PASSWORD="${SINGLE_USER_PASSWORD}" \
		DV_LIST_REPO="${PKG_REPO_ID}" DV_GUI_HEADERS="${GUI_SECURITY_HEADERS}" DV_FIRMWARE_PAGE="${FIRMWARE_PAGE}" \
		DV_ENGLISH_ONLY="${GUI_ENGLISH_ONLY}" DV_MENU_NAMES="${GUI_MENU_NAMES}" DV_PRUNE_LANG="${GUI_PRUNE_LANGUAGES}" DV_ASLR_AUDIT="${ASLR_AUDIT}" DV_MGMT_ALLOWLIST="${MGMT_ALLOWLIST}" DV_TLS_POLICY="${GUI_TLS_POLICY}" DV_PLUGINS_OFF="${PLUGINS_OFF_FIRST_BOOT}" DV_ASSET_RENAME="${GUI_ASSET_RENAME}" DV_HIDE_LIB_VERSIONS="${GUI_HIDE_LIB_VERSIONS}" DV_HIDE_SERVICE_VERSIONS="${HIDE_SERVICE_VERSIONS}" DV_PHP_PATHINFO_OFF="${GUI_PHP_PATHINFO_OFF}" DV_UPLOAD_SURFACE=1 DV_MENU_PAIRS="$([ "${GUI_MENU_NAMES}" = "1" ] && grep -vE '^(#|$)' "${LOGO_SOURCE_DIR}/gui/menu-names.map" 2>/dev/null || true)" \
		DV_GUI_NAMES="${GUI_FUNCTIONAL_NAMES}" DV_LOGIN_CAPTCHA="${GUI_LOGIN_CAPTCHA}" DV_REQUEST_GUARD="${GUI_REQUEST_GUARD}" DV_AIRGAP="${DURG_AIRGAP}" DV_CMS_GROUP="${CMS_GROUP}" \
		DV_THEME_DURGFW="${GUI_THEME_DURGFW}" \
		DV_THEME_FONT="${GUI_THEME_FONT}" \
		DV_THEME_LAYOUT="${GUI_THEME_LAYOUT}" \
		DV_THEME_ICONS="${GUI_THEME_ICONS}" \
		DV_THEME_PATTERNS="${GUI_THEME_PATTERNS}" \
		DV_MAX_UPLOAD_MB="${GUI_MAX_UPLOAD_MB}" \
		DV_HTTP_REDIRECT="${GUI_HTTP_REDIRECT}" \
		DV_REDIRECT_HOST="${GUI_HTTP_REDIRECT_HOST}" \
		DV_CAPTIVE_UPLOAD="${GUI_CAPTIVE_TEMPLATE_UPLOAD}" \
		DV_HARDEN_PICTURE="${GUI_HARDEN_PICTURE}" \
		DV_API_STRICT_BODY="${GUI_API_STRICT_BODY}" DV_UPLOAD_GUARDS="${GUI_UPLOAD_GUARDS}" DV_UPLOAD_CSV_MAX_KB="${GUI_UPLOAD_CSV_MAX_KB}" DV_LOGO_MAX_KB="${GUI_LOGO_MAX_KB}" \
		DV_SQUID_TEMPLATE_UPLOAD="${GUI_SQUID_TEMPLATE_UPLOAD}" \
		DV_HARDEN_CONFIG_RESTORE="${GUI_HARDEN_CONFIG_RESTORE}" \
		DV_HARDEN_UPLOADS="${GUI_HARDEN_UPLOADS}" \
		DV_HARDEN_CRON_PARAMS="${GUI_HARDEN_CRON_PARAMS}" \
		DV_HARDEN_DESC_FIELD="${GUI_HARDEN_DESC_FIELD}" \
		DV_HARDEN_PW_SAVEMSG="${GUI_HARDEN_PW_SAVEMSG}" \
		DV_HARDEN_LIVELOG_XSS="${GUI_HARDEN_LIVELOG_XSS}" \
		DV_SESSION_TIMEOUT="${GUI_SESSION_TIMEOUT}" DV_HSTS="${GUI_HSTS}" \
		DV_CONSOLE_TIMEOUT="${CONSOLE_IDLE_TIMEOUT}" \
		DV_FORCE_HTTPS="${GUI_FORCE_HTTPS}" DV_TLS_MIN_12="${GUI_TLS_MIN_12}" \
		DV_WPAD="${WPAD_REBRAND}" DV_WPAD_DISABLE="${WPAD_DISABLE}" \
		DV_QUIET_BOOT="${QUIET_BOOT}" DV_FW_LABEL="${BOOT_FW_LABEL}" \
		DV_CONSOLE_DUAL="${CONSOLE_DUAL}" DV_CONSOLE_SPEED="${CONSOLE_SPEED}" DV_CONSOLE_MODE="${CONSOLE_MODE}" \
		DV_PRODUCT_VERSION="${DURG_PRODUCT_VERSION}" DV_SERIES="${OPN_SERIES}" \
		DV_PHP_UPLOAD_PROGRESS="1" DV_PHP_MIN_VERSION="${PHP_MIN_VERSION}" \
		DV_THEME="$( [ "${RENAME_THEME}" = "1" ] && echo "${NEW_THEME}" )" \
		DV_CERT_SUBJECT="/C=${CERT_COUNTRY}/ST=${CERT_STATE}/L=${CERT_CITY}/O=${CERT_ORG}/" \
		DV_NDPI="${DPI_NDPI}" \
		DV_PKG_PIN="$( [ "${PLUGIN_STRATEGY}" = "A" ] && echo "${PKG_PIN_STRICT}" || echo 0 )" \
		DV_RATE_TOOL="${MGMT_RATE_TOOL}" DV_SCAN_MAX_HOURS="${MGMT_SCAN_MAX_HOURS}" DV_RATE_EXEMPT="${MGMT_RATE_EXEMPT}" DV_DNS_HIDE="${DNS_HIDE_IDENTITY}" DV_SSH_HARDEN="${SSH_HARDEN}" DV_AUDITD="${AUDITD}" DV_INTEGRITY="${INTEGRITY_BASELINE}" DV_SELFTEST="${CRYPTO_SELFTEST}" DV_SYSLOG_REVOCATION="${SYSLOG_TLS_REVOCATION}" DV_KEYWIPE="${RESET_KEYWIPE}" DV_UNITCERTS="${UNIT_RADIUS_CERTS}" DV_RNG_HEALTH="${RNG_HEALTHTEST}" \
		DV_MODULE_BLACKLIST_EXTRA="${MODULE_BLACKLIST_EXTRA}" DV_MGMT_IFACES="${MGMT_IFACES}" \
		DV_SYSLOG_TLS_HOST="${SYSLOG_TLS_HOST}" DV_SYSLOG_TLS_PORT="${SYSLOG_TLS_PORT}" \
		DV_SYSLOG_TLS_FACILITY="${SYSLOG_TLS_FACILITY}" DV_LEAST_PRIVILEGE="${LEAST_PRIVILEGE}" DV_MGMT_CONN_RATE="${MGMT_CONN_RATE}" DV_MGMT_BLOCK_MINUTES="${MGMT_BLOCK_MINUTES}" \
		DV_SIGBUNDLE="${SIGBUNDLE_ON}" DV_SIGBUNDLE_SURICATA="${SIGBUNDLE_SURI}" DV_SIGBUNDLE_CLAMAV="${SIGBUNDLE_CLAM}" \
		DV_DLP_RULES="${DLP_RULES}" DV_DLP_CLAMAV="${DLP_CLAMAV}" DV_DLP_RULES_SHA="${DLP_RULES_SHA}" DV_DLP_HASHLIST_SHA="${DLP_HASHLIST_SHA}" DV_DLP_YARA_SHA="${DLP_YARA_SHA}" \
		DV_DLP_URL="${DLP_RULES_URL}" DV_DLP_SECRET_NET="$( [ "${DLP_RULES}" = "1" ] && dlp_csv "${DLP_SECRET_NET}" )" DV_DLP_RESTRICTED_NET="$( [ "${DLP_RULES}" = "1" ] && dlp_csv "${DLP_RESTRICTED_NET}" )" DV_DLP_UNCLASS_NET="$( [ "${DLP_RULES}" = "1" ] && dlp_csv "${DLP_UNCLASS_NET}" )" \
		DV_JA4="${SURICATA_JA4}" DV_ABUSE_CH="${BUNDLE_ABUSE_CH}" DV_COMMUNITY="${BUNDLE_COMMUNITY}" DV_EXTRA_RULESETS="${BUNDLE_EXTRA_RULESETS}" DV_DISPLAY_ERRORS="${GUI_DISPLAY_ERRORS}" DV_CLAMAV_MIRROR="${CLAMAV_MIRROR}" DV_SURICATA_MIRROR="${SURICATA_MIRROR_URL}"
}

# rebrand_file <caller-line> <file>
# Rewrites product strings that users see. Comments are never touched, so
# copyright headers and licence texts in the sources stay exactly as they are.
#   skipped  : {# volt comments #}, lines starting with *, //, #, /*, <!-- or "-- "
#   protected: array keys ['OPNsense'], XML tags <OPNsense>, ->OPNsense,
#              model paths OPNsense.Foo, namespaces OPNsense\Foo and \OPNsense,
#              paths /OPNsense/, identifiers OPNsenseFoo / OPNsense_x
#   footer   : "OPNsense(R) is Copyright ... Deciso B.V."
#              -> "DURG-FW is Copyright (c) <years> <company>."
#   text     : "OPNsense(R)" -> NEW_NAME, "OPNsense" -> NEW_NAME_NOSPACE
# Escapes such as \n are masked first, so "Welcome to OPNsense\n" is found.
# The generic expression runs twice so adjacent words both get replaced.
rebrand_file() {
	_caller="$1"; _f="$2"
	if [ ! -f "${_f}" ]; then
		warn "Not found, skipping: ${_f#${COREDIR}/}"
		return 0
	fi
	_n="$(grep -c 'OPNsense' "${_f}" || true)"
	if [ "${_n}" -eq 0 ]; then
		log "  no product strings: ${_f#${COREDIR}/}"
		return 0
	fi
	log "  rebranding (${_n} candidate line(s)): ${_f#${COREDIR}/}"
	_nn="$(esc_hash "${NEW_NAME}")"
	_ns="$(esc_hash "${NEW_NAME_NOSPACE}")"
	_co="$(esc_hash "${DURG_COMPANY%.}")"
	_yr="$(esc_hash "${DURG_COPYRIGHT_YEARS}")"
	cat > "${REBRAND_SED}" <<'SED'
/\{#.*#\}/b
/\{#/,/#\}/b
/^[[:space:]]*(\*|\/\/|#|\/\*|<!--|-- )/b
s#\\n#@@DURG_NL@@#g
s#\\t#@@DURG_TB@@#g
s#\\r#@@DURG_CR@@#g
s#\[(['"])OPNsense(['"])\]#[\1@@DURG_KEY@@\2]#g
s#<(/?)OPNsense([[:space:]/>])#<\1@@DURG_KEY@@\2#g
s#->OPNsense#->@@DURG_KEY@@#g
s#OPNsense\.([A-Za-z])#@@DURG_KEY@@.\1#g
s#OPNsense(\\{1,2}[A-Z])#@@DURG_KEY@@\1#g
s#(\\{1,2})OPNsense#\1@@DURG_KEY@@#g
SED
	printf '%s\n' \
		's#OPNsense(®|&reg;)?( is)? [Cc]opyright[^<]*Deciso B\.V\.?[[:space:]]*All [Rr]ights [Rr]eserved\.?#'"${_nn}"' is Copyright \&copy; '"${_yr} ${_co}"'. All rights reserved.#g' \
		's#OPNsense(®|&reg;)?( is)? [Cc]opyright[^<]*Deciso B\.V\.?#'"${_nn}"' is Copyright \&copy; '"${_yr} ${_co}"'.#g' \
		's#OPNsense(®|&reg;)#'"${_nn}"'#g' \
		's#(^|[^A-Za-z0-9_/\\])OPNsense([^A-Za-z0-9_/\\]|$)#\1'"${_ns}"'\2#g' \
		's#(^|[^A-Za-z0-9_/\\])OPNsense([^A-Za-z0-9_/\\]|$)#\1'"${_ns}"'\2#g' \
		's#@@DURG_KEY@@#OPNsense#g' \
		's#@@DURG_NL@@#\\n#g' \
		's#@@DURG_TB@@#\\t#g' \
		's#@@DURG_CR@@#\\r#g' >> "${REBRAND_SED}"
	run "${_caller}" env LC_ALL=C sed -i '' -E -f "${REBRAND_SED}" "${_f}"
	_left="$(visible_upstream "${_f}")"
	if [ -n "${_left}" ]; then
		warn "Still visible in ${_f#${COREDIR}/}:"
		printf '%s\n' "${_left}" | head -n 5 | sed 's/^/      /'
	fi
}

# write_visible_sed - filter used by visible_upstream(): drops comments and
# code identifiers, so only text that users would see is left
write_visible_sed() {
	cat > "${VISIBLE_SED}" <<'SED'
/\{#.*#\}/d
/\{#/,/#\}/d
/^[[:space:]]*(\*|\/\/|#|\/\*|<!--|-- )/d
s#\\[ntr]# #g
s#\[(['"])OPNsense(['"])\]##g
s#<(/?)OPNsense([[:space:]/>])##g
s#->OPNsense##g
s#OPNsense\.[A-Za-z]##g
s#OPNsense\\{1,2}[A-Z]##g
s#\\{1,2}OPNsense##g
s#/OPNsense/#/#g
s#[A-Za-z0-9_]OPNsense|OPNsense[A-Za-z0-9_]##g
SED
}

# visible_upstream <file> - lines users would see that still name OPNsense or Deciso
visible_upstream() {
	LC_ALL=C sed -E -f "${VISIBLE_SED}" "$1" 2>/dev/null | grep -E 'OPNsense|Deciso' || true
}

# find_license <dir> - first licence file in a repository root
find_license() {
	for _cand in LICENSE LICENSE.md LICENSE.txt COPYING COPYRIGHT; do
		if [ -f "$1/${_cand}" ]; then
			printf '%s' "$1/${_cand}"
			return 0
		fi
	done
	return 1
}

legal_section() {
	printf '\n\n%s\n%s\n%s\n\n' \
		'----------------------------------------------------------------------' "$1" \
		'----------------------------------------------------------------------'
	cat "$2"
}

# write_legal_notices <caller-line> <output-file>
# Upstream copyright notices and licence texts, copied verbatim into one
# file of their own. The GUI does not show them.
write_legal_notices() {
	_caller="$1"; _out="$2"
	_core_lic="$(find_license "${COREDIR}" || true)"
	[ -n "${_core_lic}" ] || die "${_caller}" "No licence file in ${COREDIR} - the legal notices would be incomplete"
	_src_lic="$(find_license "${SRCDIR}" || true)"
	[ -n "${_src_lic}" ] || die "${_caller}" "No COPYRIGHT file in ${SRCDIR} - the legal notices would be incomplete"
	_plg_lic=""
	if [ -n "${EXTRA_PLUGINS}" ]; then
		_plg_lic="$(find_license "${PLUGINSDIR}" || true)"
		[ -n "${_plg_lic}" ] || die "${_caller}" "No licence file in ${PLUGINSDIR} - the legal notices would be incomplete"
	fi
	{
		printf '%s %s - Legal notices\n' "${NEW_NAME_NOSPACE}" "${DURG_VERSION}"
		printf '%s\n\n' '======================================================================'
		printf '%s\n' \
			"${NEW_NAME_NOSPACE} is built on the OPNsense(R) firewall software" \
			"(https://opnsense.org), copyright Deciso B.V. and contributors, and on" \
			"the FreeBSD operating system (https://www.freebsd.org)." \
			"OPNsense(R) is a registered trademark of Deciso B.V. and is named here" \
			"only to state where this software comes from." \
			"" \
			"The copyright notices and licence texts of these components follow" \
			"unchanged. Every third-party package on the system also installs its" \
			"own licence files under /usr/local/share/licenses/."
		legal_section "OPNsense core ($(basename "${_core_lic}"))" "${_core_lic}"
		if [ -n "${_plg_lic}" ]; then
			legal_section "OPNsense plugins: ${EXTRA_PLUGINS} ($(basename "${_plg_lic}"))" "${_plg_lic}"
		fi
		legal_section "FreeBSD ($(basename "${_src_lic}"))" "${_src_lic}"
	} > "${_out}" || die "${_caller}" "Could not write ${_out}"
	log "  wrote ${_out} ($(wc -l < "${_out}" | tr -d ' ') lines)"
}

# set_core_var <caller-line> <VARIABLE> <value>
# Sets a "VAR?= default" line in core's Makefile or Mk/*.mk. These values
# are substituted into the generated version file and templates.
set_core_var() {
	_caller="$1"; _var="$2"; _val="$3"
	case "${_val}" in
		*'='*|*'"'*|*'|'*) die "${_caller}" "Value for ${_var} must not contain = \" or |: ${_val}" ;;
	esac
	_files="$(grep -lE "^${_var}\\?=" "${COREDIR}/Makefile" "${COREDIR}"/Mk/*.mk 2>/dev/null || true)"
	if [ -z "${_files}" ]; then
		warn "${_var} is not defined in the core Makefiles - VERIFY (skipped)"
		return 0
	fi
	_esc="$(esc_bar "${_val}")"
	for _mk in ${_files}; do
		log "  ${_var} = ${_val}   (${_mk#${COREDIR}/})"
		run "${_caller}" sed -i '' -E "s|^(${_var}\\?=[[:space:]]*).*|\\1${_esc}|" "${_mk}"
	done
}

# plugin_dir <os-name> - prints category/dir of a plugin in /usr/plugins
# (category/dir@variant for a plugin variant, e.g. os-cpu-microcode-intel is
# variant "intel" of sysutils/cpu-microcode: "intel_NAME= cpu-microcode-intel")
plugin_dir() {
	_mk="$(grep -lE "^PLUGIN_NAME=[[:space:]]*${1#os-}[[:space:]]*\$" \
		"${PLUGINSDIR}"/*/*/Makefile 2>/dev/null | head -n 1 || true)"
	if [ -n "${_mk}" ]; then
		_mk="${_mk%/Makefile}"
		printf '%s' "${_mk#${PLUGINSDIR}/}"
		return 0
	fi
	_mk="$(grep -lE "^[A-Za-z0-9]+_NAME=[[:space:]]*${1#os-}[[:space:]]*\$" \
		"${PLUGINSDIR}"/*/*/Makefile 2>/dev/null | head -n 1 || true)"
	if [ -n "${_mk}" ]; then
		_v="$(sed -nE "s/^([A-Za-z0-9]+)_NAME=[[:space:]]*${1#os-}[[:space:]]*\$/\1/p" "${_mk}" | head -n 1)"
		if [ -n "${_v}" ] && grep -qE "^PLUGIN_VARIANTS=.*[[:space:]=]${_v}([[:space:]]|\$)" "${_mk}"; then
			_mk="${_mk%/Makefile}"
			printf '%s@%s' "${_mk#${PLUGINSDIR}/}" "${_v}"
		fi
	fi
}

# check_plugins - every EXTRA_PLUGINS name must exist in the plugins tree, and
# variants need tools that build "category/dir@variant" entries. Checked at
# the start, so a wrong name stops the build in minutes instead of hours.
check_plugins() {
	_bad=""
	_var=""
	for _p in ${EXTRA_PLUGINS}; do
		_d="$(plugin_dir "${_p}")"
		if [ -z "${_d}" ] && [ "${_p}" = "os-durg-ai" ] && [ "${AI_ASSIST}" = "1" ]; then
			log "  ${_p} -> security/durg-ai (kit .51: copied into ${PLUGINSDIR} by this build)"
			continue
		fi
		if [ -z "${_d}" ]; then
			_bad="${_bad} ${_p}"
			continue
		fi
		case "${_d}" in *@*) _var="${_var} ${_p}" ;; esac
		log "  ${_p} -> ${_d}"
	done
	[ -z "${_bad}" ] || die $LINENO "not in ${PLUGINSDIR}:${_bad} - correct EXTRA_PLUGINS (vendor plugins such as Zenarmor are not part of opnsense/plugins)"
	if [ -n "${_var}" ] && ! grep -qE '%%@\*|##\*@' "${TOOLSDIR}/build/plugins.sh" 2>/dev/null; then
		die $LINENO "plugin variant(s)${_var} need tools that build category/dir@variant, which ${TOOLSDIR}/build/plugins.sh does not - remove them from EXTRA_PLUGINS"
	fi
}

# Published sets on the upstream mirror (base, kernel, packages)
SETS_INDEX=""
set_versions() {
	printf '%s\n' "${SETS_INDEX}" \
		| grep -oE "$1-[0-9]+\.[0-9]+(\.[0-9]+)?(_[0-9]+)?-${ARCH}\.(txz|tar)" \
		| sed -E "s/^$1-//; s/-${ARCH}\.(txz|tar)\$//" | sort -u
}

# pick_set_version <set> <target> - exact match, else newest older version
pick_set_version() {
	_best=""
	for _v in $(set_versions "$1"); do
		[ "$(pkg version -t "${_v}" "$2")" = ">" ] && continue
		if [ -z "${_best}" ] || [ "$(pkg version -t "${_v}" "${_best}")" = ">" ]; then
			_best="${_v}"
		fi
	done
	printf '%s' "${_best}"
}

# Upstream MINT snapshot: the full package repository of one release
mint_url() {
	printf '%s/FreeBSD:%s:%s/%s/MINT/%s' "${RSYNC_MIRROR%/}" "${FBSD_MAJOR}" \
		"${ARCH}" "${OPN_SERIES}" "${OPN_RELEASE}"
}
mint_available() {
	if [ "${OFFLINE}" = "1" ]; then
		# offline: only the snapshot staged from the bundle counts
		[ -n "$(ls -A "${CACHE_DIR}/mint/${OPN_RELEASE}/latest" 2>/dev/null)" ]
		return
	fi
	command -v rsync >/dev/null 2>&1 || return 1
	rsync --list-only "$(mint_url)/" 2>/dev/null | grep -q ' latest$'
}

# ---------------------------------------------------------------------
# OFFLINE=1 helpers. The bundle (durg-offline-bundle.sh) holds:
#   BUNDLE-INFO        key=value: format, kit, release, arch, freebsd, created, ...
#   SHA256SUMS         "<sha256>  <path>" for every other file
#   git/<name>         bare mirrors of the upstream repositories
#   git/remotes.txt    "<name> <url>": the URL each mirror stands in for
#   sets/              upstream packages/base/kernel sets and the distfiles set
#   mint/<release>/    MINT package snapshot (when the online build used one)
#   distfiles/         host ports distfiles (pkg port patch, nDPI source, ...)
#   hostpkgs/All/      FreeBSD packages for the build host (+ map.txt)
#   hostpkgs/sass.tar.gz, sass.link   Dart Sass (npm global install)
#   signatures/        raw Suricata/ClamAV/abuse.ch files (SIGNATURE_SRC_DIR)
#   vuln.xml           pkg audit database
# ---------------------------------------------------------------------
offline_info() {
	sed -n "s/^$1=//p" "${OFFLINE_DIR}/BUNDLE-INFO" 2>/dev/null | head -n 1
}

# Every github URL the build would use points at a bundle mirror, for this
# process and its children only (no change to the host's git config). An
# https URL that is not in the bundle fails at once instead of waiting.
offline_git_env() {
	_n=0
	while read -r _name _url; do
		case "${_name}" in ''|\#*) continue ;; esac
		[ -d "${OFFLINE_DIR}/git/${_name}" ] || die $LINENO "offline bundle: git mirror ${_name} is listed in git/remotes.txt but missing"
		for _u in "${_url%.git}" "${_url%.git}.git"; do
			eval "GIT_CONFIG_KEY_${_n}=\"url.file://${OFFLINE_DIR}/git/${_name}.insteadOf\""
			eval "GIT_CONFIG_VALUE_${_n}=\"\${_u}\""
			export "GIT_CONFIG_KEY_${_n}" "GIT_CONFIG_VALUE_${_n}"
			_n=$((_n + 1))
		done
	done < "${OFFLINE_DIR}/git/remotes.txt"
	[ "${_n}" -gt 0 ] || die $LINENO "offline bundle: git/remotes.txt lists no mirrors"
	eval "GIT_CONFIG_KEY_${_n}=protocol.file.allow"
	eval "GIT_CONFIG_VALUE_${_n}=always"
	export "GIT_CONFIG_KEY_${_n}" "GIT_CONFIG_VALUE_${_n}"
	GIT_CONFIG_COUNT=$((_n + 1))
	GIT_TERMINAL_PROMPT=0
	export GIT_CONFIG_COUNT GIT_TERMINAL_PROMPT
	log "Offline: $((_n / 2)) git mirror(s) stand in for their upstream URLs"
}

# Pre-flight: the bundle exists, matches this build and is intact. Read-only.
offline_check() {
	case "${OFFLINE_DIR}" in /*) ;; *) die $LINENO "OFFLINE_DIR must be an absolute path" ;; esac
	[ -f "${OFFLINE_DIR}/BUNDLE-INFO" ] || die $LINENO "OFFLINE=1 but ${OFFLINE_DIR}/BUNDLE-INFO is missing - unpack a bundle made by durg-offline-bundle.sh there"
	[ "$(offline_info format)" = "durg-offline/1" ] || die $LINENO "${OFFLINE_DIR} is not a durg-offline/1 bundle"
	_brel="$(offline_info release)"
	[ "${_brel}" = "${OPN_RELEASE}" ] || die $LINENO "offline bundle is for OPNsense ${_brel}, this build is OPN_RELEASE=${OPN_RELEASE}"
	[ "$(offline_info arch)" = "${ARCH}" ] || die $LINENO "offline bundle is for $(offline_info arch), this host is ${ARCH}"
	_bfb="$(offline_info freebsd)"
	[ "${_bfb%%.*}" = "${FBSD_MAJOR}" ] || die $LINENO "offline bundle was made on FreeBSD ${_bfb}; its host packages need FreeBSD ${FBSD_MAJOR}.x"
	_bkit="$(offline_info kit)"
	[ "${_bkit}" = "${DURG_KIT_VERSION}" ] || warn "offline bundle was made with kit ${_bkit}, this is ${DURG_KIT_VERSION} - a step this kit adds may need a file the bundle lacks"
	log "Offline bundle: ${OFFLINE_DIR}, made $(offline_info created) on $(offline_info host)"
	if [ "${OFFLINE_VERIFY}" = "1" ]; then
		[ -s "${OFFLINE_DIR}/SHA256SUMS" ] || die $LINENO "offline bundle has no SHA256SUMS"
		log "Checking $(wc -l < "${OFFLINE_DIR}/SHA256SUMS" | tr -d ' ') bundle files against SHA256SUMS (OFFLINE_VERIFY=0 skips this)"
		_bad=0
		while read -r _sum _f; do
			if [ ! -f "${OFFLINE_DIR}/${_f}" ] || [ "$(sha256 -q "${OFFLINE_DIR}/${_f}")" != "${_sum}" ]; then
				warn "bundle file changed or missing: ${_f}"
				_bad=$((_bad + 1))
			fi
		done < "${OFFLINE_DIR}/SHA256SUMS"
		[ "${_bad}" = "0" ] || die $LINENO "${_bad} offline bundle file(s) do not match SHA256SUMS - copy the bundle again"
		log "Bundle intact"
	fi
	[ -s "${OFFLINE_DIR}/git/remotes.txt" ] || die $LINENO "offline bundle has no git/remotes.txt"
	offline_git_env
	# sets the build will need
	case "${PACKAGES_SOURCE}" in
	build)
		ls "${OFFLINE_DIR}"/sets/distfiles-*.tar >/dev/null 2>&1 \
			|| die $LINENO "PACKAGES_SOURCE=build offline needs the distfiles set (sets/distfiles-*.tar) in the bundle" ;;
	mint)
		[ -d "${OFFLINE_DIR}/mint/${OPN_RELEASE}/latest" ] \
			|| die $LINENO "PACKAGES_SOURCE=mint offline needs mint/${OPN_RELEASE}/latest in the bundle" ;;
	*)
		ls "${OFFLINE_DIR}"/sets/packages-*-"${ARCH}".tar >/dev/null 2>&1 || [ -d "${OFFLINE_DIR}/mint/${OPN_RELEASE}/latest" ] \
			|| die $LINENO "offline bundle holds no packages set and no MINT snapshot" ;;
	esac
	if [ "${BUILD_BASE}" != "1" ]; then
		for _set in base kernel; do
			ls "${OFFLINE_DIR}"/sets/"${_set}"-*-"${ARCH}".txz >/dev/null 2>&1 \
				|| die $LINENO "BUILD_BASE=0 offline needs the ${_set} set in the bundle (sets/${_set}-<version>-${ARCH}.txz), or set BUILD_BASE=1"
		done
	fi
	ls "${OFFLINE_DIR}"/sets/distfiles-*.tar >/dev/null 2>&1 \
		|| warn "offline bundle has no distfiles set: any port compiled here (pkg alignment, nDPI, PHP, llama-cpp, PACKAGES_SOURCE=build) will fail on a missing source archive"
	# signatures and the vulnerability database come from the bundle unless set
	if [ "${BUNDLE_SIGNATURES}" = "1" ] && [ -z "${SIGNATURE_SRC_DIR}" ]; then
		if [ -n "$(ls -A "${OFFLINE_DIR}/signatures" 2>/dev/null)" ]; then
			SIGNATURE_SRC_DIR="${OFFLINE_DIR}/signatures"
			log "Signatures from the bundle (fetched $(offline_info signatures_date)): ${SIGNATURE_SRC_DIR}"
			_sd="$(offline_info signatures_epoch)"
			case "${_sd}" in ''|*[!0-9]*) ;; *)
				[ $(( ($(date +%s) - _sd) / 86400 )) -le 14 ] \
					|| warn "the bundled signatures are $(( ($(date +%s) - _sd) / 86400 )) days old - new units start with old rules; make a fresh bundle" ;;
			esac
		elif [ "${SIGNATURES_REQUIRED}" = "1" ]; then
			die $LINENO "BUNDLE_SIGNATURES=1 offline: the bundle has no signatures/ and SIGNATURE_SRC_DIR is empty (or set SIGNATURES_REQUIRED=0)"
		fi
	fi
	if [ -z "${VULN_DB}" ] && [ -s "${OFFLINE_DIR}/vuln.xml" ]; then
		VULN_DB="${OFFLINE_DIR}/vuln.xml"
	fi
}

# Host packages from the bundle: offline_pkg_add NAME... (names as the online
# build asked for them; hostpkgs/map.txt gives the file for each)
offline_pkg_add() {
	_hp="${OFFLINE_DIR}/hostpkgs/All"
	if [ ! -x /usr/local/sbin/pkg-static ]; then
		_pf="$(sed -n 's/^pkg //p' "${OFFLINE_DIR}/hostpkgs/map.txt" 2>/dev/null | head -n 1)"
		[ -n "${_pf}" ] && [ -f "${_hp}/${_pf}" ] || die $LINENO "offline bundle has no pkg package to bootstrap pkg(8) with"
		run $LINENO env ASSUME_ALWAYS_YES=yes /usr/sbin/pkg add "${_hp}/${_pf}"
	fi
	for _n in "$@"; do
		_pf="$(awk -v n="${_n}" '$1 == n {print $2; exit}' "${OFFLINE_DIR}/hostpkgs/map.txt" 2>/dev/null)"
		[ -n "${_pf}" ] && [ -f "${_hp}/${_pf}" ] || die $LINENO "host package '${_n}' is not in the offline bundle (hostpkgs/map.txt) - add it with durg-offline-bundle.sh -P '${_n}'"
		# pkg add takes the dependencies from the same directory
		run $LINENO env ASSUME_ALWAYS_YES=yes /usr/local/sbin/pkg-static add "${_hp}/${_pf}"
	done
}

# Dart Sass from the bundle (an npm global install, packed with its modules)
offline_sass() {
	[ -s "${OFFLINE_DIR}/hostpkgs/sass.tar.gz" ] || return 1
	command -v node >/dev/null 2>&1 || offline_pkg_add npm
	run $LINENO mkdir -p /usr/local/lib/node_modules
	run $LINENO rm -rf /usr/local/lib/node_modules/sass
	run $LINENO tar -C /usr/local/lib/node_modules -xzf "${OFFLINE_DIR}/hostpkgs/sass.tar.gz"
	_sl="$(cat "${OFFLINE_DIR}/hostpkgs/sass.link" 2>/dev/null || echo ../lib/node_modules/sass/sass.js)"
	run $LINENO ln -sf "${_sl}" /usr/local/bin/sass
	hash -r 2>/dev/null || true
}

# After 'make update': stage caches and distfiles from the bundle (copies
# only what is missing, so a re-run is cheap)
offline_stage() {
	step "Staging the offline bundle"
	run $LINENO mkdir -p "${CACHE_DIR}/sets" "${PORTSDIR}/distfiles"
	for _f in "${OFFLINE_DIR}"/sets/packages-*; do
		[ -f "${_f}" ] || continue
		[ -f "${CACHE_DIR}/sets/${_f##*/}" ] || run $LINENO cp -p "${_f}" "${CACHE_DIR}/sets/"
	done
	if [ -d "${OFFLINE_DIR}/mint/${OPN_RELEASE}/latest" ] && [ -z "$(ls -A "${CACHE_DIR}/mint/${OPN_RELEASE}/latest" 2>/dev/null)" ]; then
		log "Staging the MINT snapshot ${OPN_RELEASE}"
		run $LINENO mkdir -p "${CACHE_DIR}/mint/${OPN_RELEASE}"
		run $LINENO cp -Rp "${OFFLINE_DIR}/mint/${OPN_RELEASE}/latest" "${CACHE_DIR}/mint/${OPN_RELEASE}/"
	fi
	_nd=0
	for _f in "${OFFLINE_DIR}"/distfiles/*; do
		[ -e "${_f}" ] || continue
		if [ ! -e "${PORTSDIR}/distfiles/${_f##*/}" ]; then
			run $LINENO cp -Rp "${_f}" "${PORTSDIR}/distfiles/"
			_nd=$((_nd + 1))
		fi
	done
	log "Distfiles copied to ${PORTSDIR}/distfiles: ${_nd}"
	# the kit's host-side extracts read ${CACHE_DIR}/host-distfiles (kit 125)
	run $LINENO mkdir -p "${CACHE_DIR}/host-distfiles"
	for _f in "${OFFLINE_DIR}"/distfiles/*; do
		[ -e "${_f}" ] || continue
		[ -e "${CACHE_DIR}/host-distfiles/${_f##*/}" ] || run $LINENO cp -Rp "${_f}" "${CACHE_DIR}/host-distfiles/"
	done
}

# Section 5: sets into SETSDIR (the tools look there, find_set)
offline_stage_sets() {
	run $LINENO mkdir -p "${SETSDIR}"
	for _f in "${OFFLINE_DIR}"/sets/distfiles-*.tar; do
		[ -f "${_f}" ] || continue
		cmp -s "${_f}" "${SETSDIR}/${_f##*/}" 2>/dev/null || run $LINENO cp -p "${_f}" "${SETSDIR}/"
		log "Distfiles set: ${_f##*/}"
	done
}

# Packages set helpers
PKGSET=""
refresh_pkgset_list() {
	PKGSET="$(ls -t "${SETSDIR}"/packages-*-"${ARCH}".tar 2>/dev/null | head -n 1 || true)"
	if [ -n "${PKGSET}" ]; then
		tar -tf "${PKGSET}" > "${PKGSET_LIST}" 2>/dev/null || : > "${PKGSET_LIST}"
	else
		: > "${PKGSET_LIST}"
	fi
}
pkgset_has() { grep -qE "(^|/)All/$1-[0-9]" "${PKGSET_LIST}"; }

# ---- helpers for the boot, GUI, hardening and repository stages

# replace_exact <file> <count> <old> <new> - replaces a literal string (no
# regular expressions, so quotes, brackets and $ need no escaping). The file
# is changed only when <old> occurs exactly <count> times; returns 1 otherwise.
replace_exact() {
	_rx_f="$1"; _rx_n="$2"
	[ -f "${_rx_f}" ] || return 1
	DURG_OLD="$3" DURG_NEW="$4" awk -v cf="${_rx_f}.count" '
		BEGIN { o = ENVIRON["DURG_OLD"]; n = ENVIRON["DURG_NEW"]; c = 0 }
		{
			line = $0; out = ""
			while ((i = index(line, o)) > 0) {
				out = out substr(line, 1, i - 1) n
				line = substr(line, i + length(o))
				c++
			}
			print out line
		}
		END { print c > cf }
	' "${_rx_f}" > "${_rx_f}.durg" || { rm -f "${_rx_f}.durg" "${_rx_f}.count"; return 1; }
	_rx_c="$(cat "${_rx_f}.count")"
	rm -f "${_rx_f}.count"
	if [ "${_rx_c}" = "${_rx_n}" ]; then
		cat "${_rx_f}.durg" > "${_rx_f}"
		rm -f "${_rx_f}.durg"
		return 0
	fi
	rm -f "${_rx_f}.durg"
	return 1
}

# ---------------------------------------------------------------------------
# GUI_ASSET_RENAME: the browser loads the GUI's own scripts and stylesheets by
# name (/ui/js/opnsense.js, /ui/css/opnsense-bootgrid.css, ...) and the pages
# carry upstream element ids and classes (OPNsenseStdWaitDialog, ...). Web
# scanners identify the product from exactly these names, so they become
# durgfw*. Only what the browser receives changes: PHP namespaces, the
# /usr/local/opnsense tree, configuration sections, API paths, package names
# and licence headers stay. Every token occurs only in front-end files; the
# build stops if one is left anywhere in the tree afterwards (upstream changed).
WEBASSET_TOKENS='opnsense-treeview|opnsense_bootgrid|opnsense-bootgrid|opnsense_favorites|opnsense-favorites|opnsense_health|opnsense_menusystem|opnsense_status|opnsense_theme|opnsense_ui|opnsense_widget_manager|opnsense_legacy|opnsense_sidebar_toggle|opnsense_standard_table_form|opnsense-generic-error-dialog|opnsense-table-mobile-header|opnsense-rules|label-opnsense|OPNsenseStdWaitDialog|opnsenseGlobalOpenToggles|(^|[^A-Za-z0-9_.@-])opnsense\.js([^A-Za-z0-9_]|$)'
WEBASSET_DIRS="opnsense/www www opnsense/mvc/app/views opnsense/mvc/app/controllers"
WEBASSET_RENAMED=0
WEBASSET_REWRITTEN=0

write_webasset_sed() {
	cat > "${CACHE_DIR}/webasset.sed" <<'WAEOF'
s#opnsense-treeview#durgfw-treeview#g
s#opnsense_bootgrid#durgfw_bootgrid#g
s#opnsense-bootgrid#durgfw-bootgrid#g
s#opnsense_favorites#durgfw_favorites#g
s#opnsense-favorites#durgfw-favorites#g
s#opnsense_health#durgfw_health#g
s#opnsense_menusystem#durgfw_menusystem#g
s#opnsense_status#durgfw_status#g
s#opnsense_theme#durgfw_theme#g
s#opnsense_ui#durgfw_ui#g
s#opnsense_widget_manager#durgfw_widget_manager#g
s#opnsense_legacy#durgfw_legacy#g
s#opnsense_sidebar_toggle#durgfw_sidebar_toggle#g
s#opnsense_standard_table_form#durgfw_standard_table_form#g
s#opnsense-generic-error-dialog#durgfw-generic-error-dialog#g
s#opnsense-table-mobile-header#durgfw-table-mobile-header#g
s#opnsense-rules#durgfw-rules#g
s#label-opnsense#label-durgfw#g
s#OPNsenseStdWaitDialog#DURGFWStdWaitDialog#g
s#opnsenseGlobalOpenToggles#durgfwGlobalOpenToggles#g
s#(^|[^A-Za-z0-9_.@-])opnsense\.js([^A-Za-z0-9_]|$)#\1durgfw.js\2#g
WAEOF
}

# webasset_rename_tree <caller-line> <list of changed files> <src dir> - rename
# opnsense*.js/.css/.scss files in the front-end directories of one source tree
# (core src/ or a plugin's src/) and rewrite every reference. Old and new paths
# go to the list (the plugin commit adds them; git records the rename).
webasset_rename_tree() {
	_wa_line="$1"; _wa_list="$2"; _wa_root="$3"; _wa_n=0; _wa_f=0
	[ -f "${CACHE_DIR}/webasset.sed" ] || write_webasset_sed
	for _wa_d in ${WEBASSET_DIRS}; do
		[ -d "${_wa_root}/${_wa_d}" ] || continue
		for _wa_o in $(find "${_wa_root}/${_wa_d}" -type f \( -name 'opnsense.js' -o -name 'opnsense[_-]*.js' \
			-o -name 'opnsense-*.css' -o -name 'opnsense-*.scss' \) 2>/dev/null); do
			_wa_new="$(dirname "${_wa_o}")/durgfw$(basename "${_wa_o}" | sed 's/^opnsense//')"
			[ -e "${_wa_new}" ] && die "${_wa_line}" "${_wa_new#${_wa_root}/} exists already - cannot rename ${_wa_o##*/}"
			mv "${_wa_o}" "${_wa_new}" || die "${_wa_line}" "could not rename ${_wa_o}"
			printf '%s\n%s\n' "${_wa_o}" "${_wa_new}" >> "${_wa_list}"
			_wa_n=$((_wa_n + 1))
		done
		for _wa_t in $(grep -rIlE "${WEBASSET_TOKENS}" "${_wa_root}/${_wa_d}" 2>/dev/null); do
			sed -i '' -E -f "${CACHE_DIR}/webasset.sed" "${_wa_t}" || die "${_wa_line}" "could not rewrite ${_wa_t}"
			case "${_wa_t}" in
				*.php|*.inc) php_lint "${_wa_line}" "${_wa_t}" "${_wa_t#${_wa_root}/} no longer passes php -l after the asset rename" ;;
			esac
			echo "${_wa_t}" >> "${_wa_list}"
			_wa_f=$((_wa_f + 1))
		done
	done
	# nothing may be left anywhere in the tree, front end or not
	# durg-verify.sh (shipped with CMS_GROUP=1) names the upstream files on purpose, to check either layout
	_wa_left="$(grep -rnIE "${WEBASSET_TOKENS}" --exclude=durg-verify.sh "${_wa_root}" 2>/dev/null | head -n 5 || true)"
	if [ -n "${_wa_left}" ]; then
		printf '%s\n' "${_wa_left}"
		die "${_wa_line}" "upstream web asset names remain in ${_wa_root} (lines above) - upstream changed; extend the kit or set GUI_ASSET_RENAME=0"
	fi
	_wa_left="$(find "${_wa_root}" -type f \( -name 'opnsense.js' -o -name 'opnsense[_-]*.js' -o -name 'opnsense-*.css' -o -name 'opnsense-*.scss' \) 2>/dev/null | head -n 5)"
	[ -z "${_wa_left}" ] || die "${_wa_line}" "files still named after OPNsense in ${_wa_root}: ${_wa_left}"
	WEBASSET_RENAMED=$((WEBASSET_RENAMED + _wa_n))
	WEBASSET_REWRITTEN=$((WEBASSET_REWRITTEN + _wa_f))
	[ "${_wa_n}${_wa_f}" = "00" ] || log "  web asset names: ${_wa_n} file(s) renamed, ${_wa_f} file(s) rewritten in ${_wa_root}"
}

# apply_distinfo_overrides <caller-line> - apply distinfo-overrides.txt (next to
# this script) to the ports tree: a re-generated upstream archive gets its verified
# size/SHA256, but only while the port still lists the old values. Changed files
# are recorded in PORTS_MODIFIED, so the next run restores them.
apply_distinfo_overrides() {
	_do_line="$1"; _do_file="${SCRIPT_DIR}/distinfo-overrides.txt"
	if [ ! -f "${_do_file}" ]; then
		warn "${_do_file} not found - no distinfo overrides applied"
		return 0
	fi
	while read -r _do_port _do_name _do_osz _do_osha _do_nsz _do_nsha _do_ev; do
		case "${_do_port}" in ''|'#'*) continue ;; esac
		_do_di="${PORTSDIR}/${_do_port}/distinfo"
		if [ ! -f "${_do_di}" ]; then
			log "distinfo override: ${_do_port} not in the ports tree - skipped"
			continue
		fi
		_do_cur="$(awk -v f="(${_do_name})" '$1=="SHA256" && $2==f {print $4}' "${_do_di}")"
		[ "${_do_cur}" = "${_do_nsha}" ] && continue
		if [ "${_do_cur}" != "${_do_osha}" ]; then
			log "distinfo override for ${_do_name} not applied: ${_do_port} lists ${_do_cur:-no such file} (ports tree changed)"
			continue
		fi
		run "${_do_line}" sed -i '' -e "s#^SHA256 (${_do_name}) = .*#SHA256 (${_do_name}) = ${_do_nsha}#" \
			-e "s#^SIZE (${_do_name}) = .*#SIZE (${_do_name}) = ${_do_nsz}#" "${_do_di}"
		echo "${_do_di}" >> "${PORTS_MODIFIED}"
		log "distinfo override: ${_do_port} ${_do_name} ${_do_osz} -> ${_do_nsz} bytes (${_do_ev})"
	done < "${_do_file}"
}

# php_lint <caller-line> <file> <message> - syntax check of a PHP file the
# kit edited. The php output goes to the log, so a failure names its cause.
# Without php on the build host the check is skipped with a warning.
php_lint() {
	_pl_line="$1"; _pl_file="$2"; _pl_msg="$3"
	if ! command -v php >/dev/null 2>&1; then
		warn "php is not installed on this host: syntax check of ${_pl_file} skipped"
		return 0
	fi
	if _pl_out="$(php -l "${_pl_file}" 2>&1)"; then
		return 0
	fi
	log "php -l ${_pl_file} said:"
	printf '%s\n' "${_pl_out}" | while IFS= read -r _pl_l; do log "    ${_pl_l}"; done
	die "${_pl_line}" "${_pl_msg}"
}

# apply_edit <file> <count> <old> <new> <done message> <skip message> -
# replace_exact that is safe to repeat: a file that already holds <new> is
# left alone (also when <old> is part of <new>).
apply_edit() {
	if [ -f "$1" ] && grep -qF -- "$4" "$1"; then
		log "$5 (already applied)"
	elif replace_exact "$1" "$2" "$3" "$4"; then
		log "$5"
	else
		warn "$6"
		return 1
	fi
}

# apply_edit_m <file> <count> <old> <new> <marker> <done message> <skip message>
# - like apply_edit for a multi-line <new>: a file that already holds <marker>
# is left alone.
apply_edit_m() {
	if [ -f "$1" ] && grep -qF -- "$5" "$1"; then
		log "$6 (already applied)"
	elif replace_exact "$1" "$2" "$3" "$4"; then
		log "$6"
	else
		warn "$7"
		return 1
	fi
}

# installer_add_clock <installer source tree> - adds the "durg-time" bsdinstall
# step (date and time prompt) to the installer sources and calls it after the
# keymap screen. Needs CLOCK_FLOOR_EPOCH. Returns non-zero when upstream changed.
installer_add_clock() {
	_ic="$1/src"
	[ -f "${_ic}/opnsense.sh" ] && [ -f "${_ic}/Makefile" ] || { warn "installer sources have no src/opnsense.sh or src/Makefile - date step not added"; return 1; }
	sed -e "s/@@FLOOR_EPOCH@@/${CLOCK_FLOOR_EPOCH}/" -e "s/@@ENTRY_OFFSET@@/${CLOCK_ENTRY_OFFSET}/" -e "s/@@ENTRY_LABEL@@/${CLOCK_ENTRY_LABEL}/" "${INSTALLER_TIME_SCRIPT}" > "${_ic}/durg-time.sh" || return 1
	sh -n "${_ic}/durg-time.sh" || return 1
	apply_edit "${_ic}/Makefile" 1 \
		'opnsense-zfs.sh opnsense.subr.sh' \
		'opnsense-zfs.sh opnsense.subr.sh durg-time.sh' \
		"installer Makefile installs durg-time" \
		"installer Makefile script list not found exactly once (upstream changed)" || return 1
	apply_edit "${_ic}/opnsense.sh" 1 \
		'export BSDINSTALL_KEYMAP_DONE=1' \
		'export BSDINSTALL_KEYMAP_DONE=1; [ -n "${BSDINSTALL_TIME_DONE}" ] || bsdinstall durg-time; export BSDINSTALL_TIME_DONE=1' \
		"installer runs the date and time step after the keymap" \
		"installer keymap line not found exactly once (upstream changed)" || return 1
}

# installer_add_features <installer source tree> - kit .51: adds the "durg-features" bsdinstall step
# (choose IDS/IPS profile, application detection, antivirus, AI) after the date step, and copies the
# choice to the installed system (/conf/durg-features.conf, applied once at first boot).
installer_add_features() {
	_ic="$1/src"
	cp "${FEATURES_SCRIPT}" "${_ic}/durg-features.sh" || return 1
	sh -n "${_ic}/durg-features.sh" || return 1
	apply_edit "${_ic}/Makefile" 1 \
		'opnsense.subr.sh durg-time.sh' \
		'opnsense.subr.sh durg-time.sh durg-features.sh' \
		"installer Makefile installs durg-features" \
		"installer Makefile: durg-time.sh entry not found exactly once" || return 1
	apply_edit "${_ic}/opnsense.sh" 1 \
		'export BSDINSTALL_TIME_DONE=1' \
		'export BSDINSTALL_TIME_DONE=1; [ -n "${BSDINSTALL_FEATURES_DONE}" ] || bsdinstall durg-features; export BSDINSTALL_FEATURES_DONE=1' \
		"installer asks for the components after the date" \
		"installer: date step line not found exactly once" || return 1
	apply_edit "${_ic}/opnsense.sh" 1 \
		'bsdinstall opnsense-install || error "Failed to install"' \
		'bsdinstall opnsense-install || error "Failed to install"; [ -f /tmp/durg-features.conf ] && cp /tmp/durg-features.conf "${BSDINSTALL_CHROOT}/conf/durg-features.conf"' \
		"installer copies the component choice to the installed system" \
		"installer: opnsense-install line not found exactly once (upstream changed)" || return 1
	sh -n "${_ic}/opnsense.sh" || return 1
}

# installer_rootpass_required <installer source tree> - kit .53: the root password step becomes
# REQUIRED and policy-checked. durg-rootpass.sh replaces opnsense-rootpass.sh (same name, so the
# Makefile and pkg-plist stay as upstream); the installer runs it once, unconditionally, before the
# "Final Configuration" menu (which keeps "Root Password" for changing it again). The new
# installation checks the password with its own policy (opnsense-shell password root -h 0), so a
# password accepted here is never forced to change again at the first web login.
installer_rootpass_required() {
	_ic="$1/src"
	[ -f "${_ic}/opnsense-rootpass.sh" ] && grep -q 'passwordbox' "${_ic}/opnsense-rootpass.sh" \
		|| { warn "installer: src/opnsense-rootpass.sh missing or changed (upstream changed)"; return 1; }
	if [ -n "${GUI_PW_MIN_LENGTH}" ]; then _rr="At least ${GUI_PW_MIN_LENGTH} characters"; else _rr="Any length"; fi
	[ "${GUI_PW_COMPLEXITY}" = "1" ] && _rr="${_rr}, and 3 of: lower case, upper case, digit, other character; must not contain the word root"
	[ "${GUI_FORCE_PW_CHANGE}" = "1" ] || _rr="Choose a strong password"
	sed -e "s|@@RULES@@|${_rr}.|" "${ROOTPASS_SCRIPT}" > "${_ic}/opnsense-rootpass.sh" || return 1
	sh -n "${_ic}/opnsense-rootpass.sh" || return 1
	grep -q '@@RULES@@' "${_ic}/opnsense-rootpass.sh" && return 1
	apply_edit_m "${_ic}/opnsense.sh" 1 \
		'# Allow user to change his mind' \
		'# DURG-FW: the root password is required - the factory default is never kept
bsdinstall opnsense-rootpass || error "The root password was not set"
# Allow user to change his mind' \
		'DURG-FW: the root password is required' \
		"installer: root password step is required (policy-checked) before the final menu" \
		"installer: '# Allow user to change his mind' not found exactly once in src/opnsense.sh (upstream changed)" || return 1
	sh -n "${_ic}/opnsense.sh" || return 1
}

# ---- DLP helpers (kit .31) -----------------------------------------------
# dlp_cidr_list_ok <list> - 0 when every item (comma or space separated) is an
# IPv4 or IPv6 CIDR (address/prefix); an empty list is not valid.
dlp_cidr_list_ok() {
	printf '%s\n' "$1" | LC_ALL=C awk '
	function v4(a,   n, o, q, i) {
		n = split(a, o, "/")
		if (n != 2 || o[2] !~ /^[0-9]+$/ || o[2] + 0 > 32) return 0
		if (split(o[1], q, ".") != 4) return 0
		for (i = 1; i <= 4; i++) if (q[i] !~ /^[0-9]+$/ || length(q[i]) > 3 || q[i] + 0 > 255) return 0
		return 1
	}
	function v6(a,   n, o, g, i, c, dbl, t) {
		n = split(a, o, "/")
		if (n != 2 || o[2] !~ /^[0-9]+$/ || o[2] + 0 > 128) return 0
		t = o[1]
		if (t !~ /^[0-9A-Fa-f:]+$/ || t !~ /:/ || t ~ /:::/) return 0
		dbl = gsub(/::/, "::", t)
		if (dbl > 1) return 0
		c = split(t, g, ":")
		for (i = 1; i <= c; i++) if (length(g[i]) > 4) return 0
		if (dbl == 0) { if (c == 8 && t !~ /^:/ && t !~ /:$/) return 1; return 0 }
		if (t ~ /^:[^:]/ || t ~ /[^:]:$/) return 0
		if (c <= 9) return 1
		return 0
	}
	{
		gsub(/[,\t]/, " "); n = split($0, it, " ")
		if (n == 0) bad = 1
		for (i = 1; i <= n; i++) if (!(v4(it[i]) || v6(it[i]))) bad = 1
	}
	END { if (bad || NR == 0) exit 1; exit 0 }'
}
# dlp_bytes <size> - 1mb / 32kb / 1gb / 4096 as a number of bytes (lower-case units)
dlp_bytes() {
	printf '%s\n' "$1" | LC_ALL=C awk '/^[0-9]+(kb|mb|gb)?$/ {
		n = $0; u = ""
		if (match(n, /[a-z]+$/)) { u = substr(n, RSTART); n = substr(n, 1, RSTART - 1) }
		if (u == "kb") n *= 1024; else if (u == "mb") n *= 1048576; else if (u == "gb") n *= 1073741824
		printf "%d\n", n; ok = 1 }
		END { if (ok) exit 0; exit 1 }'
}
# dlp_csv <list> - "10.0.0.0/8 10.1.0.0/16" or "a, b" as "a,b"
dlp_csv() { printf '%s' "$1" | tr -s ' \t,' ',,,' | sed 's/^,//; s/,$//'; }

# inject_local_captcha <caller-line> <authgui.inc> - add a 100% local
# alphanumeric image CAPTCHA to the web GUI login page (marker durg_captcha_v3;
# the image comes from OPNsense\Durg\LoginCaptcha, durg-login-captcha.php).
# Two exact-match,
# idempotent edits:
#   (1) a check guarding authenticate() in the POST handler, verified BEFORE the
#       credentials (the ~2s failed-login penalty in Auth/Base.php still applies
#       on bad credentials);
#   (2) the challenge + input field before the Login button in
#       display_login_form(), matching the existing Bootstrap styling.
# The answer (6 capital letters and digits) is kept server-side ($_SESSION),
# regenerated per render with random_int(), valid for 5 minutes, compared with
# hash_equals() and unset on every attempt (single use). Break-glass: a
# file /conf/durg-captcha-off holding a future epoch time switches the check off
# until then (written by durg-captcha off --for ... --reason ...; a stale or
# malformed file is ignored). Fails LOUD (die) if an anchor is not found exactly
# once so the build never silently ships without the control.
inject_local_captcha() {
	_ic_caller="$1"; _ag="$2"
	[ -f "${_ag}" ] || die "${_ic_caller}" "login CAPTCHA: ${_ag#${COREDIR}/} not found"
	if grep -q 'durg_captcha_v3' "${_ag}"; then
		log "login CAPTCHA already injected (${_ag#${COREDIR}/})"
		return 0
	fi
	if grep -q 'durg_captcha_sum' "${_ag}"; then
		die "${_ic_caller}" "login CAPTCHA: ${_ag#${COREDIR}/} carries the captcha edit of an earlier kit; restore it first: git -C ${COREDIR} checkout -- ${_ag#${COREDIR}/}"
	fi
	cat > "${_ag}.c1" <<'DURGCAP1'
        $is_authenticated = $authFactory->authenticate("WebGui", $_POST['usernamefld'], $_POST['passwordfld']);
DURGCAP1
	cat > "${_ag}.c2" <<'DURGCAP2'
        /* DURG-FW durg_captcha_v3: local alphanumeric CAPTCHA, checked before the credentials; single use, valid for 5 minutes.
           Break-glass: durg-captcha off --for 2h --reason "..." writes /conf/durg-captcha-off (a future epoch time) */
        $durg_cap_f = @file_get_contents('/conf/durg-captcha-off');
        $durg_cap_off = ($durg_cap_f !== false && ctype_digit(trim($durg_cap_f)) && (int)trim($durg_cap_f) > time());
        $durg_captcha_ok = $durg_cap_off
            || (isset($_SESSION['durg_captcha_code'], $_SESSION['durg_captcha_ts'], $_POST['captchafld'])
            && is_string($_POST['captchafld']) && class_exists('\OPNsense\Durg\LoginCaptcha')
            && (time() - (int)$_SESSION['durg_captcha_ts']) <= 300
            && \OPNsense\Durg\LoginCaptcha::check($_POST['captchafld'], (string)$_SESSION['durg_captcha_code']));
        unset($_SESSION['durg_captcha_code'], $_SESSION['durg_captcha_ts']);
        $durg_cap_user = substr(preg_replace('/[^\x20-\x7E]/', '?', (string)$_POST['usernamefld']), 0, 64);
        if ($durg_cap_off) {
            auth_log("Web GUI login while the CAPTCHA is switched off (durg-captcha) for '{$durg_cap_user}' from {$_SERVER['REMOTE_ADDR']}", LOG_NOTICE);
        } elseif (!$durg_captcha_ok) {
            auth_log("Web GUI CAPTCHA failed for '{$durg_cap_user}' from {$_SERVER['REMOTE_ADDR']}");
        }
        $is_authenticated = $durg_captcha_ok && $authFactory->authenticate("WebGui", $_POST['usernamefld'], $_POST['passwordfld']);
DURGCAP2
	cat > "${_ag}.c3" <<'DURGCAP3'
        <button type="submit" name="login" value="1" class="btn btn-primary pull-right"><?=gettext("Login"); ?></button>
DURGCAP3
	cat > "${_ag}.c4" <<'DURGCAP4'
        <?php
          /* DURG-FW durg_captcha_v3: local alphanumeric CAPTCHA, answer kept server-side, new image per render */
          $durg_cap_f = @file_get_contents('/conf/durg-captcha-off');
          if (!($durg_cap_f !== false && ctype_digit(trim($durg_cap_f)) && (int)trim($durg_cap_f) > time())) {
            if (session_status() !== PHP_SESSION_ACTIVE) { @session_start(); }
            $durg_svg = '';
            if (class_exists('\OPNsense\Durg\LoginCaptcha')) {
                list($durg_code, $durg_svg) = \OPNsense\Durg\LoginCaptcha::generate();
                $_SESSION['durg_captcha_code'] = $durg_code;
                $_SESSION['durg_captcha_ts'] = time();
            }
        ?>
        <div class="form-group">
          <label for="captchafld"><?= gettext("Verification: type the characters shown (capital letters and digits; a zero has a slash)") ?></label>
          <div style="margin-bottom: 6px;"><?= $durg_svg ?></div>
          <input id="captchafld" type="text" name="captchafld" class="form-control" tabindex="3" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="6" pattern="[A-Za-z0-9]{6}" required="required" />
        </div>
        <?php } ?>

DURGCAP4
	_ic_val_old="$(cat "${_ag}.c1")"; _ic_val_new="$(cat "${_ag}.c2")"
	_ic_btn="$(cat "${_ag}.c3")"; _ic_fld="$(cat "${_ag}.c4")"
	rm -f "${_ag}.c1" "${_ag}.c2" "${_ag}.c3" "${_ag}.c4"
	replace_exact "${_ag}" 1 "${_ic_val_old}" "${_ic_val_new}" \
		|| die "${_ic_caller}" "login CAPTCHA: authenticate() anchor not found exactly once in ${_ag#${COREDIR}/} (upstream changed)"
	replace_exact "${_ag}" 1 "${_ic_btn}" "${_ic_fld}
${_ic_btn}" \
		|| die "${_ic_caller}" "login CAPTCHA: Login-button anchor not found exactly once in ${_ag#${COREDIR}/} (upstream changed)"
	if command -v php >/dev/null 2>&1; then
		php_lint "${_ic_caller}" "${_ag}" "login CAPTCHA: ${_ag#${COREDIR}/} no longer parses after the edit"
	fi
	log "login CAPTCHA injected into ${_ag#${COREDIR}/}"
}

# harden_picture_pipeline <caller-line> <system_general.php> - make the System >
# General "Picture" feature safe against stored XSS. Two problems upstream:
#   (a) the uploaded "picture" is stored verbatim (raw bytes, no content check),
#       so an SVG/HTML file can be stored as a "picture";
#   (b) ?getpic= serves it with Content-Type: image/<ext-from-filename> and an
#       inline disposition, so a crafted picture (e.g. *.svg+xml) renders as an
#       active document in the admin's browser -> stored XSS.
# Fix: validate the upload with getimagesizefromstring() (magic bytes) and accept
# only PNG/JPEG/GIF; derive the served Content-Type from the real bytes (never the
# filename); force an attachment disposition + explicit nosniff. Each edit is an
# exact-match, idempotent single-line anchor; the build fails LOUD if an anchor
# moved upstream rather than silently shipping the unpatched page.
harden_picture_pipeline() {
	_hp_caller="$1"; _sg="$2"
	[ -f "${_sg}" ] || die "${_hp_caller}" "picture hardening: ${_sg#${COREDIR}/} not found"

	# _hpedit <marker> <old-line> <new-block> <label>
	_hpedit() {
		if grep -qF "$1" "${_sg}"; then
			log "picture hardening: $4 (already applied)"
		elif replace_exact "${_sg}" 1 "$2" "$3"; then
			log "picture hardening: $4"
		else
			die "${_hp_caller}" "picture hardening: $4 anchor not found exactly once in ${_sg#${COREDIR}/} (upstream changed)"
		fi
	}

	# (1) ?getpic= : derive the MIME type from the real image bytes, reject anything
	#     that is not a genuine PNG/JPEG/GIF (so $pic_type is always image/<safe>).
	_hpedit 'DURG-FW: derive the content type from the real image bytes' \
"        \$pic_type = explode(\".\", \$config['system']['picture_filename'])[1];" \
"        /* DURG-FW: derive the content type from the real image bytes, never the stored filename */
        \$durg_pd = !empty(\$config['system']['picture']) ? base64_decode(\$config['system']['picture']) : '';
        \$durg_ii = \$durg_pd !== '' ? @getimagesizefromstring(\$durg_pd) : false;
        \$durg_pm = [IMAGETYPE_PNG => 'png', IMAGETYPE_JPEG => 'jpeg', IMAGETYPE_GIF => 'gif'];
        if (\$durg_ii === false || !isset(\$durg_pm[\$durg_ii[2]])) {
            header('HTTP/1.1 415 Unsupported Media Type');
            header('Content-Type: text/plain');
            header('X-Content-Type-Options: nosniff');
            exit;
        }
        \$pic_type = \$durg_pm[\$durg_ii[2]];" \
		"getpic Content-Type from image bytes"

	# (2) ?getpic= : attachment disposition + explicit nosniff on the picture response.
	_hpedit 'DURG-FW: force attachment + nosniff' \
"        header(\"Content-Disposition: inline; filename=\\\"{\$config['system']['picture_filename']}\\\"\");" \
"        /* DURG-FW: force attachment + nosniff so a crafted picture cannot render as an active document */
        header('Content-Disposition: attachment; filename=\"picture\"');
        header('X-Content-Type-Options: nosniff');" \
		"getpic attachment disposition + nosniff"

	# (3) upload : accept only genuine PNG/JPEG/GIF (magic-byte check), reject SVG/HTML.
	_hpedit 'DURG-FW: accept only genuine PNG/JPEG/GIF' \
"                \$pconfig['picture'] = base64_encode(\$data);" \
"                /* DURG-FW: accept only genuine PNG/JPEG/GIF (magic-byte check), reject SVG/HTML */
                \$durg_ui = @getimagesizefromstring(\$data);
                \$durg_um = [IMAGETYPE_PNG => 'png', IMAGETYPE_JPEG => 'jpg', IMAGETYPE_GIF => 'gif'];
                if (\$durg_ui === false || !isset(\$durg_um[\$durg_ui[2]])) {
                    \$input_errors[] = gettext(\"Unsupported image format. Upload a PNG, JPEG or GIF image.\");
                } else {
                    \$pconfig['picture'] = base64_encode(\$data);" \
		"upload magic-byte validation"

	# (4) upload : canonical filename from the detected type; close the else block.
	_hpedit 'DURG-FW: canonical picture filename derived from image type' \
"                \$pconfig['picture_filename'] = basename(\$_FILES['pictfile']['name']);" \
"                    /* DURG-FW: canonical picture filename derived from image type */
                    \$pconfig['picture_filename'] = 'picture.' . \$durg_um[\$durg_ui[2]];
                }" \
		"upload canonical filename"

	# (5) kit 136: refuse a picture that carries script or markup code anywhere in the file (GIF/PHP and
	#     similar polyglots pass the magic-byte check; GD re-encoding is not available in the image).
	_hpedit 'DURG-FW: refuse pictures that carry script or markup code' \
"                if (\$durg_ui === false || !isset(\$durg_um[\$durg_ui[2]])) {" \
"                /* DURG-FW: refuse pictures that carry script or markup code (polyglots) */
                if (preg_match('/<\\?(php|=)|<script|<svg|<html|<%|<iframe/i', (string)\$data)) {
                    \$input_errors[] = gettext(\"Rejected: the picture contains script or markup code.\");
                } elseif (\$durg_ui === false || !isset(\$durg_um[\$durg_ui[2]])) {" \
		"upload refuses script/markup polyglots"

	log "picture pipeline hardened (${_sg#${COREDIR}/})"
}

# harden_config_restore <caller-line> <diag_backup.php> - add a mandatory,
# fail-closed validation gate to the System > Configuration > Backups restore
# (conffile upload) BEFORE any config section or whole-config is applied.
# Upstream accepts any uploaded file and only rejects it deep in the XML parse
# (no extension or content-type check at all). This gate enforces: a single
# ".xml" extension (rejects double/missing extensions and NUL bytes), a non-empty
# payload, a 16 MB size cap, and a well-formed <opnsense> document parsed with
# LIBXML_NONET (no external entities -> no XXE). MIME is verified by content, not
# a client-supplied Content-Type, because php85-fileinfo is not in the image.
# Exact-match, idempotent, fail-loud if the upstream anchor moves.
harden_config_restore() {
	_hcr_caller="$1"; _db="$2"
	[ -f "${_db}" ] || die "${_hcr_caller}" "config-restore hardening: ${_db#${COREDIR}/} not found"
	# kit 136: an empty upload was answered with "Warning, could not read file /var/lib/php/tmp/php..." (the
	# server's temporary path); answer with the fixed text of the validation gate instead
	if grep -qF 'DURG-FW: no temporary path in the message' "${_db}"; then
		log "config-restore empty-file message: already applied (${_db#${COREDIR}/})"
	else
		replace_exact "${_db}" 1 \
'                $input_errors[] = sprintf(gettext("Warning, could not read file %s"), $_FILES['"'"'conffile'"'"']['"'"'tmp_name'"'"']);' \
'                /* DURG-FW: no temporary path in the message */
                $input_errors[] = gettext('"'"'Rejected: the uploaded backup is empty.'"'"');' \
			|| die "${_hcr_caller}" "config-restore hardening: empty-file message anchor not found exactly once in ${_db#${COREDIR}/} (upstream changed)"
		log "config-restore: empty-file message without the temporary path"
	fi
	if grep -qF 'DURG-FW: fail-closed validation before any config is applied' "${_db}"; then
		log "config-restore hardening: already applied (${_db#${COREDIR}/})"
		return 0
	fi
	replace_exact "${_db}" 1 \
"            if (!empty(\$pconfig['restorearea'])) {" \
"            /* DURG-FW: fail-closed validation before any config is applied.
             * One .xml extension only, size cap, non-empty, well-formed <opnsense>.
             * MIME is verified by content (the fileinfo extension is not installed),
             * which is stronger than a client-supplied Content-Type on this path. */
            \$durg_base = basename((string)(\$_FILES['conffile']['name'] ?? ''));
            \$durg_size = (int)(\$_FILES['conffile']['size'] ?? 0);
            if (strpos(\$durg_base, \"\\0\") !== false
                || substr_count(\$durg_base, '.') !== 1
                || strtolower(substr(\$durg_base, -4)) !== '.xml') {
                \$input_errors[] = gettext('Rejected: the backup must be a single .xml file (no double or missing extension).');
            } elseif (\$durg_size <= 0 || strlen((string)\$data) === 0) {
                \$input_errors[] = gettext('Rejected: the uploaded backup is empty.');
            } elseif (\$durg_size > (16 * 1024 * 1024)) {
                \$input_errors[] = gettext('Rejected: the uploaded backup exceeds the 16 MB limit.');
            } elseif ((\$durg_ug = \\OPNsense\\Durg\\UploadGuard::uploadError(\$durg_base, (string)\$data, ['xml'], 16 * 1024 * 1024, 'xml', true)) !== null) {
                /* DURG-FW upload guard: name, NUL, UTF-8, no DOCTYPE/ENTITY (XXE) */
                \$input_errors[] = \$durg_ug;
            } else {
                \$durg_prev = libxml_use_internal_errors(true);
                \$durg_doc = simplexml_load_string((string)\$data, 'SimpleXMLElement', LIBXML_NONET);
                libxml_clear_errors();
                libxml_use_internal_errors(\$durg_prev);
                if (\$durg_doc === false || strtolower(\$durg_doc->getName()) !== 'opnsense') {
                    \$input_errors[] = gettext('Rejected: not a well-formed OPNsense configuration (expected an <opnsense> root).');
                }
            }
            if (!empty(\$input_errors)) {
                /* DURG-FW: validation failed - apply nothing */
            } elseif (!empty(\$pconfig['restorearea'])) {" \
		|| die "${_hcr_caller}" "config-restore hardening: restore anchor not found exactly once in ${_db#${COREDIR}/} (upstream changed)"

	# Make the config-parse exception explicit instead of silently swallowed
	# (still fail-closed: $xml stays null so restore_config_section returns false),
	# and log every failed restore-parse attempt for monitoring.
	if grep -qF 'DURG-FW: do not swallow the parse exception' "${_db}"; then
		log "config-restore exception handling: already applied (${_db#${COREDIR}/})"
	elif replace_exact "${_db}" 1 \
'    } catch (Exception $e) { }' \
'    } catch (Exception $e) {
        /* DURG-FW: do not swallow the parse exception - log it and fail closed */
        syslog(LOG_ERR, '"'"'DURG-FW: configuration restore parse failed: '"'"' . $e->getMessage());
        $xml = null;
    }'; then
		log "config-restore parse exception made explicit + logged (${_db#${COREDIR}/})"
	else
		die "${_hcr_caller}" "config-restore hardening: empty-catch anchor not found exactly once in ${_db#${COREDIR}/} (upstream changed)"
	fi

	log "config-restore upload hardened (${_db#${COREDIR}/})"
}

# harden_ntpd_leapfile <caller-line> <services_ntpd.php> - validate the NTP
# leap-second upload before it is base64-stored into config. Upstream stores any
# uploaded file verbatim. Fail-closed: reject empty, >1MB, binary (NUL), or files
# missing the mandatory NIST #$ (update) and #@ (expiry) directives. The check is
# placed in the early validation block so a bad file blocks write_config entirely.
harden_ntpd_leapfile() {
	_hn_caller="$1"; _nf="$2"
	[ -f "${_nf}" ] || die "${_hn_caller}" "ntpd leapfile hardening: ${_nf#${COREDIR}/} not found"
	if grep -qF 'DURG-FW: fail-closed validation of the leap-second upload' "${_nf}"; then
		log "ntpd leapfile hardening: already applied (${_nf#${COREDIR}/})"
		return 0
	fi
	replace_exact "${_nf}" 1 \
'    $input_errors = array();' \
'    $input_errors = array();
    /* DURG-FW: fail-closed validation of the leap-second upload (plain-text NIST
     * format) - reject empty, oversize (>1MB), binary, or files missing the
     * mandatory #$ (update) and #@ (expiry) directives, before it is stored. */
    if (isset($_FILES['"'"'leapfile'"'"']) && is_uploaded_file($_FILES['"'"'leapfile'"'"']['"'"'tmp_name'"'"'])) {
        $durg_leap = (string)file_get_contents($_FILES['"'"'leapfile'"'"']['"'"'tmp_name'"'"']);
        $durg_lsz = (int)($_FILES['"'"'leapfile'"'"']['"'"'size'"'"'] ?? strlen($durg_leap));
        if ($durg_lsz <= 0 || strlen($durg_leap) === 0) {
            $input_errors[] = gettext('"'"'Rejected: the leap-second file is empty.'"'"');
        } elseif ($durg_lsz > (1024 * 1024)) {
            $input_errors[] = gettext('"'"'Rejected: the leap-second file exceeds the 1 MB limit.'"'"');
        } elseif (($durg_ug = \OPNsense\Durg\UploadGuard::uploadError((string)($_FILES['"'"'leapfile'"'"']['"'"'name'"'"'] ?? '"'"''"'"'), $durg_leap, null, 1048576, '"'"'text'"'"')) !== null) {
            /* DURG-FW upload guard: name (no executable or double extension), NUL, UTF-8, no code */
            $input_errors[] = $durg_ug;
        } elseif (strpos($durg_leap, "\0") !== false
            || strpos($durg_leap, '"'"'#$'"'"') === false
            || strpos($durg_leap, '"'"'#@'"'"') === false) {
            $input_errors[] = gettext('"'"'Rejected: not a valid leap-second file (expected the NIST #$ and #@ directives).'"'"');
        }
    }' \
		|| die "${_hn_caller}" "ntpd leapfile hardening: anchor not found exactly once in ${_nf#${COREDIR}/} (upstream changed)"
	log "ntpd leap-second upload hardened (${_nf#${COREDIR}/})"
}

# harden_import_dialog <caller-line> <opnsense_ui.js> - add a client-side guard to
# the shared SimpleFileUploadDlg used by every MVC grid "import" (NAT, rules,
# categories, shaper, Kea reservations, users, dnsmasq hosts). These imports read
# the file in the browser and POST its text; there is no server-side file, and the
# authoritative control is the per-field model validation already run server-side.
# This guard rejects empty files and non-CSV/TXT extensions before reading, so a
# blank or wrong-type file is refused up front instead of parsed into failures.
harden_import_dialog() {
	_hi_caller="$1"; _uj="$2"
	[ -f "${_uj}" ] || die "${_hi_caller}" "import dialog hardening: ${_uj#${COREDIR}/} not found"
	if grep -qF 'DURG-FW: reject empty files and disallowed extensions before reading' "${_uj}"; then
		log "import dialog hardening: already applied (${_uj#${COREDIR}/})"
		return 0
	fi
	replace_exact "${_uj}" 1 \
'                if (evt.target.files[0]) {' \
'                if (evt.target.files[0]) {
                    /* DURG-FW: reject empty files and disallowed extensions before reading (server-side model validation stays authoritative) */
                    var durg_f = evt.target.files[0];
                    var durg_allow = (params && params.accept) ? params.accept : ["csv", "txt"];
                    var durg_ext = (durg_f.name.split(".").pop() || "").toLowerCase();
                    error_output.empty();
                    doinp.hide();
                    if (durg_f.size === 0) {
                        error_output.append($("<tr/>").append($("<td/>").append($("<i class=\x27fa fa-fw fa-times text-danger\x27/>")), $("<td style=\x27min-width:5px;\x27/>"), $("<td/>").text("Rejected: the selected file is empty.")));
                        return;
                    }
                    if (params.binary !== true && durg_allow.indexOf(durg_ext) === -1) {
                        error_output.append($("<tr/>").append($("<td/>").append($("<i class=\x27fa fa-fw fa-times text-danger\x27/>")), $("<td style=\x27min-width:5px;\x27/>"), $("<td/>").text("Rejected: only " + durg_allow.join("/").toUpperCase() + " files are allowed.")));
                        return;
                    }' \
		|| die "${_hi_caller}" "import dialog hardening: SimpleFileUploadDlg anchor not found exactly once in ${_uj#${COREDIR}/} (upstream changed)"
	log "grid import dialog hardened (${_uj#${COREDIR}/})"
}

# harden_cron_parameters <caller-line> <Cron.xml> - tighten the Cron "parameters"
# field validation. Upstream allows ANY character (Mask /^(.){1,1023}$/s), so a
# job can store markup/script/control bytes (e.g. <b>test</b>). It is not an XSS
# today (the grid renders values as text) and not command injection (the command
# is a configd-actions allow-list and configd passes parameters as arguments, not
# shell), but storing raw markup is a latent hygiene/validation gap. This restricts
# the value to printable characters excluding angle brackets and control codes,
# which blocks markup/script at save time without breaking real cron parameters
# (paths, flags, numbers, commas, colons, @, %, quotes). Unknown/extra JSON keys
# are already discarded by the model (BaseField::setNodes only reads known fields).
harden_cron_parameters() {
	_hc_caller="$1"; _cx="$2"
	[ -f "${_cx}" ] || die "${_hc_caller}" "cron parameters hardening: ${_cx#${COREDIR}/} not found"
	if grep -qF '[^&lt;&gt;\x00-\x1f\x7f]' "${_cx}"; then
		log "cron parameters hardening: already applied (${_cx#${COREDIR}/})"
		return 0
	fi
	replace_exact "${_cx}" 1 \
'                    <Mask>/^(.){1,1023}$/s</Mask>' \
'                    <Mask>/^[^&lt;&gt;\x00-\x1f\x7f]{1,1023}$/</Mask>' \
		|| die "${_hc_caller}" "cron parameters hardening: Mask anchor not found exactly once in ${_cx#${COREDIR}/} (upstream changed)"
	replace_exact "${_cx}" 1 \
'                    <ValidationMessage>Input too long.</ValidationMessage>' \
'                    <ValidationMessage>Invalid parameters: control characters and the &lt; &gt; characters are not allowed (max 1023 characters).</ValidationMessage>' \
		|| die "${_hc_caller}" "cron parameters hardening: ValidationMessage anchor not found exactly once in ${_cx#${COREDIR}/} (upstream changed)"
	log "cron parameters validation tightened (${_cx#${COREDIR}/})"
}

# harden_description_field <caller-line> <DescriptionField.php> - tighten the base
# DescriptionField validator CENTRALLY. It is the field type behind the ubiquitous
# "Description" on ~37 models (firewall rules, NAT, categories, aliases, cron, ...).
# Upstream validates with /^(.){1,255}$/ (any character), so HTML/markup can be
# stored in any description. This restricts it to 1-255 printable characters
# excluding angle brackets and control codes, so <tags> and script cannot be saved
# in a description anywhere in the product. Trade-off: literal < or > in a
# description (e.g. "A -> B") is now rejected; set GUI_HARDEN_DESC_FIELD=0 to keep
# upstream behaviour. Values are rendered as text in the grids regardless (not XSS
# today); this is defence-in-depth input validation at the model layer.
harden_description_field() {
	_hd_caller="$1"; _df="$2"
	[ -f "${_df}" ] || die "${_hd_caller}" "DescriptionField hardening: ${_df#${COREDIR}/} not found"
	if grep -qF '[^<>\x00-\x1f\x7f]{1,255}' "${_df}"; then
		log "DescriptionField hardening: already applied (${_df#${COREDIR}/})"
		return 0
	fi
	replace_exact "${_df}" 1 \
"                if (!preg_match('/^(.){1,255}\$/', \$data)) {" \
"                if (!preg_match('/^[^<>\\x00-\\x1f\\x7f]{1,255}\$/', \$data)) {" \
		|| die "${_hd_caller}" "DescriptionField hardening: validator regex anchor not found exactly once in ${_df#${COREDIR}/} (upstream changed)"
	replace_exact "${_df}" 1 \
"        return gettext('Description should be a string between 1 and 255 characters.');" \
"        return gettext('Description should be 1-255 characters and may not contain markup (< >) or control characters.');" \
		|| die "${_hd_caller}" "DescriptionField hardening: validation message anchor not found exactly once in ${_df#${COREDIR}/} (upstream changed)"
	log "DescriptionField validation tightened (${_df#${COREDIR}/})"
}

# harden_pw_savemsg <caller-line> <system_usermanager_passwordmg.php> - remove a
# user-controlled printf format string (CWE-134). Upstream builds the banner with
# sprintf(gettext($_GET['savemsg']), $username) - the client controls the format.
# It is low impact (output is htmlspecialchars-wrapped and only $username is
# interpolated) but it is exactly what a scanner flags; the only legitimate value
# is "Saved settings for user "%s"", so we use that fixed format and stop treating
# the request value as a format string.
harden_pw_savemsg() {
	_hp_caller="$1"; _pm="$2"
	[ -f "${_pm}" ] || die "${_hp_caller}" "pw savemsg hardening: ${_pm#${COREDIR}/} not found"
	if grep -qF "sprintf(gettext('Saved settings for user \"%s\"'), \$username)" "${_pm}"; then
		log "pw savemsg hardening: already applied (${_pm#${COREDIR}/})"
		return 0
	fi
	replace_exact "${_pm}" 1 \
"        \$savemsg = htmlspecialchars(sprintf(gettext(\$_GET['savemsg']), \$username));" \
"        /* DURG-FW: fixed format string - never use the client-supplied savemsg as a printf format (CWE-134) */
        \$savemsg = htmlspecialchars(sprintf(gettext('Saved settings for user \"%s\"'), \$username));" \
		|| die "${_hp_caller}" "pw savemsg hardening: anchor not found exactly once in ${_pm#${COREDIR}/} (upstream changed)"
	log "pw savemsg format-string fixed (${_pm#${COREDIR}/})"
}







# xml_tool - xmlstarlet is installed as "xml" on FreeBSD
xml_tool() {
	if command -v xmlstarlet >/dev/null 2>&1; then
		xmlstarlet "$@"
	else
		xml "$@"
	fi
}

# set_loader_var <caller-line> <rc.loader.d chunk> <variable> <value>
set_loader_var() {
	_caller="$1"; _f="$2"; _var="$3"; _val="$4"
	if grep -qE "^${_var}=" "${_f}" 2>/dev/null; then
		run "${_caller}" sed -i '' -E "s#^${_var}=.*#${_var}=\"$(esc_hash "${_val}")\"#" "${_f}"
	else
		printf '%s="%s"\n' "${_var}" "${_val}" >> "${_f}"
	fi
	log "  ${_f#${COREDIR}/}: ${_var}=\"${_val}\""
}

# write_gfx_lua <file> <image-path-or-empty>
# Boot menu brand and logo in the drawer.lua(8) format: "graphic" is used on
# text and serial consoles, "image" on graphical (framebuffer) consoles.
write_gfx_lua() {
	{
		cat <<'LUA'
--
-- DURG-FW boot menu artwork, installed by the DURG-FW core package.
-- Selected by loader_brand and loader_logo in /boot/loader.conf, which
-- rc.loader assembles from /usr/local/etc/rc.loader.d/20-brand.
--
return {
	brand = {
		graphic = {
			" ___   _   _  ___   ___       ___ __      __",
			"|   \\ | | | || _ \\ / __| ___ | __|\\ \\    / /",
			"| |) || |_| ||   /| (_ ||___|| _|  \\ \\/\\/ /",
			"|___/  \\___/ |_|_\\ \\___|     |_|    \\_/\\_/",
		},
LUA
		if [ -n "$2" ]; then
			printf '\t\timage = "%s",\n' "$2"
		fi
		cat <<'LUA'
	},
	logo = {
		graphic = {
			"  ___________",
			" |  _______  |",
			" | |  _|_  | |",
			" | | | | | | |",
			" | |  \\|/  | |",
			"  \\ \\  |  / /",
			"   \\ \\ | / /",
			"    \\ \\|/ /",
			"     \\ V /",
			"      \\ /",
			"       V",
		},
	},
}
LUA
	} > "$1"
}

# pkg_member <name> - path of a package inside the packages set
pkg_member() {
	grep -E "(^|/)All/${1}-[0-9][^/]*\.pkg\$" "${PKGSET_LIST}" | head -n 1
}

# pkg_extract <set-member> <directory> - unpack one package from the set
pkg_extract() {
	rm -rf "$2" && mkdir -p "$2" &&
		tar -xOf "${PKGSET}" "$1" 2>/dev/null | tar -xf - -C "$2" 2>/dev/null
}

# pkg_origin <set-member> - ports origin recorded in a package
pkg_origin() {
	tar -xOf "${PKGSET}" "$1" 2>/dev/null | tar -xOf - '+COMPACT_MANIFEST' 2>/dev/null \
		| grep -o '"origin":"[^"]*"' | head -n 1 | cut -d '"' -f 4
}

# harden_pkg_ok <set-member> - 0 when every network-facing program in the
# package is PIE + RELRO + BIND_NOW + NX (durg-aslr-audit.sh -s); a package
# with no ELF program counts as hardened
harden_pkg_ok() {
	pkg_extract "$1" "${CACHE_DIR}/pkg-harden" || return 1
	sh "${ASLR_SCRIPT}" -r "${CACHE_DIR}/pkg-harden" -s -q > "${CACHE_DIR}/pkg-harden.txt" 2>&1
	case $? in 0|2) return 0 ;; *) return 1 ;; esac
}

# harden_file_ok <pkg-file> - harden_pkg_ok for a package file outside the set (the cache)
harden_file_ok() {
	rm -rf "${CACHE_DIR}/pkg-harden" && mkdir -p "${CACHE_DIR}/pkg-harden" \
		&& tar -xf "$1" -C "${CACHE_DIR}/pkg-harden" 2>/dev/null || return 1
	sh "${ASLR_SCRIPT}" -r "${CACHE_DIR}/pkg-harden" -s -q > "${CACHE_DIR}/pkg-harden.txt" 2>&1
	case $? in 0|2) return 0 ;; *) return 1 ;; esac
}

# harden_cache_key <origin> <port-pkgname> - SHA-256 over what decides the content of a hardened
# package: the port folder as it is now (Makefile, patches, HARDEN_PORTS_REFS overlay, post-patch
# scripts), the ports framework (Mk), the tools make.conf/src.conf (compiler and hardening flags),
# the upstream FreeBSD source commit of the base, and the names of all packages in the set (the
# versions it is built and linked against). Version-stamped branding edits are not part of it.
harden_cache_key() {
	{
		echo "durg-harden-cache 1"
		echo "origin $1"
		echo "pkgname $2"
		echo "arch ${ARCH} series ${OPN_SERIES}"
		echo "src $(cat "${SRC_BASE_FILE}" 2>/dev/null || true)"
		echo "ports-tree $(git -C "${PORTSDIR}" rev-parse 'HEAD^{tree}' 2>/dev/null || true)"
		echo "mk $(git -C "${PORTSDIR}" rev-parse HEAD:Mk 2>/dev/null || true) $(git -C "${PORTSDIR}" diff HEAD -- Mk 2>/dev/null | sha256 -q)"
		[ -f "${PORTSDIR}/${1%%/*}/Makefile.inc" ] && echo "category-inc $(file_sha256 "${PORTSDIR}/${1%%/*}/Makefile.inc")"
		for _hckf in make.conf src.conf; do
			echo "${_hckf} $(file_sha256 "${TOOLSDIR}/config/${OPN_SERIES}/${_hckf}" 2>/dev/null || true)"
		done
		(cd "${PORTSDIR}/$1" && find . -type f ! -path './work/*' | LC_ALL=C sort | while IFS= read -r _hckp; do
			echo "port ${_hckp} $(file_sha256 "${_hckp}")"
		done)
		echo "set $(grep -E '(^|/)All/[^/]+\.pkg$' "${PKGSET_LIST}" | sed 's#.*/##' | LC_ALL=C sort | sha256 -q)"
	} | sha256 -q
}

# trace <text> - append a line to this build's source trace
trace() { printf '%s\n' "$*" >> "${TRACE_FILE}"; }

# version_ge <a> <b> - true when version a >= b (dotted numbers; _N and ,N
# package suffixes are ignored)
version_ge() {
	awk -v a="$1" -v b="$2" 'BEGIN {
		sub(/[_,].*$/, "", a)
		sub(/[_,].*$/, "", b)
		na = split(a, x, ".")
		nb = split(b, y, ".")
		n = (na > nb) ? na : nb
		for (i = 1; i <= n; i++) {
			xi = (i <= na) ? x[i] + 0 : 0
			yi = (i <= nb) ? y[i] + 0 : 0
			if (xi > yi)
				exit 0
			if (xi < yi)
				exit 1
		}
		exit 0
	}'
}

# file_sha256 <file> - SHA256 of a file (FreeBSD sha256, else sha256sum)
file_sha256() {
	if command -v sha256 >/dev/null 2>&1; then
		sha256 -q "$1"
	else
		sha256sum "$1" | cut -d ' ' -f 1
	fi
}

# make_core_integrity_spec <out-file> - mtree release spec of the core-owned
# code trees, taken from the core package that was just built (what a unit has
# right after install, before any plugin). Published beside the image and
# covered by the signed manifest; a unit checks itself against it with
# "integrity.sh verify-release". Needs mtree(8) (FreeBSD base).
make_core_integrity_spec() {
	_mc_out="$1"
	_mc_member="$(grep -E "(^|/)All/${_core_name}-${DURG_VERSION}\.pkg\$" "${PKGSET_LIST}" | head -n 1 || true)"
	if [ -z "${_mc_member}" ] || [ -z "${PKGSET}" ]; then
		warn "core integrity spec: the core package is not in the packages set - spec not written"
		return 1
	fi
	if ! command -v mtree >/dev/null 2>&1; then
		warn "core integrity spec: mtree(8) not found on this host - spec not written"
		return 1
	fi
	_mc_t="$(mktemp -d /tmp/durg-integ.XXXXXX)" || return 1
	mkdir -p "${_mc_t}/x" "${_mc_t}/s"
	if ! tar -xOf "${PKGSET}" "${_mc_member}" 2>/dev/null | tar -xf - -C "${_mc_t}/x" 2>/dev/null; then
		warn "core integrity spec: could not unpack ${_mc_member}"
		rm -rf "${_mc_t}"
		return 1
	fi
	_mc_have=""
	for _mc_p in usr/local/www usr/local/$(rn opnsense) usr/local/etc/inc usr/local/etc/rc.syshook.d \
		usr/local/etc/rc.loader.d usr/local/etc/ssh/sshd_config.d usr/local/etc/php usr/local/etc/rc.d; do
		[ -d "${_mc_t}/x/${_mc_p}" ] && _mc_have="${_mc_have} ${_mc_p}"
	done
	if [ -z "${_mc_have}" ]; then
		warn "core integrity spec: the core package holds none of the protected trees"
		rm -rf "${_mc_t}"
		return 1
	fi
	# shellcheck disable=SC2086
	( cd "${_mc_t}/x" && tar -cf - ${_mc_have} ) | tar -xf - -C "${_mc_t}/s"
	chmod 0755 "${_mc_t}/s/usr" "${_mc_t}/s/usr/local" 2>/dev/null || true
	[ ! -d "${_mc_t}/s/usr/local/etc" ] || chmod 0755 "${_mc_t}/s/usr/local/etc"
	[ ! -d "${_mc_t}/s/usr/local/etc/ssh" ] || chmod 0755 "${_mc_t}/s/usr/local/etc/ssh"
	printf '%s\n' '__pycache__' '*.pyc' '*.pyo' > "${_mc_t}/exclude"
	if mtree -c -k type,link,size,mode,sha256digest -X "${_mc_t}/exclude" -p "${_mc_t}/s" > "${_mc_out}" 2>/dev/null \
		&& [ -s "${_mc_out}" ]; then
		log "Core integrity spec: ${_mc_out} ($(grep -c 'sha256digest=' "${_mc_out}") files)"
		rm -rf "${_mc_t}"
		return 0
	fi
	warn "core integrity spec: mtree failed - spec not written"
	rm -f "${_mc_out}"
	rm -rf "${_mc_t}"
	return 1
}

# write_signed_manifest <file...> - SHA256SUMS over the deliverables (the
# format sha256sum -c reads), signed with IMAGE_SIGN_KEY when it is set. Sets
# MANIFEST and MANIFEST_SIG. An RSA/EC key is expected (openssl dgst -sign);
# the matching check is: openssl dgst -sha256 -verify pub.pem -signature F.sig F
write_signed_manifest() {
	MANIFEST="${IMAGESDIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-SHA256SUMS"
	MANIFEST_SIG=""
	: > "${MANIFEST}.tmp" || return 1
	for _wf in "$@"; do
		[ -n "${_wf}" ] && [ -f "${_wf}" ] || continue
		printf '%s  %s\n' "$(file_sha256 "${_wf}")" "$(basename "${_wf}")" >> "${MANIFEST}.tmp"
	done
	mv -f "${MANIFEST}.tmp" "${MANIFEST}"
	rm -f "${MANIFEST}.sig"
	log "Manifest: ${MANIFEST} ($(wc -l < "${MANIFEST}" | tr -d ' ') entries)"
	if [ -n "${IMAGE_SIGN_KEY}" ]; then
		run $LINENO openssl dgst -sha256 -sign "${IMAGE_SIGN_KEY}" -out "${MANIFEST}.sig" "${MANIFEST}"
		MANIFEST_SIG="${MANIFEST}.sig"
		if [ -n "${IMAGE_SIGN_PUBKEY}" ]; then
			run $LINENO openssl dgst -sha256 -verify "${IMAGE_SIGN_PUBKEY}" -signature "${MANIFEST_SIG}" "${MANIFEST}"
			cp -p "${IMAGE_SIGN_PUBKEY}" "${IMAGESDIR}/${NEW_NAME_NOSPACE}-image-signing.pub"
			log "Manifest signature verified with ${IMAGE_SIGN_PUBKEY}"
		else
			warn "Manifest signed but IMAGE_SIGN_PUBKEY is not set - signature not self-checked"
		fi
	else
		warn "Manifest NOT signed (IMAGE_SIGN_KEY empty). Sign it on the OFFLINE machine:"
		warn "  openssl dgst -sha256 -sign <offline-key.pem> -out ${MANIFEST##*/}.sig ${MANIFEST##*/}"
	fi
}

# release_sbom_advisory - kit 143: copy the DVD image's SBOM next to the images and write the release advisory from
# durg-release-advisory.txt (pkg audit of the DVD image and the Python-module evidence filled in). Sets SBOM_FILE and
# ADVISORY_FILE (empty when not written). Never stops the build; a missing piece is a warning in the log.
SBOM_FILE=""
ADVISORY_FILE=""
release_sbom_advisory() {
	SBOM_FILE=""; ADVISORY_FILE=""
	if [ "${SBOM}" = "1" ]; then
		if [ -s "${CACHE_DIR}/sbom-dvd.cdx.json" ]; then
			SBOM_FILE="${IMAGESDIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-sbom.cdx.json"
			cp -f "${CACHE_DIR}/sbom-dvd.cdx.json" "${SBOM_FILE}" && log "SBOM: ${SBOM_FILE} ($(grep -c '"bom-ref": "pkg:' "${SBOM_FILE}") components)" || SBOM_FILE=""
		else
			warn "SBOM=1 but no SBOM was made for the DVD image (see the vulnerability report section of the log)"
		fi
	fi
	_adt="${SCRIPT_DIR}/durg-release-advisory.txt"
	[ -f "${_adt}" ] || { warn "durg-release-advisory.txt not in the kit: no release advisory"; return 0; }
	ADVISORY_FILE="${IMAGESDIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-security-advisory.txt"
	# multi-line parts go through files (FreeBSD awk does not take newlines in -v values)
	_aud="${CACHE_DIR}/advisory-audit.txt"; _pym="${CACHE_DIR}/advisory-pymod.txt"
	grep -E ' is vulnerable:|^  |^RESULT|^STALE|^Database' "${CACHE_DIR}/vuln-report-dvd.txt" 2>/dev/null | sed 's/^/     /' > "${_aud}"
	[ -s "${_aud}" ] || echo "     (no vulnerability report for the DVD image)" > "${_aud}"
	cat "${CACHE_DIR}/pymod-use-dvd.txt" > "${_pym}" 2>/dev/null
	[ -s "${_pym}" ] || echo "     (no module check)" > "${_pym}"
	awk -v rel="${DURG_VERSION}" -v pv="${DURG_PRODUCT_VERSION}" -v dt="$(date -u '+%Y-%m-%d %H:%M')" -v contact="${DURG_EMAIL}" \
	    -v web="${DURG_WEBSITE}" -v sb="${SBOM_FILE:+${SBOM_FILE##*/}}" -v audf="${_aud}" -v pymf="${_pym}" '
		function cat_file(f,  l) { while ((getline l < f) > 0) print l; close(f) }
		{ gsub(/@@RELEASE@@/, rel); gsub(/@@PRODUCT_VERSION@@/, pv); gsub(/@@DATE@@/, dt); gsub(/@@CONTACT@@/, contact)
		  gsub(/@@WEBSITE@@/, web); gsub(/@@SBOM_NAME@@/, (sb != "" ? sb : "(no SBOM in this build)"))
		  if ($0 == "@@PKG_AUDIT@@") { cat_file(audf); next } if ($0 == "@@PY_MODULE_USE@@") { cat_file(pymf); next } print }' "${_adt}" > "${ADVISORY_FILE}" \
		|| { warn "release advisory not written"; ADVISORY_FILE=""; return 0; }
	rm -f "${_aud}" "${_pym}"
	if grep -q '@@[A-Z_]*@@' "${ADVISORY_FILE}"; then
		warn "release advisory still has a placeholder: $(grep -o '@@[A-Z_]*@@' "${ADVISORY_FILE}" | head -n 1)"
	fi
	log "Release advisory: ${ADVISORY_FILE}"
}

# image_wanted <type> - true if <type> is in IMAGE_TYPES
image_wanted() {
	case " ${IMAGE_TYPES} " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}

# image_target_ok <caller-line> <type> - die unless the opnsense tools actually
# provide an image target of this name (a build/<type>.sh AND the type listed in
# the Makefile IMAGES line). Verified before any 'make <type>' is relied upon.
image_target_ok() {
	_itok_caller="$1"; _itok_type="$2"
	[ -f "${TOOLSDIR}/build/${_itok_type}.sh" ] \
		|| die "${_itok_caller}" "IMAGE_TYPES wants '${_itok_type}' but ${TOOLSDIR}/build/${_itok_type}.sh does not exist in this tools checkout"
	grep -qE "^IMAGES=.*[[:space:]]${_itok_type}([[:space:]]|\$)" "${TOOLSDIR}/Makefile" \
		|| grep -qE "^IMAGES=.*[[:space:]]${_itok_type}([[:space:]]|\$)" "${TOOLSDIR}"/*.mk 2>/dev/null \
		|| die "${_itok_caller}" "IMAGE_TYPES wants '${_itok_type}' but it is not in the Makefile IMAGES list - this tools version does not build that target"
}

# ndpi_names_check <ndpi-source-dir> <rules-file> - print ndpi-protocol and
# ndpi-risk names in the rules that this nDPI release does not define
ndpi_names_check() {
	_nsrc="$1"
	grep -hoE '"[A-Za-z0-9_.+-]+", *NDPI_PROTOCOL_CATEGORY_' "${_nsrc}"/src/lib/*.c 2>/dev/null \
		| sed -e 's/^"//' -e 's/",.*$//' | tr 'A-Z' 'a-z' | sort -u > "${CACHE_DIR}/ndpi-protocols.txt"
	grep -hoE 'NDPI_[A-Z0-9_]+' "${_nsrc}"/src/include/ndpi_typedefs.h 2>/dev/null \
		| sort -u > "${CACHE_DIR}/ndpi-symbols.txt"
	sed -n 's/.*ndpi-protocol:\([^;]*\);.*/\1/p' "$2" | tr '.' '\n' | sed 's/^!//' | sort -u \
		| while IFS= read -r _nn; do
			if ! grep -qxF "$(printf '%s' "${_nn}" | tr 'A-Z' 'a-z')" "${CACHE_DIR}/ndpi-protocols.txt"; then
				printf 'protocol %s\n' "${_nn}"
			fi
		done
	sed -n 's/.*ndpi-risk:\([^;]*\);.*/\1/p' "$2" | tr ',' '\n' | sed 's/^!//' | sort -u \
		| while IFS= read -r _nn; do
			if ! grep -qxF "${_nn}" "${CACHE_DIR}/ndpi-symbols.txt"; then
				printf 'risk %s\n' "${_nn}"
			fi
		done
}

# dpi_rules_check <file> - every rule is complete, has a SID in
# 1960000-1969999 and no SID is used twice
dpi_rules_check() {
	awk '
		/^[ \t]*(#|$)/ { next }
		{
			n++
			if ($0 !~ /^(alert|drop|pass|reject) [a-z0-9-]+ .*\(.*msg:"[^"]+";.*sid:[0-9]+;.*rev:[0-9]+;.*\)[ \t]*$/) {
				printf "line %d: not a complete rule\n", NR
				bad = 1
				next
			}
			match($0, /sid:[0-9]+;/)
			sid = substr($0, RSTART + 4, RLENGTH - 5) + 0
			if (sid < 1960000 || sid > 1969999) {
				printf "line %d: sid %d is outside 1960000-1969999\n", NR, sid
				bad = 1
			}
			if (seen[sid]++) {
				printf "line %d: sid %d is used twice\n", NR, sid
				bad = 1
			}
		}
		END {
			if (n == 0) {
				print "no rules found"
				bad = 1
			}
			exit bad
		}
	' "$1"
}

# ---- helpers for the installer, login, manual, crash reporter and string stages

# write_brand_awk - the string engine; durg-verify.sh carries the same code
write_brand_awk() {
	cat > "${BRAND_AWK}" <<'AWK'
#--- durg-brand.awk begin
# Finds or replaces user-visible "OPNsense" words (DURG-FW build kit).
#   awk -v mode=fix -v repl=NAME [-v countfile=FILE] -f durg-brand.awk FILE
#   awk -v mode=report -f durg-brand.awk FILE...    prints FILE:LINE: text
# Never touched: comment lines and comment blocks, copyright and licence
# lines, lines that compare or match text, shell case labels (OPNsense)), and every occurrence that is part
# of an identifier: namespaces (OPNsense\...), paths (/OPNsense/), config
# paths (OPNsense.Foo), XML tags (<OPNsense>), exact literals ('OPNsense'),
# property access (->OPNsense, ?->OPNsense, OPNsense?->), or names joined
# with letters, digits or
# \ / . $ @ : [ < - _ = % ( .
function is_protected(s, pos,    p, pp, n, n2) {
	p = (pos > 1) ? substr(s, pos - 1, 1) : ""
	pp = (pos > 2) ? substr(s, pos - 2, 2) : ""
	n = substr(s, pos + 8, 1)
	n2 = substr(s, pos + 9, 1)
	if (pp == "->" || (n == "?" && n2 == "-"))
		return 1
	if (p != "" && index("\\/.$@:[<-_=%", p) > 0)
		return 1
	if (p ~ /[A-Za-z0-9]/ || n ~ /[A-Za-z0-9]/)
		return 1
	if (n != "" && index("\\/_-[(=", n) > 0)
		return 1
	if (n == "." && n2 ~ /[A-Za-z0-9_]/)
		return 1
	if (n == ":" && n2 == ":")
		return 1
	if ((p == "\"" || p == "'" || p == "`") && n == p)
		return 1
	if (p == ">" && n == "<")
		return 1
	return 0
}
function skip_line(s) {
	if (s ~ /^[ \t]*(#|\/\/|\*|\/\*|<!--|\{#|;|--[ \t])/)
		return 1
	if (s ~ /[Cc]opyright|\([Cc]\)|&copy;|[Aa]ll [Rr]ights [Rr]eserved|SPDX-License|Deciso/)
		return 1
	if (index(s, "\302\251") > 0)
		return 1
	if (s ~ /strpos|stripos|strstr|stristr|str_contains|str_starts_with|str_ends_with|preg_|str_replace|explode\(|in_array|array_search|strcmp|strcasecmp|==|!=|=~|grep|sed[ \t]|awk[ \t]/)
		return 1
	if (s ~ /(^|[^A-Za-z0-9_])case[ \t]/)
		return 1
	if (s ~ /^[ \t]*[A-Za-z0-9_.*|-]*OPNsense[A-Za-z0-9_.*|-]*\)[ \t]*(;;)?[ \t]*$/)
		return 1
	return 0
}
function process(s,    o, start, rel, i) {
	o = ""
	start = 1
	nrepl = 0
	gsub(/OPNsense\(R\)/, "OPNsense\302\256", s)
	while ((rel = index(substr(s, start), "OPNsense")) > 0) {
		i = start + rel - 1
		o = o substr(s, start, i - start)
		if (is_protected(s, i)) {
			o = o "OPNsense"
		} else {
			o = o repl
			nrepl++
		}
		start = i + 8
	}
	o = o substr(s, start)
	if (nrepl > 0) {
		gsub(repl "\302\256", repl, o)
		gsub(repl "&reg;", repl, o)
	}
	return o
}
function emit(s) {
	if (mode == "fix")
		print s
}
BEGIN {
	if (mode == "")
		mode = "report"
	total = 0
}
FNR == 1 {
	incomment = 0
}
{
	line = $0
	if (incomment) {
		if (index(line, cend) > 0)
			incomment = 0
		emit(line)
		next
	}
	if (line ~ /^[ \t]*(\/\*|\{#|<!--)/) {
		if (line ~ /^[ \t]*\/\*/)
			cend = "*/"
		else if (line ~ /^[ \t]*\{#/)
			cend = "#}"
		else
			cend = "-->"
		rest = line
		sub(/^[ \t]*(\/\*|\{#|<!--)/, "", rest)
		if (index(rest, cend) == 0)
			incomment = 1
		emit(line)
		next
	}
	if (index(line, "OPNsense") == 0 || skip_line(line)) {
		emit(line)
		next
	}
	fixed = process(line)
	if (nrepl > 0) {
		total += nrepl
		if (mode == "report") {
			sub(/^[ \t]+/, "", line)
			printf "%s:%d: %s\n", FILENAME, FNR, substr(line, 1, 160)
		}
		emit(fixed)
		next
	}
	emit(line)
}
END {
	if (countfile != "")
		print total > countfile
}
#--- durg-brand.awk end
AWK
}

# brand_skip_path <path> - files the string engine never edits (data, assets,
# configuration templates, legal texts, third-party code)
brand_skip_path() {
	case "$1" in
	*/contrib/*|*/tests/*|*/test/*|*/vendor/*|*/.git/*|*/service/templates/*) return 0 ;;
	*/scripts/durg/durg-verify.sh|*/scripts/durg/verify.env) return 0 ;;   # the checker must keep its search patterns (kit .48)
	*/pkg/repos/*|*/pkg/fingerprints/*|*/legal/*|*LEGAL-NOTICES*|*/LICENSE*|*/COPYRIGHT*) return 0 ;;
	*/models/*/Menu/Menu.xml|*/models/*/ACL/ACL.xml) return 1 ;;
	*/models/*.xml|*/config.xml.sample|*/version/*) return 0 ;;
	*.js|*.css|*.scss|*.svg|*.map|*.png|*.jpg|*.gif|*.ico|*.woff|*.woff2|*.ttf|*.eot) return 0 ;;
	*.gz|*.md|*.po|*.mo|*.json|*.conf|*.conf.*|*.csv|*.pem|*.crt) return 0 ;;
	esac
	return 1
}

# brand_fix_tree <changed-list> <path>... - replace user-visible OPNsense words
# in the text files below the paths; changed files are appended to the list
brand_fix_tree() {
	_changes="$1"
	shift
	_bt_total=0
	for _bf in $(grep -rlI 'OPNsense' "$@" 2>/dev/null | sort); do
		if brand_skip_path "${_bf}"; then
			continue
		fi
		LC_ALL=C awk -v mode=fix -v repl="${NEW_NAME_NOSPACE}" -v countfile="${CACHE_DIR}/brand.count" \
			-f "${BRAND_AWK}" "${_bf}" > "${CACHE_DIR}/brand.tmp" || die $LINENO "string engine failed on ${_bf}"
		if ! cmp -s "${_bf}" "${CACHE_DIR}/brand.tmp"; then
			cat "${CACHE_DIR}/brand.tmp" > "${_bf}"
			_bt_n="$(cat "${CACHE_DIR}/brand.count")"
			_bt_total=$((_bt_total + _bt_n))
			log "  ${_bt_n} x ${_bf}"
			printf '%s\n' "${_bf}" >> "${_changes}"
		fi
	done
	rm -f "${CACHE_DIR}/brand.tmp" "${CACHE_DIR}/brand.count"
	log "  ${_bt_total} user-visible occurrence(s) replaced"
}

# brand_report <path>... - user-visible OPNsense words that are left
brand_report() {
	for _bf in $(grep -rlI 'OPNsense' "$@" 2>/dev/null | sort); do
		if brand_skip_path "${_bf}"; then
			continue
		fi
		LC_ALL=C awk -v mode=report -f "${BRAND_AWK}" "${_bf}"
	done
}

# brand_audit <outfile> <path>... - list GENUINELY user-visible "OPNsense" in the
# file classes the string engine deliberately skips (model/form XML label text,
# .volt page text, JS strings). Complements brand_report (the engine's own
# scope). Filtering is on the matched TEXT, not the path (paths are full of
# .../OPNsense/... module dirs), and drops identifiers + required attribution.
# Writes the sorted report to <outfile>; prints the finding count on stdout.
brand_audit() {
	_au_out="$1"; shift
	BRAND_AUDIT_NOISE='<mount>|<source>|OPNsense\\|OPNsense\.[A-Za-z]|['\''"/]OPNsense/|view->pick|template reload|Std(Wait)?Dialog|id="OPNsense|="OPNsense[A-Z]|defaultDomain|bind_textdomain|@package|@subpackage|Copyright|based on|is a fork|thank all contributors|OPNsense \(HTTPS'
	export BRAND_AUDIT_NOISE
	{
		grep -RnE ">[^<]*OPNsense[^<]*<" --include='*.xml' --exclude-dir=tests --exclude-dir=contrib --exclude-dir=vendor "$@" 2>/dev/null
		grep -RnI "OPNsense" --include='*.volt' --exclude='license.volt' --exclude-dir=tests "$@" 2>/dev/null
		grep -RnI "OPNsense" --include='*.js' --exclude-dir=tests --exclude-dir=contrib --exclude-dir=vendor "$@" 2>/dev/null | grep -vE "^[^:]*:[0-9]+:[[:space:]]*(//|\*)"
	} | awk -F: 'BEGIN{n=ENVIRON["BRAND_AUDIT_NOISE"]}
		{ c=$0; sub(/^[^:]*:[0-9]+:/,"",c); if (c !~ n) print }' \
	  | sort -u > "${_au_out}" 2>/dev/null
	grep -c . "${_au_out}" 2>/dev/null || echo 0
}

# rewrite_doc_links <changed-list> <path>... - upstream documentation, forum
# and website links in pages and forms open the local manual instead
rewrite_doc_links() {
	_changes="$1"
	shift
	for _lf in $(grep -rlE 'https?://(docs\.|forum\.|www\.)?opnsense\.org' \
		--include='*.volt' --include='*.xml' --include='*.php' "$@" 2>/dev/null || true); do
		log "  links -> local manual: ${_lf}"
		run $LINENO sed -i '' -E "s#https?://(docs\.|forum\.|www\.)?opnsense\.org[^\"'<> )]*#${LOCAL_HELP_URL}#g" "${_lf}"
		printf '%s\n' "${_lf}" >> "${_changes}"
	done
}

# make_port_patch <pristine-dir> <edited-dir> <patch-file> - one patch(1) -p0
# file for every changed file, as the ports framework applies them
make_port_patch() {
	: > "$3"
	for _rel in $(cd "$2" && find . -type f | sed 's#^\./##' | sort); do
		if [ -f "$1/${_rel}" ] && ! cmp -s "$1/${_rel}" "$2/${_rel}"; then
			(cd "$2" && diff -u -L "${_rel}.orig" -L "${_rel}" "$1/${_rel}" "${_rel}") >> "$3" || true
		elif [ ! -f "$1/${_rel}" ]; then
			# a file the kit adds (the installer's durg-time step): a creating patch
			(cd "$2" && diff -u -L /dev/null -L "${_rel}" /dev/null "${_rel}") >> "$3" || true
		fi
	done
}

# pkg_files <set-member> - files of a package in the set, without leading /
pkg_files() {
	tar -xOf "${PKGSET}" "$1" 2>/dev/null | tar -tf - 2>/dev/null | sed -e 's#^/##' -e '/^+/d'
}

# =====================================================================
# PRE-FLIGHT
# =====================================================================
step "Pre-flight checks"
if [ "${_conf_loaded}" = "1" ]; then
	log "Settings file: ${DURG_CONF}"
else
	log "Settings file: none found - using built-in defaults"
fi

[ "$(id -u)" -eq 0 ] || die $LINENO "This script must run as root"

if mkdir "${LOCK_DIR}" 2>/dev/null; then
	HAVE_LOCK=1
else
	die $LINENO "Another build seems to be running (remove ${LOCK_DIR} if it is stale)"
fi

_fbsd="$(freebsd-version -u)"
_fbsd_rel="${_fbsd%%-*}"
case "${_fbsd_rel}" in
	"${FREEBSD_EXPECTED}")
		log "Host FreeBSD ${_fbsd} matches OPNsense ${OPN_SERIES} (FreeBSD ${FREEBSD_EXPECTED})" ;;
	"${FBSD_MAJOR}".*)
		warn "Host is FreeBSD ${_fbsd}; FreeBSD ${FREEBSD_EXPECTED} is recommended" ;;
	*)
		if [ "${FORCE}" = "1" ]; then
			warn "Host is FreeBSD ${_fbsd} - unsupported, continuing because FORCE=1"
		else
			die $LINENO "Host is FreeBSD ${_fbsd}; OPNsense ${OPN_SERIES} must be built on FreeBSD ${FBSD_MAJOR}.x"
		fi ;;
esac
[ "${ARCH}" = "amd64" ] || die $LINENO "Only amd64 is supported (upstream publishes amd64 sets only); host is ${ARCH}"

_ram_gb=$(( $(sysctl -n hw.physmem) / 1073741824 ))
log "CPU cores: $(sysctl -n hw.ncpu), RAM: ${_ram_gb} GB"
if [ "${BUILD_BASE}" = "1" ] || [ "${PACKAGES_SOURCE}" = "build" ]; then
	[ "${_ram_gb}" -ge 15 ] || warn "Compiling base/ports with ${_ram_gb} GB RAM - 16 GB recommended"
elif [ "${_ram_gb}" -lt 7 ]; then
	warn "Only ${_ram_gb} GB RAM - 8 GB or more recommended"
fi

mkdir -p /usr "${CACHE_DIR}"
_free_gb="$(df -kP /usr | awk 'NR==2 { print int($4 / 1048576) }')"
if [ -d "${TOOLSDIR}/.git" ]; then
	_need_gb=15      # re-run: sources and sets already on disk
else
	_need_gb="${MIN_FREE_GB}"
fi
log "Free space on /usr: ${_free_gb} GB (need ${_need_gb} GB)"
[ "${_free_gb}" -ge "${_need_gb}" ] || die $LINENO "Not enough free space on /usr: ${_free_gb} GB free, ${_need_gb} GB needed"

if [ "$(date +%Y)" -lt 2026 ]; then
	die $LINENO "System clock reads '$(date)' - set the correct date first (e.g. ntpdate -b pool.ntp.org), or HTTPS downloads will fail"
fi
case "${OFFLINE}" in 0|1) ;; *) die $LINENO "OFFLINE must be 0 or 1" ;; esac
if [ "${OFFLINE}" = "1" ]; then
	log "OFFLINE=1: nothing is downloaded; everything comes from ${OFFLINE_DIR}"
	offline_check
elif ! fetch -q -T 30 -o /dev/null "https://github.com/opnsense/tools" 2>/dev/null; then
	die $LINENO "Cannot reach github.com over HTTPS - check network, DNS and the system clock (or build offline: OFFLINE=1)"
fi

# ---- Settings validation
# ---- installer image types + console settings
[ -n "${IMAGE_TYPES}" ] || die $LINENO "IMAGE_TYPES must not be empty (choose from: dvd serial vga)"
for _it in ${IMAGE_TYPES}; do
	case "${_it}" in
	dvd|serial|vga) ;;
	*) die $LINENO "IMAGE_TYPES contains '${_it}'; allowed values are: dvd serial vga" ;;
	esac
done
case "${CONSOLE_DUAL}" in 0|1) ;; *) die $LINENO "CONSOLE_DUAL must be 0 or 1" ;; esac
case "${CONSOLE_SPEED}" in ''|*[!0-9]*) die $LINENO "CONSOLE_SPEED must be a whole number of bits/s, e.g. 115200" ;; esac
case "${CONSOLE_MODE}" in uefi|bios) ;; *) die $LINENO "CONSOLE_MODE must be uefi or bios" ;; esac
# Warn (do not change defaults): a muted/locked boot on a first serial test image can look hung.
if [ "${CONSOLE_DUAL}" = "1" ] && { [ "${QUIET_BOOT}" = "1" ] || [ "${BOOT_LOCKDOWN}" = "1" ]; }; then
	warn "CONSOLE_DUAL=1 together with$( [ "${QUIET_BOOT}" = "1" ] && printf ' QUIET_BOOT=1' )$( [ "${BOOT_LOCKDOWN}" = "1" ] && printf ' BOOT_LOCKDOWN=1' ):"
	warn "  a muted and/or uninterruptible boot can make a working serial console look hung"
	warn "  (no device-probe output, no boot menu). For the FIRST serial test image, build with"
	warn "  QUIET_BOOT=0 and BOOT_LOCKDOWN=0, confirm the serial console works, then re-enable them."
fi

case "${PLUGIN_STRATEGY}" in A|B) ;; *) die $LINENO "PLUGIN_STRATEGY must be A or B" ;; esac
case "${PLUGINS_SCOPE}" in selected|all) ;; *) die $LINENO "PLUGINS_SCOPE must be selected or all" ;; esac
case "${PACKAGES_SOURCE}" in auto|prefetch|mint|build) ;; *) die $LINENO "PACKAGES_SOURCE must be auto, prefetch, mint or build" ;; esac
case "${DURG_REVISION}" in ''|*[!0-9]*) die $LINENO "DURG_REVISION must be a number from 1 to 99" ;; esac
if [ "${DURG_REVISION}" -lt 1 ] || [ "${DURG_REVISION}" -gt 99 ]; then
	die $LINENO "DURG_REVISION must be a number from 1 to 99"
fi
printf '%s' "${OPN_RELEASE}" | grep -qE '^[0-9]+\.[0-9]+(\.[0-9]+)?$' \
	|| die $LINENO "OPN_RELEASE must look like 26.7 or 26.7.4 (got '${OPN_RELEASE}')"
printf '%s' "${CORE_REF}" | grep -qE '^[0-9]+\.[0-9]+(\.[0-9]+)?(_[0-9]+)?$' \
	|| die $LINENO "CORE_TAG must look like 26.7.4 or 26.7.4_1 (got '${CORE_REF}')"
case "${CORE_REF}" in
	"${OPN_SERIES}"|"${OPN_SERIES}".*|"${OPN_SERIES}"_*) ;;
	*) die $LINENO "CORE_TAG ${CORE_REF} is not part of the ${OPN_SERIES} series" ;;
esac
printf '%s' "${NEW_NAME_NOSPACE}" | grep -qE '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$' \
	|| die $LINENO "NEW_NAME_NOSPACE must be a valid host name: letters, digits, inner hyphens"
[ -n "${NEW_NAME}" ] || die $LINENO "NEW_NAME must not be empty"
[ -n "${DURG_COMPANY}" ] || die $LINENO "DURG_COMPANY must not be empty"
if [ -n "${DURG_PRODUCT_VERSION}" ]; then
	printf '%s' "${DURG_PRODUCT_VERSION}" | grep -qE '^[A-Za-z0-9][A-Za-z0-9._+-]*$' \
		|| die $LINENO "DURG_PRODUCT_VERSION must be letters, digits, dot, underscore, plus or hyphen (e.g. 1.1.0) - it is shown as the product version"
fi
printf '%s' "${PKG_MIRROR_HOST}" | grep -qE '^[A-Za-z0-9.-]+$' \
	|| die $LINENO "PKG_MIRROR_HOST must be a bare host name, e.g. pkg.example.com"
for _url in "${DURG_WEBSITE}" "${DURG_DOCS_URL}" "${DURG_FORUM_URL}" "${SETS_MIRROR}"; do
	printf '%s' "${_url}" | grep -qE '^https?://[^ "=|]+$' || die $LINENO "Invalid URL: '${_url}'"
done
case "${PACKAGES_SOURCE}" in
	auto|mint) printf '%s' "${RSYNC_MIRROR}" | grep -qE '^rsync://[^ ]+$' \
		|| die $LINENO "RSYNC_MIRROR must start with rsync://" ;;
esac
for _p in ${EXTRA_PLUGINS}; do
	printf '%s' "${_p}" | grep -qE '^os-[a-z0-9][a-z0-9_-]*$' \
		|| die $LINENO "Invalid plugin name '${_p}' - use package names like os-crowdsec"
done

[ -d "${LOGO_SOURCE_DIR}" ] || die $LINENO "LOGO_SOURCE_DIR ${LOGO_SOURCE_DIR} does not exist"
_has_asset=0
for _src in "${LOGO_SOURCE_DIR}"/*.svg "${LOGO_SOURCE_DIR}"/*.png "${LOGO_SOURCE_DIR}"/*.ico; do
	if [ -f "${_src}" ]; then
		_has_asset=1
	fi
done
[ "${_has_asset}" = "1" ] || die $LINENO "No .svg/.png/.ico files in ${LOGO_SOURCE_DIR}"
[ "${DURG_COMPANY}" != "DURG-FW Project" ] || warn "DURG_COMPANY is still the placeholder 'DURG-FW Project'"
printf '%s' "${DURG_COPYRIGHT_YEARS}" | grep -qE '^[0-9]{4}(-[0-9]{4})?$' \
	|| die $LINENO "DURG_COPYRIGHT_YEARS must look like 2026 or 2025-2026"
case "${KERNEL_BANNER}" in replace|vendor|off) ;; *) die $LINENO "KERNEL_BANNER must be replace, vendor or off" ;; esac
printf '%s' "${KERNEL_IDENT}" | grep -qE '^[A-Z][A-Z0-9_]{0,30}$' \
	|| die $LINENO "KERNEL_IDENT must be upper-case letters, digits or _ (no dash: opnsense-update reads text after a dash as a device name)"
case "${KERNEL_EXTRA}" in *'"'*|*"'"*|*'\'*|*'$'*|*'`'*) die $LINENO "KERNEL_EXTRA must not contain quotes, \\, \$ or backticks" ;; esac
printf '%s' "${BOOT_GFX}" | grep -qE '^[a-z0-9]{1,16}$' || die $LINENO "BOOT_GFX must be 1-16 lower-case letters or digits"
for _t in "${BOOT_TITLE}" "${BOOT_TAGLINE}"; do
	case "${_t}" in *'"'*|*"'"*|*'\'*|*'#'*|*'|'*) die $LINENO "BOOT_TITLE and BOOT_TAGLINE must not contain quotes, \\, # or |" ;; esac
done
[ "${#BOOT_TITLE}" -le 37 ] || die $LINENO "BOOT_TITLE has ${#BOOT_TITLE} characters; the boot menu frame fits 37"
case "${AUTOBOOT_DELAY}" in ''|-1|[0-9]|[0-9][0-9]) ;; *) die $LINENO "AUTOBOOT_DELAY must be empty, -1 or 0-99" ;; esac
printf '%s' "${PKG_REPO_ID}" | grep -qE '^[A-Za-z0-9][A-Za-z0-9_-]{0,30}$' \
	|| die $LINENO "PKG_REPO_ID must be letters, digits, - or _"
if [ "${PLUGIN_STRATEGY}" = "B" ]; then
	if [ "${CUSTOM_KERNEL}" = "1" ] || [ "${RENAME_PKG_REPO}" = "1" ]; then
		die $LINENO "CUSTOM_KERNEL and RENAME_PKG_REPO need Strategy A: upstream updates would replace the DURG-FW kernel and opnsense-update"
	fi
fi
if [ -n "${BOOT_BRAND_PNG}" ] && [ ! -f "${BOOT_BRAND_PNG}" ]; then
	die $LINENO "BOOT_BRAND_PNG ${BOOT_BRAND_PNG} not found"
fi
_pngchk="${BOOT_BRAND_PNG:-${LOGO_SOURCE_DIR}/boot/${BOOT_GFX}-brand.png}"
if [ -f "${_pngchk}" ] && [ "$(od -An -tx1 -N8 "${_pngchk}" | tr -d ' \n')" != "89504e470d0a1a0a" ]; then
	die $LINENO "${_pngchk} is not a PNG file"
fi
# A product URL on a private name breaks every link built from it; this is
# how GUI links ended up pointing at http://www.durg.internal.
_urlchk="${DURG_WEBSITE}"
if [ "${REPLACE_UPSTREAM_LINKS}" = "1" ]; then
	_urlchk="${_urlchk} ${DURG_DOCS_URL} ${DURG_FORUM_URL}"
fi
for _url in ${_urlchk}; do
	_host="$(printf '%s' "${_url}" | sed -E 's#^https?://([^/:]+).*#\1#')"
	case "${_host}" in
		*.internal|*.local|*.lan|*.localdomain|*.home|localhost)
			die $LINENO "${_url}: ${_host} is not a public host name, so links built from it cannot work for customers" ;;
	esac
done
if [ "${BUILD_BASE_FORCED}" = "1" ]; then
	log "BUILD_BASE set to 1: the DURG-FW kernel and boot banners need a compiled base and kernel (several hours)"
fi
case "${LOGIN_TAGLINE}${LOGIN_POINTS}" in
	*'<'*|*'>'*|*'&'*|*'"'*|*"'"*|*'\'*|*'#'*|*'|'*|*'$'*|*'`'*)
		die $LINENO "LOGIN_TAGLINE and LOGIN_POINTS must be plain text (no < > & quotes \\ # | \$ or backticks)" ;;
esac
if [ "${GUI_LOGIN_BRANDING}" = "1" ] && [ ! -f "${LOGO_SOURCE_DIR}/gui/durg-login.css" ]; then
	die $LINENO "GUI_LOGIN_BRANDING=1 needs ${LOGO_SOURCE_DIR}/gui/durg-login.css (kit: durg-assets/gui/)"
fi
if [ "${GUI_LOCAL_HELP}" = "1" ] && [ ! -f "${LOGO_SOURCE_DIR}/help/index.html" ]; then
	die $LINENO "GUI_LOCAL_HELP=1 needs ${LOGO_SOURCE_DIR}/help/index.html (kit: durg-assets/help/)"
fi
# Every asset file the enabled features read, checked now so that a stale
# or partial assets folder is reported at once and in full, not hours into
# the build one file at a time.
_miss=""
_need_asset() { [ -f "${LOGO_SOURCE_DIR}/$1" ] || _miss="${_miss}
    ${LOGO_SOURCE_DIR}/$1"; }
[ "${GUI_MENU_NAMES}" = "1" ] && _need_asset gui/menu-names.map
if [ "${GUI_THEME_DURGFW}" = "1" ]; then
	for _a in light-colors.scss dark-colors.scss overlay.scss overlay-dark.scss; do _need_asset "theme/${_a}"; done
	if [ "${GUI_THEME_FONT}" = "1" ]; then
		for _a in overlay-font.scss fonts/Inter-Regular.woff fonts/Inter-SemiBold.woff fonts/Inter-Bold.woff fonts/LICENSE.Inter.txt; do _need_asset "theme/${_a}"; done
	fi
	if [ "${GUI_THEME_LAYOUT}" = "1" ]; then
		for _a in overlay-layout.scss overlay-layout-dark.scss; do _need_asset "theme/${_a}"; done
	fi
	if [ "${GUI_THEME_PATTERNS}" = "1" ]; then
		for _a in overlay-patterns.scss overlay-patterns-dark.scss; do _need_asset "theme/${_a}"; done
	fi
	if [ "${GUI_THEME_ICONS}" = "1" ]; then
		for _a in icons.scss LICENSE.MaterialDesignIcons.txt; do _need_asset "theme/${_a}"; done
	fi
fi
if [ -n "${_miss}" ]; then
	die $LINENO "these asset files are missing - copy the whole durg-assets/ folder from the current kit over ${LOGO_SOURCE_DIR}:${_miss}"
fi
if [ -n "${DURG_CRASH_URL}" ]; then
	printf '%s' "${DURG_CRASH_URL}" | grep -qE '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$' \
		|| die $LINENO "DURG_CRASH_URL must be an https:// URL without spaces, quotes or a query string"
fi
if [ -n "${BRAND_ALLOWLIST}" ] && [ ! -f "${BRAND_ALLOWLIST}" ]; then
	die $LINENO "BRAND_ALLOWLIST ${BRAND_ALLOWLIST} not found"
fi
if [ "${DPI_APPCONTROL}" = "1" ]; then
	printf '%s' "${DPI_RULES_URL}" | grep -qE '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?/$' \
		|| die $LINENO "DPI_RULES_URL must be an https:// directory URL ending with /"
	if [ "${PLUGIN_STRATEGY}" = "B" ] && [ "${_dpi_url_default}" = "1" ]; then
		die $LINENO "Strategy B has no DURG-FW mirror: set DPI_RULES_URL to the https:// directory that will serve ${DPI_RULES_FILE}"
	fi
	[ -f "${LOGO_SOURCE_DIR}/dpi/${DPI_RULES_FILE}" ] \
		|| die $LINENO "DPI_APPCONTROL=1 needs ${LOGO_SOURCE_DIR}/dpi/${DPI_RULES_FILE} (kit: durg-assets/dpi/)"
	if ! _dpi_err="$(dpi_rules_check "${LOGO_SOURCE_DIR}/dpi/${DPI_RULES_FILE}")"; then
		printf '%s\n' "${_dpi_err}" | head -n 10
		die $LINENO "${LOGO_SOURCE_DIR}/dpi/${DPI_RULES_FILE} has invalid rules (lines above)"
	fi
fi
# ---- data loss prevention (kit .31)
case "${DLP_RULES}" in 0|1) ;; *) die $LINENO "DLP_RULES must be 0 or 1" ;; esac
case "${DLP_CLAMAV}" in 0|1) ;; *) die $LINENO "DLP_CLAMAV must be 0 or 1" ;; esac
case "${DLP_TEST}" in 0|1|warn) ;; *) die $LINENO "DLP_TEST must be 1, warn or 0" ;; esac
if [ "${DLP_RULES}" = "1" ] || [ "${DLP_CLAMAV}" = "1" ]; then
	case "${DLP_KIT_DIR}" in
	''|*[!A-Za-z0-9._/+-]*) die $LINENO "DLP_KIT_DIR '${DLP_KIT_DIR}' must be a path without spaces or special characters" ;;
	esac
	[ -d "${DLP_KIT_DIR}" ] || die $LINENO "DLP_KIT_DIR ${DLP_KIT_DIR} not found (unpack durg-dlp-kit there)"
fi
if [ "${DLP_CLAMAV}" = "1" ]; then
	case " ${EXTRA_PLUGINS} " in
	*" os-clamav "*) ;;
	*) die $LINENO "DLP_CLAMAV=1 needs os-clamav in EXTRA_PLUGINS (c-icap and Rspamd use ClamAV to apply the markings signatures)" ;;
	esac
	[ -f "${DLP_KIT_DIR}/clamav/${DLP_YARA_FILE}" ] \
		|| die $LINENO "DLP_CLAMAV=1 needs ${DLP_KIT_DIR}/clamav/${DLP_YARA_FILE}"
	[ "${BUNDLE_SIGNATURES}" = "1" ] \
		|| die $LINENO "DLP_CLAMAV=1 needs BUNDLE_SIGNATURES=1 (the signature bundle puts the file in the image and carries its updates)"
fi
if [ "${DLP_RULES}" = "1" ]; then
	printf '%s' "${DLP_RULES_URL}" | grep -qE '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?/$' \
		|| die $LINENO "DLP_RULES_URL must be an https:// directory URL ending with /"
	if [ "${PLUGIN_STRATEGY}" = "B" ] && [ "${_dlp_url_default}" = "1" ]; then
		die $LINENO "Strategy B has no DURG-FW mirror: set DLP_RULES_URL to the https:// directory that will serve ${DLP_RULES_FILE}"
	fi
	for _z in DLP_SECRET_NET DLP_RESTRICTED_NET DLP_UNCLASS_NET; do
		eval "_zv=\${${_z}}"
		[ -n "${_zv}" ] || die $LINENO "DLP_RULES=1 needs ${_z}: the rules use \$SECRET_NET, \$RESTRICTED_NET and \$UNCLASS_NET and Suricata refuses the whole ruleset when one is undefined"
		dlp_cidr_list_ok "${_zv}" \
			|| die $LINENO "${_z}='${_zv}' is not a list of IPv4/IPv6 CIDRs (comma or space separated, e.g. 10.10.0.0/16)"
	done
	dlp_bytes "${DLP_HTTP_BODY_LIMIT}" >/dev/null || die $LINENO "DLP_HTTP_BODY_LIMIT must look like 32mb, 512kb or 1gb"
	dlp_bytes "${DLP_STREAM_DEPTH}" >/dev/null || die $LINENO "DLP_STREAM_DEPTH must look like 32mb, 512kb or 1gb"
	_dlp_rf="${DLP_KIT_DIR}/rules/${DLP_RULES_FILE}"
	[ -f "${_dlp_rf}" ] || die $LINENO "DLP_RULES=1 needs ${_dlp_rf}"
	[ -f "${DLP_KIT_DIR}/tools/lint-rules.py" ] || die $LINENO "DLP_RULES=1 needs ${DLP_KIT_DIR}/tools/lint-rules.py"
	command -v python3 >/dev/null 2>&1 || die $LINENO "python3 not found (needed for the DLP rule lint)"
	if ! _dlp_err="$(python3 -X utf8 -I "${DLP_KIT_DIR}/tools/lint-rules.py" "${_dlp_rf}" 2>&1)"; then
		printf '%s\n' "${_dlp_err}" | head -n 15
		die $LINENO "${_dlp_rf} fails the kit's lint (lines above)"
	fi
	# the lint prints one summary line; every rule must carry a sid in the DLP range and be an "alert"
	_dlp_n="$(LC_ALL=C grep -cE '^[A-Za-z]' "${_dlp_rf}" || true)"
	[ "${_dlp_n:-0}" -gt 0 ] || die $LINENO "${_dlp_rf} holds no rules"
	_dlp_bad="$(LC_ALL=C grep -E '^[A-Za-z]' "${_dlp_rf}" | LC_ALL=C grep -vE '^alert ' | head -n 1 | cut -c1-60 || true)"
	[ -z "${_dlp_bad}" ] || die $LINENO "${_dlp_rf}: every shipped rule must be an alert, found: ${_dlp_bad}"
	_dlp_sids="$(LC_ALL=C grep -E '^[A-Za-z]' "${_dlp_rf}" | LC_ALL=C grep -o 'sid:[0-9]*' | cut -d: -f2 || true)"
	[ "$(printf '%s\n' "${_dlp_sids}" | grep -c .)" = "${_dlp_n}" ] \
		|| die $LINENO "${_dlp_rf}: ${_dlp_n} rules but $(printf '%s\n' "${_dlp_sids}" | grep -c .) sids"
	_dlp_oor="$(printf '%s\n' "${_dlp_sids}" | awk '$1 < 1900001 || $1 > 1900999 { print $1 }' | head -n 3 | tr '\n' ' ')"
	[ -z "${_dlp_oor}" ] || die $LINENO "${_dlp_rf}: sid(s) outside 1900001-1900999: ${_dlp_oor}"
	_dlp_hl="$(LC_ALL=C grep -E '^[A-Za-z]' "${_dlp_rf}" | LC_ALL=C grep -o 'filesha256:[^;]*' | sort -u | tr '\n' ' ' | sed 's/ $//' || true)"
	[ "${_dlp_hl}" = "filesha256:${DLP_HASHLIST_FILE}" ] \
		|| die $LINENO "${_dlp_rf} names the hash list '${_dlp_hl}', expected only filesha256:${DLP_HASHLIST_FILE}"
	# variables: every $NAME the rules use in the address fields must be defined by the template
	_dlp_vars="$(LC_ALL=C grep -E '^[A-Za-z]' "${_dlp_rf}" | LC_ALL=C grep -oE '\$[A-Z_]+_NET' | sort -u | tr '\n' ' ' | sed 's/ $//' || true)"
	for _v in ${_dlp_vars}; do
		case "${_v}" in '$HOME_NET'|'$EXTERNAL_NET'|'$SECRET_NET'|'$RESTRICTED_NET'|'$UNCLASS_NET') ;; *) die $LINENO "${_dlp_rf} uses ${_v}, which no setting defines" ;; esac
	done
fi
if [ -n "${SURICATA_MIN_VERSION}" ]; then
	printf '%s' "${SURICATA_MIN_VERSION}" | grep -qE '^[0-9]+(\.[0-9]+)*$' \
		|| die $LINENO "SURICATA_MIN_VERSION must look like 8.0.7 (or be empty)"
fi
case "${REBUILD_PHP}" in 0|1) ;; *) die $LINENO "REBUILD_PHP must be 0 or 1" ;; esac
printf '%s' "${PHP_PORTS_REF}" | grep -qE '^[A-Za-z0-9][A-Za-z0-9._/-]*$' || die $LINENO "PHP_PORTS_REF must be a git branch, tag or commit name"
[ "${REBUILD_PHP}" != "1" ] || [ -n "${PHP_MIN_VERSION}" ] || die $LINENO "REBUILD_PHP=1 needs PHP_MIN_VERSION (the version to rebuild up to)"
if [ -n "${PHP_MIN_VERSION}" ]; then
	printf '%s' "${PHP_MIN_VERSION}" | grep -qE '^[0-9]+(\.[0-9]+)*$' \
		|| die $LINENO "PHP_MIN_VERSION must look like 8.5.12 (or be empty)"
fi
# ---- extended security hardening (kit .27): every value ends up in a shipped
# file or an XML element, so each is checked against a strict pattern first.
for _xv in PKG_PIN_STRICT IMAGE_SIGN SSH_HARDEN AUDITD INTEGRITY_BASELINE LEAST_PRIVILEGE; do
	eval "_xval=\${${_xv}}"
	case "${_xval}" in 0|1) ;; *) die $LINENO "${_xv} must be 0 or 1" ;; esac
done
# ---- signature bundle (kit .28)
for _xv in BUNDLE_SIGNATURES BUNDLE_SURICATA BUNDLE_CLAMAV CLAMAV_FRESHCLAM SIGNATURES_REQUIRED SURICATA_JA4; do
	eval "_xval=\${${_xv}}"
	case "${_xval}" in 0|1) ;; *) die $LINENO "${_xv} must be 0 or 1" ;; esac
done
printf '%s' "${SURICATA_RULESETS}" | grep -qE '^(default|all|[A-Za-z0-9._-]+\.rules( [A-Za-z0-9._-]+\.rules)*)$' \
	|| die $LINENO "SURICATA_RULESETS must be default, all, or space-separated rule file names ending in .rules"
printf '%s' "${BUNDLE_ABUSE_CH}" | grep -qE '^(none|(sslbl|feodo|urlhaus|threatfox)( (sslbl|feodo|urlhaus|threatfox))*)$' \
	|| die $LINENO "BUNDLE_ABUSE_CH must be none or names from: sslbl feodo urlhaus threatfox (space-separated)"
for _x in ${BUNDLE_EXTRA_RULESETS}; do
	case "${_x}" in ptopen|antiphishing|agentic|none) ;; *) die $LINENO "BUNDLE_EXTRA_RULESETS: unknown set '${_x}' (ptopen antiphishing agentic, or none)" ;; esac
done
case " ${BUNDLE_EXTRA_RULESETS} " in
*" ptopen "*)
	if [ "${BUNDLE_SIGNATURES}" = "1" ] && [ "${BUNDLE_SURICATA}" = "1" ] \
		&& [ ! -f "${SIGNATURE_SRC_DIR:-/nonexistent}/ptopen.rules.tar.gz" ] && [ ! -f "${SIGNATURE_SRC_DIR:-/nonexistent}/ptopen.tar.gz" ]; then
		[ -n "${EXTRA_RULESETS_DIR}" ] && [ -f "${EXTRA_RULESETS_DIR}/ptopen.rules.tar.gz" ] \
			|| die $LINENO "BUNDLE_EXTRA_RULESETS has ptopen: download https://ptrules.com/files/ptopen.rules.tar.gz in a browser, put it in a directory and set EXTRA_RULESETS_DIR to it (or remove ptopen)"
	fi ;;
esac
if [ -n "${ABUSE_CH_TOKEN_FILE}" ]; then
	[ -r "${ABUSE_CH_TOKEN_FILE}" ] || die $LINENO "ABUSE_CH_TOKEN_FILE ${ABUSE_CH_TOKEN_FILE} is not readable"
fi
case " ${BUNDLE_ABUSE_CH} " in
*" urlhaus "*|*" threatfox "*)
	if [ "${BUNDLE_SIGNATURES}" = "1" ] && [ "${BUNDLE_SURICATA}" = "1" ] && [ -z "${ABUSE_CH_TOKEN_FILE}" ] && [ -z "${SIGNATURE_SRC_DIR}" ]; then
		die $LINENO "BUNDLE_ABUSE_CH names urlhaus/threatfox, which need a free abuse.ch Auth-Key: set ABUSE_CH_TOKEN_FILE, or use \"sslbl feodo\""
	fi ;;
esac
if [ -n "${RULES_MIRROR_URL}" ]; then
	printf '%s' "${RULES_MIRROR_URL}" | grep -qE '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?/$' \
		|| die $LINENO "RULES_MIRROR_URL must be an https:// directory URL ending with /"
fi
if [ -n "${SURICATA_MIRROR_URL}" ]; then
	printf '%s' "${SURICATA_MIRROR_URL}" | grep -qE '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?/$' \
		|| die $LINENO "SURICATA_MIRROR_URL must be an https:// directory URL ending with /"
fi
if [ -n "${CLAMAV_MIRROR}" ]; then
	printf '%s' "${CLAMAV_MIRROR}" | grep -qE '^(https://)?[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$' \
		|| die $LINENO "CLAMAV_MIRROR must be a host name or an https:// URL"
fi
if [ -n "${SIGNATURE_SRC_DIR}" ]; then
	[ -d "${SIGNATURE_SRC_DIR}" ] || die $LINENO "SIGNATURE_SRC_DIR ${SIGNATURE_SRC_DIR} is not a directory"
	printf '%s' "${SIGNATURE_SRC_DIR}" | grep -qE '^/[A-Za-z0-9._/-]+$' || die $LINENO "SIGNATURE_SRC_DIR must be an absolute path without spaces"
fi
if [ "${BUNDLE_SIGNATURES}" = "1" ]; then
	[ -f "${SIGPACK_SCRIPT}" ] || die $LINENO "BUNDLE_SIGNATURES=1 needs ${SIGPACK_SCRIPT} - put durg-sigpack.sh next to this script, or set BUNDLE_SIGNATURES=0"
	_skit="$(sed -n 's/^KIT_VERSION="\(.*\)"$/\1/p' "${SIGPACK_SCRIPT}" | head -n 1)"
	[ "${_skit}" = "${DURG_KIT_VERSION}" ] || die $LINENO "${SIGPACK_SCRIPT} is from kit ${_skit:-unknown}, this script is ${DURG_KIT_VERSION} - copy the matching durg-sigpack.sh"
fi
printf '%s' "${MODULE_BLACKLIST_EXTRA}" | grep -qE '^([A-Za-z0-9_]+( [A-Za-z0-9_]+)*)?$' \
	|| die $LINENO "MODULE_BLACKLIST_EXTRA must be space-separated kernel module names (letters, digits, _)"
if [ -n "${MGMT_IFACES}" ]; then
	printf '%s' "${MGMT_IFACES}" | grep -qE '^(wan|lan)(,(wan|lan))*$' \
		|| die $LINENO "MGMT_IFACES must be wan, lan or wan,lan - only those exist in the shipped configuration (an interface that does not exist yet would leave the GUI unreachable); assign others at commissioning"
fi
if [ -n "${MGMT_CONN_RATE}" ]; then
	printf '%s' "${MGMT_CONN_RATE}" | grep -qE '^[0-9]{1,4}/[0-9]{1,3}$' \
		|| die $LINENO "MGMT_CONN_RATE must look like 60/10 (connections/seconds) or be empty"
fi
printf '%s' "${MGMT_BLOCK_MINUTES}" | grep -qE '^[0-9]{1,4}$' && [ "${MGMT_BLOCK_MINUTES}" -ge 1 ] && [ "${MGMT_BLOCK_MINUTES}" -le 1440 ] \
	|| die $LINENO "MGMT_BLOCK_MINUTES must be a whole number of minutes from 1 to 1440"
printf '%s' "${MGMT_SCAN_MAX_HOURS}" | grep -qE '^[0-9]{1,2}$' && [ "${MGMT_SCAN_MAX_HOURS}" -ge 1 ] && [ "${MGMT_SCAN_MAX_HOURS}" -le 72 ] \
	|| die $LINENO "MGMT_SCAN_MAX_HOURS must be a whole number of hours from 1 to 72"
[ "${MGMT_RATE_TOOL}" = "0" ] || [ "${MGMT_RATE_TOOL}" = "1" ] || die $LINENO "MGMT_RATE_TOOL must be 0 or 1"
if [ "${GUI_LOGIN_CAPTCHA}" = "1" ] && [ "${MGMT_RATE_TOOL}" != "1" ]; then
	die $LINENO "GUI_LOGIN_CAPTCHA=1 needs MGMT_RATE_TOOL=1 (durg-captcha is the break-glass switch for the captcha)"
fi
[ "${GUI_THEME_DURGFW}" = "0" ] || [ "${GUI_THEME_DURGFW}" = "1" ] || die $LINENO "GUI_THEME_DURGFW must be 0 or 1"
[ "${GUI_THEME_FONT}" = "0" ] || [ "${GUI_THEME_FONT}" = "1" ] || die $LINENO "GUI_THEME_FONT must be 0 or 1"
[ "${GUI_THEME_LAYOUT}" = "0" ] || [ "${GUI_THEME_LAYOUT}" = "1" ] || die $LINENO "GUI_THEME_LAYOUT must be 0 or 1"
if [ "${GUI_THEME_FONT}" = "1" ] && [ "${GUI_THEME_DURGFW}" != "1" ]; then
	die $LINENO "GUI_THEME_FONT=1 needs GUI_THEME_DURGFW=1"
fi
if [ "${GUI_THEME_LAYOUT}" = "1" ] && [ "${GUI_THEME_DURGFW}" != "1" ]; then
	die $LINENO "GUI_THEME_LAYOUT=1 needs GUI_THEME_DURGFW=1"
fi
[ "${GUI_THEME_ICONS}" = "0" ] || [ "${GUI_THEME_ICONS}" = "1" ] || die $LINENO "GUI_THEME_ICONS must be 0 or 1"
[ "${GUI_THEME_PATTERNS}" = "0" ] || [ "${GUI_THEME_PATTERNS}" = "1" ] || die $LINENO "GUI_THEME_PATTERNS must be 0 or 1"
[ "${GUI_MENU_NAMES}" = "0" ] || [ "${GUI_MENU_NAMES}" = "1" ] || die $LINENO "GUI_MENU_NAMES must be 0 or 1"
[ "${GUI_PRUNE_LANGUAGES}" = "0" ] || [ "${GUI_PRUNE_LANGUAGES}" = "1" ] || die $LINENO "GUI_PRUNE_LANGUAGES must be 0 or 1"
[ "${ASLR_AUDIT}" = "0" ] || [ "${ASLR_AUDIT}" = "1" ] || die $LINENO "ASLR_AUDIT must be 0 or 1"
[ "${ASLR_AUDIT_STRICT}" = "0" ] || [ "${ASLR_AUDIT_STRICT}" = "1" ] || die $LINENO "ASLR_AUDIT_STRICT must be 0 or 1"
if [ "${ASLR_AUDIT_STRICT}" = "1" ] && [ "${ASLR_AUDIT}" != "1" ]; then
	die $LINENO "ASLR_AUDIT_STRICT=1 needs ASLR_AUDIT=1"
fi
if [ "${ASLR_AUDIT}" = "1" ]; then
	[ -f "${ASLR_SCRIPT}" ] || die $LINENO "ASLR_AUDIT=1 needs ${ASLR_SCRIPT} - put durg-aslr-audit.sh next to this script, or set ASLR_AUDIT=0"
	_akit="$(sed -n 's/^KIT_VERSION="\(.*\)"$/\1/p' "${ASLR_SCRIPT}" | head -n 1)"
	[ "${_akit}" = "${DURG_KIT_VERSION}" ] || die $LINENO "${ASLR_SCRIPT} is from kit ${_akit:-unknown}, this script is ${DURG_KIT_VERSION} - copy the matching durg-aslr-audit.sh"
fi
[ "${HARDEN_PORTS}" = "0" ] || [ "${HARDEN_PORTS}" = "1" ] || die $LINENO "HARDEN_PORTS must be 0 or 1"
[ "${HARDEN_PORTS_STRICT}" = "0" ] || [ "${HARDEN_PORTS_STRICT}" = "1" ] || die $LINENO "HARDEN_PORTS_STRICT must be 0 or 1"
if [ "${HARDEN_PORTS}" = "1" ]; then
	[ -f "${ASLR_SCRIPT}" ] || die $LINENO "HARDEN_PORTS=1 checks the rebuilt packages with ${ASLR_SCRIPT} - put durg-aslr-audit.sh next to this script"
	command -v readelf >/dev/null 2>&1 || die $LINENO "HARDEN_PORTS=1 needs readelf (FreeBSD base)"
	for _p in ${HARDEN_PORTS_LIST}; do
		printf '%s' "${_p}" | grep -qE '^[A-Za-z0-9][A-Za-z0-9_.+-]*$' || die $LINENO "HARDEN_PORTS_LIST: invalid package name '${_p}'"
	done
	for _r in ${HARDEN_PORTS_REFS}; do
		printf '%s' "${_r}" | grep -qE '^[a-z0-9_-]+/[A-Za-z0-9_.+-]+=[0-9a-f]{7,40}$' || die $LINENO "HARDEN_PORTS_REFS: use origin=commit, got '${_r}'"
	done
	for _r in ${SECURITY_PORTS_REFS}; do
		printf '%s' "${_r}" | grep -qE '^[a-z0-9_-]+/[A-Za-z0-9_.+-]+=[0-9a-f]{7,40}$' || die $LINENO "SECURITY_PORTS_REFS: use origin=commit, got '${_r}'"
	done
fi
[ -z "${SECURITY_PORTS_REFS}" ] || [ "${HARDEN_PORTS}" = "1" ] || die $LINENO "SECURITY_PORTS_REFS needs HARDEN_PORTS=1 (the packages are rebuilt in the hardened rebuild)"
case "${GUI_TLS_POLICY}" in upstream|intermediate|modern|nist) ;; *) die $LINENO "GUI_TLS_POLICY must be upstream, intermediate, modern or nist" ;; esac
[ "${GUI_PHP_PATHINFO_OFF}" = "0" ] || [ "${GUI_PHP_PATHINFO_OFF}" = "1" ] || die $LINENO "GUI_PHP_PATHINFO_OFF must be 0 or 1"
[ "${PLUGINS_OFF_FIRST_BOOT}" = "0" ] || [ "${PLUGINS_OFF_FIRST_BOOT}" = "1" ] || die $LINENO "PLUGINS_OFF_FIRST_BOOT must be 0 or 1"
[ "${MGMT_ALLOWLIST}" = "0" ] || [ "${MGMT_ALLOWLIST}" = "1" ] || die $LINENO "MGMT_ALLOWLIST must be 0 or 1"
if [ "${MGMT_ALLOWLIST}" = "1" ] && [ "${MGMT_RATE_TOOL}" != "1" ]; then
	die $LINENO "MGMT_ALLOWLIST=1 needs MGMT_RATE_TOOL=1 (the allowed sources are managed with durg-ratelimit)"
fi
[ "${VULN_REPORT}" = "0" ] || [ "${VULN_REPORT}" = "1" ] || die $LINENO "VULN_REPORT must be 0 or 1"
case "${VULN_DB_MAX_AGE_DAYS}" in ''|*[!0-9]*) die $LINENO "VULN_DB_MAX_AGE_DAYS must be a whole number of days (0 = never stale)" ;; esac
if [ "${VULN_REPORT}" = "1" ]; then
	# Report only: a missing database or tool is a warning here and a line in the report, never a failure
	[ -n "${VULN_DB}" ] || VULN_DB="/var/db/pkg/vuln.xml"
	if [ ! -s "${VULN_DB}" ]; then
		warn "VULN_REPORT=1 but ${VULN_DB} is missing or empty - the report will say 'no vulnerability database'. Copy a vuln.xml here (made with 'pkg audit -F' on a connected machine) and set VULN_DB"
	fi
fi
if [ "${GUI_PRUNE_LANGUAGES}" = "1" ] && [ "${GUI_ENGLISH_ONLY}" != "1" ]; then
	die $LINENO "GUI_PRUNE_LANGUAGES=1 needs GUI_ENGLISH_ONLY=1 (removing catalogs while the GUI still offers the languages would show raw English)"
fi
if [ "${GUI_MENU_NAMES}" = "1" ] && [ "${GUI_ENGLISH_ONLY}" != "1" ]; then
	die $LINENO "GUI_MENU_NAMES=1 needs GUI_ENGLISH_ONLY=1 (the new names are an en_US catalog; other languages would keep the old names)"
fi
if [ "${GUI_THEME_ICONS}" = "1" ] && [ "${GUI_THEME_DURGFW}" != "1" ]; then
	die $LINENO "GUI_THEME_ICONS=1 needs GUI_THEME_DURGFW=1"
fi
if [ "${GUI_THEME_PATTERNS}" = "1" ] && [ "${GUI_THEME_DURGFW}" != "1" ]; then
	die $LINENO "GUI_THEME_PATTERNS=1 needs GUI_THEME_DURGFW=1"
fi
printf '%s' "${GUI_MAX_UPLOAD_MB}" | grep -qE '^[0-9]{1,3}$' && [ "${GUI_MAX_UPLOAD_MB}" -le 200 ] \
	|| die $LINENO "GUI_MAX_UPLOAD_MB must be a whole number from 0 to 200"
[ "${GUI_HTTP_REDIRECT}" = "0" ] || [ "${GUI_HTTP_REDIRECT}" = "1" ] || die $LINENO "GUI_HTTP_REDIRECT must be 0 or 1"
[ "${GUI_CAPTIVE_TEMPLATE_UPLOAD}" = "0" ] || [ "${GUI_CAPTIVE_TEMPLATE_UPLOAD}" = "1" ] || die $LINENO "GUI_CAPTIVE_TEMPLATE_UPLOAD must be 0 or 1"
[ "${GUI_UPLOAD_GUARDS}" = "0" ] || [ "${GUI_UPLOAD_GUARDS}" = "1" ] || die $LINENO "GUI_UPLOAD_GUARDS must be 0 or 1"
[ "${GUI_API_STRICT_BODY}" = "0" ] || [ "${GUI_API_STRICT_BODY}" = "1" ] || die $LINENO "GUI_API_STRICT_BODY must be 0 or 1"
[ "${GUI_SQUID_TEMPLATE_UPLOAD}" = "0" ] || [ "${GUI_SQUID_TEMPLATE_UPLOAD}" = "1" ] || die $LINENO "GUI_SQUID_TEMPLATE_UPLOAD must be 0 or 1"
case "${GUI_REQUEST_GUARD}" in 0|1) ;; *) die $LINENO "GUI_REQUEST_GUARD must be 0 or 1" ;; esac
if [ "${GUI_SQUID_TEMPLATE_UPLOAD}" = "0" ] && [ "${PLUGIN_STRATEGY}" = "B" ]; then
	warn "GUI_SQUID_TEMPLATE_UPLOAD=0 cannot be applied with PLUGIN_STRATEGY=B (upstream plugin packages are not patched): the Web Proxy error-page template upload stays as upstream"
fi
_ug_num() { printf '%s' "$2" | grep -qE '^[0-9]{1,6}$' && [ "$2" -ge "$3" ] && [ "$2" -le "$4" ] || die "$1" "$5 must be a whole number from $3 to $4"; }
_ug_num $LINENO "${GUI_UPLOAD_CSV_MAX_KB}" 64 20480 GUI_UPLOAD_CSV_MAX_KB
_ug_num $LINENO "${GUI_UPLOAD_CSV_MAX_ROWS}" 100 200000 GUI_UPLOAD_CSV_MAX_ROWS
_ug_num $LINENO "${GUI_LOGO_MAX_KB}" 16 4096 GUI_LOGO_MAX_KB
_ug_num $LINENO "${GUI_LOGO_MAX_PIXELS}" 16 4096 GUI_LOGO_MAX_PIXELS
if [ "${GUI_UPLOAD_GUARDS}" = "1" ] && { [ "${GUI_HARDEN_PICTURE}" != "1" ] || [ "${GUI_HARDEN_UPLOADS}" != "1" ]; }; then
	die $LINENO "GUI_UPLOAD_GUARDS=1 needs GUI_HARDEN_PICTURE=1 and GUI_HARDEN_UPLOADS=1 (it builds on them)"
fi
if [ -n "${GUI_HTTP_REDIRECT_HOST}" ]; then
	[ "${GUI_HTTP_REDIRECT}" = "1" ] || die $LINENO "GUI_HTTP_REDIRECT_HOST needs GUI_HTTP_REDIRECT=1"
	if printf '%s' "${GUI_HTTP_REDIRECT_HOST}" | grep -q ':'; then
		printf '%s' "${GUI_HTTP_REDIRECT_HOST}" | grep -qE '^[0-9A-Fa-f:]+$' \
			|| die $LINENO "GUI_HTTP_REDIRECT_HOST: '${GUI_HTTP_REDIRECT_HOST}' is not a host name or IP address (IPv6 without brackets)"
	else
		printf '%s' "${GUI_HTTP_REDIRECT_HOST}" | grep -qE '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$' \
			|| die $LINENO "GUI_HTTP_REDIRECT_HOST: '${GUI_HTTP_REDIRECT_HOST}' is not a host name or IP address"
	fi
fi
MGMT_RATE_EXEMPT="$(printf '%s' "${MGMT_RATE_EXEMPT}" | tr -s ' \t,' ',,,' | sed 's/^,//; s/,$//')"
if [ -n "${MGMT_RATE_EXEMPT}" ]; then
	printf '%s\n' "${MGMT_RATE_EXEMPT}" | tr ',' '\n' | while IFS= read -r _ex; do
		printf '%s' "${_ex}" | grep -qE '^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$' \
			|| { echo "MGMT_RATE_EXEMPT: '${_ex}' is not an IP address or network" >&2; exit 1; }
	done || die $LINENO "MGMT_RATE_EXEMPT must be a comma or space separated list of IP addresses or CIDR networks"
fi
if [ -n "${SYSLOG_TLS_HOST}" ]; then
	printf '%s' "${SYSLOG_TLS_HOST}" | grep -qE '^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$' \
		|| die $LINENO "SYSLOG_TLS_HOST must be a host name or IPv4 address (letters, digits, dot, hyphen)"
	printf '%s' "${SYSLOG_TLS_PORT}" | grep -qE '^[0-9]{1,5}$' && [ "${SYSLOG_TLS_PORT}" -ge 1 ] && [ "${SYSLOG_TLS_PORT}" -le 65535 ] \
		|| die $LINENO "SYSLOG_TLS_PORT must be a port number 1-65535"
	printf '%s' "${SYSLOG_TLS_FACILITY}" | grep -qE '^(kern|user|mail|daemon|auth|syslog|lpr|news|uucp|cron|authpriv|ftp|ntp|security|console|local[0-7])(,(kern|user|mail|daemon|auth|syslog|lpr|news|uucp|cron|authpriv|ftp|ntp|security|console|local[0-7]))*$' \
		|| die $LINENO "SYSLOG_TLS_FACILITY must be a comma-separated list of syslog facilities, e.g. auth,authpriv,security"
fi
if [ -n "${IMAGE_SIGN_KEY}" ]; then
	[ "${IMAGE_SIGN}" = "1" ] || die $LINENO "IMAGE_SIGN_KEY is set but IMAGE_SIGN=0"
	[ -f "${IMAGE_SIGN_KEY}" ] || die $LINENO "IMAGE_SIGN_KEY ${IMAGE_SIGN_KEY} does not exist"
	grep -q 'PRIVATE KEY' "${IMAGE_SIGN_KEY}" || die $LINENO "IMAGE_SIGN_KEY is not a PEM private key"
	grep -q 'ENCRYPTED' "${IMAGE_SIGN_KEY}" \
		&& die $LINENO "IMAGE_SIGN_KEY is passphrase-protected and the build cannot prompt for it. Leave IMAGE_SIGN_KEY empty and sign the manifest on the offline machine (the build prints the command)"
fi
if [ -n "${IMAGE_SIGN_PUBKEY}" ]; then
	[ -f "${IMAGE_SIGN_PUBKEY}" ] || die $LINENO "IMAGE_SIGN_PUBKEY ${IMAGE_SIGN_PUBKEY} does not exist"
	grep -q 'PUBLIC KEY' "${IMAGE_SIGN_PUBKEY}" || die $LINENO "IMAGE_SIGN_PUBKEY is not a PEM public key"
fi
if [ "${DPI_NDPI}" = "1" ]; then
	if [ -z "${DPI_NDPI_PERMISSION}" ]; then
		die $LINENO "DPI_NDPI=1 needs DPI_NDPI_PERMISSION: a reference to ntop's written permission (it goes into the legal notices with the credits)"
	fi
	case "${DPI_NDPI_PERMISSION}" in
		*'<'*|*'>'*|*'&'*|*'"'*|*'`'*|*'$'*|*'\'*) die $LINENO "DPI_NDPI_PERMISSION must be plain text" ;;
	esac
	[ "${PLUGIN_STRATEGY}" = "A" ] \
		|| die $LINENO "DPI_NDPI needs Strategy A: the rebuilt suricata package must come from your mirror"
	[ "${DPI_APPCONTROL}" = "1" ] \
		|| die $LINENO "DPI_NDPI needs DPI_APPCONTROL=1 (the nDPI rules are published with the application-control ruleset)"
	printf '%s' "${DPI_NDPI_VERSION}" | grep -qE '^4\.[0-9]+$' \
		|| die $LINENO "DPI_NDPI_VERSION must be a 4.x release such as 4.12: the plugin in Suricata 8.0 does not build against nDPI 5 or later"
	if [ -n "${DPI_NDPI_SHA256}" ]; then
		printf '%s' "${DPI_NDPI_SHA256}" | grep -qE '^[0-9a-f]{64}$' \
			|| die $LINENO "DPI_NDPI_SHA256 must be 64 lower-case hex characters"
	fi
	[ -f "${LOGO_SOURCE_DIR}/dpi/${DPI_NDPI_RULES_FILE}" ] \
		|| die $LINENO "DPI_NDPI=1 needs ${LOGO_SOURCE_DIR}/dpi/${DPI_NDPI_RULES_FILE} (kit: durg-assets/dpi/)"
	cat "${LOGO_SOURCE_DIR}/dpi/${DPI_RULES_FILE}" "${LOGO_SOURCE_DIR}/dpi/${DPI_NDPI_RULES_FILE}" > "${CACHE_DIR}/dpi-all.rules"
	if ! _dpi_err="$(dpi_rules_check "${CACHE_DIR}/dpi-all.rules")"; then
		printf '%s\n' "${_dpi_err}" | head -n 10
		die $LINENO "the rules files in ${LOGO_SOURCE_DIR}/dpi/ are invalid together (lines above count across both files)"
	fi
fi
if [ "${PLUGIN_STRATEGY}" = "B" ] && [ "${INSTALLER_BRANDING}" = "1" ]; then
	warn "Strategy B: upstream updates can replace the DURG-FW installer package on installed firewalls"
fi

if [ "${PLUGIN_STRATEGY}" = "A" ]; then
	if [ -z "${SIGNING_PUBKEY}" ] || [ ! -f "${SIGNING_PUBKEY}" ]; then
		warn "Strategy A without SIGNING_PUBKEY: installed systems will NOT trust your mirror."
		warn "Create the key pair on a separate signing machine and copy only the public key here."
	fi
fi
if [ -n "${SIGNING_PRIVKEY}" ]; then
	[ -f "${SIGNING_PRIVKEY}" ] || die $LINENO "SIGNING_PRIVKEY ${SIGNING_PRIVKEY} not found"
	[ -f "${SIGNING_PUBKEY}" ]  || die $LINENO "SIGNING_PRIVKEY needs SIGNING_PUBKEY as well"
	case "${SIGNING_PRIVKEY}${SIGNING_PUBKEY}" in *' '*) die $LINENO "Key paths must not contain spaces" ;; esac
fi
if [ "${PLUGIN_STRATEGY}" = "B" ] && [ "${RENAME_CORE_PACKAGE}" = "1" ]; then
	warn "RENAME_CORE_PACKAGE=1 with Strategy B: upstream plugins may not install cleanly"
fi
if [ -n "${ZFS_SNAPSHOT_DATASET}" ]; then
	zfs list -H -o name "${ZFS_SNAPSHOT_DATASET}" >/dev/null 2>&1 \
		|| die $LINENO "ZFS dataset ${ZFS_SNAPSHOT_DATASET} not found"
fi

cat <<EOF

  Resolved settings
  -----------------
  Product          : ${NEW_NAME_NOSPACE}; GUI footer: (c) ${DURG_COPYRIGHT_YEARS} ${DURG_COMPANY}
  Upstream release : OPNsense ${OPN_RELEASE} (core ${CORE_REF}), series ${OPN_SERIES}
  DURG revision    : ${DURG_REVISION}
  Plugins          : Strategy ${PLUGIN_STRATEGY}, scope ${PLUGINS_SCOPE}, pre-install: ${EXTRA_PLUGINS:-none}
  Mirror           : $( [ "${PLUGIN_STRATEGY}" = "A" ] && echo "https://${PKG_MIRROR_HOST}" || echo "https://${UPSTREAM_PKG_HOST} (upstream)" )
  Signing key      : public ${SIGNING_PUBKEY:-none}; private ${SIGNING_PRIVKEY:-not on this host}
  Packages set     : ${PACKAGES_SOURCE}; base/kernel: $( [ "${BUILD_BASE}" = "1" ] && echo compiled || echo prefetched )
  Kernel           : $( [ "${CUSTOM_KERNEL}" = "1" ] && echo "${KERNEL_IDENT} (${KERNEL_EXTRA:-no extras})" || echo upstream ); kernel banner ${KERNEL_BANNER}; loader banner ${LOADER_BANNER}
  Boot menu        : ${BOOT_TITLE} (artwork ${BOOT_GFX}, timeout ${AUTOBOOT_DELAY:-upstream})
  Images / console : build [${IMAGE_TYPES}]; dual console ${CONSOLE_DUAL} ($( [ "${CONSOLE_DUAL}" = "1" ] && { [ "${CONSOLE_MODE}" = "bios" ] && echo "comconsole,vidconsole" || echo "comconsole,efi"; } || echo "video only" ) @ ${CONSOLE_SPEED}, ${CONSOLE_MODE})
  Firmware         : core package $( [ "${RENAME_CORE_PACKAGE}" = "1" ] && echo "${CORE_PKG_NAME}" || echo opnsense ); repository $( [ "${RENAME_PKG_REPO}" = "1" ] && echo "${PKG_REPO_ID}" || echo OPNsense )
  GUI / hardening  : remove Help ${GUI_REMOVE_HELP}, remove License ${GUI_REMOVE_LICENSE}; security baseline ${HARDENING}
  Installer / GUI  : installer ${INSTALLER_BRANDING}, login page ${GUI_LOGIN_BRANDING}, local manual ${GUI_LOCAL_HELP}, string cleanup ${STRINGS_CLEANUP}
  Crash reports    : ${DURG_CRASH_URL:-sending disabled}
  DPI              : app control ${DPI_APPCONTROL} (${DPI_RULES_URL}${DPI_RULES_FILE}), ntopng ${DPI_NTOPNG}, Suricata >= ${SURICATA_MIN_VERSION:-any}
  nDPI plugin      : ${DPI_NDPI} (nDPI ${DPI_NDPI_VERSION} by ntop${DPI_NDPI_PERMISSION:+; permission: ${DPI_NDPI_PERMISSION}})
  DLP              : Suricata rules ${DLP_RULES}$( [ "${DLP_RULES}" = "1" ] && echo " (${DLP_RULES_URL}${DLP_RULES_FILE}; zones secret [$(dlp_csv "${DLP_SECRET_NET}")] restricted [$(dlp_csv "${DLP_RESTRICTED_NET}")] unclassified [$(dlp_csv "${DLP_UNCLASS_NET}")]; http body ${DLP_HTTP_BODY_LIMIT}, stream depth ${DLP_STREAM_DEPTH})" ), ClamAV markings ${DLP_CLAMAV}, tests ${DLP_TEST}
  Assets           : ${LOGO_SOURCE_DIR}
  Log              : ${LOGFILE}

EOF

[ -n "${DURG_DEFAULT_PASSWORD}" ] || die $LINENO "DURG_DEFAULT_PASSWORD must not be empty"
case "${GUI_ASSET_RENAME}" in 0|1) ;; *) die $LINENO "GUI_ASSET_RENAME must be 0 or 1" ;; esac
case "${GUI_HIDE_LIB_VERSIONS}" in 0|1) ;; *) die $LINENO "GUI_HIDE_LIB_VERSIONS must be 0 or 1" ;; esac
if [ "${GUI_HIDE_LIB_VERSIONS}" = "1" ]; then
	command -v perl >/dev/null 2>&1 || die $LINENO "perl not found - GUI_HIDE_LIB_VERSIONS=1 needs it for durg-asset-versions.pl (pkg install perl5)"
	[ -f "${ASSETVER_SCRIPT}" ] || die $LINENO "${ASSETVER_SCRIPT} not found - put it next to this script"
	_avv="$(sed -n 's|^# KIT_VERSION="\(.*\)"$|\1|p' "${ASSETVER_SCRIPT}" | head -n 1)"
	[ "${_avv}" = "${DURG_KIT_VERSION}" ] || die $LINENO "${ASSETVER_SCRIPT} is from kit ${_avv:-unknown}, this script is ${DURG_KIT_VERSION}"
	perl -c "${ASSETVER_SCRIPT}" >/dev/null 2>&1 || die $LINENO "${ASSETVER_SCRIPT} does not compile (perl -c)"
fi
case "${HIDE_SERVICE_VERSIONS}" in 0|1) ;; *) die $LINENO "HIDE_SERVICE_VERSIONS must be 0 or 1" ;; esac
case "${GUI_DISPLAY_ERRORS}" in 0|1) ;; *) die $LINENO "GUI_DISPLAY_ERRORS must be 0 or 1" ;; esac
if [ "${HIDE_SERVICE_VERSIONS}" = "1" ]; then
	[ "${HARDEN_PORTS}" = "1" ] || die $LINENO "HIDE_SERVICE_VERSIONS=1 needs HARDEN_PORTS=1 (openssh-portable is rebuilt in that step)"
	case " ${HARDEN_PORTS_LIST} " in *" openssh-portable "*) ;; *) die $LINENO "HIDE_SERVICE_VERSIONS=1 needs openssh-portable in HARDEN_PORTS_LIST" ;; esac
fi
if [ "${GUI_ASSET_RENAME}" = "1" ]; then
	# core's renamed /ui/js and /ui/css files are referenced by plugin pages too: every
	# plugin on the firewall must come from this build (Strategy A, with the string pass)
	[ "${PLUGIN_STRATEGY}" = "A" ] || die $LINENO "GUI_ASSET_RENAME=1 needs PLUGIN_STRATEGY=A (upstream plugin packages still load /ui/js/opnsense*.js) - or set GUI_ASSET_RENAME=0"
	[ "${STRINGS_CLEANUP}" = "1" ] || die $LINENO "GUI_ASSET_RENAME=1 needs STRINGS_CLEANUP=1 (the plugin pass commits the plugin changes) - or set GUI_ASSET_RENAME=0"
fi
if [ "${#DURG_DEFAULT_PASSWORD}" -lt 8 ]; then
	warn "DURG_DEFAULT_PASSWORD has only ${#DURG_DEFAULT_PASSWORD} characters - set a new root password during every installation"
fi
case "${FIRMWARE_PAGE}" in full|plugins|off) ;; *) die $LINENO "FIRMWARE_PAGE must be full, plugins or off" ;; esac
printf '%s' "${DURG_TIMEZONE}" | grep -qE '^[A-Za-z_]+(/[A-Za-z0-9_+-]+)*$' \
	|| die $LINENO "DURG_TIMEZONE '${DURG_TIMEZONE}' is not a time zone name such as Asia/Kolkata"
if [ -d /usr/share/zoneinfo ] && [ ! -f "/usr/share/zoneinfo/${DURG_TIMEZONE}" ]; then
	die $LINENO "DURG_TIMEZONE '${DURG_TIMEZONE}' does not exist in /usr/share/zoneinfo"
fi
printf '%s' "${GUI_SESSION_TIMEOUT}" | grep -qE '^[0-9]+$' || die $LINENO "GUI_SESSION_TIMEOUT must be a whole number of minutes (0 = no timeout)"
printf '%s' "${CONSOLE_IDLE_TIMEOUT}" | grep -qE '^[0-9]+$' || die $LINENO "CONSOLE_IDLE_TIMEOUT must be a whole number of minutes (0 = no CLI timeout)"
printf '%s' "${GUI_PW_HASH_COST}" | grep -qE '^[0-9]+$' || die $LINENO "GUI_PW_HASH_COST must be a whole number (bcrypt cost, 10-14)"
{ [ "${GUI_PW_HASH_COST}" -ge 10 ] && [ "${GUI_PW_HASH_COST}" -le 14 ]; } || die $LINENO "GUI_PW_HASH_COST must be between 10 and 14 (bcrypt work factor); 11 is the upstream default"
[ -z "${GUI_PW_MIN_LENGTH}" ] || printf '%s' "${GUI_PW_MIN_LENGTH}" | grep -qE '^[0-9]+$' || die $LINENO "GUI_PW_MIN_LENGTH must be empty or a whole number of characters"
printf '%s' "${CERT_COUNTRY}" | grep -qE '^[A-Z]{2}$' || die $LINENO "CERT_COUNTRY must be a two-letter code such as IN"
for _v in "${CERT_STATE}" "${CERT_CITY}" "${CERT_ORG}"; do
	printf '%s' "${_v}" | grep -qE '^[A-Za-z0-9][A-Za-z0-9 .,()-]{0,63}$' \
		|| die $LINENO "CERT_STATE, CERT_CITY and CERT_ORG: letters, digits, spaces and . , ( ) - only (got '${_v}')"
done
for _u in "${DURG_NEWS_FEED_URL}" "${DURG_APPDETECT_URL}"; do
	[ -z "${_u}" ] && continue
	printf '%s' "${_u}" | grep -qE "^https?://[^\"' \\]+\$" \
		|| die $LINENO "invalid URL '${_u}' (DURG_NEWS_FEED_URL / DURG_APPDETECT_URL: http(s), no quotes, spaces or backslashes)"
done
case "${DURG_AIRGAP}" in 0|1) ;; *) die $LINENO "DURG_AIRGAP must be 0 or 1 (got '${DURG_AIRGAP}')" ;; esac
if [ "${DURG_AIRGAP}" = "1" ] && [ "${DURG_NTP_MODE}" != "airgap" ]; then
	warn "DURG_AIRGAP=1 forces DURG_NTP_MODE=airgap (it was '${DURG_NTP_MODE}')"
	DURG_NTP_MODE="airgap"
fi
case "${DURG_NTP_MODE}" in airgap|online) ;; *) die $LINENO "DURG_NTP_MODE must be airgap or online (got '${DURG_NTP_MODE}')" ;; esac
for _n in ${DURG_NTP_SERVERS}; do
	printf '%s' "${_n}" | grep -qE '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$' \
		|| die $LINENO "DURG_NTP_SERVERS: '${_n}' is not a host name or IPv4 address (IPv6 sources: add them in the GUI)"
	case "${_n}" in *pool.ntp.org) [ "${DURG_NTP_MODE}" = "online" ] || die $LINENO "DURG_NTP_SERVERS names ${_n}: public pools cannot be reached when DURG_NTP_MODE=airgap" ;; esac
done
for _p in "${DURG_NTP_MINPOLL}" "${DURG_NTP_MAXPOLL}"; do
	printf '%s' "${_p}" | grep -qE '^([4-9]|1[0-7])$' || die $LINENO "DURG_NTP_MINPOLL/MAXPOLL must be 4..17 (got '${_p}')"
done
[ "${DURG_NTP_MINPOLL}" -le "${DURG_NTP_MAXPOLL}" ] || die $LINENO "DURG_NTP_MINPOLL (${DURG_NTP_MINPOLL}) is above DURG_NTP_MAXPOLL (${DURG_NTP_MAXPOLL})"
if [ "${DURG_NTP_MODE}" = "airgap" ]; then
	for _n in ${DURG_NTP_SERVERS}; do
		printf '%s' "${_n}" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' \
			|| warn "time source ${_n} is a name: an air-gapped unit has to resolve it through DNS again and again - use its IP address"
	done
elif [ -n "${DURG_NTP_SERVERS}" ] && command -v host >/dev/null 2>&1; then
	for _n in ${DURG_NTP_SERVERS}; do
		host "${_n}" >/dev/null 2>&1 || warn "time server ${_n} does not resolve from this host - check DURG_NTP_SERVERS"
	done
fi
# ---- Air-gap profile and DURG-CMS management (kit .46): settings and audit -----------
# Everything here is a check on the build settings; nothing is changed yet. The air-gap
# audit has one rule: every place a unit would send a request to must be empty (feature off)
# or internal. Names cannot be resolved on the build host, so a name counts as internal only
# when DURG_INTERNAL_HOSTS says so; durg-verify.sh --airgap resolves them again on the unit.
for _b in DURG_AIRGAP CMS_GROUP MGMT_WG CMS_ENROLL_PLAINTEXT; do
	eval "_bv=\${${_b}}"
	[ "${_bv}" = "0" ] || [ "${_bv}" = "1" ] || die $LINENO "${_b} must be 0 or 1 (got '${_bv}')"
done

ag_norm_list() { printf '%s' "$1" | tr -s ' \t,' ',,,' | sed 's/^,//; s/,$//'; }
# ag_cidr_ok VALUE MINPREFIX - an IPv4 address or a.b.c.d/n with n between MINPREFIX and 32
ag_cidr_ok() {
	printf '%s\n' "$1" | awk -v minp="$2" -F/ '
		NF > 2 { exit 1 }
		{ if (split($1, q, ".") != 4) exit 1
		  for (i = 1; i <= 4; i++) if (q[i] !~ /^[0-9]+$/ || length(q[i]) > 3 || q[i] + 0 > 255) exit 1
		  if (NF == 2 && ($2 !~ /^[0-9]+$/ || $2 + 0 < minp || $2 + 0 > 32)) exit 1 }'
}
ag_ip_ok() { ag_cidr_ok "$1" 0 && ! printf '%s' "$1" | grep -q '/'; }
# ag_in_nets IPV4 NETLIST - 0 when the address is inside one of the networks (127.0.0.0/8 always)
ag_in_nets() {
	printf '%s\n' "$2" | tr ',' '\n' | awk -v ip="$1" '
		function n(s,  a) { split(s, a, "."); return ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4] }
		BEGIN { x = n(ip); if (ip ~ /^127\./) ok = 1 }
		$0 == "" { next }
		{ split($0, c, "/"); b = n(c[1]); p = (c[2] == "" ? 32 : c[2] + 0); sz = 2 ^ (32 - p)
		  if (int(x / sz) == int(b / sz)) ok = 1 }
		END { exit ok ? 0 : 1 }'
}
ag_name_listed() {	# 0 when host name $1 is covered by DURG_INTERNAL_HOSTS (exact name or .suffix)
	for _l in $(printf '%s' "${DURG_INTERNAL_HOSTS}" | tr ',' ' '); do
		case "${_l}" in
		.*) case "$1" in *"${_l}"|"${_l#.}") return 0 ;; esac ;;
		*)  [ "$1" = "${_l}" ] && return 0 ;;
		esac
	done
	return 1
}
ag_host_of() { printf '%s' "$1" | sed -e 's#^[A-Za-z+]*://##' -e 's#^[^@/]*@##' -e 's#[/?].*$##' -e 's#:[0-9]\{1,5\}$##'; }

DURG_INTERNAL_NETS="$(ag_norm_list "${DURG_INTERNAL_NETS}")"
DURG_INTERNAL_HOSTS="$(ag_norm_list "${DURG_INTERNAL_HOSTS}")"
DURG_DNS_FORWARDERS="$(ag_norm_list "${DURG_DNS_FORWARDERS}")"
DURG_AIRGAP_ACCEPT="$(ag_norm_list "${DURG_AIRGAP_ACCEPT}")"
CMS_ADDRESS="$(ag_norm_list "${CMS_ADDRESS}")"
for _n in $(printf '%s' "${DURG_INTERNAL_NETS}" | tr ',' ' '); do
	ag_cidr_ok "${_n}" 8 || die $LINENO "DURG_INTERNAL_NETS: '${_n}' is not an IPv4 address or a network with a prefix of /8 to /32 (a wider network would make nearly everything 'internal')"
done
for _n in $(printf '%s' "${DURG_INTERNAL_HOSTS}" | tr ',' ' '); do
	printf '%s' "${_n}" | grep -qE '^\.?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$' \
		|| die $LINENO "DURG_INTERNAL_HOSTS: '${_n}' is not a host name or a .domain suffix"
done
for _n in $(printf '%s' "${DURG_DNS_FORWARDERS}" | tr ',' ' '); do
	ag_ip_ok "${_n}" || die $LINENO "DURG_DNS_FORWARDERS: '${_n}' is not an IPv4 address"
done
for _n in $(printf '%s' "${DURG_AIRGAP_ACCEPT}" | tr ',' ' '); do
	case "${_n}" in crash-reporter|news-feed|app-detect|pkg-mirror|dpi-rules|dlp-rules|suricata-rules|abuse-rules|clamav-db|syslog|wg-hub) ;;
	*) die $LINENO "DURG_AIRGAP_ACCEPT: '${_n}' cannot be accepted (allowed: crash-reporter news-feed app-detect pkg-mirror dpi-rules dlp-rules suricata-rules abuse-rules clamav-db syslog wg-hub; DNS and time sources can never be external)" ;; esac
done
# kit .47: CMS_ADDRESS is only the value the System: DURG-CMS page and durg-cms-enroll start with;
# the address is chosen per site at enrollment (IPv4 addresses, networks or host names)
for _n in $(printf '%s' "${CMS_ADDRESS}" | tr ',' ' '); do
	ag_cidr_ok "${_n}" 8 || printf '%s' "${_n}" | grep -qE '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$' \
		|| die $LINENO "CMS_ADDRESS: '${_n}' is not an IPv4 address, network (prefix /8 to /32) or host name; a comma separated list is allowed"
done
case "${CMS_GROUP_TIER}" in manage|monitor) ;; *) die $LINENO "CMS_GROUP_TIER must be manage or monitor (got '${CMS_GROUP_TIER}')" ;; esac
printf '%s' "${CMS_API_USER}" | grep -qE '^[a-z][a-z0-9._-]{0,31}$' || die $LINENO "CMS_API_USER must be 1-32 characters: lower-case letters, digits, . _ - (got '${CMS_API_USER}')"
for _p in "${CMS_EXPIRY_DAYS}" "${CMS_EXPIRY_DAYS_ISOLATED}"; do
	printf '%s' "${_p}" | grep -qE '^[0-9]{1,4}$' && [ "${_p}" -ge 30 ] && [ "${_p}" -le 3650 ] \
		|| die $LINENO "CMS_EXPIRY_DAYS and CMS_EXPIRY_DAYS_ISOLATED must be 30 to 3650 days (got '${_p}')"
done

if [ "${DURG_AIRGAP}" = "1" ]; then
	[ -n "${DURG_INTERNAL_NETS}" ] || die $LINENO "DURG_AIRGAP=1 needs DURG_INTERNAL_NETS (the networks that count as internal, e.g. 10.0.0.0/8,192.168.0.0/16)"
	[ -n "${DURG_DNS_FORWARDERS}" ] || die $LINENO "DURG_AIRGAP=1 needs DURG_DNS_FORWARDERS (the internal DNS servers Unbound forwards everything to; there is no recursion from the root servers)"
	[ "${CMS_GROUP}" = "1" ] || die $LINENO "DURG_AIRGAP=1 needs CMS_GROUP=1: air-gapped units are managed by DURG-CMS, which enrolls them with an encrypted file"
	[ "${CMS_ENROLL_PLAINTEXT}" = "0" ] || die $LINENO "CMS_ENROLL_PLAINTEXT=1 is not allowed with DURG_AIRGAP=1: an enrollment file carries an API secret and must be encrypted"
	[ -n "${CMS_ENROLL_CERT}" ] || die $LINENO "DURG_AIRGAP=1 needs CMS_ENROLL_CERT (the DURG-CMS enrollment certificate: durgctl enroll-keygen on the DURG-CMS host)"
	[ -n "${CMS_ENROLL_CERT_SHA256}" ] || die $LINENO "DURG_AIRGAP=1 needs CMS_ENROLL_CERT_SHA256 (the fingerprint of that certificate, read from the DURG-CMS host: durgctl enroll-keygen --show)"
	for _n in $(printf '%s' "${DURG_DNS_FORWARDERS}" | tr ',' ' '); do
		ag_in_nets "${_n}" "${DURG_INTERNAL_NETS}" || die $LINENO "DURG_DNS_FORWARDERS: ${_n} is outside DURG_INTERNAL_NETS"
	done
fi
if [ "${MGMT_WG}" = "1" ]; then
	[ "${CMS_GROUP}" = "1" ] || die $LINENO "MGMT_WG=1 needs CMS_GROUP=1"
	printf '%s' "${MGMT_WG_HUB_PUBKEY}" | grep -qE '^[A-Za-z0-9+/]{43}=$' || die $LINENO "MGMT_WG_HUB_PUBKEY must be the hub's WireGuard public key (44 base64 characters; on the hub: wg show <interface> public-key)"
	printf '%s' "${MGMT_WG_ENDPOINT}" | grep -qE '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?:[0-9]{1,5}$' || die $LINENO "MGMT_WG_ENDPOINT must be host:port of the hub"
	_wp="${MGMT_WG_ENDPOINT##*:}"; { [ "${_wp}" -ge 1 ] && [ "${_wp}" -le 65535 ]; } || die $LINENO "MGMT_WG_ENDPOINT: port ${_wp} is out of range"
	ag_cidr_ok "${MGMT_WG_NET}" 8 && printf '%s' "${MGMT_WG_NET}" | grep -q '/' && [ "${MGMT_WG_NET##*/}" -le 30 ] \
		|| die $LINENO "MGMT_WG_NET must be an IPv4 network such as 10.255.0.0/23 (prefix /8 to /30)"
fi

# the enrollment certificate: the same checks the unit makes before it writes an enrollment file
if [ -n "${CMS_ENROLL_CERT}" ] || [ -n "${CMS_ENROLL_CERT_SHA256}" ]; then
	[ "${CMS_GROUP}" = "1" ] || die $LINENO "CMS_ENROLL_CERT needs CMS_GROUP=1"
	[ -n "${CMS_ENROLL_CERT}" ] || die $LINENO "CMS_ENROLL_CERT_SHA256 is set but CMS_ENROLL_CERT is not"
	[ -n "${CMS_ENROLL_CERT_SHA256}" ] || die $LINENO "CMS_ENROLL_CERT needs CMS_ENROLL_CERT_SHA256 as well: the fingerprint is how a swapped file is noticed (durgctl enroll-keygen --show on the DURG-CMS host)"
	[ -f "${CMS_ENROLL_CERT}" ] || die $LINENO "CMS_ENROLL_CERT: ${CMS_ENROLL_CERT} not found"
	[ -f "${CMS_ENROLL_SCRIPT}" ] || die $LINENO "${CMS_ENROLL_SCRIPT} not found - put durg-cms-enroll.sh next to this script"
	_ekit="$(sed -n 's/^KIT_VERSION="\(.*\)"$/\1/p' "${CMS_ENROLL_SCRIPT}" | head -n 1)"
	[ "${_ekit}" = "${DURG_KIT_VERSION}" ] || die $LINENO "${CMS_ENROLL_SCRIPT} is from kit ${_ekit:-unknown}, this script is ${DURG_KIT_VERSION}"
	_cout="$(sh "${CMS_ENROLL_SCRIPT}" --check-cert "${CMS_ENROLL_CERT}" --fingerprint "${CMS_ENROLL_CERT_SHA256}" 2>&1)" && _crc=0 || _crc=$?
	printf '%s\n' "${_cout}" | while IFS= read -r _l; do log "  ${_l}"; done
	if [ "${_crc}" != "0" ]; then
		die $LINENO "CMS_ENROLL_CERT ${CMS_ENROLL_CERT} fails: $(printf '%s\n' "${_cout}" | sed -n 's/^cert: FAIL: //p' | tr '\n' ';')"
	fi
	printf '%s\n' "${_cout}" | grep '^cert: WARN' | while IFS= read -r _l; do warn "${_l#cert: WARN: }"; done || true
	CMS_ENROLL_CERT_SHA256="$(printf '%s' "${CMS_ENROLL_CERT_SHA256}" | tr -d ': \t' | tr 'A-F' 'a-f')"
fi
# ---- kit .51: components and AI assistant
for _xv in COMPONENTS RULES_LIBRARY AI_ASSIST AI_RACCT; do
	eval "_xval=\${${_xv}}"
	case "${_xval}" in 0|1) ;; *) die $LINENO "${_xv} must be 0 or 1 (got '${_xval}')" ;; esac
done
case "${IDS_MPM_DEFAULT}" in ac|ac-ks|hs|"") ;; *) die $LINENO "IDS_MPM_DEFAULT must be ac, ac-ks, hs or empty" ;; esac
if [ "${INSTALLER_BRANDING}" = "1" ] || [ "${DURG_INSTALL_CLOCK}" = "1" ]; then
	[ -f "${ROOTPASS_SCRIPT}" ] || die $LINENO "the installer needs durg-rootpass.sh next to this script (kit .53)"
	sh -n "${ROOTPASS_SCRIPT}" || die $LINENO "durg-rootpass.sh does not parse"
fi
if [ "${COMPONENTS}" = "1" ]; then
	[ -f "${FEATURES_SCRIPT}" ] && [ -f "${FEATURES_PHP}" ] || die $LINENO "COMPONENTS=1 needs durg-features.sh and durg-features.php next to this script"
	sh -n "${FEATURES_SCRIPT}" || die $LINENO "durg-features.sh does not parse"
fi
if [ "${AI_ASSIST}" = "1" ]; then
	: "${AI_PLUGIN_SRC:=${LOGO_SOURCE_DIR}/ai/durg-ai}"
	[ -f "${AI_PLUGIN_SRC}/Makefile" ] || die $LINENO "AI_ASSIST=1: no plugin at ${AI_PLUGIN_SRC} (copy os-durg-ai/security/durg-ai there)"
	grep -qE '^PLUGIN_NAME=[[:space:]]*durg-ai[[:space:]]*$' "${AI_PLUGIN_SRC}/Makefile" || die $LINENO "AI_ASSIST=1: ${AI_PLUGIN_SRC}/Makefile is not the durg-ai plugin"
	[ "${PLUGIN_STRATEGY}" = "A" ] || die $LINENO "AI_ASSIST=1 needs PLUGIN_STRATEGY=A (os-durg-ai and llama-cpp come from your mirror)"
	[ -n "${AI_MODEL_SIGNING_PUBKEY}" ] && [ -f "${AI_MODEL_SIGNING_PUBKEY}" ] || die $LINENO "AI_ASSIST=1: AI_MODEL_SIGNING_PUBKEY must name the model-signing PUBLIC key"
	openssl pkey -pubin -in "${AI_MODEL_SIGNING_PUBKEY}" -noout 2>/dev/null || die $LINENO "AI_MODEL_SIGNING_PUBKEY is not a PEM public key"
	grep -q 'PRIVATE KEY' "${AI_MODEL_SIGNING_PUBKEY}" && die $LINENO "AI_MODEL_SIGNING_PUBKEY contains a PRIVATE key - keep it offline"
	if [ -n "${AI_MODEL_PACK}" ]; then
		[ -f "${AI_MODEL_PACK}" ] || die $LINENO "AI_MODEL_PACK ${AI_MODEL_PACK} not found"
		_amp="$(tar -tf "${AI_MODEL_PACK}" 2>/dev/null | sort | tr '\n' ' ')"
		[ "${_amp}" = "MANIFEST MANIFEST.sig model.gguf " ] || die $LINENO "AI_MODEL_PACK must hold exactly MANIFEST, MANIFEST.sig and model.gguf (has: ${_amp})"
		_amt="$(mktemp -d /tmp/durg-aipack.XXXXXX)" || die $LINENO "mktemp failed"
		tar -xf "${AI_MODEL_PACK}" -C "${_amt}" MANIFEST MANIFEST.sig || die $LINENO "cannot read the AI_MODEL_PACK manifest"
		openssl dgst -sha256 -verify "${AI_MODEL_SIGNING_PUBKEY}" -signature "${_amt}/MANIFEST.sig" "${_amt}/MANIFEST" >/dev/null 2>&1 \
			|| { rm -rf "${_amt}"; die $LINENO "AI_MODEL_PACK: the manifest signature does not verify against AI_MODEL_SIGNING_PUBKEY"; }
		AI_MODEL_DESC="$(sed -n 's/^name=//p' "${_amt}/MANIFEST") $(sed -n 's/^version=//p' "${_amt}/MANIFEST"), sha256 $(sed -n 's/^sha256=//p' "${_amt}/MANIFEST" | cut -c1-16)..."
		rm -rf "${_amt}"
	fi
fi

if [ "${CMS_GROUP}" = "1" ]; then
	_pcsv="${CMS_PRIVILEGES_CSV:-${SCRIPT_DIR}/durg-cms-privileges.csv}"
	[ -f "${_pcsv}" ] || die $LINENO "${_pcsv} not found - copy durg-cms-privileges.csv from the DURG-CMS kit (sites/) next to this script"
	head -n 1 "${_pcsv}" | grep -qE '^tier,privilege,' || die $LINENO "${_pcsv}: the header must start with tier,privilege,"
	[ -f "${CMS_ENROLL_SCRIPT}" ] && [ -f "${CMS_ENROLL_PHP}" ] || die $LINENO "CMS_GROUP=1 needs durg-cms-enroll.sh and durg-cms-enroll.php next to this script"
	for _f in DurgDash.js DurgStatus.js DurgThreats.js DurgAttackers.js DurgFirewall.js DurgApps.js Metadata/DurgDashboard.xml \
		DurgSections.js DurgSecurity.js DurgChanges.js DurgVpn.js DurgWebFilter.js DurgDns.js; do
		[ -f "${SCRIPT_DIR}/durg-dashboard/${_f}" ] || die $LINENO "kit .53 dashboard: durg-dashboard/${_f} missing next to this script"
	done
	for _f in cms-gui.php status-summary.php report-run.php safeapply.php cmsblock.php actions_durgcms.conf durg-cms.cron mvc/controllers/OPNsense/DurgCms/IndexController.php \
		mvc/controllers/OPNsense/DurgCms/Api/SafeapplyController.php mvc/controllers/OPNsense/DurgCms/Api/BlockController.php \
		mvc/controllers/OPNsense/DurgCms/Api/EnrollController.php mvc/controllers/OPNsense/DurgCms/Api/StatusController.php mvc/models/OPNsense/DurgCms/Menu/Menu.xml \
		mvc/controllers/OPNsense/DurgCms/ReportController.php mvc/controllers/OPNsense/DurgCms/Api/ReportController.php mvc/views/OPNsense/DurgCms/report.volt \
		mvc/controllers/OPNsense/DurgCms/Api/ScheduleController.php mvc/controllers/OPNsense/DurgCms/forms/reportSchedule.xml \
		mvc/models/OPNsense/DurgCms/ReportSchedule.xml mvc/models/OPNsense/DurgCms/ReportSchedule.php \
		mvc/models/OPNsense/DurgCms/ACL/ACL.xml mvc/views/OPNsense/DurgCms/index.volt; do
		[ -f "${CMS_GUI_DIR}/${_f}" ] || die $LINENO "CMS_GROUP=1 needs the System: DURG-CMS page files: ${CMS_GUI_DIR}/${_f} not found"
	done
	_ekit="$(sed -n 's/^KIT_VERSION="\(.*\)"$/\1/p' "${CMS_ENROLL_SCRIPT}" | head -n 1)"
	[ "${_ekit}" = "${DURG_KIT_VERSION}" ] || die $LINENO "${CMS_ENROLL_SCRIPT} is from kit ${_ekit:-unknown}, this script is ${DURG_KIT_VERSION}"
	[ -f "${VERIFY_SCRIPT}" ] || die $LINENO "CMS_GROUP=1 installs durg-verify.sh into the image: ${VERIFY_SCRIPT} not found"
fi

# the destinations audit
AG_ROWS=""
# ag_item ID SETTING VALUE [UPSTREAM-DEFAULT-WHEN-EMPTY]: classify one destination
ag_item() {
	_ai_id="$1"; _ai_set="$2"; _ai_val="$3"; _ai_def="${4:-}"
	_ai_eff="${_ai_val:-${_ai_def}}"
	if [ -z "${_ai_eff}" ]; then
		AG_ROWS="${AG_ROWS}
DISABLED|${_ai_id}|${_ai_set}|(empty: feature off)"
		return 0
	fi
	_ai_h="$(ag_host_of "${_ai_eff}")"
	if printf '%s' "${_ai_h}" | grep -qE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
		if ag_in_nets "${_ai_h}" "${DURG_INTERNAL_NETS}"; then _ai_c="INTERNAL"; else _ai_c="EXTERNAL (address is outside DURG_INTERNAL_NETS)"; fi
	elif printf '%s' "${_ai_h}" | grep -q ':'; then
		_ai_c="EXTERNAL (IPv6 literal: use an IPv4 address or a name in DURG_INTERNAL_HOSTS)"
	elif ag_name_listed "${_ai_h}"; then
		_ai_c="INTERNAL"
	else
		_ai_c="EXTERNAL (name is not in DURG_INTERNAL_HOSTS)"
	fi
	[ -n "${_ai_val}" ] || _ai_c="${_ai_c} - this is the upstream default used when ${_ai_set} is empty"
	AG_ROWS="${AG_ROWS}
${_ai_c%% *}|${_ai_id}|${_ai_set}|${_ai_eff}${_ai_c#"${_ai_c%% *}"}"
}
if [ "${DURG_AIRGAP}" = "1" ]; then
	for _n in $(printf '%s' "${DURG_DNS_FORWARDERS}" | tr ',' ' '); do ag_item dns-forwarder DURG_DNS_FORWARDERS "${_n}"; done
	if [ -z "${DURG_NTP_SERVERS}" ]; then ag_item ntp DURG_NTP_SERVERS ""; fi
	for _n in ${DURG_NTP_SERVERS}; do ag_item ntp DURG_NTP_SERVERS "${_n}"; done
	ag_item crash-reporter DURG_CRASH_URL "${DURG_CRASH_URL}"
	ag_item news-feed DURG_NEWS_FEED_URL "${DURG_NEWS_FEED_URL}"
	ag_item pkg-mirror PKG_MIRROR_HOST "${PKG_MIRROR_HOST}"
	ag_item dpi-rules DPI_RULES_URL "${DPI_RULES_URL}" "https://${PKG_MIRROR_HOST}/rules/"
	[ -z "${DLP_RULES_URL:-}" ] || ag_item dlp-rules DLP_RULES_URL "${DLP_RULES_URL}"
	ag_item app-detect DURG_APPDETECT_URL "${DURG_APPDETECT_URL}" "https://rulesets.opnsense.org/suricata/"
	ag_item suricata-rules SURICATA_MIRROR_URL "${SURICATA_MIRROR_URL}" "https://rules.emergingthreats.net/"
	ag_item abuse-rules RULES_MIRROR_URL "${RULES_MIRROR_URL}" "https://sslbl.abuse.ch/"
	ag_item clamav-db CLAMAV_MIRROR "${CLAMAV_MIRROR}" "database.clamav.net"
	ag_item syslog SYSLOG_TLS_HOST "${SYSLOG_TLS_HOST}"
	[ "${MGMT_WG}" != "1" ] || ag_item wg-hub MGMT_WG_ENDPOINT "${MGMT_WG_ENDPOINT}"
	log "Air-gap audit of the build settings (DURG_INTERNAL_NETS ${DURG_INTERNAL_NETS}):"
	_ag_bad=""
	_ag_rows="$(printf '%s\n' "${AG_ROWS}" | sed '/^$/d')"
	printf '%s\n' "${_ag_rows}" > "${TMPDIR:-/tmp}/durg-airgap-rows.$$"
	while IFS='|' read -r _c _id _set _rest; do
		log "$(printf '  %-9s %-16s %-24s %s' "${_c}" "${_id}" "${_set}" "${_rest}")"
		if [ "${_c}" = "EXTERNAL" ]; then
			if printf ' %s ' "$(printf '%s' "${DURG_AIRGAP_ACCEPT}" | tr ',' ' ')" | grep -qF " ${_id} "; then
				warn "air-gap: ${_id} (${_set}) is EXTERNAL and accepted in DURG_AIRGAP_ACCEPT"
			else
				_ag_bad="${_ag_bad}
    ${_id}: ${_set} = ${_rest}"
			fi
		fi
	done < "${TMPDIR:-/tmp}/durg-airgap-rows.$$"
	rm -f "${TMPDIR:-/tmp}/durg-airgap-rows.$$"
	if [ -n "${_ag_bad}" ]; then
		die $LINENO "DURG_AIRGAP=1: these destinations are not empty and not internal:${_ag_bad}
  Point each at an internal address or name (and list the names in DURG_INTERNAL_HOSTS), or leave it empty where empty switches the feature off. A destination that stays external on purpose can be named in DURG_AIRGAP_ACCEPT; it is then reported on every audit."
	fi
	log "Air-gap profile: forces DURG_NTP_MODE=airgap, Unbound forwards everything to ${DURG_DNS_FORWARDERS} (no root hints used), DHCP cannot override the DNS servers"
fi

# Kit .47: DURG-CMS is no longer seeded into the management guard at build time. The enrollment
# (System: DURG-CMS or durg-cms-enroll) puts the alias NAME durg_cms into the rate-limit exempt list
# and the allowed sources, so the guard follows the DURG-CMS address of each site, host names included.
CMS_ALLOW_SEED=""

if [ "${VERIFY_AFTER_BUILD}" = "1" ]; then
	[ -f "${VERIFY_SCRIPT}" ] || die $LINENO "${VERIFY_SCRIPT} not found - put durg-verify.sh next to this script, or set VERIFY_AFTER_BUILD=0"
	_vkit="$(sed -n 's/^DURG_KIT_VERSION="\(.*\)"$/\1/p' "${VERIFY_SCRIPT}" | head -n 1)"
	if [ "${_vkit}" != "${DURG_KIT_VERSION}" ]; then
		die $LINENO "${VERIFY_SCRIPT} is from kit ${_vkit:-older than 2026-10-04.3}, this script is ${DURG_KIT_VERSION} - copy the matching durg-verify.sh there"
	fi
	log "Verification script: ${VERIFY_SCRIPT} (kit ${DURG_KIT_VERSION})"
fi
if [ -n "${EXTRA_PLUGINS}" ] && [ -d "${PLUGINSDIR}" ]; then
	log "Plugins (checked against the current ${PLUGINSDIR}):"
	check_plugins
fi
# kit .51: the AI plugin is copied into the plugins tree by the build (after the check above)
if [ "${AI_ASSIST}" = "1" ]; then
	case " ${EXTRA_PLUGINS} " in *" os-durg-ai "*) ;; *) EXTRA_PLUGINS="${EXTRA_PLUGINS} os-durg-ai" ;; esac
fi
# A version that is already archived must not be built again by accident (kit .48): the tools would
# reuse parts of it, and two different builds would carry one release number.
case "${CORE_REF}" in
	*_*) _sv_base="${CORE_REF%_*}"; _sv_rev="${CORE_REF##*_}" ;;
	*)   _sv_base="${CORE_REF}";    _sv_rev=0 ;;
esac
_sv_ver="${_sv_base}_$(( (_sv_rev + 1) * 100 + DURG_REVISION ))"
_sv_dir=""
for _d in $(ls -d "${ARCHIVE_DIR}/${NEW_NAME_NOSPACE}-${_sv_ver}-"[0-9]*/ 2>/dev/null); do
	if ls "${_d}"*-dvd-*.iso >/dev/null 2>&1 || ls "${_d}"*.img >/dev/null 2>&1; then _sv_dir="${_d%/}"; break; fi
done
if [ -n "${_sv_dir}" ]; then
	if [ "${ALLOW_SAME_VERSION}" = "1" ]; then
		warn "${_sv_ver} is already archived (${_sv_dir}); building it again because ALLOW_SAME_VERSION=1"
	else
		die $LINENO "${_sv_ver} is already built and archived (${_sv_dir}). For a new release raise DURG_REVISION in ${DURG_CONF}; to check that build again: sh build-durg-fw.sh -V -a ${_sv_dir}; to rebuild the same version on purpose set ALLOW_SAME_VERSION=1"
	fi
fi

if [ "${RENAME_ALL}" = "1" ]; then
	[ -f "${RENAME_SCRIPT}" ] || die $LINENO "RENAME_ALL=1 needs durg-rename.sh next to this script"
	sh -n "${RENAME_SCRIPT}" || die $LINENO "${RENAME_SCRIPT} does not parse"
	log "Complete rename: on (OPNsense -> DurgFW, opnsense -> durgfw) with ${RENAME_SCRIPT}"
fi
if [ "${PREFLIGHT_ONLY}" = "1" ]; then
	log "Pre-flight passed (-p). Nothing was changed."
	exit 0
fi

BUILD_STAMP="$(mktemp /tmp/durg-fw-stamp.XXXXXX)"

# =====================================================================
# HOST PREREQUISITES
# Installed first: after 'make update' the host pkg(8) is replaced by the
# OPNsense version, and further 'pkg install' runs would upgrade it again.
# =====================================================================
# Upstream's SCSS writes calc() around Sass variables, for example
# floor((calc($grid-gutter-width / 2))) and percentage(calc($i / $n)).
# Dart Sass evaluates that; libsass (the sassc package) stops with
# "argument $number of floor($number) must be a number" or, worse, copies
# the calc() through unevaluated. The theme is therefore compiled with Dart
# Sass ("sass"), which npm provides, and a probe compile proves the compiler
# before the long build starts.
SASS_NPM_VERSION="1.77.8"
SASS_BIN=""
sass_probe() {
	_pd="$(mktemp -d "${TMPDIR:-/tmp}/durg-sass.XXXXXX")" || return 1
	printf '$a: 40px;\n.x { w: floor((calc($a / 2))); p: percentage(calc(1 / 4)); }\n' > "${_pd}/p.scss"
	_pr=1
	if "$@" "${_pd}/p.scss" "${_pd}/p.css" >/dev/null 2>&1 \
		&& grep -q '20px' "${_pd}/p.css" && grep -q '25%' "${_pd}/p.css"; then
		_pr=0
	fi
	rm -rf "${_pd}"
	return "${_pr}"
}
sass_find() {
	if command -v sass >/dev/null 2>&1 && sass_probe sass --quiet --no-source-map --style=compressed; then
		SASS_BIN="sass"
		return 0
	fi
	return 1
}
# sass_compile INPUT OUTPUT INCLUDE_DIR
sass_compile() {
	sass --quiet --no-source-map --style=compressed --load-path "$3" "$1" "$2"
}

step "Installing host prerequisites"
_need=""
command -v git >/dev/null 2>&1 || _need="${_need} git"
case "${PACKAGES_SOURCE}" in
	auto|mint) command -v rsync >/dev/null 2>&1 || _need="${_need} rsync" ;;
esac
if [ "${GUI_MENU_NAMES}" = "1" ]; then
	command -v msgfmt >/dev/null 2>&1 || _need="${_need} gettext-tools"
fi
if [ "${GUI_REMOVE_HELP}" = "1" ] || [ "${GUI_REMOVE_LICENSE}" = "1" ] || [ "${GUI_LOCAL_HELP}" = "1" ]; then
	if ! command -v xmlstarlet >/dev/null 2>&1 && ! command -v xml >/dev/null 2>&1; then
		_need="${_need} xmlstarlet"
	fi
	command -v xmllint >/dev/null 2>&1 || _need="${_need} libxml2"
fi
if [ -n "${_need}" ]; then
	log "Installing:${_need}"
	# An earlier run leaves OPNsense's older pkg on the host. Letting that
	# pkg upgrade itself can crash (segmentation fault) or fail on the
	# newer database. The base system's bootstrapper puts FreeBSD's current
	# pkg back with the pkg-static from the download, which also repairs a
	# half-finished upgrade; the static binary then installs the tools.
	# The pkg alignment step below installs OPNsense's pkg again.
	if [ "${OFFLINE}" = "1" ]; then
		# shellcheck disable=SC2086
		offline_pkg_add ${_need}
	else
		run $LINENO env ASSUME_ALWAYS_YES=yes /usr/sbin/pkg bootstrap -f -y
		run $LINENO env ASSUME_ALWAYS_YES=yes /usr/local/sbin/pkg-static install -y ${_need}
	fi
else
	log "All host prerequisites already installed"
fi
if ls "${LOGO_SOURCE_DIR}"/scss/*.scss >/dev/null 2>&1 || [ "${GUI_THEME_DURGFW}" = "1" ]; then
	if sass_find; then
		log "Dart Sass found: $(sass --version 2>/dev/null | head -n 1)"
	elif [ "${OFFLINE}" = "1" ]; then
		offline_sass || die $LINENO "the theme needs Dart Sass and the offline bundle has none (hostpkgs/sass.tar.gz)"
		sass_find || die $LINENO "Dart Sass from the offline bundle does not work on this host (sass --version: $(sass --version 2>&1 | head -n 1))"
		log "Dart Sass installed from the bundle: $(sass --version 2>/dev/null | head -n 1)"
	else
		log "No working Dart Sass on this host - installing it with npm (sass ${SASS_NPM_VERSION})"
		if ! command -v npm >/dev/null 2>&1; then
			# An earlier run leaves OPNsense's older pkg on the host, and that pkg
			# segfaults when it upgrades itself (see the note above). Put
			# FreeBSD's current pkg back first, as for the other prerequisites.
			try_run $LINENO env ASSUME_ALWAYS_YES=yes /usr/sbin/pkg bootstrap -f -y || true
			try_run $LINENO env ASSUME_ALWAYS_YES=yes /usr/local/sbin/pkg-static install -y npm || true
		fi
		if command -v npm >/dev/null 2>&1; then
			try_run $LINENO npm install -g "sass@${SASS_NPM_VERSION}" || true
		fi
		hash -r 2>/dev/null || true
		sass_find || die $LINENO "the theme needs Dart Sass ('sass') and the host has none that works. Install it with: /usr/sbin/pkg bootstrap -f -y && pkg-static install -y npm && npm install -g sass@${SASS_NPM_VERSION}   (the sassc package is not enough: it cannot evaluate calc() around variables)"
		log "Dart Sass installed: $(sass --version 2>/dev/null | head -n 1)"
	fi
fi

if [ "${OFFLINE}" = "1" ]; then
	_gv="$(git --version 2>/dev/null | awk '{print $3}')"
	version_ge "${_gv:-0}" "2.31" || die $LINENO "offline mode needs git 2.31 or newer (GIT_CONFIG_COUNT); this host has ${_gv:-no git}"
fi

# Snapshot here so a failed build can restart from a prepared host
if [ -n "${ZFS_SNAPSHOT_DATASET}" ]; then
	_snap="${ZFS_SNAPSHOT_DATASET}@durg-prereqs-$(date +%Y%m%d-%H%M%S)"
	log "Creating ZFS snapshot ${_snap} (roll back with: zfs rollback -r ${_snap})"
	run $LINENO zfs snapshot "${_snap}"
else
	log "Tip: snapshot this VM now (or set ZFS_SNAPSHOT_DATASET) for fast restarts"
fi

# =====================================================================
# FETCH SOURCES
# =====================================================================
step "Fetching OPNsense ${OPN_RELEASE} sources"
if [ -d "${TOOLSDIR}/.git" ]; then
	log "${TOOLSDIR} already present - reusing"
else
	run $LINENO git clone "${TOOLS_REPO}" "${TOOLSDIR}"
fi

# Re-runs: return to pristine upstream so edits are applied exactly once
if [ "${RESET_CORE}" = "1" ] && [ -d "${COREDIR}/.git" ]; then
	log "Resetting ${COREDIR} to pristine upstream (RESET_CORE=1)"
	run $LINENO git -C "${COREDIR}" reset -q --hard
	run $LINENO git -C "${COREDIR}" clean -qfd
	if git -C "${COREDIR}" rev-parse -q --verify "refs/heads/${UPSTREAM_CORE_BRANCH}" >/dev/null; then
		run $LINENO git -C "${COREDIR}" checkout -q -f "${UPSTREAM_CORE_BRANCH}"
	fi
fi
if [ -d "${SRCDIR}/.git" ]; then
	# undo the DURG-FW commit and edits of a previous run in /usr/src
	if [ -f "${SRC_BASE_FILE}" ]; then
		_srcbase="$(cat "${SRC_BASE_FILE}")"
		if git -C "${SRCDIR}" rev-parse -q --verify "${_srcbase}^{commit}" >/dev/null; then
			log "Resetting ${SRCDIR} to ${_srcbase} (upstream head before the DURG-FW commit)"
			run $LINENO git -C "${SRCDIR}" reset -q --hard "${_srcbase}"
		fi
		run $LINENO rm -f "${SRC_BASE_FILE}"
	fi
	run $LINENO git -C "${SRCDIR}" checkout -q -- stand sys/sys/copyright.h
	run $LINENO rm -f "${SRCDIR}/sys/${ARCH}/conf/${KERNEL_IDENT}"
fi
rm -f "${TOOLSDIR}/config/${OPN_SERIES}/${KERNEL_IDENT}"
# DURG-FW patches in the ports tree must not leak into builds that no
# longer want them; tracked port and plugin files go back to upstream
for _pp in "${PORTSDIR}"/*/*/files/patch-durg-*; do
	if [ -f "${_pp}" ]; then
		run $LINENO rm -f "${_pp}"
	fi
done
if [ -f "${PLUGINS_BRANCH_FILE}" ] && [ -d "${PLUGINSDIR}/.git" ]; then
	log "Returning ${PLUGINSDIR} to branch $(cat "${PLUGINS_BRANCH_FILE}")"
	git -C "${PLUGINSDIR}" checkout -q -f "$(cat "${PLUGINS_BRANCH_FILE}")" || warn "could not switch ${PLUGINSDIR} back"
	rm -f "${PLUGINS_BRANCH_FILE}"
fi
# kit .48 (RENAME_ALL): the previous run renamed the ports category opnsense/ to durgfw/ and
# prepared its ports (package names, post-patch hooks): undo all of it before anything uses the tree
if [ -d "${PORTSDIR}/durgfw" ] && [ -d "${PORTSDIR}/.git" ]; then
	log "Restoring the ports category opnsense/ (renamed durgfw/ by the previous run)"
	[ -e "${PORTSDIR}/opnsense" ] && run $LINENO rm -rf "${PORTSDIR}/opnsense"
	run $LINENO mv "${PORTSDIR}/durgfw" "${PORTSDIR}/opnsense"
fi
if [ -f "${CACHE_DIR}/ports-category.renamed" ] && [ -d "${PORTSDIR}/.git" ]; then
	git -C "${PORTSDIR}" checkout -q -- opnsense 2>/dev/null || true
	git -C "${PORTSDIR}" clean -fdq -- opnsense 2>/dev/null || true
	rm -f "${CACHE_DIR}/ports-category.renamed"
fi
for _list in "${PORTS_MODIFIED}:${PORTSDIR}" "${PLUGINS_MODIFIED}:${PLUGINSDIR}" "${TOOLS_MODIFIED}:${TOOLSDIR}"; do
	_lf="${_list%%:*}"
	_repo="${_list#*:}"
	if [ -f "${_lf}" ] && [ -d "${_repo}/.git" ]; then
		log "Restoring files in ${_repo} changed by the previous run"
		while IFS= read -r _pf; do
			git -C "${_repo}" checkout -q -- "${_pf#${_repo}/}" 2>/dev/null || true
		done < "${_lf}"
		run $LINENO rm -f "${_lf}"
	fi
done
if [ -f "${CACHE_DIR}/php-overlay.marker" ] && [ -d "${PORTSDIR}/.git" ]; then
	log "Restoring lang/php85 in ${PORTSDIR} (taken from another ref by the previous run)"
	git -C "${PORTSDIR}" checkout -q -- lang/php85 2>/dev/null || true
	git -C "${PORTSDIR}" clean -fdq -- lang/php85 2>/dev/null || true
	rm -f "${CACHE_DIR}/php-overlay.marker"
fi

cd "${TOOLSDIR}"
# Each repository is updated on its own: one repository without the release
# tag must not move all the others to their branch heads. A ports tree that
# is not at the release tag no longer matches the upstream packages set, and
# the tools then try to rebuild most of it.
if [ "${OFFLINE}" = "1" ]; then
	log "make update takes tools, core, plugins, ports and src at tag ${OPN_RELEASE} from the bundle mirrors"
else
	log "make update fetches tools, core, plugins, ports and src at tag ${OPN_RELEASE} where it exists"
fi
_untagged=""
for _r in tools core plugins ports src; do
	if ! try_run $LINENO make "update-${_r}" ${MAKE_ARGS} VERSION="${OPN_RELEASE}"; then
		warn "No tag ${OPN_RELEASE} in the ${_r} repository - using its branch head"
		run $LINENO make "update-${_r}" ${MAKE_ARGS}
		_untagged="${_untagged} ${_r}"
	fi
done
for _d in "${TOOLSDIR}" "${COREDIR}" "${PLUGINSDIR}" "${PORTSDIR}" "${SRCDIR}"; do
	log "  ${_d}: $(git -C "${_d}" describe --tags --always 2>/dev/null || echo unknown)"
done
case " ${_untagged} " in
	*" ports "*) warn "The ports tree is not at ${OPN_RELEASE}: packages rebuilt here may not match the upstream packages set" ;;
esac
for _d in "${COREDIR}/src" "${PLUGINSDIR}" "${PORTSDIR}/Mk" "${TOOLSDIR}/config/${OPN_SERIES}"; do
	[ -e "${_d}" ] || die $LINENO "${_d} missing after make update"
done
try_run $LINENO make info ${MAKE_ARGS} || true
[ "${OFFLINE}" != "1" ] || offline_stage

# =====================================================================
# ALIGN HOST pkg(8) WITH THE OPNSENSE PORTS TREE
# FreeBSD ships a newer pkg than OPNsense uses; the build needs OPNsense's.
# =====================================================================
if [ -n "${EXTRA_PLUGINS}" ]; then
	step "Checking plugins"
	check_plugins
fi

step "Distinfo overrides (re-generated upstream archives)"
apply_distinfo_overrides $LINENO

step "Aligning host pkg(8) with the OPNsense ports tree"
_pkg_port="${PORTSDIR}/ports-mgmt/pkg"
[ -d "${_pkg_port}" ] || die $LINENO "${_pkg_port} missing - the OPNsense ports tree was not fetched"
_want="$(make -C "${_pkg_port}" -V PKGVERSION 2>/dev/null || true)"
_have="$(pkg query '%v' pkg 2>/dev/null || true)"
log "pkg installed: ${_have:-unknown}; OPNsense ports: ${_want:-unknown}"
if [ -n "${_want}" ] && [ "${_want}" = "${_have}" ]; then
	log "Host pkg already matches - no rebuild needed"
else
	# Build OPNsense's pkg as a package and let the installed pkg-static
	# swap itself for it. "make reinstall" lets the port's own, older
	# pkg-static remove the newer pkg, and old pkg code fails on the newer
	# database (FOREIGN KEY constraint failed) after deleting pkg's files.
	[ -x /usr/local/sbin/pkg-static ] \
		|| die $LINENO "/usr/local/sbin/pkg-static missing - repair pkg with: /usr/sbin/pkg bootstrap -f -y"
	# GitHub regenerates commit patches on demand, and the length of the
	# abbreviated blob hashes in their "index" lines grows with the
	# repository, so a patch listed in distinfo can stop matching its
	# SIZE/SHA256 although the commit is unchanged (seen with the pkg port:
	# "size mismatch: expected 2827, actual 2831"). Such a patch is fetched
	# here; it is accepted only if it is non-empty, begins "From <commit>"
	# for the commit named in its file name, and (after the first fetch
	# fails the checksum) its distinfo entry is updated and logged.
	_pk_dist="$(make -C "${_pkg_port}" -V DISTDIR 2>/dev/null || true)"
	_pk_site="$(make -C "${_pkg_port}" -V PATCH_SITES 2>/dev/null | awk '{print $1}' || true)"
	_pk_files="$(make -C "${_pkg_port}" -V PATCHFILES 2>/dev/null | tr ' ' '\n' | sed 's/:.*//' | grep -E '^[0-9a-f]{40}\.patch$' || true)"
	if [ "${OFFLINE}" = "1" ]; then
		for _pf in ${_pk_files}; do
			[ -f "${_pk_dist}/${_pf}" ] || die $LINENO "offline: ${_pf} (pkg port patch) is not in the bundle's distfiles"
			# the bundle may hold the patch as GitHub serves it now (see below): same checks, then distinfo follows it
			_pshaw="$(awk -v f="(${_pf})" '$1=="SHA256" && $2==f {print $4}' "${_pkg_port}/distinfo")"
			if [ "$(sha256 -q "${_pk_dist}/${_pf}")" != "${_pshaw}" ]; then
				[ "$(head -c 46 "${_pk_dist}/${_pf}")" = "From ${_pf%.patch} " ] \
					|| die $LINENO "offline: ${_pf} in the bundle is not the patch for commit ${_pf%.patch}"
				_pnsz="$(wc -c < "${_pk_dist}/${_pf}" | tr -d ' ')"
				_pnsha="$(sha256 -q "${_pk_dist}/${_pf}")"
				warn "offline: ${_pf}: the bundle holds ${_pnsz} bytes (distinfo differs); distinfo is updated (sha256 ${_pnsha})"
				run $LINENO sed -i '' -e "s#^SHA256 (${_pf}) = .*#SHA256 (${_pf}) = ${_pnsha}#" -e "s#^SIZE (${_pf}) = .*#SIZE (${_pf}) = ${_pnsz}#" "${_pkg_port}/distinfo"
			fi
		done
	elif [ -n "${_pk_dist}" ] && [ -n "${_pk_site}" ] && [ -n "${_pk_files}" ] && [ -f "${_pkg_port}/distinfo" ]; then
		run $LINENO mkdir -p "${_pk_dist}"
		for _pf in ${_pk_files}; do
			_pc="${_pf%.patch}"
			_pwant="$(awk -v f="(${_pf})" '$1=="SIZE" && $2==f {print $4}' "${_pkg_port}/distinfo")"
			_pshaw="$(awk -v f="(${_pf})" '$1=="SHA256" && $2==f {print $4}' "${_pkg_port}/distinfo")"
			if [ -f "${_pk_dist}/${_pf}" ] && [ "$(sha256 -q "${_pk_dist}/${_pf}")" = "${_pshaw}" ]; then
				continue
			fi
			rm -f "${_pk_dist}/${_pf}.new"
			if ! fetch -q -o "${_pk_dist}/${_pf}.new" "${_pk_site}${_pf}" 2>/dev/null; then
				warn "Could not fetch ${_pk_site}${_pf}; make will try its own sites"
				continue
			fi
			if [ "$(sha256 -q "${_pk_dist}/${_pf}.new")" = "${_pshaw}" ]; then
				mv -f "${_pk_dist}/${_pf}.new" "${_pk_dist}/${_pf}"
				continue
			fi
			if [ ! -s "${_pk_dist}/${_pf}.new" ] || [ "$(head -c 46 "${_pk_dist}/${_pf}.new")" != "From ${_pc} " ]; then
				rm -f "${_pk_dist}/${_pf}.new"
				die $LINENO "${_pf} fetched from ${_pk_site} is not the patch for commit ${_pc} - not accepting it"
			fi
			_pnsz="$(wc -c < "${_pk_dist}/${_pf}.new" | tr -d ' ')"
			_pnsha="$(sha256 -q "${_pk_dist}/${_pf}.new")"
			warn "${_pf}: GitHub now serves ${_pnsz} bytes (distinfo: ${_pwant:-?}); the commit id in the URL is unchanged, so distinfo is updated (sha256 ${_pnsha})"
			mv -f "${_pk_dist}/${_pf}.new" "${_pk_dist}/${_pf}"
			run $LINENO sed -i '' -e "s#^SHA256 (${_pf}) = .*#SHA256 (${_pf}) = ${_pnsha}#" -e "s#^SIZE (${_pf}) = .*#SIZE (${_pf}) = ${_pnsz}#" "${_pkg_port}/distinfo"
		done
	fi
	run $LINENO make -C "${_pkg_port}" BATCH=yes ${PORTS_VULN_FLAG} clean package
	# Without a ${PORTSDIR}/packages directory the package stays in
	# ${WRKDIR}/pkg (WRKDIR_PKGFILE); PKGFILE then names a file that is
	# never written, so look in both places.
	_pkgfile=""
	for _c in "$(make -C "${_pkg_port}" -V WRKDIR_PKGFILE)" "$(make -C "${_pkg_port}" -V PKGFILE)"; do
		if [ -n "${_c}" ] && [ -f "${_c}" ]; then
			_pkgfile="${_c}"
			break
		fi
	done
	_pkgwrk="$(make -C "${_pkg_port}" -V WRKDIR)"
	if [ -z "${_pkgfile}" ]; then
		_pkgfile="$(ls "${_pkgwrk}"/pkg/*.pkg 2>/dev/null | head -n 1 || true)"
	fi
	if [ -z "${_pkgfile}" ] || [ ! -f "${_pkgfile}" ]; then
		die $LINENO "OPNsense pkg package not found in ${_pkgwrk}/pkg after make package"
	fi
	log "Built ${_pkgfile}"
	run $LINENO env ASSUME_ALWAYS_YES=yes /usr/local/sbin/pkg-static add -f "${_pkgfile}"
	# distclean, not clean: the tools mount /usr/ports into the build chroot
	# with unionfs, where files left in ${_pk_dist} cannot be removed and the
	# ports step fails ("rm: ... Operation not supported", build 26.7.4_107)
	run $LINENO make -C "${_pkg_port}" distclean
	rmdir "${_pk_dist}" 2>/dev/null || true
	_have="$(/usr/local/sbin/pkg-static query '%v' pkg 2>/dev/null || true)"
	if [ "${_have}" != "${_want}" ]; then
		die $LINENO "host pkg is ${_have:-unknown} after the swap, expected ${_want}"
	fi
	log "Host pkg is now ${_have} (OPNsense ports tree)"
fi

# =====================================================================
# PIN CORE + LOCAL BRANCH + VERSION
# =====================================================================
step "Pinning core to ${CORE_REF} on local branch ${DURG_CORE_BRANCH}"
if ! git -C "${COREDIR}" rev-parse -q --verify "refs/tags/${CORE_REF}" >/dev/null; then
	run $LINENO git -C "${COREDIR}" fetch -q --tags
fi
git -C "${COREDIR}" rev-parse -q --verify "refs/tags/${CORE_REF}" >/dev/null \
	|| die $LINENO "Core tag ${CORE_REF} does not exist - check OPN_RELEASE / CORE_TAG"
run $LINENO git -C "${COREDIR}" checkout -q -f -B "${DURG_CORE_BRANCH}" "refs/tags/${CORE_REF}"

# Version scheme: <upstream>_<N>, N = (upstream hotfix + 1) * 100 + DURG_REVISION
#   26.7.4   + revision 1 -> 26.7.4_101
#   26.7.4_1 + revision 1 -> 26.7.4_201
# pkg sorts these after upstream's hotfixes (_1, _2 ...) and before the next
# upstream release, and the tag name never collides with an upstream tag.
case "${CORE_REF}" in
	*_*) _base_ver="${CORE_REF%_*}"; _base_rev="${CORE_REF##*_}" ;;
	*)   _base_ver="${CORE_REF}";    _base_rev=0 ;;
esac
DURG_VERSION="${_base_ver}_$(( (_base_rev + 1) * 100 + DURG_REVISION ))"
log "DURG-FW version will be ${DURG_VERSION} (upstream ${CORE_REF}, DURG revision ${DURG_REVISION})"

# ---- Source trace: where upstream identifiers come from, before any edit
TRACE_FILE="${CACHE_DIR}/trace-${DURG_VERSION}.txt"
{
	echo "DURG-FW source trace - ${DURG_VERSION}, upstream core ${CORE_REF}, $(date)"
	echo
	echo "== Boot line 'Writing firmware settings' (upstream code, before DURG-FW changes) =="
	grep -rn -i 'firmware setting' "${COREDIR}/src" 2>/dev/null | sed "s#^${COREDIR}/##"
	_fwinc="$(grep -rl 'function system_firmware_configure' "${COREDIR}/src" 2>/dev/null | head -n 1)"
	if [ -n "${_fwinc}" ]; then
		echo "--- ${_fwinc#${COREDIR}/}: system_firmware_configure()"
		awk '/^function system_firmware_configure/ { p = 1 }
		     p && /^function / && !/system_firmware_configure/ { exit }
		     p' "${_fwinc}"
	fi
	echo
	echo "== pkg repository files shipped by core =="
	ls -l "${COREDIR}/src/etc/pkg/repos" 2>/dev/null || echo "(no src/etc/pkg/repos)"
	ls "${COREDIR}/src/etc/pkg/fingerprints" 2>/dev/null || echo "(no src/etc/pkg/fingerprints)"
	echo
	echo "== References to the repository name in core =="
	grep -rnE 'repos/OPNsense|fingerprints/OPNsense|-r OPNsense' "${COREDIR}/src" "${COREDIR}"/+* 2>/dev/null \
		| sed "s#^${COREDIR}/##" | head -n 60
} > "${TRACE_FILE}"
log "Source trace: ${TRACE_FILE}"
grep -rn -i 'firmware setting' "${COREDIR}/src" 2>/dev/null | sed "s#^${COREDIR}/#  #" || true

# =====================================================================
# 2. PRODUCT IDENTITY + TEXT REBRANDING
# =====================================================================
step "Product identity (core Makefile variables)"
# These feed the generated version file: product name, website, footer
# copyright and the About page.
set_core_var $LINENO CORE_PRODUCT "${NEW_NAME_NOSPACE}"
set_core_var $LINENO CORE_WWW "${DURG_WEBSITE%/}/"
set_core_var $LINENO CORE_MAINTAINER "${DURG_EMAIL}"
# The GUI footer is built from these: "<product> (c) <years> <company>".
# Upstream credits go to the separate legal notices file instead.
set_core_var $LINENO CORE_COPYRIGHT_HOLDER "${DURG_COMPANY}"
set_core_var $LINENO CORE_COPYRIGHT_WWW "${DURG_WEBSITE%/}/"
set_core_var $LINENO CORE_COPYRIGHT_YEARS "${DURG_COPYRIGHT_YEARS}"
if [ -n "${DURG_NICKNAME}" ]; then
	set_core_var $LINENO CORE_NICKNAME "${DURG_NICKNAME}"
fi
set_core_var $LINENO CORE_COMMENT "${NEW_NAME_NOSPACE} Next-Generation Firewall"
if [ "${RENAME_CORE_PACKAGE}" = "1" ]; then
	set_core_var $LINENO CORE_NAME "${CORE_PKG_NAME}"
fi
# DISPLAY-ONLY product version. version/core is generated from version/core.in,
# where product_version (what opnsense-version / Dashboard / About / Firmware
# show) and CORE_PKGVERSION (the real package version) both expand the same
# %%CORE_PKGVERSION%%. Repointing ONLY the product_version line to a literal
# DURG-FW version decouples the DISPLAY from the package version: the pkg
# version, product_abi and product_series stay ${OPN_SERIES}-based, so pkg
# updates and plugin ABI matching are unaffected.
if [ -n "${DURG_PRODUCT_VERSION}" ]; then
	_vcin="${COREDIR}/src/opnsense/version/core.in"
	if [ -f "${_vcin}" ] && grep -qF '"product_version": "%%CORE_PKGVERSION%%"' "${_vcin}"; then
		replace_exact "${_vcin}" 1 \
			'    "product_version": "%%CORE_PKGVERSION%%",' \
			"    \"product_version\": \"${DURG_PRODUCT_VERSION}\"," \
			&& log "Display version: product_version = ${DURG_PRODUCT_VERSION} (ABI/series stay ${OPN_SERIES}; pkg version unchanged)" \
			|| die $LINENO "could not set display product_version in ${_vcin#${COREDIR}/}"
	elif [ -f "${_vcin}" ] && grep -qF "\"product_version\": \"${DURG_PRODUCT_VERSION}\"" "${_vcin}"; then
		log "Display version: product_version already = ${DURG_PRODUCT_VERSION}"
	else
		warn "version/core.in product_version anchor not found - display version unchanged (VERIFY upstream layout)"
	fi
fi

step "Text rebranding"
write_visible_sed
log "'OPNsense®' -> '${NEW_NAME}', 'OPNsense' -> '${NEW_NAME_NOSPACE}' (code identifiers protected)"

rebrand_file $LINENO "${COREDIR}/src/etc/inc/globals.inc"
if [ -f "${COREDIR}/src/opnsense/version/core" ]; then
	rebrand_file $LINENO "${COREDIR}/src/opnsense/version/core"
fi

log "Phalcon layout partials (headers, footers, base_menu_foot.volt)"
for _f in "${COREDIR}"/src/opnsense/mvc/app/views/layout_partials/*.volt; do
	rebrand_file $LINENO "${_f}"
done

log "Console menu, login banner and motd"
for _f in $(grep -rl 'OPNsense' "${COREDIR}/src/opnsense/scripts/shell" 2>/dev/null || true) \
          "${COREDIR}"/src/etc/motd*; do
	[ -f "${_f}" ] || continue
	rebrand_file $LINENO "${_f}"
done

# Only the hostname is touched here: this file also contains <OPNsense>
# configuration sections that must keep their name.
_sample="${COREDIR}/src/etc/config.xml.sample"
if [ -f "${_sample}" ] && grep -q '<hostname>OPNsense</hostname>' "${_sample}"; then
	log "Default hostname OPNsense -> ${NEW_NAME_NOSPACE}"
	run $LINENO sed -i '' "s#<hostname>OPNsense</hostname>#<hostname>${NEW_NAME_NOSPACE}</hostname>#" "${_sample}"
else
	warn "Default hostname entry not found in config.xml.sample - VERIFY"
fi
if [ -f "${_sample}" ] && grep -q "<timezone>${DURG_TIMEZONE}</timezone>" "${_sample}"; then
	log "Default time zone ${DURG_TIMEZONE} (already set)"
elif [ -f "${_sample}" ] && [ "$(grep -c '<timezone>[^<]*</timezone>' "${_sample}")" = "1" ]; then
	run $LINENO sed -i '' "s#<timezone>[^<]*</timezone>#<timezone>${DURG_TIMEZONE}</timezone>#" "${_sample}"
	log "Default time zone ${DURG_TIMEZONE}"
else
	warn "No single <timezone> entry in config.xml.sample - default time zone unchanged"
fi
# Upstream falls back to Etc/UTC wherever the configuration holds no time zone
# (an imported or older config, the first-boot wizard, a reset). Make those
# fallbacks the same zone, so the unit never shows UTC by accident. A
# configured time zone is untouched.
if [ "${DURG_TIMEZONE}" != "Etc/UTC" ]; then
	apply_edit "${COREDIR}/src/etc/inc/system.inc" 1 \
		"        \$timezone = 'Etc/UTC';" "        \$timezone = '${DURG_TIMEZONE}';" \
		"time zone fallback in system.inc: ${DURG_TIMEZONE}" "system.inc time zone fallback not found exactly once (upstream changed)" || true
	apply_edit "${COREDIR}/src/etc/inc/config.inc" 1 \
		"    \$timezone = 'Etc/UTC';" "    \$timezone = '${DURG_TIMEZONE}';" \
		"time zone fallback in config.inc: ${DURG_TIMEZONE}" "config.inc time zone fallback not found exactly once (upstream changed)" || true
	apply_edit "${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Core/InitialSetup.php" 1 \
		"            \$this->timezone = 'Etc/UTC';" "            \$this->timezone = '${DURG_TIMEZONE}';" \
		"time zone fallback in the setup wizard: ${DURG_TIMEZONE}" "InitialSetup.php time zone fallback not found exactly once (upstream changed)" || true
fi

# Default root password (upstream: "opnsense"). config.xml.sample stores a
# bcrypt hash; on the install media the "installer" user gets root's
# password. The console menu stays behind a login (<disableconsolemenu/>).
_pwhash=""
if [ "${GUI_PW_COMPLIANCE_SHA512}" = "1" ]; then
	# SHA-512 crypt ($6$) compliance mode (FIPS/STIG). Needs php on the build host
	# (no precomputed fallback for $6$, since the salt is random per build).
	if command -v php >/dev/null 2>&1; then
		_pwhash="$(DURG_PW="${DURG_DEFAULT_PASSWORD}" php -r "echo crypt(getenv('DURG_PW'), '\$6\$' . bin2hex(random_bytes(8)));")"
	fi
	case "${_pwhash}" in
		'$6$'*) ;;
		*) die $LINENO "GUI_PW_COMPLIANCE_SHA512=1 needs php on the build host to make a SHA-512 default hash (pkg install php85)" ;;
	esac
	_pwalgo="SHA-512 crypt (\$6\$)"
else
	# bcrypt at the configured cost. The precomputed fallbacks cover the default
	# password "drdo" at cost 10 and 11 so a build host without php still works.
	if command -v php >/dev/null 2>&1; then
		_pwhash="$(DURG_PW="${DURG_DEFAULT_PASSWORD}" DURG_COST="${GUI_PW_HASH_COST}" php -r 'echo password_hash(getenv("DURG_PW"), PASSWORD_BCRYPT, ["cost" => (int)getenv("DURG_COST")]);')"
	elif [ "${DURG_DEFAULT_PASSWORD}" = "drdo" ] && [ "${GUI_PW_HASH_COST}" = "11" ]; then
		_pwhash='$2y$11$LFgbmGEbCE/APEs2gO7BgO9o9B7fn9dPU1YwRXgJCvDJGvOdJk2OK'	# bcrypt cost 11 of "drdo"
	elif [ "${DURG_DEFAULT_PASSWORD}" = "drdo" ] && [ "${GUI_PW_HASH_COST}" = "10" ]; then
		_pwhash='$2y$10$lmc8umC9FOl0qaFbQko5ku8I93rfeln0W1owOMUnFLB.j7XgkNiOa'	# bcrypt cost 10 of "drdo"
	fi
	case "${_pwhash}" in
		'$2y$'*|'$2b$'*) ;;
		*) die $LINENO "cannot hash DURG_DEFAULT_PASSWORD at bcrypt cost ${GUI_PW_HASH_COST}: install php on the build host (pkg install php85), or use the default password at GUI_PW_HASH_COST=10 or 11" ;;
	esac
	_pwalgo="bcrypt cost ${GUI_PW_HASH_COST}"
fi
if [ -f "${_sample}" ] && [ "$(grep -cE '^[[:space:]]*<password>[^<]*</password>[[:space:]]*$' "${_sample}")" = "1" ]; then
	DURG_HASH="${_pwhash}" awk '
		/^[ \t]*<password>[^<]*<\/password>[ \t]*$/ {
			match($0, /^[ \t]*/)
			print substr($0, 1, RLENGTH) "<password>" ENVIRON["DURG_HASH"] "</password>"
			next
		}
		{ print }
	' "${_sample}" > "${_sample}.durg" && cat "${_sample}.durg" > "${_sample}"
	rm -f "${_sample}.durg"
	log "Default root password set (DURG_DEFAULT_PASSWORD, ${_pwalgo})"
else
	die $LINENO "config.xml.sample: no single root <password> entry - default password not changed"
fi
grep -q '<disableconsolemenu/>' "${_sample}" \
	|| warn "config.xml.sample has no <disableconsolemenu/> - the console menu would open without a login"

# Web GUI idle timeout and (optional) HSTS, inside the <webgui> block of the
# default configuration. Both read back as $config['system']['webgui'][...].
# A fresh install gets these; an existing config keeps whatever it has.
if [ -f "${_sample}" ] && grep -q '<webgui>' "${_sample}" && grep -q '</webgui>' "${_sample}"; then
	if [ "${GUI_SESSION_TIMEOUT}" != "0" ] && ! grep -q '<session_timeout>' "${_sample}"; then
		run $LINENO sed -i '' "s#</webgui>#  <session_timeout>${GUI_SESSION_TIMEOUT}</session_timeout></webgui>#" "${_sample}"
		log "Web GUI idle timeout ${GUI_SESSION_TIMEOUT} min (log out after inactivity)"
	fi
	# CLI idle timeout: system.autologout is templated into /etc/csh.cshrc as the
	# tcsh 'autologout' (minutes), logging out idle console (option 8 -> /bin/csh)
	# and SSH csh sessions. It is a sibling of <webgui> under <system>, so insert
	# it just before the <webgui> opening tag. [t]csh shells only (per upstream).
	if [ "${CONSOLE_IDLE_TIMEOUT}" != "0" ] && ! grep -q '<autologout>' "${_sample}"; then
		run $LINENO sed -i '' "s#<webgui>#<autologout>${CONSOLE_IDLE_TIMEOUT}</autologout><webgui>#" "${_sample}"
		log "CLI idle timeout ${CONSOLE_IDLE_TIMEOUT} min (system.autologout -> tcsh autologout for console + SSH csh)"
	fi
	# Explicit default GUI language (English). en_US is the fallback anyway, but
	# set it so the shipped config is unambiguous and verifiable.
	if [ "${GUI_ENGLISH_ONLY}" = "1" ] && ! grep -q '<language>' "${_sample}"; then
		run $LINENO sed -i '' "s#<webgui>#<language>en_US</language><webgui>#" "${_sample}"
		log "Default GUI language set to en_US"
	fi
	if [ "${GUI_HSTS}" = "1" ] && ! grep -q '<ssl-hsts>' "${_sample}"; then
		run $LINENO sed -i '' "s#</webgui>#  <ssl-hsts>1</ssl-hsts></webgui>#" "${_sample}"
		log "Web GUI HSTS enabled (Strict-Transport-Security) - needs a trusted TLS certificate"
	fi
	# Password policy (config.xml.sample <webgui>). The master switch gates the
	# whole policy; each sub-field is only enforced when present. GUI_FORCE_PW_CHANGE
	# ships a complexity/length policy that the weak shipped default FAILS, so the
	# platform's shouldChangePassword() sends the admin to the change-password page
	# at first login and keeps them there until a compliant password is set
	# (self-clearing). No ongoing expiry is set (add password_policy_duration if
	# your policy requires periodic changes).
	_pwpol_master=0
	[ "${GUI_PW_COMPLIANCE_SHA512}" = "1" ] && _pwpol_master=1
	[ "${GUI_FORCE_PW_CHANGE}" = "1" ] && _pwpol_master=1
	if [ "${_pwpol_master}" = "1" ] && ! grep -q '<enable_password_policy_constraints>' "${_sample}"; then
		run $LINENO sed -i '' "s#</webgui>#  <enable_password_policy_constraints>1</enable_password_policy_constraints></webgui>#" "${_sample}"
	fi
	if [ "${GUI_PW_COMPLIANCE_SHA512}" = "1" ] && ! grep -q '<password_policy_compliance>' "${_sample}"; then
		run $LINENO sed -i '' "s#</webgui>#  <password_policy_compliance>1</password_policy_compliance></webgui>#" "${_sample}"
		log "Web GUI password hashing: SHA-512 crypt (\$6\$) compliance mode enabled"
	fi
	if [ "${GUI_FORCE_PW_CHANGE}" = "1" ]; then
		# make sure at least one constraint is active, else the default would pass
		if [ "${GUI_PW_COMPLEXITY}" != "1" ] && [ -z "${GUI_PW_MIN_LENGTH}" ]; then
			GUI_PW_COMPLEXITY=1
			warn "GUI_FORCE_PW_CHANGE=1 with no complexity/length - enabling complexity so the default is actually forced"
		fi
		if [ "${GUI_PW_COMPLEXITY}" = "1" ] && ! grep -q '<password_policy_complexity>' "${_sample}"; then
			run $LINENO sed -i '' "s#</webgui>#  <password_policy_complexity>1</password_policy_complexity></webgui>#" "${_sample}"
		fi
		if [ -n "${GUI_PW_MIN_LENGTH}" ] && ! grep -q '<password_policy_length>' "${_sample}"; then
			run $LINENO sed -i '' "s#</webgui>#  <password_policy_length>${GUI_PW_MIN_LENGTH}</password_policy_length></webgui>#" "${_sample}"
		fi
		# warn if the shipped default would actually PASS the policy (then not forced)
		_pwcls=0
		printf '%s' "${DURG_DEFAULT_PASSWORD}" | grep -q '[A-Z]' && _pwcls=$((_pwcls+1))
		printf '%s' "${DURG_DEFAULT_PASSWORD}" | grep -q '[a-z]' && _pwcls=$((_pwcls+1))
		printf '%s' "${DURG_DEFAULT_PASSWORD}" | grep -q '[0-9]' && _pwcls=$((_pwcls+1))
		printf '%s' "${DURG_DEFAULT_PASSWORD}" | grep -q '[^A-Za-z0-9]' && _pwcls=$((_pwcls+1))
		_pwfails=0
		{ [ "${GUI_PW_COMPLEXITY}" = "1" ] && [ "${_pwcls}" -lt 3 ]; } && _pwfails=1
		{ [ -n "${GUI_PW_MIN_LENGTH}" ] && [ "${#DURG_DEFAULT_PASSWORD}" -lt "${GUI_PW_MIN_LENGTH}" ]; } && _pwfails=1
		if [ "${_pwfails}" = "1" ]; then
			log "Web GUI: force password change at first login (policy: complexity=${GUI_PW_COMPLEXITY}, min length=${GUI_PW_MIN_LENGTH:-none}); the default fails it, so it is forced"
		else
			warn "GUI_FORCE_PW_CHANGE=1 but DURG_DEFAULT_PASSWORD meets the policy - it will NOT be force-changed. Use a weaker default or a stricter policy"
		fi
	fi
else
	warn "config.xml.sample has no <webgui> block - session timeout, HSTS and password policy not set"
fi

# MFA (TOTP) - OWASP A07 / CERT-In 5.6.5. Pre-create a "Local + TOTP"
# authentication server in the shipped config so MFA is one step from enforced
# at commissioning. It is NOT auto-assigned as the GUI auth method on purpose:
# a TOTP auth server rejects any user that has no otp_seed (Auth/TOTP.php), so
# forcing it before the admin enrols would lock the sole admin out of the
# firewall. Commissioning: System>Access>Users edit root -> generate OTP seed +
# scan it, then System>Settings>Administration set Authentication = "Local+TOTP".
# TEST IN A VM before production; keep console access (menu option 3 resets root).
if [ "${GUI_MFA_TOTP}" = "1" ] && [ -f "${_sample}" ]; then
	if grep -q '<name>Local+TOTP</name>' "${_sample}"; then
		log "MFA: Local+TOTP authentication server already present in config.xml.sample"
	elif grep -q '<system>' "${_sample}"; then
		run $LINENO sed -i '' "s#<system>#<system><authserver><refid>durgfwtotp</refid><type>totp</type><name>Local+TOTP</name><otp_length>6</otp_length><graceperiod>10</graceperiod></authserver>#" "${_sample}"
		log "MFA: Local+TOTP authentication server seeded (enrol root OTP, then set it as the GUI auth method)"
	else
		warn "config.xml.sample has no <system> block - Local+TOTP auth server not seeded"
	fi
fi

# Time synchronisation (kit .29). The config.xml.sample ships <timeservers>
# AND an <ntpd> block that marks the four opnsense.pool.ntp.org names as
# "pool" and "prefer". ntpd then treats every server as a pool: it asks DNS for
# the name, opens up to 10 associations, and keeps looking for more. Without
# internet that is a steady stream of DNS and NTP requests (kit .28 and older
# made it worse by turning the DURG_NTP_SERVERS into pools too).
# airgap: the sources are DURG_NTP_SERVERS (IP addresses of an internal NTP
#   server, a GPS/PTP master); with none, ntpd serves its own clock as
#   stratum 10 (local reference, fudge in <custom_options>). Core already sets
#   "tos orphan 12", so with sources configured the unit keeps serving the LAN
#   when they are down.
# online: DURG_NTP_SERVERS (or the upstream pool, if empty), as plain servers.
# Either way: no <ispool>, no <prefer>, no iburst, longer poll limits, and the
# os-chrony plugin (its default peer is 0.opnsense.pool.ntp.org) is seeded.
if [ "${DURG_NTP_MODE}" = "airgap" ] || [ -n "${DURG_NTP_SERVERS}" ]; then
	step "Time synchronisation (${DURG_NTP_MODE})"
	_ntp_list="${DURG_NTP_SERVERS}"; _ntp_custom=""; _ntp_chrony=""
	if [ -z "${_ntp_list}" ] && [ "${DURG_NTP_MODE}" = "airgap" ]; then
		_ntp_list="127.127.1.0"
		_ntp_custom="fudge 127.127.1.0 stratum 10"
		# os-chrony needs a peer (field is required) and defaults to 0.opnsense.pool.ntp.org;
		# seed a loopback placeholder so the pool name never appears (chrony stays disabled, ntpd is the time daemon)
		_ntp_chrony="127.0.0.1"
		log "No time source named: the firewall serves its own clock (local reference, stratum 10)"
	else
		_ntp_chrony="$(printf '%s' "${_ntp_list}" | tr ' ' ',')"
	fi
	_ntp_files="$(grep -rlE 'opnsense\.pool\.ntp\.org' "${COREDIR}/src" 2>/dev/null | grep -v '/tests/' || true)"
	[ -n "${_ntp_files}" ] || log "  no upstream pool names in core (already changed)"
	for _f in ${_ntp_files}; do
		NTP_LIST="${_ntp_list}" NTP_CUSTOM="${_ntp_custom}" NTP_CHRONY="${_ntp_chrony}" awk '
			/<ispool>[^<]*pool\.ntp\.org/ { if (ENVIRON["NTP_CUSTOM"] != "") print "    <custom_options>" ENVIRON["NTP_CUSTOM"] "</custom_options>"; next }
			/<prefer>[^<]*pool\.ntp\.org/ { next }
			{ gsub(/[0-9]+\.opnsense\.pool\.ntp\.org([ ,]+[0-9]+\.opnsense\.pool\.ntp\.org)*/, ENVIRON["NTP_LIST"]) }
			{ print }
			/^[ \t]*<OPNsense>[ \t]*$/ && ENVIRON["NTP_CHRONY"] != "" && !done {
				print "    <chrony><general><enabled>0</enabled><peers>" ENVIRON["NTP_CHRONY"] "</peers></general></chrony>"; done = 1 }
		' "${_f}" > "${_f}.durg" || die $LINENO "cannot rewrite ${_f}"
		cat "${_f}.durg" > "${_f}"
		rm -f "${_f}.durg"
		log "  ${_f#${COREDIR}/}"
	done
	_left="$(grep -rnE 'pool\.ntp\.org' "${COREDIR}/src" 2>/dev/null | grep -v '/tests/' | head -n 5 || true)"
	[ -z "${_left}" ] || die $LINENO "upstream pool still named in core: ${_left}"
	# poll limits: core hard-codes "maxpoll 9" for every server line
	_ntpinc="${COREDIR}/src/etc/inc/plugins.inc.d/ntpd.inc"
	[ -f "${_ntpinc}" ] || die $LINENO "${_ntpinc#${COREDIR}/} not found"
	if grep -qF "' minpoll ${DURG_NTP_MINPOLL} maxpoll ${DURG_NTP_MAXPOLL}'" "${_ntpinc}"; then
		log "  poll limits already ${DURG_NTP_MINPOLL}/${DURG_NTP_MAXPOLL}"
	else
		replace_exact "${_ntpinc}" 1 "' maxpoll 9'" "' minpoll ${DURG_NTP_MINPOLL} maxpoll ${DURG_NTP_MAXPOLL}'" \
			|| die $LINENO "ntpd.inc: the server-line poll limit was not found exactly once (upstream changed)"
		log "  ntpd poll limits ${DURG_NTP_MINPOLL}..${DURG_NTP_MAXPOLL} (2^N s)"
	fi
	log "Time sources: ${_ntp_list} (${DURG_NTP_MODE}), no pool, no prefer, no iburst"
	trace "Time sources: ${_ntp_list} (${DURG_NTP_MODE})"
fi

if [ "${REPLACE_UPSTREAM_LINKS}" = "1" ]; then
	step "Replacing upstream website/docs/forum links"
	_docs="$(esc_bar "${DURG_DOCS_URL%/}")"
	_forum="$(esc_bar "${DURG_FORUM_URL%/}")"
	_web="$(esc_bar "${DURG_WEBSITE%/}")"
	for _f in $(grep -rlE 'https?://(www\.|docs\.|forum\.)?opnsense\.org' \
		--include='*.volt' --include='*.xml' --include='*.php' --include='*.inc' \
		--include='*.js' --include='*.html' "${COREDIR}/src" || true); do
		log "  ${_f#${COREDIR}/}"
		run $LINENO sed -i '' -E \
			-e "s|https?://docs\\.opnsense\\.org|${_docs}|g" \
			-e "s|https?://forum\\.opnsense\\.org|${_forum}|g" \
			-e "s|https?://(www\\.)?opnsense\\.org|${_web}|g" \
			"${_f}"
	done
else
	log "Keeping upstream docs/forum links (REPLACE_UPSTREAM_LINKS=0)"
fi

# =====================================================================
# 3. LOGOS + THEME
# =====================================================================
step "Logos and theme assets"
[ -d "${THEMES_ROOT}" ] || die $LINENO "Theme directory not found: ${THEMES_ROOT}"
# Shared assets apply to every theme; files in ${LOGO_SOURCE_DIR}/<theme>/
# override them for that theme (e.g. a light logo for a dark theme).
# Only files that exist upstream are replaced, so the package file list
# stays valid. icon.svg is accepted as an alias for icon-logo.svg.
_copied=0
for _tdir in "${THEMES_ROOT}"/*; do
	[ -d "${_tdir}/build/images" ] || continue
	_tname="${_tdir##*/}"
	_img="${_tdir}/build/images"
	log "Theme '${_tname}' ships: $(ls "${_img}" | tr '\n' ' ')"
	for _src in "${LOGO_SOURCE_DIR}"/* "${LOGO_SOURCE_DIR}/${_tname}"/*; do
		[ -f "${_src}" ] || continue
		_name="${_src##*/}"
		case "${_name}" in *.svg|*.png|*.ico) ;; *) continue ;; esac
		if [ ! -f "${_img}/${_name}" ] && [ "${_name}" = "icon.svg" ] && [ -f "${_img}/icon-logo.svg" ]; then
			_name="icon-logo.svg"
		fi
		if [ -f "${_img}/${_name}" ]; then
			run $LINENO cp -f "${_src}" "${_img}/${_name}"
			log "  OK  ${_tname}/${_name}  <-  ${_src}"
			_copied=$((_copied + 1))
		else
			log "  --  ${_src##*/}: no file of that name in theme '${_tname}' (skipped)"
		fi
	done
done
[ "${_copied}" -gt 0 ] || warn "No logo was replaced - name your files like the upstream files listed above"

if [ "${RENAME_THEME}" = "1" ]; then
	step "Renaming theme opnsense -> ${NEW_THEME}"
	printf '%s' "${NEW_THEME}" | grep -qE '^[A-Za-z0-9][A-Za-z0-9_-]*$' \
		|| die $LINENO "NEW_THEME must be letters, digits, _ or - (it becomes a folder and a /ui/themes/<name>/ URL)"
	# 26.7 ships three theme folders: opnsense, opnsense-dark and opnsense-auto.
	# The Theme dropdown (System: Settings: General) lists the folder names, so
	# all three are renamed. Only path/name forms are rewritten - the CSS class
	# names .label-opnsense* are left alone (the GUI markup references them).
	_tr="src/opnsense/www/themes"
	_tid="$(esc_hash "${NEW_THEME}")"
	for _suf in "" "-dark" "-auto"; do
		if [ -d "${COREDIR}/${_tr}/${NEW_THEME}${_suf}" ]; then
			log "  theme ${NEW_THEME}${_suf} already present"
		elif [ -d "${COREDIR}/${_tr}/opnsense${_suf}" ]; then
			run $LINENO git -C "${COREDIR}" mv "${_tr}/opnsense${_suf}" "${_tr}/${NEW_THEME}${_suf}"
			log "  theme opnsense${_suf} -> ${NEW_THEME}${_suf}"
		else
			warn "${_tr}/opnsense${_suf} not found - theme variant skipped"
		fi
	done
	THEME_DIR="${THEMES_ROOT}/${NEW_THEME}"
	# path form themes/opnsense[...] -> themes/NEW_THEME[...] (covers base, -dark
	# and -auto in one pass; never matches the .label-opnsense class names)
	for _f in $(grep -rlI 'themes/opnsense' "${COREDIR}/src" 2>/dev/null || true); do
		run $LINENO sed -i '' -E "s#themes/opnsense#themes/${_tid}#g" "${_f}"
		log "  updated path references in ${_f#${COREDIR}/}"
	done
	# default theme in the shipped configuration
	run $LINENO sed -i '' "s#<theme>opnsense</theme>#<theme>${_tid}</theme>#" "${COREDIR}/src/etc/config.xml.sample"
	# fallback theme when the configured one is missing (guiconfig.inc)
	apply_edit "${COREDIR}/src/www/guiconfig.inc" 1 "\$theme = 'opnsense';" "\$theme = '${NEW_THEME}';" \
		"  fallback theme -> ${NEW_THEME}" \
		"guiconfig.inc: theme fallback not found - unchanged" || true
	# auto theme: the light/dark switch picks folders by name
	_tjs="${COREDIR}/${_tr}/${NEW_THEME}-auto/build/js/theme.js"
	apply_edit "${_tjs}" 1 "? 'opnsense-dark' : 'opnsense';" "? '${NEW_THEME}-dark' : '${NEW_THEME}';" \
		"  auto theme switch -> ${NEW_THEME}/${NEW_THEME}-dark" \
		"${_tjs#${COREDIR}/}: theme switch line not found - auto theme unchanged" || true
	# auto theme: relative links into the base theme's build/ assets
	for _lk in "${COREDIR}/${_tr}/${NEW_THEME}-auto/build"/*.link; do
		[ -f "${_lk}" ] || continue
		run $LINENO sed -i '' -E "s#\.\./\.\./opnsense/#../../${_tid}/#" "${_lk}"
	done
	# nothing functional should still point at the opnsense theme folder
	# (unit-test fixtures under mvc/tests hold sample configurations that name the theme;
	# that is test data, not behaviour, so --exclude-dir=tests skips them)
	# every grep is guarded: "no match" (status 1) is the GOOD outcome, and under
	# set -e a failing command inside $( ) ends the substitution - and the script
	_tleft="$( { grep -rlI --exclude-dir=tests 'themes/opnsense' "${COREDIR}/src" 2>/dev/null || true
		grep -rlI --exclude-dir=tests '<theme>opnsense</theme>' "${COREDIR}/src" 2>/dev/null || true
		grep -rlI --exclude-dir=tests '\.\./\.\./opnsense/build' "${COREDIR}/src" 2>/dev/null || true; } )"
	[ -z "${_tleft}" ] || die $LINENO "theme name still referenced in: ${_tleft}"
	NEW_FILES=$((NEW_FILES + 1))
	log "Theme dropdown now: ${NEW_THEME}, ${NEW_THEME}-dark, ${NEW_THEME}-auto"
fi

# DURG-FW theme (kit .37): colours, Inter font and accents for the light and dark
# themes. The auto theme needs no files of its own: it switches between the two
# at run time. Every colour in both themes comes from one map
# (assets/stylesheets/config/colors.scss), so replacing the map and compiling
# all stylesheets again recolours the whole GUI. The map is replaced in BOTH
# themes (the older scss/ hook below only reaches the light theme and only
# top-level files). The overlay is appended to main.scss as one import line.
if [ "${GUI_THEME_DURGFW}" = "1" ]; then
	step "DURG-FW theme (colours$( [ "${GUI_THEME_FONT}" = "1" ] && echo ', Inter font' || true )$( [ "${GUI_THEME_LAYOUT}" = "1" ] && echo ', layout' || true ), accents)"
	_tdir="${LOGO_SOURCE_DIR}/theme"
	_tl="${THEME_DIR##*/}"
	_tdk="${_tl}-dark"
	for _need in light-colors.scss dark-colors.scss overlay.scss overlay-dark.scss; do
		[ -f "${_tdir}/${_need}" ] || die $LINENO "GUI_THEME_DURGFW=1 needs ${_tdir}/${_need} (kit: durg-assets/theme/)"
	done
	if [ "${GUI_THEME_FONT}" = "1" ]; then
		for _need in overlay-font.scss fonts/Inter-Regular.woff fonts/Inter-SemiBold.woff fonts/Inter-Bold.woff fonts/LICENSE.Inter.txt; do
			[ -f "${_tdir}/${_need}" ] || die $LINENO "GUI_THEME_FONT=1 needs ${_tdir}/${_need} (kit: durg-assets/theme/)"
		done
	fi
	if [ "${GUI_THEME_LAYOUT}" = "1" ]; then
		for _need in overlay-layout.scss overlay-layout-dark.scss; do
			[ -f "${_tdir}/${_need}" ] || die $LINENO "GUI_THEME_LAYOUT=1 needs ${_tdir}/${_need} (kit: durg-assets/theme/)"
		done
	fi
	if [ "${GUI_THEME_PATTERNS}" = "1" ]; then
		for _need in overlay-patterns.scss overlay-patterns-dark.scss; do
			[ -f "${_tdir}/${_need}" ] || die $LINENO "GUI_THEME_PATTERNS=1 needs ${_tdir}/${_need} (kit: durg-assets/theme/)"
		done
	fi
	if [ "${GUI_THEME_ICONS}" = "1" ]; then
		for _need in icons.scss LICENSE.MaterialDesignIcons.txt; do
			[ -f "${_tdir}/${_need}" ] || die $LINENO "GUI_THEME_ICONS=1 needs ${_tdir}/${_need} (kit: durg-assets/theme/)"
		done
	fi
	[ -n "${SASS_BIN}" ] || die $LINENO "Dart Sass is needed to compile the theme (pkg install npm && npm install -g sass@${SASS_NPM_VERSION})"
	for _variant in light dark; do
		if [ "${_variant}" = "light" ]; then _vd="${THEMES_ROOT}/${_tl}"; else _vd="${THEMES_ROOT}/${_tdk}"; fi
		_sd="${_vd}/assets/stylesheets"
		_cd="${_vd}/build/css"
		[ -f "${_sd}/main.scss" ] && [ -f "${_sd}/config/colors.scss" ] && [ -d "${_cd}" ] \
			|| die $LINENO "theme ${_vd##*/}: assets/stylesheets/main.scss, config/colors.scss or build/css not found (upstream layout changed)"
		run $LINENO cp -f "${_tdir}/${_variant}-colors.scss" "${_sd}/config/colors.scss"
		_ov="${_sd}/_durgfw.scss"
		: > "${_ov}"
		if [ "${GUI_THEME_FONT}" = "1" ]; then
			sed "s#@@THEME@@#${_tl}#g" "${_tdir}/overlay-font.scss" >> "${_ov}" || die $LINENO "cannot write ${_ov#${COREDIR}/}"
			printf '\n' >> "${_ov}"
		fi
		cat "${_tdir}/overlay.scss" >> "${_ov}"
		if [ "${GUI_THEME_LAYOUT}" = "1" ]; then
			printf '\n' >> "${_ov}"
			cat "${_tdir}/overlay-layout.scss" >> "${_ov}"
		fi
		if [ "${GUI_THEME_PATTERNS}" = "1" ]; then
			printf '\n' >> "${_ov}"
			cat "${_tdir}/overlay-patterns.scss" >> "${_ov}"
		fi
		if [ "${GUI_THEME_ICONS}" = "1" ]; then
			printf '\n' >> "${_ov}"
			cat "${_tdir}/icons.scss" >> "${_ov}"
		fi
		if [ "${_variant}" = "dark" ]; then
			printf '\n' >> "${_ov}"
			cat "${_tdir}/overlay-dark.scss" >> "${_ov}"
			if [ "${GUI_THEME_LAYOUT}" = "1" ]; then
				printf '\n' >> "${_ov}"
				cat "${_tdir}/overlay-layout-dark.scss" >> "${_ov}"
			fi
			if [ "${GUI_THEME_PATTERNS}" = "1" ]; then
				printf '\n' >> "${_ov}"
				cat "${_tdir}/overlay-patterns-dark.scss" >> "${_ov}"
			fi
		fi
		if ! grep -qxF '@import "durgfw";' "${_sd}/main.scss"; then
			printf '\n@import "durgfw";\n' >> "${_sd}/main.scss"
		fi
		[ "$(grep -cxF '@import "durgfw";' "${_sd}/main.scss")" = "1" ] \
			|| die $LINENO "${_sd#${COREDIR}/}/main.scss does not hold the durgfw import exactly once"
		_n=0
		for _scss in "${_sd}"/*.scss; do
			_base="${_scss##*/}"; _base="${_base%.scss}"
			case "${_base}" in _*) continue ;; esac
			[ -f "${_cd}/${_base}.css" ] || continue
			run $LINENO sass_compile "${_scss}" "${_cd}/${_base}.css" "${_sd}"
			_n=$((_n + 1))
		done
		[ "${_n}" -gt 0 ] || die $LINENO "no stylesheet was compiled in ${_vd##*/}"
		log "  ${_vd##*/}: colour map replaced, ${_n} stylesheets compiled"
	done
	if [ "${GUI_THEME_FONT}" = "1" ]; then
		_fd="${THEMES_ROOT}/${_tl}/build/fonts/Inter"
		run $LINENO mkdir -p "${_fd}"
		run $LINENO cp -f "${_tdir}/fonts/Inter-Regular.woff" "${_tdir}/fonts/Inter-SemiBold.woff" "${_tdir}/fonts/Inter-Bold.woff" "${_tdir}/fonts/LICENSE.Inter.txt" "${_fd}/"
		log "  Inter (SIL OFL 1.1) installed in ${_fd#${COREDIR}/}"
	fi
	if [ "${GUI_THEME_ICONS}" = "1" ]; then
		_id="${THEMES_ROOT}/${_tl}/build/fonts/Icons"
		run $LINENO mkdir -p "${_id}"
		run $LINENO cp -f "${_tdir}/LICENSE.MaterialDesignIcons.txt" "${_id}/"
		# coverage: Font Awesome classes the core source uses that have no icon rule stay Font Awesome
		_ic_used="$( { grep -rhoE --include='*.volt' --include='*.js' --include='*.php' --include='*.xml' --include='*.inc' '(^|[^A-Za-z0-9_-])fa-[a-z]+(-[a-z]+)*([^a-z0-9-]|$)' "${COREDIR}/src" 2>/dev/null || true; } | sed -E 's/^[^f]*//; s/[^a-z-]+$//' | sort -u )"
		_ic_left=""
		for _c in ${_ic_used}; do
			case "${_c}" in fa-solid|fa-regular|fa-brands|fa-fw|fa-lg|fa-sm|fa-xs|fa-xl|fa-[1-5]x|fa-spin|fa-pulse|fa-stack*|fa-inverse|fa-border|fa-li|fa-ul|fa-rotate*|fa-flip*|fa-pull*|fa-v4compatibility|fa-beat|fa-fade|fa-shake|fa-bounce|fa-icon) continue ;; esac
			grep -qF "[class*=\"fa-\"].${_c}:before" "${_tdir}/icons.scss" || _ic_left="${_ic_left} ${_c}"
		done
		if [ -n "${_ic_left}" ]; then
			warn "icons: these Font Awesome classes in the core source have no outline icon and keep their Font Awesome glyph:${_ic_left}"
		else
			log "  icons: every Font Awesome class used by the core source has an outline icon"
		fi
		log "  icons (Material Design Icons, Apache 2.0): ${_id#${COREDIR}/}"
	fi
	if [ "${GUI_THEME_PATTERNS}" = "1" ]; then
		# breadcrumb trail: the layout already receives menuBreadcrumbs from the controller
		_dv="${COREDIR}/src/opnsense/mvc/app/views/layouts/default.volt"
		[ -f "${_dv}" ] || die $LINENO "${_dv#${COREDIR}/} not found - cannot add the breadcrumb trail"
		if grep -qF 'durg-breadcrumb' "${_dv}"; then
			log "  breadcrumb trail already added (${_dv#${COREDIR}/})"
		else
			_b_if="$(grep -c '{% if ' "${_dv}" || true)"; _b_ei="$(grep -c '{% endif %}' "${_dv}" || true)"
			_b_for="$(grep -c '{% for ' "${_dv}" || true)"; _b_ef="$(grep -c '{% endfor %}' "${_dv}" || true)"
			replace_exact "${_dv}" 1 '            <ul class="list-inline">' '            {% if menuBreadcrumbs is defined and menuBreadcrumbs|length > 1 %}
            <ol class="durg-breadcrumb">{% for crumb in menuBreadcrumbs %}<li>{{ crumb['"'name'"'] }}</li>{% endfor %}</ol>
            {% endif %}
            <ul class="list-inline">' \
				|| die $LINENO "GUI_THEME_PATTERNS: the page header list was not found exactly once in ${_dv#${COREDIR}/} (upstream layout changed)"
			[ "$(grep -c '{% if ' "${_dv}")" = "$((_b_if + 1))" ] && [ "$(grep -c '{% endif %}' "${_dv}")" = "$((_b_ei + 1))" ] \
				&& [ "$(grep -c '{% for ' "${_dv}")" = "$((_b_for + 1))" ] && [ "$(grep -c '{% endfor %}' "${_dv}")" = "$((_b_ef + 1))" ] \
				|| die $LINENO "${_dv#${COREDIR}/}: the if/for blocks are no longer balanced after the breadcrumb edit"
			log "  breadcrumb trail added above the page title (${_dv#${COREDIR}/})"
		fi
	fi
	# the compiled result must carry the new palette and no trace of the upstream orange
	for _variant in light dark; do
		if [ "${_variant}" = "light" ]; then _vd="${THEMES_ROOT}/${_tl}"; _bc='1a5fe0'; else _vd="${THEMES_ROOT}/${_tdk}"; _bc='5b9bff'; fi
		for _css in main dashboard bootstrap-dialog opnsense-bootgrid; do
			[ -f "${_vd}/build/css/${_css}.css" ] || continue
			if grep -qi 'c03e14' "${_vd}/build/css/${_css}.css"; then
				die $LINENO "${_vd##*/}/build/css/${_css}.css still holds the upstream brand colour - the stylesheet was not rebuilt"
			fi
		done
		grep -qi "${_bc}" "${_vd}/build/css/main.css" || die $LINENO "${_vd##*/}/build/css/main.css does not hold the DURG-FW primary colour #${_bc}"
		if [ "${GUI_THEME_FONT}" = "1" ]; then
			grep -q 'DURGInter' "${_vd}/build/css/main.css" || die $LINENO "${_vd##*/}/build/css/main.css does not hold the Inter font rules"
		fi
		if [ "${GUI_THEME_LAYOUT}" = "1" ]; then
			grep -qF '#navigation:not(.col-sidebar-left).page-side' "${_vd}/build/css/main.css" \
				|| die $LINENO "${_vd##*/}/build/css/main.css does not hold the sidebar layout rules"
		fi
		if [ "${GUI_THEME_PATTERNS}" = "1" ]; then
			grep -qF '.durg-breadcrumb' "${_vd}/build/css/main.css" || die $LINENO "${_vd##*/}/build/css/main.css does not hold the pattern rules"
		fi
		if [ "${GUI_THEME_ICONS}" = "1" ]; then
			[ "$(grep -o 'mask-image' "${_vd}/build/css/main.css" | wc -l)" -ge 100 ] \
				|| die $LINENO "${_vd##*/}/build/css/main.css holds fewer than 100 icon rules"
		fi
		if grep -qE 'url\(["'"'"']?https?:' "${_vd}/build/css/main.css"; then
			die $LINENO "${_vd##*/}/build/css/main.css loads something from the network (url(http...)) - not allowed on an air-gapped GUI"
		fi
	done
	NEW_FILES=$((NEW_FILES + 1))
	trace "DURG-FW theme: ${_tl} and ${_tdk}, font ${GUI_THEME_FONT}"
fi

# Theme colours: only compiled CSS ships, so edited SCSS must be rebuilt.
# VERIFY: stylesheet source/output layout for your core version.
if ls "${LOGO_SOURCE_DIR}"/scss/*.scss >/dev/null 2>&1; then
	step "Rebuilding theme CSS from custom SCSS"
	_scss_dir="${THEME_DIR}/assets/stylesheets"
	_css_dir="${THEME_DIR}/build/css"
	[ -d "${_scss_dir}" ] || die $LINENO "Theme SCSS dir not found: ${_scss_dir}"
	[ -d "${_css_dir}" ]  || die $LINENO "Theme CSS dir not found: ${_css_dir}"
	for _src in "${LOGO_SOURCE_DIR}"/scss/*.scss; do
		log "  installing ${_src##*/}"
		run $LINENO cp -f "${_src}" "${_scss_dir}/"
	done
	for _scss in "${_scss_dir}"/*.scss; do
		_base="$(basename "${_scss}" .scss)"
		case "${_base}" in _*) continue ;; esac
		[ -f "${_css_dir}/${_base}.css" ] || continue
		log "  compiling ${_base}.scss -> build/css/${_base}.css"
		run $LINENO sass_compile "${_scss}" "${_css_dir}/${_base}.css" "${_scss_dir}"
	done
else
	log "No custom SCSS in ${LOGO_SOURCE_DIR}/scss - keeping upstream colours"
fi

# =====================================================================
# 4. PACKAGE REPOSITORY STRATEGY
# =====================================================================
step "Package repository strategy ${PLUGIN_STRATEGY}"
if [ -d "${FIRMWARE_TPL_DIR}" ]; then
	log "Firmware template dir present: ${FIRMWARE_TPL_DIR#${COREDIR}/}"
else
	log "No ${FIRMWARE_TPL_DIR#${COREDIR}/} in this core version - searching the whole tree"
fi
_up_re="$(printf '%s' "${UPSTREAM_PKG_HOST}" | sed 's/\./\\./g')"
_own_re="$(printf '%s' "${PKG_MIRROR_HOST}" | sed 's/\./\\./g')"

case "${PLUGIN_STRATEGY}" in
A)
	# ---------------------------------------------------------------
	# STRATEGY A - standalone ecosystem (default)
	# Firmware updates and plugins come from https://${PKG_MIRROR_HOST}.
	# ---------------------------------------------------------------
	set_core_var $LINENO CORE_PACKAGESITE "https://${PKG_MIRROR_HOST}"
	log "Repointing hard-coded ${UPSTREAM_PKG_HOST} references"
	for _f in $(grep -rl "${_up_re}" "${COREDIR}/src" || true); do
		log "  ${_f#${COREDIR}/}"
		run $LINENO sed -i '' "s#${_up_re}#${PKG_MIRROR_HOST}#g" "${_f}"
	done

	# pkg trusts a repository whose signature matches a fingerprint
	# (sha256 of the public key) in the repository's trusted/ directory.
	_fp_trusted="$(find "${COREDIR}/src/etc/pkg/fingerprints" -type d -name trusted 2>/dev/null | head -n 1 || true)"
	if [ -z "${_fp_trusted}" ]; then
		warn "No fingerprints/*/trusted directory in core - VERIFY where pkg fingerprints live"
	elif [ -n "${SIGNING_PUBKEY}" ] && [ -f "${SIGNING_PUBKEY}" ]; then
		_fp_file="${_fp_trusted}/${PKG_MIRROR_HOST}.$(date +%Y%m%d)"
		_fp_sum="$(sha256 -q "${SIGNING_PUBKEY}")"
		log "Installing repository fingerprint ${_fp_sum}"
		log "  -> ${_fp_file#${COREDIR}/}"
		printf 'function: "sha256"\nfingerprint: "%s"\n' "${_fp_sum}" > "${_fp_file}"
		NEW_FILES=$((NEW_FILES + 1))
		if [ "${DISTRUST_UPSTREAM_KEYS}" = "1" ]; then
			_fp_revoked="$(dirname "${_fp_trusted}")/revoked"
			run $LINENO mkdir -p "${_fp_revoked}"
			for _k in "${_fp_trusted}"/*; do
				[ -f "${_k}" ] || continue
				[ "${_k}" = "${_fp_file}" ] && continue
				log "  revoking upstream key ${_k##*/}"
				run $LINENO git -C "${COREDIR}" mv "${_k#${COREDIR}/}" "${_fp_revoked#${COREDIR}/}/"
			done
		fi
	else
		warn "Skipping fingerprint install - no SIGNING_PUBKEY"
	fi

	_left="$(grep -rl "${_up_re}" "${COREDIR}/src" 2>/dev/null || true)"
	[ -z "${_left}" ] || warn "Still referencing ${UPSTREAM_PKG_HOST}: ${_left}"

	# PKG_PIN_STRICT: prove the pin instead of hoping for it. The image must
	# trust exactly ONE package-signing key - yours - and name no upstream host.
	if [ "${PKG_PIN_STRICT}" = "1" ]; then
		if [ -z "${_fp_trusted}" ] || [ -z "${SIGNING_PUBKEY}" ] || [ ! -f "${SIGNING_PUBKEY}" ]; then
			die $LINENO "PKG_PIN_STRICT=1: no repository key was installed (SIGNING_PUBKEY '${SIGNING_PUBKEY:-unset}', trusted dir '${_fp_trusted:-missing}') - the image would keep trusting the upstream keys. Create the key pair, or set PKG_PIN_STRICT=0 to accept that knowingly"
		fi
		[ "${DISTRUST_UPSTREAM_KEYS}" = "1" ] \
			|| die $LINENO "PKG_PIN_STRICT=1 needs DISTRUST_UPSTREAM_KEYS=1 (upstream fingerprints must be revoked)"
		[ -z "${_left}" ] \
			|| die $LINENO "PKG_PIN_STRICT=1: core still references ${UPSTREAM_PKG_HOST}: ${_left}"
		_fp_want="$(sha256 -q "${SIGNING_PUBKEY}")"
		_fp_have="$(grep -h '^fingerprint:' "${_fp_trusted}"/* 2>/dev/null | sed 's/^fingerprint:[[:space:]]*"\{0,1\}\([0-9a-f]*\).*/\1/' | sort -u | tr '\n' ' ' | sed 's/ $//')"
		[ "${_fp_have}" = "${_fp_want}" ] \
			|| die $LINENO "PKG_PIN_STRICT=1: trusted fingerprints are '${_fp_have}', expected only '${_fp_want}' (your SIGNING_PUBKEY)"
		log "Package pin verified: only fingerprint ${_fp_want} is trusted; upstream keys revoked; no ${UPSTREAM_PKG_HOST} in core"
	fi
	;;
B)
	# ---------------------------------------------------------------
	# STRATEGY B - piggyback on upstream repositories
	# Switch by setting PLUGIN_STRATEGY="B". Upstream core already points
	# at ${UPSTREAM_PKG_HOST}; this re-asserts it after earlier A edits.
	# CAVEAT: the next upstream release replaces the branded core package
	# during firmware updates, unless RENAME_CORE_PACKAGE=1.
	# ---------------------------------------------------------------
	set_core_var $LINENO CORE_PACKAGESITE "https://${UPSTREAM_PKG_HOST}"
	for _f in $(grep -rl "${_own_re}" "${COREDIR}/src" || true); do
		log "  ${_f#${COREDIR}/}"
		run $LINENO sed -i '' "s#${_own_re}#${UPSTREAM_PKG_HOST}#g" "${_f}"
	done
	# Hard-coded alternative for the firmware templates only:
	# sed -i '' -E "s#https?://[^/\"' ]+/FreeBSD:#https://${UPSTREAM_PKG_HOST}/FreeBSD:#g" "${FIRMWARE_TPL_DIR}"/*
	;;
esac

# =====================================================================
# BOOT MENU BRANDING (core; BIOS and UEFI use the same loader menu)
# =====================================================================
step "Boot menu branding"
# Upstream 26.7: core installs the menu artwork from src/root/boot/lua and
# selects it in src/etc/rc.loader.d/20-brand; src/etc/rc.loader writes the
# rc.loader.d chunks into /boot/loader.conf during the image build and on
# every boot. Changing it here survives reinstalls and core updates.
_bootlua="${COREDIR}/src/root/boot/lua"
_brandchunk="${COREDIR}/src/etc/rc.loader.d/20-brand"
[ -d "${_bootlua}" ] || die $LINENO "${_bootlua#${COREDIR}/} not found - core layout differs from 26.7"
[ -f "${_brandchunk}" ] || die $LINENO "${_brandchunk#${COREDIR}/} not found - core layout differs from 26.7"
log "Upstream artwork : $(ls "${_bootlua}" | tr '\n' ' ')"
log "Upstream 20-brand: $(grep -v '^#' "${_brandchunk}" | tr '\n' ' ')"
_png="${BOOT_BRAND_PNG:-${LOGO_SOURCE_DIR}/boot/${BOOT_GFX}-brand.png}"
if [ -f "${_png}" ]; then
	run $LINENO mkdir -p "${COREDIR}/src/root/boot/images"
	run $LINENO cp -f "${_png}" "${COREDIR}/src/root/boot/images/${BOOT_GFX}-brand.png"
	_png_target="/boot/images/${BOOT_GFX}-brand.png"
	log "Graphical consoles show ${_png} (installed as ${_png_target})"
else
	log "No ${_png} - graphical consoles show the text artwork"
fi
write_gfx_lua "${_bootlua}/gfx-${BOOT_GFX}.lua" "${_png_target}"
log "Wrote ${_bootlua#${COREDIR}/}/gfx-${BOOT_GFX}.lua"
NEW_FILES=$((NEW_FILES + 1))
set_loader_var $LINENO "${_brandchunk}" loader_brand "${BOOT_GFX}"
set_loader_var $LINENO "${_brandchunk}" loader_logo "${BOOT_GFX}"
set_loader_var $LINENO "${_brandchunk}" loader_menu_title "${BOOT_TITLE}"
if [ "${QUIET_BOOT}" = "1" ]; then
	# Mute the kernel's console output during boot (device probe, CPU
	# features, link-state spam). RB_MUTE only; dmesg and /var/log keep
	# everything. The DURG-FW loader logo and the login banner still show.
	set_loader_var $LINENO "${COREDIR}/src/etc/rc.loader.d/20-misc" boot_mute "YES"
fi
if [ -n "${AUTOBOOT_DELAY}" ]; then
	set_loader_var $LINENO "${COREDIR}/src/etc/rc.loader.d/20-misc" autoboot_delay "${AUTOBOOT_DELAY}"
fi
# Dual (serial + video) console for the INSTALLED system. rc.loader assembles
# /boot/loader.conf on the installed firewall from the rc.loader.d chunks, so
# these settings govern the running system, not the installer media (whose
# console the opnsense tools set per image type - see IMAGE_TYPES). A pre-flight
# grep of core's rc.loader / rc.loader.d found no existing console settings, so
# there is nothing to conflict with here.
if [ "${CONSOLE_DUAL}" = "1" ]; then
	if [ "${CONSOLE_MODE}" = "bios" ]; then
		_durg_console="comconsole,vidconsole"
	else
		_durg_console="comconsole,efi"
	fi
	set_loader_var $LINENO "${COREDIR}/src/etc/rc.loader.d/20-misc" boot_multicons "YES"
	set_loader_var $LINENO "${COREDIR}/src/etc/rc.loader.d/20-misc" boot_serial "YES"
	set_loader_var $LINENO "${COREDIR}/src/etc/rc.loader.d/20-misc" comconsole_speed "${CONSOLE_SPEED}"
	set_loader_var $LINENO "${COREDIR}/src/etc/rc.loader.d/20-misc" console "${_durg_console}"
	log "Dual console (installed system): console=\"${_durg_console}\", ${CONSOLE_SPEED} 8N1"
fi
if [ "${REMOVE_UPSTREAM_BOOT_ART}" = "1" ]; then
	# kit 142: also the .lua.in templates (upstream 26.7 ships logo-hourglass.lua.in; it was kept until 141)
	for _f in "${_bootlua}"/brand-*.lua "${_bootlua}"/logo-*.lua "${_bootlua}"/gfx-*.lua \
		"${_bootlua}"/brand-*.lua.in "${_bootlua}"/logo-*.lua.in "${_bootlua}"/gfx-*.lua.in; do
		[ -f "${_f}" ] || continue
		_art="${_f##*/}"; _art="${_art#*-}"; _art="${_art%.in}"; _art="${_art%.lua}"
		if [ "${_art}" = "${BOOT_GFX}" ]; then
			continue
		fi
		if grep -rqsE "^loader_(brand|logo)=\"?${_art}\"?\$" "${COREDIR}/src/etc/rc.loader.d"; then
			warn "Keeping ${_f##*/}: still selected in rc.loader.d"
			continue
		fi
		log "Removing unused upstream artwork ${_f##*/}"
		run $LINENO git -C "${COREDIR}" rm -q "${_f#${COREDIR}/}"
		NEW_FILES=$((NEW_FILES + 1))
	done
fi

# =====================================================================
# GUI: HELP AND LICENSE MENU ENTRIES
# =====================================================================
_menu="${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Core/Menu/Menu.xml"
if [ "${GUI_REMOVE_HELP}" = "1" ] || [ "${GUI_REMOVE_LICENSE}" = "1" ]; then
	step "GUI: removing the external Help links and the License entry"
	[ -f "${_menu}" ] || die $LINENO "${_menu#${COREDIR}/} not found"
	if ! command -v xmlstarlet >/dev/null 2>&1 && ! command -v xml >/dev/null 2>&1; then
		die $LINENO "xmlstarlet is not installed"
	fi
	run $LINENO xmllint --noout "${_menu}"
	if [ "${GUI_REMOVE_HELP}" = "1" ]; then
		_n="$(xml_tool sel -t -v 'count(/menu/Help)' "${_menu}")"
		if [ "${_n}" -gt 0 ]; then
			log "Removing the Help menu:"
			xml_tool sel -t -m '/menu/Help/*' -v 'name()' -o ' -> ' -v '@url' -n "${_menu}" | sed 's/^/    /'
			run $LINENO xml_tool ed -L -d '/menu/Help' "${_menu}"
		else
			warn "No <Help> menu in ${_menu#${COREDIR}/} (VERIFY)"
		fi
	fi
	if [ "${GUI_REMOVE_LICENSE}" = "1" ]; then
		_n="$(xml_tool sel -t -v 'count(//*[@url="/ui/core/license"])' "${_menu}")"
		if [ "${_n}" -gt 0 ]; then
			log "Removing the License entry (/ui/core/license); the notices ship in ${LEGAL_NAME}"
			run $LINENO xml_tool ed -L -d '//*[@url="/ui/core/license"]' "${_menu}"
		else
			warn "No License entry in ${_menu#${COREDIR}/} (VERIFY)"
		fi
	fi
	run $LINENO xmllint --noout "${_menu}"
	_ext=""
	for _m in $(find "${COREDIR}/src/opnsense/mvc/app/models" -name Menu.xml); do
		_ext="${_ext} $(xml_tool sel -t -m '//*[@IsExternal="Y"]' -v '@url' -n "${_m}" 2>/dev/null | tr '\n' ' ')"
	done
	_ext="$(echo ${_ext})"
	if [ -n "${_ext}" ]; then
		warn "External links still in core menus: ${_ext}"
	else
		log "No external links left in core menus"
	fi
fi

# =====================================================================
# CLOCK FLOOR, "SET DATE AND TIME" AND THE INSTALLER DATE STEP
# =====================================================================
# A unit with a flat CMOS battery or an unset BIOS clock boots in 1999 and,
# air-gapped, nothing corrects it. CLOCK_FLOOR_EPOCH is the build time (never
# earlier than the date this kit was released, in case the build host's own
# clock is wrong).
if [ "${DURG_CLOCK_FLOOR}" = "1" ] || [ "${DURG_INSTALL_CLOCK}" = "1" ]; then
	step "Clock floor and date/time tools"
	for _cf in "${CLOCKFLOOR_SCRIPT}" "${SETTIME_SCRIPT}" "${INSTALLER_TIME_SCRIPT}"; do
		[ -f "${_cf}" ] || die $LINENO "${_cf} not found - put it next to this script"
		_ckit="$(sed -n 's/^KIT_VERSION="\(.*\)"$/\1/p' "${_cf}" | head -n 1)"
		[ "${_ckit}" = "${DURG_KIT_VERSION}" ] || die $LINENO "${_cf} is from kit ${_ckit:-unknown}, this script is ${DURG_KIT_VERSION}"
	done
	CLOCK_FLOOR_MIN=1794873600		# 2026-11-17 00:00:00 UTC
	CLOCK_FLOOR_EPOCH="$(date -u +%s)"
	case "${CLOCK_FLOOR_EPOCH}" in ''|*[!0-9]*) die $LINENO "cannot read the build host clock" ;; esac
	if [ "${CLOCK_FLOOR_EPOCH}" -lt "${CLOCK_FLOOR_MIN}" ]; then
		warn "The build host clock is before the kit release date; using the release date as the clock floor"
		CLOCK_FLOOR_EPOCH="${CLOCK_FLOOR_MIN}"
	fi
	case "${DURG_TIMEZONE}" in
	Asia/Kolkata|Asia/Calcutta) CLOCK_ENTRY_OFFSET=19800; CLOCK_ENTRY_LABEL=IST ;;
	*) CLOCK_ENTRY_OFFSET=0; CLOCK_ENTRY_LABEL=UTC ;;
	esac
	log "Date and time are entered in ${CLOCK_ENTRY_LABEL} (the system clock stays UTC)"
	log "Clock floor: ${CLOCK_FLOOR_EPOCH} ($(date -u -r "${CLOCK_FLOOR_EPOCH}" '+%Y-%m-%d %H:%M' 2>/dev/null || echo unknown) UTC)"
fi
if [ "${DURG_CLOCK_FLOOR}" = "1" ]; then
	_early="${COREDIR}/src/etc/rc.syshook.d/early"
	_cdir="${COREDIR}/src/etc/durg"
	[ -d "${_early}" ] || die $LINENO "${_early#${COREDIR}/} not found"
	run $LINENO mkdir -p "${_cdir}" "${COREDIR}/src/sbin"
	{ printf '%s\n' "${CLOCK_FLOOR_EPOCH}"; printf 'offset=%s\nlabel=%s\n' "${CLOCK_ENTRY_OFFSET}" "${CLOCK_ENTRY_LABEL}"; } > "${_cdir}/clock-floor"
	run $LINENO chmod 0444 "${_cdir}/clock-floor"
	run $LINENO cp "${CLOCKFLOOR_SCRIPT}" "${_early}/01-durg-clockfloor"
	run $LINENO chmod 0755 "${_early}/01-durg-clockfloor"
	run $LINENO cp "${SETTIME_SCRIPT}" "${COREDIR}/src/sbin/durg-set-time"
	run $LINENO chmod 0755 "${COREDIR}/src/sbin/durg-set-time"
	sh -n "${_early}/01-durg-clockfloor" || die $LINENO "01-durg-clockfloor does not parse"
	sh -n "${COREDIR}/src/sbin/durg-set-time" || die $LINENO "durg-set-time does not parse"
	NEW_FILES=$((NEW_FILES + 3))
	_osh="${COREDIR}/src/sbin/opnsense-shell"
	if [ -f "${_osh}" ]; then
		apply_edit "${_osh}" 1 \
			'CMD_SETPORTS="/usr/local/opnsense/scripts/shell/setports.php"' \
			'CMD_SETPORTS="/usr/local/opnsense/scripts/shell/setports.php"; CMD_SETTIME="/usr/local/sbin/durg-set-time"' \
			"console menu: CMD_SETTIME" "opnsense-shell: CMD_SETPORTS line not found (upstream changed) - option 14 not added" || true
		apply_edit "${_osh}" 1 \
			'shell)' \
			'settime) shift; exec ${CMD_SETTIME} "${@}" ;; shell)' \
			"console: opnsense-shell settime" "opnsense-shell: 'shell)' case not found exactly once" || true
		apply_edit_m "${_osh}" 1 \
			'	${CMD_RESTORE}' \
			'	${CMD_RESTORE}
	;;
14)
	${CMD_SETTIME}' \
			'14)' \
			"console menu case 14" "opnsense-shell: case 13 not found exactly once - option 14 not wired" || true
		apply_edit_m "${_osh}" 1 \
			'echo "  6) Reboot system                      13) Restore a backup"' \
			'echo "  6) Reboot system                      13) Restore a backup"
echo "                                        14) Set date and time"' \
			'14) Set date and time' \
			"console menu line: 14) Set date and time" "opnsense-shell: menu line 6/13 not found (upstream changed) - option 14 not listed" || true
	else
		warn "${_osh#${COREDIR}/} not found - console option 14 not added"
	fi
	log "Clock floor: boot hook 01-durg-clockfloor, stamp /usr/local/etc/durg/clock-floor, tool durg-set-time (console option 14)"
fi

# =====================================================================
# GUI: WIRELESS MENU (air-gapped units have no radio hardware)
# =====================================================================
[ -n "${GUI_REMOVE_WIRELESS}" ] || { [ "${DURG_AIRGAP}" = "1" ] && GUI_REMOVE_WIRELESS=1 || GUI_REMOVE_WIRELESS=0; }
if [ "${GUI_REMOVE_WIRELESS}" = "1" ]; then
	step "GUI: removing Interfaces: Wireless"
	_imenu="${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Interfaces/Menu/Menu.xml"
	[ -f "${_imenu}" ] || die $LINENO "${_imenu#${COREDIR}/} not found"
	if grep -q '<Wireless order=' "${_imenu}"; then
		[ "$(grep -c '<Wireless order=' "${_imenu}")" = "1" ] && [ "$(grep -c '</Wireless>' "${_imenu}")" = "1" ] \
			|| die $LINENO "${_imenu#${COREDIR}/}: Wireless block not recognised (upstream changed)"
		awk '/<Wireless order=/ { skip = 1 } !skip { print } /<\/Wireless>/ { skip = 0 }' "${_imenu}" > "${_imenu}.durg" \
			|| die $LINENO "cannot rewrite ${_imenu}"
		cat "${_imenu}.durg" > "${_imenu}"; rm -f "${_imenu}.durg"
		run $LINENO xmllint --noout "${_imenu}"
		log "Interfaces: Wireless menu removed"
	else
		log "Interfaces: Wireless menu already removed"
	fi
fi

# =====================================================================
# SECURITY BASELINE (installed with core, applied early at every boot)
# =====================================================================
if [ "${HARDENING}" = "1" ]; then
	step "Security baseline"
	_hookdir="${COREDIR}/src/etc/rc.syshook.d/early"
	_loaderdir="${COREDIR}/src/etc/rc.loader.d"
	[ -d "${_hookdir}" ] || die $LINENO "${_hookdir#${COREDIR}/} not found"
	[ -d "${_loaderdir}" ] || die $LINENO "${_loaderdir#${COREDIR}/} not found"
	_hook="${_hookdir}/05-durg-baseline"
	cat > "${_hook}" <<'HOOK'
#!/bin/sh
#
# DURG-FW security baseline - installed by the DURG-FW core package and run
# by rc.syshook early during boot. A setting is applied only when this
# kernel provides it and the administrator has not set it under
# System: Settings: Tunables; tunables processed later in the boot win.
#
CONFIG="/conf/config.xml"
APPLIED=0
SKIPPED=0

while read -r NAME VALUE; do
	case "${NAME}" in
	""|"#"*)
		continue
		;;
	esac
	if ! /sbin/sysctl -N "${NAME}" > /dev/null 2>&1; then
		SKIPPED=$((SKIPPED + 1))
		continue
	fi
	if [ -f "${CONFIG}" ] && grep -qF "<tunable>${NAME}</tunable>" "${CONFIG}"; then
		SKIPPED=$((SKIPPED + 1))
		continue
	fi
	if /sbin/sysctl "${NAME}=${VALUE}" > /dev/null 2>&1; then
		APPLIED=$((APPLIED + 1))
	else
		SKIPPED=$((SKIPPED + 1))
	fi
done << EOF
# process visibility and debugging by unprivileged users
security.bsd.see_other_uids 0
security.bsd.see_other_gids 0
security.bsd.see_jail_proc 0
security.bsd.unprivileged_read_msgbuf 0
security.bsd.unprivileged_proc_debug 0
security.bsd.hardlink_check_uid 1
security.bsd.hardlink_check_gid 1
# address space layout randomisation, no user core dumps
kern.elf64.aslr.enable 1
kern.elf64.aslr.pie_enable 1
kern.coredump 0
# network: no ICMP redirects, no ICMP-triggered TCP resets
net.inet.tcp.icmp_may_rst 0
net.inet.icmp.drop_redirect 1
net.inet.ip.redirect 0
net.inet6.icmp6.rediraccept 0
net.inet6.ip6.redirect 0
# closed ports stay silent (no RST / port unreachable), SYN flood protection
net.inet.tcp.blackhole 2
net.inet.udp.blackhole 1
net.inet.tcp.syncookies 1
# unpredictable process ids and IP ids
kern.randompid 1
net.inet.ip.random_id 1
# console keyboard cannot reboot, halt, panic or enter the kernel debugger
kern.vt.kbd_reboot 0
kern.vt.kbd_halt 0
kern.vt.kbd_poweroff 0
kern.vt.kbd_panic 0
kern.vt.kbd_debug 0
# no IP source routing, no broadcast echo / address-mask replies (recon + amplification)
net.inet.ip.sourceroute 0
net.inet.ip.accept_sourceroute 0
net.inet.icmp.bmcastecho 0
net.inet.icmp.maskrepl 0
# no ICMP timestamp replies (Nessus 10114 "ICMP Timestamp Request Remote Date Disclosure")
net.inet.icmp.tstamprepl 0
# invalid SYN+FIN segments are dropped; stack guard pages; nothing may map page zero
net.inet.tcp.drop_synfin 1
security.bsd.stack_guard_page 1
security.bsd.map_at_zero 0
EOF

echo "Security baseline: ${APPLIED} applied, ${SKIPPED} skipped"
/usr/bin/logger -t durg-baseline "${APPLIED} settings applied, ${SKIPPED} skipped" 2>/dev/null
exit 0
HOOK
	run $LINENO chmod 0755 "${_hook}"
	cat > "${_loaderdir}/25-durg-hardening" <<'CHUNK'
# DURG-FW boot-time hardening (runtime part: rc.syshook.d/early/05-durg-baseline)
security.bsd.allow_destructive_dtrace="0"
CHUNK
	if [ "${BOOT_LOCKDOWN}" = "1" ]; then
		cat >> "${_loaderdir}/25-durg-hardening" <<'CHUNK'
# Boot lockdown: no boot menu, and key presses cannot interrupt the boot, so
# there is no way to single-user mode, the loader prompt or changed boot
# options from the keyboard. Recovery: boot the installer media (password
# reset, configuration import, reinstall).
autoboot_delay="-1"
beastie_disable="YES"
CHUNK
		log "Boot lockdown: autoboot_delay=-1, beastie_disable=YES"
	fi
	NEW_FILES=$((NEW_FILES + 1))
	log "Installed ${_hook#${COREDIR}/} and ${_loaderdir#${COREDIR}/}/25-durg-hardening"
	log "Baseline: $(grep -E '^(security|kern|net)\.' "${_hook}" | tr '\n' ',')"
fi

# =====================================================================
# EXTENDED SECURITY HARDENING (kit .27)
# =====================================================================
# Seven controls, each independently switchable (see the config block):
#   loader module blacklist, sshd drop-in, management-interface binding,
#   kernel audit (auditd), TLS syslog, file-integrity baseline, least-privilege
#   assertions. Package pinning and image signing are in their own stages
#   (Strategy A above, "Locating image" below). Every edit is an exact-match,
#   idempotent change; anything that cannot be applied exactly dies loudly.
step "Extended security hardening"

# sample_seed <caller-line> <marker> <anchor> <insertion> <label>
# Inserts <insertion> directly after the literal <anchor> (which must occur
# exactly once) in config.xml.sample, unless <marker> is already present.
sample_seed() {
	_ss_c="$1"; _ss_m="$2"; _ss_a="$3"; _ss_i="$4"; _ss_l="$5"
	[ -f "${_sample}" ] || die "${_ss_c}" "config.xml.sample not found - cannot seed ${_ss_l}"
	if grep -qF -- "${_ss_m}" "${_sample}"; then
		log "  ${_ss_l}: already in config.xml.sample"
		return 0
	fi
	replace_exact "${_sample}" 1 "${_ss_a}" "${_ss_a}${_ss_i}" \
		|| die "${_ss_c}" "config.xml.sample: anchor '${_ss_a}' not found exactly once - cannot seed ${_ss_l}"
	log "  ${_ss_l}: seeded in config.xml.sample"
}

# ---- 0b. Unbound: no identity / version disclosure -------------------
# Seeds OPNsense\Unbound\Unboundplus advanced hideidentity + hideversion
# (model 1.0.15 in 26.7.4: both BooleanFields, template unbound.conf
# writes "hide-identity: yes" / "hide-version: yes"). Only a seed: an existing
# <unboundplus> section in the sample is left alone.
# kit .49: the section carries NO version attribute. At every boot convert_config() runs the model
# migrations (pluginctl -M); an unversioned section is migrated from scratch and saved with every
# model default, keeping the seeded values. With version="1.0.15" (kit .45 - .48) nothing filled
# the defaults: empty port, zone type and access lists, so Unbound refused its configuration and
# did not start (26.7.4_118; "templates...failed" at boot).
if [ "${DNS_HIDE_IDENTITY}" = "1" ]; then
	sample_seed $LINENO '<unboundplus' '<OPNsense>' \
'<unboundplus><advanced><hideidentity>1</hideidentity><hideversion>1</hideversion></advanced></unboundplus>' \
		"Unbound hides identity and version"
fi

# ---- 0c. Air-gap profile and DURG-CMS management (kit .46) ------------------------
# Seeds the shipped configuration (config.xml.sample), installs the settings files and the
# enrollment tools under /usr/local/etc/durg and /usr/local/sbin. No private key, API key,
# secret or password is ever written here: the unit makes its own at enrollment.
if [ "${DURG_AIRGAP}" = "1" ] || [ "${CMS_GROUP}" = "1" ] || [ "${DNS_HIDE_IDENTITY}" = "1" ]; then
	step "Air-gap profile and DURG-CMS management (kit .46)"
fi

# Unbound stays enabled: general/enabled is seeded as well (the boot migration M1_0_5 also takes it
# from upstream's <unbound><enable>). kit .49: the section is unversioned (see 0b), so the boot
# migration writes every model default; tested on 26.7.4_119 with and without forwarders.
if [ "${DNS_HIDE_IDENTITY}" = "1" ] || [ "${DURG_AIRGAP}" = "1" ]; then
	if ! grep -qF '<unboundplus' "${_sample}"; then
		sample_seed $LINENO '<unboundplus>' '<OPNsense>' '<unboundplus></unboundplus>' \
			"Unbound section"
	fi
	sample_seed $LINENO '<unboundplus><general><enabled>1</enabled></general>' '<unboundplus>' \
		'<general><enabled>1</enabled></general>' "Unbound enabled (as upstream's <unbound><enable>)"
fi
if [ -f "${_sample}" ] && grep -q '<unboundplus version=' "${_sample}"; then
	die $LINENO "config.xml.sample: the <unboundplus> section has a version attribute - the boot migration would not fill its defaults and Unbound would not start (kit .49)"
fi

if [ "${DURG_AIRGAP}" = "1" ]; then
	# Unbound forwards every query to the internal servers: a catch-all forwarder means it never
	# recurses from the root servers, so root hints are not used.
	_dots=""
	for _n in $(printf '%s' "${DURG_DNS_FORWARDERS}" | tr ',' ' '); do
		_dots="${_dots}<dot><enabled>1</enabled><type>forward</type><domain></domain><server>${_n}</server><port></port><verify></verify></dot>"
	done
	sample_seed $LINENO '<dots><dot>' '<unboundplus><general><enabled>1</enabled></general>' \
		"<dots>${_dots}</dots>" "Unbound forwards everything to ${DURG_DNS_FORWARDERS}"
	# system name servers: the same internal servers; DHCP/PPP on the WAN may not replace them
	_dns=""
	for _n in $(printf '%s' "${DURG_DNS_FORWARDERS}" | tr ',' ' '); do _dns="${_dns}<dnsserver>${_n}</dnsserver>"; done
	sample_seed $LINENO '<dnsserver>' '<dnsallowoverride_exclude/>' "${_dns}" "system DNS servers ${DURG_DNS_FORWARDERS}"
	apply_edit "${_sample}" 1 '<dnsallowoverride>1</dnsallowoverride>' '<dnsallowoverride>0</dnsallowoverride>' \
		"DNS servers cannot be overridden by DHCP or PPP" \
		"config.xml.sample: <dnsallowoverride>1</dnsallowoverride> not found exactly once (upstream changed)" \
		|| die $LINENO "cannot switch off dnsallowoverride in config.xml.sample"
fi

if [ "${CMS_GROUP}" = "1" ]; then
	_cdir="${COREDIR}/src/etc/durg"
	run $LINENO mkdir -p "${_cdir}"
	# 1. the privilege list for the tier (manage = manage + monitor rows, monitor = monitor rows)
	if [ "${CMS_GROUP_TIER}" = "manage" ]; then _tiers='manage|monitor'; else _tiers='monitor'; fi
	awk -F, -v t="${_tiers}" 'NR > 1 && $1 ~ ("^(" t ")$") { print $2 }' "${_pcsv}" | sort -u > "${_cdir}/cms-privileges.txt"
	_pn="$(grep -c . "${_cdir}/cms-privileges.txt")"
	[ "${_pn}" -gt 0 ] || die $LINENO "${_pcsv}: no privileges for tier ${CMS_GROUP_TIER}"
	grep -qvE '^[a-z0-9-]+$' "${_cdir}/cms-privileges.txt" && die $LINENO "${_pcsv}: a privilege key is not a plain name (lower-case letters, digits, hyphen)"
	grep -qx 'page-all' "${_cdir}/cms-privileges.txt" && die $LINENO "${_pcsv} lists page-all: the DURG-CMS group is never a full administrator"
	log "  DURG-CMS tier ${CMS_GROUP_TIER}: ${_pn} privileges from $(basename "${_pcsv}")"
	# 2. every key must exist in this release's ACL.xml files
	_aclk="${CACHE_DIR:-/tmp}/durg-acl-keys.$$"
	{ find "${COREDIR}/src/opnsense/mvc/app/models" -name ACL.xml 2>/dev/null
	  [ -d "${PLUGINSDIR}" ] && find "${PLUGINSDIR}" -path '*/models/*' -name ACL.xml 2>/dev/null
	  # kit .50: the System: DURG-CMS page ACL (api-durgcms-status) is copied into the core further down
	  [ -f "${CMS_GUI_DIR}/mvc/models/OPNsense/DurgCms/ACL/ACL.xml" ] && echo "${CMS_GUI_DIR}/mvc/models/OPNsense/DurgCms/ACL/ACL.xml"
	  # kit 126: the AI plugin (os-durg-ai) privileges, e.g. page-services-durgai for the monitor tier
	  [ "${AI_ASSIST}" = "1" ] && find "${AI_PLUGIN_SRC:-${LOGO_SOURCE_DIR}/ai/durg-ai}" -path '*/models/*' -name ACL.xml 2>/dev/null; } \
		| while IFS= read -r _af; do sed -n 's/^ \{3,4\}<\([A-Za-z0-9_.-]*\)>[[:space:]]*$/\1/p' "${_af}"; done | sort -u > "${_aclk}"
	[ -s "${_aclk}" ] || die $LINENO "no ACL.xml keys found under ${COREDIR}: cannot check the DURG-CMS privileges"
	# kit .47: the tier is chosen per enrollment, so both lists ship (manage = manage + monitor rows)
	awk -F, 'NR > 1 && $1 ~ /^(manage|monitor)$/ { print $2 }' "${_pcsv}" | sort -u > "${_cdir}/cms-privileges-manage.txt"
	awk -F, 'NR > 1 && $1 == "monitor" { print $2 }' "${_pcsv}" | sort -u > "${_cdir}/cms-privileges-monitor.txt"
	for _t in manage monitor; do
		[ -s "${_cdir}/cms-privileges-${_t}.txt" ] || die $LINENO "${_pcsv}: no privileges for tier ${_t}"
		grep -qx 'page-all' "${_cdir}/cms-privileges-${_t}.txt" && die $LINENO "${_pcsv} lists page-all: the DURG-CMS group is never a full administrator"
	done
	log "  DURG-CMS tiers shipped: manage $(grep -c . "${_cdir}/cms-privileges-manage.txt"), monitor $(grep -c . "${_cdir}/cms-privileges-monitor.txt") privileges (chosen per enrollment; default ${CMS_GROUP_TIER})"
	_miss="$(sort -u "${_cdir}/cms-privileges.txt" "${_cdir}/cms-privileges-manage.txt" "${_cdir}/cms-privileges-monitor.txt" | comm -23 - "${_aclk}" | tr '\n' ' ')"
	rm -f "${_aclk}"
	[ -z "${_miss}" ] || die $LINENO "these DURG-CMS privileges do not exist in this release's ACL.xml files: ${_miss}- the DURG-CMS kit's durg-cms-privileges.csv does not match OPNsense ${OPN_SERIES:-this release}; regenerate it there"
	log "  all ${_pn} privilege keys exist in this release's ACL.xml files"
	# 3. the group, privileges only: no member, no user, no API key, never page-all
	_pl="$(paste -sd, "${_cdir}/cms-privileges.txt")"
	sample_seed $LINENO '<name>durg-cms</name>' '<system>' \
		"<group><name>durg-cms</name><description>DURG-CMS management (API only)</description><scope>user</scope><gid>2000</gid><priv>${_pl}</priv></group>" \
		"group durg-cms (${_pn} privileges, no members)"
	( cd "${_cdir}" && if command -v sha256 >/dev/null 2>&1; then sha256 -q cms-privileges.txt; else sha256sum cms-privileges.txt | cut -d ' ' -f 1; fi ) > "${_cdir}/cms-privileges.sha256"
	printf '%s\n' "$(cat "${_cdir}/cms-privileges.sha256")" > "${_cdir}/cms-privileges.sha256.tmp" && mv "${_cdir}/cms-privileges.sha256.tmp" "${_cdir}/cms-privileges.sha256"
	for _t in manage monitor; do
		( cd "${_cdir}" && if command -v sha256 >/dev/null 2>&1; then sha256 -q "cms-privileges-${_t}.txt"; else sha256sum "cms-privileges-${_t}.txt" | cut -d ' ' -f 1; fi ) > "${_cdir}/cms-privileges-${_t}.sha256"
	done
	# 4. the management guard: the DURG-CMS address is exempt from the rate limit and an allowed source
	if [ -n "${CMS_ADDRESS}" ] && [ "${MGMT_RATE_TOOL}" != "1" ]; then
		warn "CMS_ADDRESS is set but MGMT_RATE_TOOL=0: DURG-CMS is not seeded into the rate-limit exempt list or the allowed sources"
	fi
	# 5. settings files (key=value, read by the tools, never executed)
	{
		printf 'CMS_GROUP_TIER=%s\nCMS_API_USER=%s\nprivileges=%s\n' "${CMS_GROUP_TIER}" "${CMS_API_USER}" "${_pn}"
		printf 'CMS_ADDRESS=%s\nCMS_EXPIRY_DAYS=%s\nCMS_EXPIRY_DAYS_ISOLATED=%s\n' "${CMS_ADDRESS}" "${CMS_EXPIRY_DAYS}" "${CMS_EXPIRY_DAYS_ISOLATED}"
		printf 'CMS_ENROLL_CERT=%s\nCMS_ENROLL_PLAINTEXT=%s\nMGMT_WG=%s\nMGMT_ALLOWLIST=%s\nDURG_AIRGAP=%s\n' \
			"$([ -n "${CMS_ENROLL_CERT}" ] && echo 1 || echo 0)" "${CMS_ENROLL_PLAINTEXT}" "${MGMT_WG}" "${MGMT_ALLOWLIST}" "${DURG_AIRGAP}"
		printf 'kit=%s\n' "${DURG_KIT_VERSION}"
	} > "${_cdir}/cms.conf"
	if [ -n "${CMS_ENROLL_CERT}" ]; then
		run $LINENO cp "${CMS_ENROLL_CERT}" "${_cdir}/cms-enroll.crt"
		printf '%s\n' "${CMS_ENROLL_CERT_SHA256}" > "${_cdir}/cms-enroll.crt.sha256"
		run $LINENO chmod 0444 "${_cdir}/cms-enroll.crt" "${_cdir}/cms-enroll.crt.sha256"
		log "  enrollment certificate installed read-only: $(openssl x509 -in "${CMS_ENROLL_CERT}" -noout -subject 2>/dev/null | sed 's/^subject= *//'), $(openssl x509 -in "${CMS_ENROLL_CERT}" -noout -enddate 2>/dev/null), SHA-256 ${CMS_ENROLL_CERT_SHA256}"
	else
		warn "no CMS_ENROLL_CERT: units built from this tree refuse to enroll until one is installed (durg-cms-enroll --enroll-cert FILE --fingerprint SHA256)$([ "${CMS_ENROLL_PLAINTEXT}" = "1" ] && echo ", unless CMS_ENROLL_PLAINTEXT=1 (plaintext, lab only)")"
	fi
	if [ "${MGMT_WG}" = "1" ]; then
		printf 'hub_pubkey=%s\nhub_endpoint=%s\ntunnel_net=%s\n' "${MGMT_WG_HUB_PUBKEY}" "${MGMT_WG_ENDPOINT}" "${MGMT_WG_NET}" > "${_cdir}/mgmt-wg.conf"
		log "  management tunnel: hub ${MGMT_WG_ENDPOINT}, network ${MGMT_WG_NET} (the unit makes its own key at enrollment)"
	fi
	# 6. tools
	_csb="${COREDIR}/src/sbin"; _csd="${COREDIR}/src/opnsense/scripts/durg"
	run $LINENO mkdir -p "${_csb}" "${_csd}"
	run $LINENO cp "${CMS_ENROLL_SCRIPT}" "${_csb}/durg-cms-enroll"
	run $LINENO cp "${CMS_ENROLL_PHP}" "${_csd}/cms-enroll.php"
	run $LINENO cp "${VERIFY_SCRIPT}" "${_csd}/durg-verify.sh"
	run $LINENO chmod 0755 "${_csb}/durg-cms-enroll" "${_csd}/durg-verify.sh"
	run $LINENO chmod 0644 "${_csd}/cms-enroll.php"
	sh -n "${_csb}/durg-cms-enroll" || die $LINENO "durg-cms-enroll does not parse"
	sh -n "${_csd}/durg-verify.sh" || die $LINENO "durg-verify.sh does not parse"
	# kit 143: diagnostics bundle for support (configuration without secrets, leak check before anything is written)
	[ -f "${SCRIPT_DIR}/durg-diag.sh" ] || die $LINENO "durg-diag.sh is missing from the kit"
	run $LINENO cp "${SCRIPT_DIR}/durg-diag.sh" "${_csb}/durg-diag"
	run $LINENO chmod 0755 "${_csb}/durg-diag"
	sh -n "${_csb}/durg-diag" || die $LINENO "durg-diag does not parse"
	php_lint $LINENO "${_csd}/cms-enroll.php" "cms-enroll.php does not parse"
	run $LINENO chmod 0444 "${_cdir}/cms-privileges.txt" "${_cdir}/cms-privileges.sha256" "${_cdir}/cms.conf" \
		"${_cdir}/cms-privileges-manage.txt" "${_cdir}/cms-privileges-manage.sha256" \
		"${_cdir}/cms-privileges-monitor.txt" "${_cdir}/cms-privileges-monitor.sha256"
	[ ! -f "${_cdir}/mgmt-wg.conf" ] || run $LINENO chmod 0444 "${_cdir}/mgmt-wg.conf"
	NEW_FILES=$((NEW_FILES + 14))
	log "  tools: /usr/local/sbin/durg-cms-enroll, scripts/durg/cms-enroll.php, scripts/durg/durg-verify.sh"
	# 7. the web GUI page System: DURG-CMS (kit .47): MVC page + configd backend running durg-cms-enroll
	_cg="${CMS_GUI_DIR}"
	_mvc="${COREDIR}/src/opnsense/mvc/app"
	for _f in mvc/controllers/OPNsense/DurgCms/IndexController.php mvc/controllers/OPNsense/DurgCms/Api/EnrollController.php \
		mvc/controllers/OPNsense/DurgCms/Api/StatusController.php \
		mvc/controllers/OPNsense/DurgCms/Api/SigpackController.php \
		mvc/controllers/OPNsense/DurgCms/Api/FwupdateController.php \
		mvc/controllers/OPNsense/DurgCms/Api/SafeapplyController.php mvc/controllers/OPNsense/DurgCms/Api/BlockController.php \
		mvc/controllers/OPNsense/DurgCms/ReportController.php mvc/controllers/OPNsense/DurgCms/Api/ReportController.php mvc/views/OPNsense/DurgCms/report.volt \
		mvc/controllers/OPNsense/DurgCms/Api/ScheduleController.php mvc/controllers/OPNsense/DurgCms/forms/reportSchedule.xml \
		mvc/models/OPNsense/DurgCms/ReportSchedule.xml mvc/models/OPNsense/DurgCms/ReportSchedule.php \
		mvc/models/OPNsense/DurgCms/Menu/Menu.xml mvc/models/OPNsense/DurgCms/ACL/ACL.xml mvc/views/OPNsense/DurgCms/index.volt; do
		run $LINENO mkdir -p "${_mvc}/$(dirname "${_f#mvc/}")"
		run $LINENO cp "${_cg}/${_f}" "${_mvc}/${_f#mvc/}"
		run $LINENO chmod 0644 "${_mvc}/${_f#mvc/}"
		case "${_f}" in
		*.php) php_lint $LINENO "${_mvc}/${_f#mvc/}" "${_f##*/} does not parse" ;;
		*.xml) run $LINENO xmllint --noout "${_mvc}/${_f#mvc/}" ;;
		esac
	done
	run $LINENO cp "${_cg}/cms-gui.php" "${_csd}/cms-gui.php"
	run $LINENO chmod 0755 "${_csd}/cms-gui.php"
	php_lint $LINENO "${_csd}/cms-gui.php" "cms-gui.php does not parse"
	# kit .50: status summary for the DURG-CMS dashboard (configctl durgcms status summary, api/durgcms/status/summary)
	run $LINENO cp "${_cg}/status-summary.php" "${_csd}/status-summary.php"
	run $LINENO chmod 0755 "${_csd}/status-summary.php"
	php_lint $LINENO "${_csd}/status-summary.php" "status-summary.php does not parse"
	# kit 142: Security report backend - archive with fingerprints, custom range, schedule (configctl durgcms report ...)
	run $LINENO cp "${_cg}/report-run.php" "${_csd}/report-run.php"
	run $LINENO chmod 0755 "${_csd}/report-run.php"
	php_lint $LINENO "${_csd}/report-run.php" "report-run.php does not parse"
	# kit 144: changes that go back unless DURG-CMS confirms them (api/durgcms/safeapply) and time-limited blocks
	# (api/durgcms/block); cron ends both every minute, the boot hook takes back what a restart interrupted
	for _f in safeapply.php cmsblock.php; do
		run $LINENO cp "${_cg}/${_f}" "${_csd}/${_f}"
		run $LINENO chmod 0755 "${_csd}/${_f}"
		php_lint $LINENO "${_csd}/${_f}" "${_f} does not parse"
	done
	cat > "${COREDIR}/src/etc/rc.syshook.d/early/31-durg-safeapply" <<'SAFEAPPLY'
#!/bin/sh
# DURG-FW kit 144: a DURG-CMS change that was not confirmed before the restart is taken back before the rules are loaded
[ -f /var/db/durg-safeapply/pending.json ] || exit 0
echo "An unconfirmed DURG-CMS change is taken back."
/usr/local/opnsense/scripts/durg/safeapply.php boot >/dev/null 2>&1
exit 0
SAFEAPPLY
	cat > "${COREDIR}/src/etc/rc.syshook.d/start/92-durg-cmsprivs" <<'CMSPRIVS'
#!/bin/sh
# DURG-FW kit 144: after an update an enrolled unit gives its durg-cms group the privileges of the new release, within
# the tier chosen at enrollment (does nothing when the list did not change); then the blocks of DURG-CMS are loaded
[ -r /conf/durg-cms-enroll.state ] && /usr/local/sbin/durg-cms-enroll --sync-privileges
[ -f /var/db/durg-cmsblock/blocks.json ] && /usr/local/opnsense/scripts/durg/cmsblock.php tick >/dev/null 2>&1
exit 0
CMSPRIVS
	for _f in early/31-durg-safeapply start/92-durg-cmsprivs; do
		run $LINENO chmod 0755 "${COREDIR}/src/etc/rc.syshook.d/${_f}"
		sh -n "${COREDIR}/src/etc/rc.syshook.d/${_f}" || die $LINENO "${_f} does not parse"
	done
	# an unconfirmed change must not reach the HA partner
	_fsy="${COREDIR}/src/etc/rc.filter_synchronize"
	apply_edit_m "${_fsy}" 1 'exit_on_bootup();' 'exit_on_bootup();

/* DURG-FW kit 144: nothing is synchronised while a DURG-CMS change waits for its confirmation */
if (is_file("/var/db/durg-safeapply/pending.json")) {
    syslog(LOG_NOTICE, "HA synchronisation skipped: a DURG-CMS change waits for its confirmation");
    exit;
}' '/var/db/durg-safeapply/pending.json' \
		"HA: no synchronisation while a DURG-CMS change waits for its confirmation" \
		"rc.filter_synchronize: exit_on_bootup(); not found exactly once (upstream changed)" \
		|| die $LINENO "could not hold the HA synchronisation during a DURG-CMS change"
	php_lint $LINENO "${_fsy}" "rc.filter_synchronize no longer parses"
	NEW_FILES=$((NEW_FILES + 4))
	# kit .56: signature packs pushed by DURG-CMS (api/durgcms/sigpack, installed in the background)
	run $LINENO cp "${_cg}/sigpack-apply.sh" "${_csd}/sigpack-apply.sh"
	run $LINENO chmod 0755 "${_csd}/sigpack-apply.sh"
	sh -n "${_csd}/sigpack-apply.sh" || die $LINENO "sigpack-apply.sh does not parse"
	# kit .56: offline firmware update packs pushed by DURG-CMS (api/durgcms/fwupdate, staged with durgfw-update -l)
	run $LINENO cp "${_cg}/fwupdate-apply.sh" "${_csd}/fwupdate-apply.sh"
	run $LINENO chmod 0755 "${_csd}/fwupdate-apply.sh"
	sh -n "${_csd}/fwupdate-apply.sh" || die $LINENO "fwupdate-apply.sh does not parse"
	# kit 138 (TR-137-01 F3): the unpacked sets of installed packs stayed on the unit (3.4 GB each) until a 30 GB unit
	# refused its fourth update. fwupdate-apply.sh prunes them before each new pack and, through this hook, at every boot.
	cat > "${COREDIR}/src/etc/rc.syshook.d/start/93-durg-fwprune" <<'FWPRUNE'
#!/bin/sh
# DURG-FW kit 138: remove the unpacked sets of firmware packs whose release is installed (results stay for DURG-CMS)
[ -d /var/db/durg-fwupdate ] || exit 0
/usr/local/opnsense/scripts/durg/fwupdate-apply.sh --prune
FWPRUNE
	run $LINENO chmod 0755 "${COREDIR}/src/etc/rc.syshook.d/start/93-durg-fwprune"
	sh -n "${COREDIR}/src/etc/rc.syshook.d/start/93-durg-fwprune" || die $LINENO "93-durg-fwprune does not parse"
	NEW_FILES=$((NEW_FILES + 1))
	# kit 143 (HA-13 / K13 of the 142 acceptance test): after a power failure of 10-20 minutes a unit of an HA pair
	# sometimes started the pfsync bulk update from its partner and never finished it, so CARP kept it demoted (240) and
	# it never took its role back (3 of 10 hard power-offs). Re-setting the sync device asks the partner again and
	# cleared it in 5 s. This watcher does that by itself 2 minutes after boot (3 tries), logged as "durg-pfsync".
	run $LINENO mkdir -p "${COREDIR}/src/opnsense/scripts/durg"
	cat > "${COREDIR}/src/opnsense/scripts/durg/pfsync-watch.sh" <<'PFSYNCWATCH'
#!/bin/sh
# DURG-FW kit 143 (K13): complete the pfsync bulk update of an HA pair after boot.
# After a long power failure a unit sometimes waits for its partner's bulk update forever ("pfsync bulk start" with
# no "bulk done", syncok 0): CARP keeps it demoted and it cannot take its role back. Asking the partner again by
# re-setting the sync device completes it. Nothing is done when no sync device is set, when the kernel does not
# report syncok, when the update completed, or when the partner does not answer on the sync link.
# Usage: pfsync-watch.sh [first-wait-seconds] [tries]        (started in the background by rc.syshook.d/start)
WAIT=${1:-120}
TRIES=${2:-3}
log() { /usr/bin/logger -t durg-pfsync -p daemon.notice "$*"; }
field() { /sbin/ifconfig pfsync0 2>/dev/null | sed -n "s/.*$1: \([^ ]*\).*/\1/p" | head -n 1; }
dev=$(field syncdev)
[ -n "${dev}" ] || exit 0
sleep "${WAIT}"
i=0
while :; do
	ok=$(field syncok)
	[ -n "${ok}" ] || exit 0
	if [ "${ok}" = "1" ]; then
		[ "${i}" -eq 0 ] || log "pfsync bulk update completed after ${i} new request(s); CARP priority restored"
		exit 0
	fi
	peer=$(field syncpeer)
	if [ -n "${peer}" ] && [ "${peer}" != "224.0.0.240" ] && ! /sbin/ping -c 1 -t 2 "${peer}" >/dev/null 2>&1; then
		log "pfsync bulk update not complete, partner ${peer} does not answer on ${dev}: nothing to ask (this unit keeps its CARP state)"
		exit 0
	fi
	if [ "${i}" -ge "${TRIES}" ]; then
		log "WARNING: pfsync bulk update still not complete after ${TRIES} new requests; CARP priority stays lowered - check the SYNC link and the HA settings, or reboot this unit"
		exit 1
	fi
	i=$((i + 1))
	log "pfsync bulk update not complete $((WAIT + (i - 1) * 60)) s after boot: asking ${peer:-the partner} again (${i}/${TRIES})"
	/sbin/ifconfig pfsync0 -syncdev && /sbin/ifconfig pfsync0 syncdev "${dev}" ${peer:+syncpeer "${peer}"} \
		|| log "re-setting the sync device failed"
	sleep 60
done
PFSYNCWATCH
	run $LINENO chmod 0755 "${COREDIR}/src/opnsense/scripts/durg/pfsync-watch.sh"
	sh -n "${COREDIR}/src/opnsense/scripts/durg/pfsync-watch.sh" || die $LINENO "pfsync-watch.sh does not parse"
	cat > "${COREDIR}/src/etc/rc.syshook.d/start/96-durg-pfsyncwatch" <<'PFSYNCHOOK'
#!/bin/sh
# DURG-FW kit 143 (K13): finish the pfsync bulk update of an HA pair after boot (in the background, logged as durg-pfsync)
/sbin/ifconfig pfsync0 2>/dev/null | grep -q 'syncdev: ' || exit 0
/usr/sbin/daemon -f /usr/local/opnsense/scripts/durg/pfsync-watch.sh
PFSYNCHOOK
	run $LINENO chmod 0755 "${COREDIR}/src/etc/rc.syshook.d/start/96-durg-pfsyncwatch"
	sh -n "${COREDIR}/src/etc/rc.syshook.d/start/96-durg-pfsyncwatch" || die $LINENO "96-durg-pfsyncwatch does not parse"
	NEW_FILES=$((NEW_FILES + 2))
	log "  HA: pfsync bulk-update watcher after boot (K13; rc.syshook.d/start/96-durg-pfsyncwatch)"
	if [ -n "${UPDATE_SIGN_PUBKEY}" ]; then
		[ -f "${UPDATE_SIGN_PUBKEY}" ] && grep -q 'PUBLIC KEY' "${UPDATE_SIGN_PUBKEY}" \
			|| die $LINENO "UPDATE_SIGN_PUBKEY ${UPDATE_SIGN_PUBKEY} is not a PEM public key"
		run $LINENO mkdir -p "${COREDIR}/src/etc/durg"
		run $LINENO install -m 0444 "${UPDATE_SIGN_PUBKEY}" "${COREDIR}/src/etc/durg/update-signing.pub"
		log "  firmware update packs: units require a pack signature (update-signing.pub from ${UPDATE_SIGN_PUBKEY})"
	else
		warn "UPDATE_SIGN_PUBKEY empty: firmware update packs are checked by their set signatures only (repository key)"
	fi
	# kit .53: the security dashboard - five widgets on the status summary above, and a new default
	# dashboard (for users who never saved their own layout; the upstream default stays as a function)
	_dwd="${COREDIR}/src/opnsense/www/js/widgets"
	[ -d "${_dwd}/Metadata" ] || die $LINENO "dashboard: ${_dwd#${COREDIR}/}/Metadata not found (upstream changed)"
	for _f in DurgDash.js DurgStatus.js DurgThreats.js DurgAttackers.js DurgFirewall.js DurgApps.js \
		DurgSections.js DurgSecurity.js DurgChanges.js DurgVpn.js DurgWebFilter.js DurgDns.js; do
		run $LINENO install -m 0644 "${SCRIPT_DIR}/durg-dashboard/${_f}" "${_dwd}/${_f}"
	done
	run $LINENO install -m 0644 "${SCRIPT_DIR}/durg-dashboard/Metadata/DurgDashboard.xml" "${_dwd}/Metadata/DurgDashboard.xml"
	_dbc="${COREDIR}/src/opnsense/mvc/app/controllers/OPNsense/Core/Api/DashboardController.php"
	apply_edit_m "${_dbc}" 1 \
		'    private function getDefaultDashboard()' \
		"    /* DURG-FW kit .53: the security overview first; the upstream default stays below */
    private function getDefaultDashboard()
    {
        return [
            'options' => [],
            'widgets' => [
                ['id' => 'durgstatus', 'x' => 0, 'y' => 0, 'w' => 12],
                ['id' => 'durgthreats', 'x' => 0, 'y' => 1, 'w' => 8],
                ['id' => 'durgattackers', 'x' => 8, 'y' => 1, 'w' => 4],
                ['id' => 'durgfirewall', 'x' => 0, 'y' => 2, 'w' => 4],
                ['id' => 'durgapps', 'x' => 4, 'y' => 2, 'w' => 4],
                ['id' => 'durgai', 'x' => 8, 'y' => 2, 'w' => 4],
                /* kit 142: the report sections as widgets (DurgSections.js) */
                ['id' => 'durgsecurity', 'x' => 0, 'y' => 3, 'w' => 4],
                ['id' => 'durgvpn', 'x' => 4, 'y' => 3, 'w' => 4],
                ['id' => 'durgwebfilter', 'x' => 8, 'y' => 3, 'w' => 4],
                ['id' => 'durgdns', 'x' => 0, 'y' => 4, 'w' => 4],
                ['id' => 'durgchanges', 'x' => 4, 'y' => 4, 'w' => 8],
                ['id' => 'interfaces', 'x' => 0, 'y' => 5, 'w' => 4],
                ['id' => 'traffic', 'x' => 4, 'y' => 5, 'w' => 4],
                ['id' => 'gateways', 'x' => 8, 'y' => 5, 'w' => 2],
                ['id' => 'wireguard', 'x' => 10, 'y' => 5, 'w' => 2],
                ['id' => 'systeminformation', 'x' => 0, 'y' => 6, 'w' => 4],
                ['id' => 'cpu', 'x' => 4, 'y' => 6, 'w' => 2],
                ['id' => 'memory', 'x' => 6, 'y' => 6],
                ['id' => 'disk', 'x' => 7, 'y' => 6],
                ['id' => 'services', 'x' => 8, 'y' => 6, 'w' => 4],
            ]
        ];
    }

    private function getDefaultDashboardUpstream()" \
		'getDefaultDashboardUpstream' \
		"dashboard: security overview is the default layout (durgstatus, durgthreats, durgattackers, durgfirewall, durgapps; kit 142: durgsecurity, durgvpn, durgwebfilter, durgdns, durgchanges)" \
		"Core/Api/DashboardController.php: getDefaultDashboard() not found exactly once (upstream changed)" \
		|| die $LINENO "could not set the default dashboard"
	php_lint $LINENO "${_dbc}" "DashboardController.php no longer parses after the default dashboard edit"
	run $LINENO cp "${_cg}/actions_durgcms.conf" "${COREDIR}/src/opnsense/service/conf/actions.d/actions_durgcms.conf"
	run $LINENO chmod 0644 "${COREDIR}/src/opnsense/service/conf/actions.d/actions_durgcms.conf"
	run $LINENO mkdir -p "${COREDIR}/src/etc/cron.d"
	run $LINENO cp "${_cg}/durg-cms.cron" "${COREDIR}/src/etc/cron.d/durg-cms"
	run $LINENO chmod 0644 "${COREDIR}/src/etc/cron.d/durg-cms"
	NEW_FILES=$((NEW_FILES + 14))
	log "  GUI: System: DURG-CMS (/ui/durgcms/, privilege page-system-durgcms); backend configctl durgcms gui; enrollment files in /var/db/durg-cms/outbox (24 h)"
	log "  status summary for DURG-CMS: api/durgcms/status/summary (privilege api-durgcms-status, both tiers); backend configctl durgcms status summary"
	log "  signature packs from DURG-CMS: api/durgcms/sigpack/{begin,chunk,finish,status} (privilege api-durgcms-sigpack, manage tier); backend configctl durgcms sigpack apply (sigload.sh)"
	log "  firmware update packs from DURG-CMS: api/durgcms/fwupdate/{begin,chunk,finish,status} (privilege api-durgcms-fwupdate, manage tier); backend configctl durgcms fwupdate apply; by hand: configctl durgcms fwupdate apply-local PACK.tar 1 0"
	log "  safe apply for DURG-CMS: api/durgcms/safeapply/{begin,confirm,cancel,status} (privilege api-durgcms-safeapply, manage tier); time-limited blocks: api/durgcms/block/{add,remove,list} (privilege api-durgcms-block, manage tier)"
fi

if [ "${DURG_AIRGAP}" = "1" ]; then
	_cdir="${COREDIR}/src/etc/durg"
	run $LINENO mkdir -p "${_cdir}"
	{
		printf 'DURG_AIRGAP=1\nDURG_INTERNAL_NETS=%s\nDURG_INTERNAL_HOSTS=%s\nDURG_DNS_FORWARDERS=%s\nDURG_AIRGAP_ACCEPT=%s\n' \
			"${DURG_INTERNAL_NETS}" "${DURG_INTERNAL_HOSTS}" "${DURG_DNS_FORWARDERS}" "${DURG_AIRGAP_ACCEPT}"
		printf '%s\n' "${AG_ROWS}" | sed '/^$/d' | awk -F'|' '$1 != "DISABLED" || $2 ~ /^(crash-reporter|news-feed|syslog|app-detect|suricata-rules|abuse-rules|clamav-db|dlp-rules)$/ {
			v = $4; sub(/ .*$/, "", v); if ($1 == "DISABLED") v = ""
			if ($2 == "ntp" || $2 == "dns-forwarder") next
			print "dest." $2 "=" v }'
		printf 'kit=%s\n' "${DURG_KIT_VERSION}"
	} > "${_cdir}/airgap.conf"
	run $LINENO chmod 0444 "${_cdir}/airgap.conf"
	NEW_FILES=$((NEW_FILES + 1))
	log "  /usr/local/etc/durg/airgap.conf written ($(grep -c '^dest\.' "${_cdir}/airgap.conf") destinations recorded for durg-verify.sh --airgap)"
fi

# ---- 1. loader: module blacklist -------------------------------------
# FreeBSD's own default (stand/defaults/loader.conf) is
# module_blacklist="drm drm2 radeonkms i915kms amdgpu"; setting the variable
# REPLACES it, so the default list is repeated in front of the additions.
if [ -n "${MODULE_BLACKLIST_EXTRA}" ]; then
	if [ "${HARDENING}" != "1" ]; then
		warn "MODULE_BLACKLIST_EXTRA needs HARDENING=1 (it lives in the baseline loader chunk) - skipped"
	else
		_hchunk="${COREDIR}/src/etc/rc.loader.d/25-durg-hardening"
		[ -f "${_hchunk}" ] || die $LINENO "${_hchunk#${COREDIR}/} not found - the security baseline step did not run"
		if grep -q '^module_blacklist=' "${_hchunk}"; then
			log "  module_blacklist already set in ${_hchunk#${COREDIR}/}"
		else
			printf '# Modules the boot loader must never load: the FreeBSD default list plus\n# modules a firewall has no use for (boot-time only; kldload by hand still works)\nmodule_blacklist="drm drm2 radeonkms i915kms amdgpu %s"\n' \
				"${MODULE_BLACKLIST_EXTRA}" >> "${_hchunk}"
			log "  loader: module_blacklist += ${MODULE_BLACKLIST_EXTRA}"
		fi
	fi
fi

# ---- 2. sshd drop-in --------------------------------------------------
# openssh.inc writes "Include /usr/local/etc/ssh/sshd_config.d/*.conf" FIRST,
# and sshd keeps the first value it sees, so these win over the generated
# options. No algorithm LIST that could name something this OpenSSH lacks
# (an unknown name stops sshd from starting): only long-standing, universally
# supported names. KexAlgorithms is left to OpenSSH's own (post-quantum-hybrid)
# default on purpose.
if [ "${SSH_HARDEN}" = "1" ]; then
	_sshd_d="${COREDIR}/src/etc/ssh/sshd_config.d"
	[ -d "${_sshd_d}" ] || die $LINENO "${_sshd_d#${COREDIR}/} not found in core (upstream layout changed)"
	grep -qF 'sshd_config.d' "${COREDIR}/src/etc/inc/plugins.inc.d/openssh.inc" \
		|| die $LINENO "openssh.inc no longer includes sshd_config.d - the drop-in would be ignored"
	cat > "${_sshd_d}/10-durg-hardening.conf" <<'SSHD'
# DURG-FW sshd hardening - installed by the DURG-FW core package.
# Read before the generated options (first value wins), so these override them.
MaxAuthTries 3
LoginGraceTime 30
MaxSessions 4
MaxStartups 5:50:15
PermitEmptyPasswords no
PermitUserEnvironment no
PermitTunnel no
GatewayPorts no
AllowAgentForwarding no
# local forwarding (ssh -L) stays on: it is the supported way to reach the GUI
# from outside the management network (Secure Access Runbook, Control 4C).
# Remote forwarding (-R) is refused.
AllowTcpForwarding local
Compression no
LogLevel VERBOSE
ClientAliveInterval 30
ClientAliveCountMax 4
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
SSHD
	if [ "${HIDE_SERVICE_VERSIONS}" = "1" ]; then
		# no "FreeBSD-openssh-portable-<version>" after the protocol banner (HIDE_SERVICE_VERSIONS)
		printf '%s\n' "VersionAddendum none" >> "${_sshd_d}/10-durg-hardening.conf"
	fi
	NEW_FILES=$((NEW_FILES + 1))
	log "  sshd drop-in: ${_sshd_d#${COREDIR}/}/10-durg-hardening.conf"
fi

# ---- 3. management interface binding ---------------------------------
if [ -n "${MGMT_IFACES}" ]; then
	sample_seed $LINENO '<protocol>https</protocol><interfaces>' '<protocol>https</protocol>' \
		"<interfaces>${MGMT_IFACES}</interfaces>" "web GUI listens on ${MGMT_IFACES} only"
	sample_seed $LINENO '<group>admins</group><interfaces>' '<group>admins</group>' \
		"<interfaces>${MGMT_IFACES}</interfaces>" "sshd listens on ${MGMT_IFACES} only"
fi

# ---- 3b. management-port rate limit, scan window, break-glass tool ---
# Upstream already locks out a source after 5 failed logins (lockout_handler ->
# table sshlockout, which blocks the management ports and expires after MGMT_BLOCK_MINUTES minutes; upstream: an hour)
# and ships the 'virusprot' overload table, but NOTHING fills virusprot unless a
# rule asks for it. The anti-lockout rule is the pass rule for the management
# ports, so it gets the limit; the overload goes to sshlockout (management ports
# only, auto-expiring) instead of virusprot (blocks all traffic from the source).
# Kit .35: the limit is read from config.xml (system/durg/ratelimit) every time
# the ruleset is generated, so durg-ratelimit can open a time-boxed scan window,
# change the rate or exempt sources without a rebuild. MGMT_CONN_RATE is the default.
if [ -n "${MGMT_CONN_RATE}" ] || [ "${MGMT_RATE_TOOL}" = "1" ]; then
	_flib="${COREDIR}/src/etc/inc/filter.lib.inc"
	[ -f "${_flib}" ] || die $LINENO "${_flib#${COREDIR}/} not found"
	# an earlier kit (.27-.34) edited the rule with fixed numbers: take that edit out first
	if grep -qF "DURG-FW: management-port rate limit - more than" "${_flib}" && ! grep -qF 'durg_mgmt_rate_params' "${_flib}"; then
		awk '/DURG-FW: management-port rate limit - more than/ { skip = 1; next }
		     skip == 1 && /max-src-conn-rate/ { skip = 0; next }
		     { skip = 0; print }' "${_flib}" > "${_flib}.durg" \
			|| die $LINENO "could not remove the fixed rate-limit edit of an earlier kit"
		cat "${_flib}.durg" > "${_flib}"
		rm -f "${_flib}.durg"
		log "  removed the fixed rate-limit edit of an earlier kit (replaced below)"
	fi
	if grep -qF 'durg_mgmt_rate_params' "${_flib}"; then
		log "  anti-lockout rule already reads the rate limit from the configuration"
	else
		cat > "${_flib}.helper" <<'DURGHELPER'
/*
 * DURG-FW durg_mgmt_rate: management-port rate limit and exempt sources.
 * The state lives in config.xml (system/durg/ratelimit) and is changed with
 * durg-ratelimit. A scan window lifts the limit until a stored end time, so a
 * reboot cannot leave it open; this function ignores a window that has ended.
 */
/* kit .47: the alias name durg_cms (written by durg-cms-enroll) is a valid source while the alias exists */
function durg_cms_alias_source($src)
{
    return $src === 'durg_cms' && \OPNsense\Firewall\Util::isAlias('durg_cms');
}

function durg_mgmt_ratelimit_state()
{
    global $config;
    $rl = $config['system']['durg']['ratelimit'] ?? [];
    $state = ['rate' => '@@DEFAULT_RATE@@', 'lift_all' => false, 'exempt' => []];
    if (!empty($rl['rate']) && preg_match('#^[0-9]{1,4}/[0-9]{1,3}$#', $rl['rate'])) {
        $state['rate'] = $rl['rate'];
    }
    foreach (explode(',', (string)($rl['exempt'] ?? '')) as $src) {
        $src = trim($src);
        if ($src !== '' && (is_ipaddr($src) || is_subnet($src) || durg_cms_alias_source($src))) {
            $state['exempt'][] = $src;
        }
    }
    if (!empty($rl['window_until']) && (int)$rl['window_until'] > time()) {
        $from = array_filter(array_map('trim', explode(',', (string)($rl['window_from'] ?? ''))));
        if (empty($from)) {
            $state['lift_all'] = true;
        }
        foreach ($from as $src) {
            if (is_ipaddr($src) || is_subnet($src)) {
                $state['exempt'][] = $src;
            }
        }
    }
    return $state;
}

function durg_mgmt_rate_params()
{
    $state = durg_mgmt_ratelimit_state();
    if ($state['lift_all'] || $state['rate'] === '') {
        return [];
    }
    list($count, $secs) = explode('/', $state['rate']);
    return ['max-src-conn-rate' => $count, 'max-src-conn-rates' => $secs, 'overload' => 'sshlockout'];
}

function durg_mgmt_register_exempt($fw, $lockoutif, $to_port, $pass)
{
    $state = durg_mgmt_ratelimit_state();
    if ($state['lift_all'] || $state['rate'] === '' || empty($state['exempt'])) {
        return;
    }
    $fw->registerFilterRule(
        4,
        [
            'direction' => 'in',
            'interface' => $lockoutif,
            'statetype' => 'keep',
            'protocol' => 'tcp',
            'from' => implode(',', array_unique($state['exempt'])),
            'to' => '(self)',
            'to_port' => $to_port,
            'descr' => 'DURG-FW rate-limit exempt'
        ],
        $pass
    );
}
DURGHELPER
		_rl_helper="$(sed "s#@@DEFAULT_RATE@@#${MGMT_CONN_RATE}#" "${_flib}.helper")"
		rm -f "${_flib}.helper"
		replace_exact "${_flib}" 1 "function filter_core_get_antilockout()" "${_rl_helper}

function filter_core_get_antilockout()" \
			|| die $LINENO "filter_core_get_antilockout() anchor not found exactly once in ${_flib#${COREDIR}/} (upstream changed)"
		replace_exact "${_flib}" 1 \
"                    'descr' => 'anti-lockout rule'," \
"                    'descr' => 'anti-lockout rule',
                    ...durg_mgmt_rate_params()," \
			|| die $LINENO "anti-lockout rule anchor not found exactly once in ${_flib#${COREDIR}/} (upstream changed)"
		replace_exact "${_flib}" 1 \
'        foreach ($lockoutprts as $to_port) {' \
'        foreach ($lockoutprts as $to_port) {
            durg_mgmt_register_exempt($fw, $lockoutif, $to_port, $defaults['"'"'pass'"'"']);' \
			|| die $LINENO "anti-lockout port loop anchor not found exactly once in ${_flib#${COREDIR}/} (upstream changed)"
		log "  anti-lockout rule: default ${MGMT_CONN_RATE:-no limit}, overload -> sshlockout, read from system/durg/ratelimit"
	fi
	if [ "${MGMT_ALLOWLIST}" = "1" ]; then
		if grep -qF 'durg_mgmt_register_allowlist' "${_flib}"; then
			log "  management allow-list already in ${_flib#${COREDIR}/}"
		else
			cat > "${_flib}.allow" <<'DURGALLOW'
/*
 * DURG-FW management allowed sources (kit .45).
 * Off until an administrator runs "durg-ratelimit enforce on" (system/durg/ratelimit
 * enforce=1). When on, on every interface EXCEPT the anti-lockout (primary LAN)
 * interface: the management ports (web GUI, SSH) accept only the sources in
 * "allow"; everything else is blocked. The LAN interface is never restricted, so
 * an administrator at the unit's own network can always get back in. A scan window
 * open for all sources suspends the restriction; a window limited to some sources
 * lets those sources in as well. Both pass and block rules are quick and
 * registered at priority 4, ahead of the user's rules.
 */
function durg_mgmt_register_allowlist($fw, $pass, $block)
{
    global $config;
    $rl = $config['system']['durg']['ratelimit'] ?? [];
    if (empty($rl['enforce'])) {
        return;
    }
    $allowed = [];
    $listed = [];
    foreach (explode(',', (string)($rl['allow'] ?? '')) as $src) {
        $src = trim($src);
        if ($src !== '' && (is_ipaddr($src) || is_subnet($src) || durg_cms_alias_source($src))) {
            $allowed[] = $src;
            $listed[] = $src;
        }
    }
    if (!empty($rl['window_until']) && (int)$rl['window_until'] > time()) {
        $from = array_filter(array_map('trim', explode(',', (string)($rl['window_from'] ?? ''))));
        if (empty($from)) {
            return; /* scan window open for everyone: no restriction */
        }
        foreach ($from as $src) {
            if (is_ipaddr($src) || is_subnet($src)) {
                $allowed[] = $src;
            }
        }
    }
    if (empty($listed)) {
        return; /* never block everybody: an empty list means no restriction */
    }
    $lockout = filter_core_get_antilockout();
    if (empty($lockout)) {
        return; /* anti-lockout disabled: the administrator took responsibility for access */
    }
    $lockoutif = array_keys($lockout)[0];
    $ports = $lockout[$lockoutif];
    $from = implode(',', array_unique($allowed));
    foreach ($fw->getInterfaceMapping() as $ifkey => $ifcfg) {
        if ($ifkey === $lockoutif || $ifkey === 'enc0' || empty($ifcfg['if']) || $ifcfg['if'] === 'lo0') {
            continue;
        }
        foreach ($ports as $to_port) {
            $fw->registerFilterRule(
                4,
                [
                    'direction' => 'in',
                    'interface' => $ifkey,
                    'statetype' => 'keep',
                    'protocol' => 'tcp',
                    'from' => $from,
                    'to' => '(self)',
                    'to_port' => $to_port,
                    'descr' => 'DURG-FW management allowed source'
                ],
                $pass
            );
            $fw->registerFilterRule(
                4,
                [
                    'direction' => 'in',
                    'interface' => $ifkey,
                    'statetype' => 'keep',
                    'protocol' => 'tcp',
                    'to' => '(self)',
                    'to_port' => $to_port,
                    'descr' => 'DURG-FW management allow-list: other sources blocked'
                ],
                $block
            );
        }
    }
}
DURGALLOW
			_al_helper="$(cat "${_flib}.allow")"
			rm -f "${_flib}.allow"
			replace_exact "${_flib}" 1 "function filter_core_get_antilockout()" "${_al_helper}

function filter_core_get_antilockout()" \
				|| die $LINENO "filter_core_get_antilockout() anchor not found exactly once in ${_flib#${COREDIR}/} (upstream changed)"
			replace_exact "${_flib}" 1 \
'    // [out from this Firewall, using the selected gateway].' \
'    durg_mgmt_register_allowlist($fw, $defaults['"'"'pass'"'"'], $defaults['"'"'block'"'"']);

    // [out from this Firewall, using the selected gateway].' \
				|| die $LINENO "gateway comment anchor not found exactly once in ${_flib#${COREDIR}/} (upstream changed)"
			log "  management allow-list rules added (off until 'durg-ratelimit enforce on')"
		fi
	fi
	if command -v php >/dev/null 2>&1; then
		php_lint $LINENO "${_flib}" "${_flib#${COREDIR}/} no longer parses after the rate-limit edit"
	fi
fi

# Kit .47: the DURG-CMS access rule. durg-cms-enroll (System: DURG-CMS) writes system/durg/cms
# (interfaces, ports) and the alias durg_cms; the ruleset then gets an automatic pass rule from
# durg_cms to this firewall's web GUI (and SSH) port on those interfaces, ahead of the user's rules
# (priority 4, like the anti-lockout rule) so that a user block rule cannot cut DURG-CMS off.
# Nothing is generated until a unit is enrolled; revoking removes the settings and the alias.
if [ "${CMS_GROUP}" = "1" ]; then
	_flib="${COREDIR}/src/etc/inc/filter.lib.inc"
	if grep -qF 'durg_cms_register_access' "${_flib}"; then
		log "  DURG-CMS access rule already in ${_flib#${COREDIR}/}"
	else
		cat > "${_flib}.cms" <<'DURGCMS'
/*
 * DURG-FW DURG-CMS access rule (kit .47), from system/durg/cms written by durg-cms-enroll:
 *   <cms><enabled>1</enabled><interfaces>wan,opt2,wireguard</interfaces><ports>gui|gui+ssh</ports></cms>
 * Source: the alias durg_cms (addresses, networks, nested host-name alias). Without the alias
 * the rule is not generated.
 */
function durg_cms_register_access($fw, $pass)
{
    global $config;
    $cms = $config['system']['durg']['cms'] ?? [];
    if (empty($cms['enabled']) || !\OPNsense\Firewall\Util::isAlias('durg_cms')) {
        return;
    }
    $ports = [];
    if (empty($config['system']['webgui']['port'])) {
        $ports[] = ($config['system']['webgui']['protocol'] ?? 'https') == 'https' ? '443' : '80';
    } else {
        $ports[] = $config['system']['webgui']['port'];
    }
    if (($cms['ports'] ?? 'gui+ssh') === 'gui+ssh') {
        $ports[] = empty($config['system']['ssh']['port']) ? '22' : $config['system']['ssh']['port'];
    }
    // getInterfaceMapping() is a generator in 26.7: index it as an array only after collecting it
    $map = iterator_to_array($fw->getInterfaceMapping());
    foreach (array_filter(array_map('trim', explode(',', (string)($cms['interfaces'] ?? '')))) as $ifkey) {
        if (empty($map[$ifkey]['if'])) {
            continue;
        }
        foreach (array_unique($ports) as $to_port) {
            $fw->registerFilterRule(
                4,
                [
                    'direction' => 'in',
                    'interface' => $ifkey,
                    'statetype' => 'keep',
                    'protocol' => 'tcp',
                    'from' => 'durg_cms',
                    'to' => '(self)',
                    'to_port' => $to_port,
                    '#ref' => 'ui/durgcms/',
                    'descr' => 'DURG-CMS access (System: DURG-CMS)'
                ],
                $pass
            );
        }
    }
}

/*
 * DURG-FW kit 144: sources blocked by DURG-CMS for a limited time (scripts/durg/cmsblock.php fills the table).
 * Registered right after the DURG-CMS access rule: a block never cuts DURG-CMS off. The table is declared
 * without addresses, so a filter reload keeps what is in it. Only on an enrolled unit.
 */
function durg_cms_register_deny($fw, $block)
{
    global $config;
    if (empty($config['system']['durg']['cms']['enabled'])) {
        return;
    }
    $fw->registerTable('durg_cms_deny', true);
    $fw->registerFilterRule(
        4,
        ['ipprotocol' => 'inet46', 'direction' => 'in', 'from' => '<durg_cms_deny>', '#ref' => 'ui/durgcms/',
            'descr' => 'Blocked by DURG-CMS (time-limited)'],
        $block
    );
}
DURGCMS
		_cms_fn="$(cat "${_flib}.cms")"
		rm -f "${_flib}.cms"
		replace_exact "${_flib}" 1 "function filter_core_get_antilockout()" "${_cms_fn}
function filter_core_get_antilockout()" \
			|| die $LINENO "filter_core_get_antilockout() anchor not found exactly once in ${_flib#${COREDIR}/} (upstream changed)"
		if grep -qF '    durg_mgmt_register_allowlist($fw, ' "${_flib}"; then
			# ahead of the allow-list rules, which block other sources on the management ports
			replace_exact "${_flib}" 1 \
'    durg_mgmt_register_allowlist($fw, ' \
'    durg_cms_register_access($fw, $defaults['"'"'pass'"'"']);
    durg_cms_register_deny($fw, $defaults['"'"'block'"'"']);
    durg_mgmt_register_allowlist($fw, ' \
				|| die $LINENO "allow-list call anchor not found exactly once in ${_flib#${COREDIR}/}"
		else
			replace_exact "${_flib}" 1 \
'    // [out from this Firewall, using the selected gateway].' \
'    durg_cms_register_access($fw, $defaults['"'"'pass'"'"']);
    durg_cms_register_deny($fw, $defaults['"'"'block'"'"']);

    // [out from this Firewall, using the selected gateway].' \
				|| die $LINENO "gateway comment anchor not found exactly once in ${_flib#${COREDIR}/} (upstream changed)"
		fi
		log "  DURG-CMS access rule: from alias durg_cms to the GUI (and SSH) port on the interfaces chosen at enrollment"
	fi
	if command -v php >/dev/null 2>&1; then
		php_lint $LINENO "${_flib}" "${_flib#${COREDIR}/} no longer parses after the DURG-CMS rule edit"
	fi
fi

if [ "${MGMT_RATE_TOOL}" = "1" ]; then
	_rl_dir="${COREDIR}/src/opnsense/scripts/durg"
	_rl_act="${COREDIR}/src/opnsense/service/conf/actions.d"
	_rl_sbin="${COREDIR}/src/sbin"
	[ -d "${_rl_act}" ] || die $LINENO "${_rl_act#${COREDIR}/} not found"
	run $LINENO mkdir -p "${_rl_dir}" "${_rl_sbin}"
	cat > "${_rl_dir}/ratelimit.php" <<'RLPHP'
#!/usr/local/bin/php
<?php
/*
 * DURG-FW management-port rate limit and scan window tool (kit @@KIT@@).
 *
 *   durg-ratelimit status
 *   durg-ratelimit scan-window --for 4h --reason "Nessus Nov scan" [--net lan | --from CIDR[,CIDR]]
 *   durg-ratelimit scan-window extend --for 2h
 *   durg-ratelimit scan-window end
 *   durg-ratelimit rate set N/S | rate default
 *   durg-ratelimit exempt add CIDR | exempt del CIDR
 *   durg-ratelimit allow add CIDR | allow del CIDR | allow list
 *   durg-ratelimit enforce on [--confirm 10m] | enforce confirm | enforce off | enforce status
 *   durg-ratelimit unlock IP | unlock all
 *   durg-ratelimit why IP
 *   durg-ratelimit captcha off --for 2h --reason "..." | captcha on | captcha status
 *   durg-ratelimit expire-check          (run every minute by cron)
 *
 * The limit itself is a pf rule option on the anti-lockout rule, generated by
 * filter.lib.inc from system/durg/ratelimit in config.xml. A scan window lifts
 * the limit (for all sources, or only the sources named) until a fixed time that
 * is stored in the configuration, so a reboot cannot leave it open. Every change
 * goes to syslog (auth facility) with who, when and why.
 */

if (!defined('DURG_RL_MAX_HOURS')) {
    define('DURG_RL_MAX_HOURS', @@MAX_HOURS@@);
}
if (!defined('DURG_RL_DEFAULT_RATE')) {
    define('DURG_RL_DEFAULT_RATE', '@@DEFAULT_RATE@@');
}
if (!defined('DURG_RL_CAPTCHA_FILE')) {
    define('DURG_RL_CAPTCHA_FILE', '/conf/durg-captcha-off');
}
if (!defined('DURG_RL_PFCTL')) {
    define('DURG_RL_PFCTL', '/sbin/pfctl');
}
define('DURG_RL_MIN_SECONDS', 300);

function rl_out($msg)
{
    fwrite(STDOUT, $msg . "\n");
}

function rl_err($msg)
{
    fwrite(STDERR, "durg-ratelimit: " . $msg . "\n");
}

function rl_actor()
{
    $user = getenv('SUDO_USER') ?: (function_exists('posix_getpwuid') ? (posix_getpwuid(posix_geteuid())['name'] ?? 'root') : 'root');
    $ssh = getenv('SSH_CONNECTION');
    $from = $ssh ? ' via ssh from ' . explode(' ', $ssh)[0] : ' on console';
    return $user . $from;
}

function rl_log($msg)
{
    openlog('durg-ratelimit', LOG_PID, LOG_AUTH);
    syslog(LOG_NOTICE, $msg . ' [by ' . rl_actor() . ']');
    closelog();
}

function rl_get()
{
    global $config;
    $rl = $config['system']['durg']['ratelimit'] ?? [];
    return is_array($rl) ? $rl : [];
}

function rl_save($rl, $why)
{
    global $config;
    foreach ($rl as $k => $v) {
        if ($v === '' || $v === null) {
            unset($rl[$k]);
        }
    }
    if (empty($rl)) {
        unset($config['system']['durg']['ratelimit']);
        if (empty($config['system']['durg'])) {
            unset($config['system']['durg']);
        }
    } else {
        $config['system']['durg']['ratelimit'] = $rl;
    }
    write_config('durg-ratelimit: ' . $why);
    configd_run('filter reload');
}

/* "90m" / "4h" -> seconds, within the allowed range; null when invalid */
function rl_duration($s)
{
    if (!is_string($s) || !preg_match('/^([0-9]{1,4})(m|h)$/', $s, $m)) {
        return null;
    }
    $sec = (int)$m[1] * ($m[2] === 'h' ? 3600 : 60);
    if ($sec < DURG_RL_MIN_SECONDS || $sec > DURG_RL_MAX_HOURS * 3600) {
        return null;
    }
    return $sec;
}

function rl_duration_help()
{
    return 'use --for with a value like 30m or 4h (minimum 5m, maximum ' . DURG_RL_MAX_HOURS . 'h)';
}

function rl_valid_source($s)
{
    /* kit .47: durg_cms is the DURG-CMS alias name, managed by durg-cms-enroll (System: DURG-CMS) */
    return is_ipaddr($s) || is_subnet($s) || $s === 'durg_cms';
}

/* comma list of addresses/networks -> normalized comma string, or null when any entry is invalid */
function rl_sources($s)
{
    $out = [];
    foreach (explode(',', (string)$s) as $e) {
        $e = trim($e);
        if ($e === '') {
            continue;
        }
        if (!rl_valid_source($e)) {
            return null;
        }
        $out[$e] = $e;
    }
    return empty($out) ? null : implode(',', array_values($out));
}

/* --net IF -> the static IPv4 network of that interface, or null */
function rl_net($if)
{
    global $config;
    $c = $config['interfaces'][$if] ?? null;
    if (!is_array($c) || empty($c['ipaddr']) || empty($c['subnet']) || !is_ipaddrv4($c['ipaddr']) || !is_numeric($c['subnet'])) {
        return null;
    }
    return gen_subnet($c['ipaddr'], (int)$c['subnet']) . '/' . (int)$c['subnet'];
}

function rl_args($argv, $allowed)
{
    $opt = [];
    $rest = [];
    for ($i = 0; $i < count($argv); $i++) {
        $a = $argv[$i];
        if (substr($a, 0, 2) === '--') {
            $k = substr($a, 2);
            if (!in_array($k, $allowed, true) || !isset($argv[$i + 1])) {
                return null;
            }
            $opt[$k] = $argv[++$i];
        } else {
            $rest[] = $a;
        }
    }
    return [$opt, $rest];
}

function rl_pf($args)
{
    $out = [];
    $rc = 0;
    exec(DURG_RL_PFCTL . ' ' . $args . ' 2>&1', $out, $rc);
    return [$rc, implode("\n", $out)];
}

function rl_unlock_entry($entry)
{
    if ($entry === 'durg_cms') {
        return [0, ''];
    }
    return rl_pf('-t sshlockout -T delete ' . escapeshellarg($entry));
}

function rl_state_text($rl)
{
    $lines = [];
    $rate = !empty($rl['rate']) ? $rl['rate'] . ' (set at runtime)' : (DURG_RL_DEFAULT_RATE !== '' ? DURG_RL_DEFAULT_RATE . ' (build default)' : 'no limit (build default)');
    $lines[] = 'Management-port rate limit : ' . $rate . ' new connections per source, then locked out of the management ports for @@BLOCK_MIN@@ minutes';
    $until = (int)($rl['window_until'] ?? 0);
    if ($until > time()) {
        $scope = !empty($rl['window_from']) ? 'only for ' . $rl['window_from'] : 'for ALL sources';
        $lines[] = 'Scan window                : OPEN ' . $scope . ' until ' . date('Y-m-d H:i:s', $until) . ' (' . (int)(($until - time()) / 60) . ' min left)';
        $lines[] = 'Window reason              : ' . ($rl['window_reason'] ?? '-');
    } else {
        $lines[] = 'Scan window                : closed';
    }
    $lines[] = 'Permanent exempt sources   : ' . (!empty($rl['exempt']) ? $rl['exempt'] : 'none');
    $lines[] = 'Management allowed sources : ' . (!empty($rl['allow']) ? $rl['allow'] : 'none listed')
        . (!empty($rl['enforce']) ? '  (ENFORCED on every interface except the LAN)' : '  (not enforced)');
    if (!empty($rl['enforce']) && (int)($rl['enforce_confirm_until'] ?? 0) > time()) {
        $lines[] = 'Enforcement is UNCONFIRMED: it switches itself off at ' . date('Y-m-d H:i:s', (int)$rl['enforce_confirm_until']) . ' unless you run: durg-ratelimit enforce confirm';
    }
    return $lines;
}

function cmd_status()
{
    foreach (rl_state_text(rl_get()) as $l) {
        rl_out($l);
    }
    $cf = @file_get_contents(DURG_RL_CAPTCHA_FILE);
    if ($cf !== false && ctype_digit(trim($cf)) && (int)trim($cf) > time()) {
        rl_out('Login captcha              : OFF until ' . date('Y-m-d H:i:s', (int)trim($cf)));
    } else {
        rl_out('Login captcha              : on');
    }
    list($rc, $txt) = rl_pf('-t sshlockout -T show');
    $n = ($rc === 0 && trim($txt) !== '') ? count(array_filter(array_map('trim', explode("\n", $txt)))) : 0;
    rl_out('Locked out (sshlockout)    : ' . $n . ($n ? "\n" . $txt : ''));
    return 0;
}

function cmd_window($argv)
{
    $sub = $argv[0] ?? '';
    if ($sub === 'end') {
        $rl = rl_get();
        if ((int)($rl['window_until'] ?? 0) <= time()) {
            rl_out('No scan window is open.');
            return 0;
        }
        foreach (['window_until', 'window_from', 'window_reason'] as $k) {
            unset($rl[$k]);
        }
        rl_save($rl, 'scan window ended');
        rl_log('scan window ended early');
        rl_out('Scan window ended; the rate limit is back in force.');
        return 0;
    }
    $extend = ($sub === 'extend');
    $parsed = rl_args($extend ? array_slice($argv, 1) : $argv, ['for', 'reason', 'from', 'net']);
    if ($parsed === null || !empty($parsed[1])) {
        rl_err('usage: scan-window --for 4h --reason "text" [--net IF | --from CIDR,...] | scan-window extend --for 2h | scan-window end');
        return 2;
    }
    $opt = $parsed[0];
    $sec = rl_duration($opt['for'] ?? null);
    if ($sec === null) {
        rl_err(rl_duration_help() . ' (a scan window must always have an end)');
        return 2;
    }
    $rl = rl_get();
    $open = (int)($rl['window_until'] ?? 0) > time();
    if ($extend) {
        if (!$open) {
            rl_err('no scan window is open; start one with --for and --reason');
            return 2;
        }
        $reason = trim($opt['reason'] ?? ($rl['window_reason'] ?? ''));
        $from = $rl['window_from'] ?? '';
    } else {
        $reason = trim($opt['reason'] ?? '');
        if (strlen($reason) < 3 || strlen($reason) > 120 || preg_match('/[^\x20-\x7E]/', $reason)) {
            rl_err('--reason is required (3 to 120 printable characters): who is scanning and why');
            return 2;
        }
        if (isset($opt['net']) && isset($opt['from'])) {
            rl_err('use either --net or --from, not both');
            return 2;
        }
        $from = '';
        if (isset($opt['net'])) {
            $from = rl_net($opt['net']);
            if ($from === null) {
                rl_err("interface '" . $opt['net'] . "' has no static IPv4 network; use --from");
                return 2;
            }
        } elseif (isset($opt['from'])) {
            $from = rl_sources($opt['from']);
            if ($from === null) {
                rl_err('--from must be a comma list of IP addresses or CIDR networks');
                return 2;
            }
        }
    }
    $until = time() + $sec;
    if ($extend) {
        /* extend adds to the time left, but never beyond the maximum from now */
        $until = min((int)$rl['window_until'] + $sec, time() + DURG_RL_MAX_HOURS * 3600);
    }
    $rl['window_until'] = (string)$until;
    $rl['window_from'] = $from;
    $rl['window_reason'] = $reason;
    rl_save($rl, 'scan window ' . ($extend ? 'extended' : 'opened'));
    if ($from === '') {
        rl_pf('-t sshlockout -T flush');
    } else {
        foreach (explode(',', $from) as $e) {
            rl_unlock_entry($e);
        }
    }
    $msg = 'scan window ' . ($extend ? 'extended' : 'opened') . ' until ' . date('Y-m-d H:i:s', $until)
        . ' scope=' . ($from === '' ? 'all sources' : $from) . ' reason="' . $reason . '"';
    rl_log($msg);
    rl_out(ucfirst($msg));
    rl_out('Current lockouts were cleared. The rate limit returns by itself at the end time; "scan-window end" closes it sooner.');
    return 0;
}

function cmd_rate($argv)
{
    $rl = rl_get();
    if (($argv[0] ?? '') === 'default' && count($argv) === 1) {
        unset($rl['rate']);
        rl_save($rl, 'rate back to build default');
        rl_log('rate set to build default');
        rl_out('Rate limit is the build default again.');
        return 0;
    }
    if (($argv[0] ?? '') === 'set' && count($argv) === 2 && preg_match('#^([0-9]{1,4})/([0-9]{1,3})$#', $argv[1], $m)) {
        $n = (int)$m[1];
        $s = (int)$m[2];
        if ($n < 10 || $n > 5000 || $s < 1 || $s > 600) {
            rl_err('rate must be N/S with N from 10 to 5000 and S from 1 to 600 seconds (a limit cannot be switched off permanently; use a scan window)');
            return 2;
        }
        $rl['rate'] = $n . '/' . $s;
        rl_save($rl, 'rate set to ' . $rl['rate']);
        rl_log('rate set to ' . $rl['rate']);
        rl_out('Rate limit is now ' . $rl['rate'] . ' new connections per source.');
        return 0;
    }
    rl_err('usage: rate set N/S | rate default');
    return 2;
}

function cmd_exempt($argv)
{
    $act = $argv[0] ?? '';
    $src = $argv[1] ?? '';
    if (!in_array($act, ['add', 'del'], true) || count($argv) !== 2 || !rl_valid_source($src)) {
        rl_err('usage: exempt add CIDR | exempt del CIDR  (an IP address or a network)');
        return 2;
    }
    $rl = rl_get();
    $list = array_filter(array_map('trim', explode(',', $rl['exempt'] ?? '')));
    if ($act === 'add') {
        $list[] = $src;
        $list = array_values(array_unique($list));
        rl_unlock_entry($src);
    } else {
        $list = array_values(array_diff($list, [$src]));
    }
    $rl['exempt'] = implode(',', $list);
    rl_save($rl, 'exempt ' . $act . ' ' . $src);
    rl_log('permanent exempt ' . $act . ' ' . $src);
    rl_out('Permanent exempt sources: ' . ($rl['exempt'] !== '' ? $rl['exempt'] : 'none'));
    return 0;
}

/* the address of the administrator running this command over SSH, null on the console */
function rl_caller_ip()
{
    $c = getenv('SSH_CONNECTION');
    if (!$c) {
        return null;
    }
    $ip = explode(' ', $c)[0];
    return is_ipaddr($ip) ? $ip : null;
}

function rl_list_covers($list, $ip)
{
    foreach ($list as $e) {
        if (strpos($e, '/') === false ? $e === $ip : rl_in_net($ip, $e)) {
            return true;
        }
    }
    return false;
}

/* is this address on the primary (anti-lockout) interface network, which is never restricted */
function rl_on_lan($ip)
{
    $lan = rl_net('lan');
    return $lan !== null && strpos($ip, ':') === false && rl_in_net($ip, $lan);
}

function rl_allow_list($rl)
{
    return array_values(array_filter(array_map('trim', explode(',', $rl['allow'] ?? ''))));
}

/* refuse a change that would cut off the administrator who is making it */
function rl_self_check($list, $enforcing)
{
    $me = rl_caller_ip();
    if (!$enforcing || $me === null) {
        return true;
    }
    if (rl_on_lan($me) || rl_list_covers($list, $me)) {
        return true;
    }
    rl_err('refused: you are connected from ' . $me . ', which is not in the allowed sources and not on the LAN network - this would lock you out. Add it first: allow add ' . $me);
    return false;
}

function cmd_allow($argv)
{
    $act = $argv[0] ?? '';
    $rl = rl_get();
    $list = rl_allow_list($rl);
    if ($act === 'list' && count($argv) === 1) {
        rl_out('Management allowed sources: ' . (empty($list) ? 'none' : implode(', ', $list)) . (!empty($rl['enforce']) ? ' (ENFORCED)' : ' (not enforced)'));
        return 0;
    }
    $src = $argv[1] ?? '';
    if (!in_array($act, ['add', 'del'], true) || count($argv) !== 2 || !rl_valid_source($src)) {
        rl_err('usage: allow add CIDR | allow del CIDR | allow list  (an IP address or a network)');
        return 2;
    }
    if ($act === 'add') {
        $list[] = $src;
        $list = array_values(array_unique($list));
    } else {
        if (!in_array($src, $list, true)) {
            rl_err($src . ' is not in the allowed sources');
            return 2;
        }
        $list = array_values(array_diff($list, [$src]));
        if (!empty($rl['enforce']) && empty($list)) {
            rl_err('refused: this is the last allowed source while enforcement is on. Run: enforce off first');
            return 2;
        }
        if (!rl_self_check($list, !empty($rl['enforce']))) {
            return 2;
        }
    }
    $rl['allow'] = implode(',', $list);
    rl_save($rl, 'allow ' . $act . ' ' . $src);
    rl_log('management allowed sources ' . $act . ' ' . $src);
    rl_out('Management allowed sources: ' . ($rl['allow'] !== '' ? $rl['allow'] : 'none') . (!empty($rl['enforce']) ? ' (ENFORCED)' : ' (not enforced; run: enforce on)'));
    return 0;
}

function cmd_enforce($argv)
{
    $act = $argv[0] ?? '';
    $rl = rl_get();
    $list = rl_allow_list($rl);
    if ($act === 'status' && count($argv) === 1) {
        foreach (rl_state_text($rl) as $l) {
            if (strpos($l, 'allowed sources') !== false || strpos($l, 'UNCONFIRMED') !== false) {
                rl_out($l);
            }
        }
        return 0;
    }
    if ($act === 'off' && count($argv) === 1) {
        unset($rl['enforce'], $rl['enforce_confirm_until']);
        rl_save($rl, 'enforce off');
        rl_log('management allow-list enforcement switched OFF');
        rl_out('Enforcement is off: the management ports follow the normal firewall rules again.');
        return 0;
    }
    if ($act === 'confirm' && count($argv) === 1) {
        if (empty($rl['enforce'])) {
            rl_err('enforcement is not on');
            return 2;
        }
        unset($rl['enforce_confirm_until']);
        rl_save($rl, 'enforce confirmed');
        rl_log('management allow-list enforcement confirmed');
        rl_out('Enforcement confirmed: it stays on.');
        return 0;
    }
    if ($act === 'on') {
        $parsed = rl_args(array_slice($argv, 1), ['confirm']);
        if ($parsed === null || !empty($parsed[1])) {
            rl_err('usage: enforce on [--confirm 10m]');
            return 2;
        }
        $sec = rl_duration($parsed[0]['confirm'] ?? '10m');
        if ($sec === null) {
            rl_err('--confirm: ' . rl_duration_help());
            return 2;
        }
        if (empty($list)) {
            rl_err('refused: no allowed sources are listed, enforcement would block everybody. Run: allow add CIDR');
            return 2;
        }
        if (!rl_self_check($list, true)) {
            return 2;
        }
        $rl['enforce'] = '1';
        $rl['enforce_confirm_until'] = (string)(time() + $sec);
        rl_save($rl, 'enforce on');
        rl_log('management allow-list enforcement switched ON, unconfirmed until ' . date('Y-m-d H:i:s', time() + $sec));
        rl_out('Enforcement is ON for: ' . implode(', ', $list) . ' (every interface except the LAN).');
        rl_out('Test a login from an allowed source now. Unless you run "durg-ratelimit enforce confirm" within ' . (int)($sec / 60) . ' minutes, enforcement switches itself off again.');
        return 0;
    }
    rl_err('usage: enforce on [--confirm 10m] | enforce confirm | enforce off | enforce status');
    return 2;
}

function cmd_unlock($argv)
{
    if (count($argv) !== 1) {
        rl_err('usage: unlock IP | unlock all');
        return 2;
    }
    if ($argv[0] === 'all') {
        list($rc, $txt) = rl_pf('-t sshlockout -T flush');
    } elseif (rl_valid_source($argv[0])) {
        list($rc, $txt) = rl_unlock_entry($argv[0]);
    } else {
        rl_err('unlock takes an IP address, a network or "all"');
        return 2;
    }
    rl_log('unlock ' . $argv[0] . ' (pfctl rc=' . $rc . ')');
    rl_out(trim($txt) !== '' ? trim($txt) : 'done');
    return $rc === 0 ? 0 : 1;
}

function cmd_why($argv)
{
    if (count($argv) !== 1 || !is_ipaddr($argv[0])) {
        rl_err('usage: why IP');
        return 2;
    }
    $ip = $argv[0];
    list($rc, $txt) = rl_pf('-t sshlockout -T test ' . escapeshellarg($ip));
    $locked = (bool)preg_match('#^1/1 addresses match#', trim($txt));
    rl_out($ip . ($locked ? ' IS in the lockout table (management ports blocked). Run: durg-ratelimit unlock ' . $ip : ' is not in the lockout table.'));
    $rl = rl_get();
    $exempt = array_filter(array_map('trim', explode(',', $rl['exempt'] ?? '')));
    if ((int)($rl['window_until'] ?? 0) > time()) {
        if (empty($rl['window_from'])) {
            rl_out('A scan window is open for all sources: no rate limit applies.');
            rl_out(rl_hint());
            return 0;
        } else {
            $exempt = array_merge($exempt, explode(',', $rl['window_from']));
        }
    }
    $hit = [];
    foreach ($exempt as $e) {
        if (strpos($e, '/') === false ? $e === $ip : rl_in_net($ip, $e)) {
            $hit[] = $e;
        }
    }
    rl_out(empty($hit) ? 'The rate limit applies to this address.' : 'Exempt from the rate limit through: ' . implode(', ', $hit));
    rl_out(rl_hint());
    return 0;
}

function rl_hint()
{
    return 'If the scan is still blocked, check the pf log (Firewall: Log Files: Live View) for the management port; the SSH failed-login lockout (sshlockout_pf) uses the same table.';
}

function rl_in_net($ip, $net)
{
    list($base, $bits) = explode('/', $net);
    $a = @inet_pton($ip);
    $b = @inet_pton($base);
    if ($a === false || $b === false || strlen($a) !== strlen($b)) {
        return false;
    }
    $bits = (int)$bits;
    $bytes = intdiv($bits, 8);
    if ($bytes && strncmp($a, $b, $bytes) !== 0) {
        return false;
    }
    $rem = $bits % 8;
    if ($rem === 0) {
        return true;
    }
    $mask = (0xFF << (8 - $rem)) & 0xFF;
    return ((ord($a[$bytes]) & $mask) === (ord($b[$bytes]) & $mask));
}

function cmd_expire()
{
    $rl = rl_get();
    $until = (int)($rl['window_until'] ?? 0);
    if ($until > 0 && $until <= time()) {
        foreach (['window_until', 'window_from', 'window_reason'] as $k) {
            unset($rl[$k]);
        }
        rl_save($rl, 'scan window expired');
        rl_log('scan window expired; the rate limit is back in force');
    }
    $rl = rl_get();
    $cu = (int)($rl['enforce_confirm_until'] ?? 0);
    if (!empty($rl['enforce']) && $cu > 0 && $cu <= time()) {
        unset($rl['enforce'], $rl['enforce_confirm_until']);
        rl_save($rl, 'enforce not confirmed, switched off');
        rl_log('management allow-list enforcement was not confirmed in time and is switched OFF');
    }
    $cf = @file_get_contents(DURG_RL_CAPTCHA_FILE);
    if ($cf !== false && (!ctype_digit(trim($cf)) || (int)trim($cf) <= time())) {
        @unlink(DURG_RL_CAPTCHA_FILE);
        rl_log('captcha bypass expired; the login captcha is back');
    }
    return 0;
}

function cmd_captcha($argv)
{
    $act = $argv[0] ?? '';
    if ($act === 'status') {
        $cf = @file_get_contents(DURG_RL_CAPTCHA_FILE);
        if ($cf !== false && ctype_digit(trim($cf)) && (int)trim($cf) > time()) {
            rl_out('Login captcha is OFF until ' . date('Y-m-d H:i:s', (int)trim($cf)));
        } else {
            rl_out('Login captcha is on.');
        }
        return 0;
    }
    if ($act === 'on') {
        @unlink(DURG_RL_CAPTCHA_FILE);
        rl_log('captcha switched on');
        rl_out('Login captcha is on.');
        return 0;
    }
    if ($act === 'off') {
        $parsed = rl_args(array_slice($argv, 1), ['for', 'reason']);
        if ($parsed === null || !empty($parsed[1])) {
            rl_err('usage: captcha off --for 2h --reason "text"');
            return 2;
        }
        $sec = rl_duration($parsed[0]['for'] ?? null);
        $reason = trim($parsed[0]['reason'] ?? '');
        if ($sec === null) {
            rl_err(rl_duration_help());
            return 2;
        }
        if (strlen($reason) < 3 || strlen($reason) > 120 || preg_match('/[^\x20-\x7E]/', $reason)) {
            rl_err('--reason is required (3 to 120 printable characters)');
            return 2;
        }
        $until = time() + $sec;
        if (file_put_contents(DURG_RL_CAPTCHA_FILE, $until . "\n", LOCK_EX) === false) {
            rl_err('cannot write ' . DURG_RL_CAPTCHA_FILE);
            return 1;
        }
        @chmod(DURG_RL_CAPTCHA_FILE, 0600);
        rl_log('captcha switched OFF until ' . date('Y-m-d H:i:s', $until) . ' reason="' . $reason . '"');
        rl_out('Login captcha is off until ' . date('Y-m-d H:i:s', $until) . '; it returns by itself, or run: captcha on');
        return 0;
    }
    rl_err('usage: captcha off --for 2h --reason "text" | captcha on | captcha status');
    return 2;
}

function durg_rl_main($argv)
{
    array_shift($argv);
    $cmd = array_shift($argv) ?? '';
    switch ($cmd) {
        case 'status':
            return cmd_status();
        case 'scan-window':
            return cmd_window($argv);
        case 'rate':
            return cmd_rate($argv);
        case 'exempt':
            return cmd_exempt($argv);
        case 'allow':
            return cmd_allow($argv);
        case 'enforce':
            return cmd_enforce($argv);
        case 'unlock':
            return cmd_unlock($argv);
        case 'why':
            return cmd_why($argv);
        case 'captcha':
            return cmd_captcha($argv);
        case 'expire-check':
            return cmd_expire();
        default:
            rl_err('usage: status | scan-window ... | rate set N/S | rate default | exempt add|del CIDR | allow add|del|list | enforce on|confirm|off|status | unlock IP|all | why IP | captcha off|on|status');
            return 2;
    }
}

if (!defined('DURG_RL_TEST')) {
    require_once('config.inc');
    require_once('util.inc');
    exit(durg_rl_main($argv));
}
RLPHP
	run $LINENO sed -i '' -e "s#@@MAX_HOURS@@#${MGMT_SCAN_MAX_HOURS}#" -e "s#@@DEFAULT_RATE@@#${MGMT_CONN_RATE}#" -e "s#@@KIT@@#${DURG_KIT_VERSION}#" -e "s#@@BLOCK_MIN@@#${MGMT_BLOCK_MINUTES}#" "${_rl_dir}/ratelimit.php"
	if command -v php >/dev/null 2>&1; then
		php_lint $LINENO "${_rl_dir}/ratelimit.php" "ratelimit.php does not parse"
	fi
	cat > "${_rl_sbin}/durg-ratelimit" <<'RLSH'
#!/bin/sh
# DURG-FW: management-port rate limit, scan window and login-captcha break-glass.
# Run "durg-ratelimit status" first.
if [ "$(id -u)" != "0" ]; then
	echo "durg-ratelimit: run as root" >&2
	exit 1
fi
exec /usr/local/bin/php /usr/local/opnsense/scripts/durg/ratelimit.php "$@"
RLSH
	cat > "${_rl_sbin}/durg-captcha" <<'RCSH'
#!/bin/sh
# DURG-FW: switch the web GUI login captcha off for a limited time, or back on.
#   durg-captcha off --for 2h --reason "login scan"
#   durg-captcha on
#   durg-captcha status
exec /usr/local/sbin/durg-ratelimit captcha "$@"
RCSH
	run $LINENO chmod 0755 "${_rl_dir}/ratelimit.php" "${_rl_sbin}/durg-ratelimit" "${_rl_sbin}/durg-captcha"
	# kit .49 (build 120): configd names an action <file topic> + <section>, so the cron command
	# "durg ratelimit expire" needs section [ratelimit.expire] in actions_durg.conf. The file
	# actions_durg-ratelimit.conf with [durg.ratelimit.expire] registered "durg-ratelimit durg ratelimit
	# expire": the cron job failed every minute ("action durg.ratelimit.expire not found"), up to 26.7.4_119.
	cat >> "${_rl_act}/actions_durg.conf" <<'RLACT'

[ratelimit.expire]
command:/usr/local/sbin/durg-ratelimit
parameters:expire-check
type:script
message:Ending an expired scan window
description:DURG-FW end an expired scan window
RLACT
	if [ -n "${MGMT_RATE_EXEMPT}" ]; then
		sample_seed $LINENO '<ratelimit><exempt>' '<system>' \
			"<durg><ratelimit><exempt>${MGMT_RATE_EXEMPT}</exempt>${CMS_ALLOW_SEED:+<allow>${CMS_ALLOW_SEED}</allow>}</ratelimit></durg>" \
			"permanent rate-limit exempt sources (${MGMT_RATE_EXEMPT})"
	fi
	NEW_FILES=$((NEW_FILES + 4))
	log "  durg-ratelimit: scan windows up to ${MGMT_SCAN_MAX_HOURS} h, runtime rate and exempt sources, unlock, captcha break-glass"
fi

# ---- 4. kernel audit (auditd) ----------------------------------------
# GENERIC (which the OPNsense SMP kernel includes) carries "options AUDIT".
if [ "${AUDITD}" = "1" ]; then
	_early="${COREDIR}/src/etc/rc.syshook.d/early"
	[ -d "${_early}" ] || die $LINENO "${_early#${COREDIR}/} not found"
	grep -qE '^include[[:space:]]+GENERIC' "${TOOLSDIR}/config/${OPN_SERIES}/SMP" 2>/dev/null \
		|| warn "Cannot confirm the kernel config includes GENERIC (and so options AUDIT) - check 'sysctl security.audit' on a test unit"
	cat > "${_early}/06-durg-audit" <<'AUDIT'
#!/bin/sh
#
# DURG-FW kernel audit - installed by the DURG-FW core package, run early at
# every boot. Records logins, authentication/authorisation and administrative
# events in /var/audit (auditd(8), audit_control(5)). It never halts the
# machine: policy "cnt" drops records rather than stopping if the trail cannot
# be written. The stock audit_control is kept once as audit_control.orig.
#
AC="/etc/security/audit_control"
TAG="durg-audit"
changed=0

if [ ! -x /usr/sbin/auditd ] || [ ! -f "${AC}" ]; then
	/usr/bin/logger -t "${TAG}" "auditd or ${AC} missing - kernel audit not enabled"
	exit 0
fi

# setkey <key> <value>: make audit_control carry "key:value" exactly once
setkey() {
	if grep -q "^$1:" "${AC}"; then
		if ! grep -qx "$1:$2" "${AC}"; then
			/usr/bin/sed -i '' "s#^$1:.*#$1:$2#" "${AC}" && changed=1
		fi
	else
		printf '%s:%s\n' "$1" "$2" >> "${AC}" && changed=1
	fi
}

[ -f "${AC}.orig" ] || cp -p "${AC}" "${AC}.orig"
setkey dir /var/audit
setkey flags lo,aa,ad
setkey naflags lo,aa
setkey policy cnt,argv
setkey filesz 2M
setkey expire-after 128M
setkey minfree 20

/bin/mkdir -p /var/audit && /bin/chmod 0700 /var/audit
if /usr/sbin/service auditd onestatus >/dev/null 2>&1; then
	[ "${changed}" = 0 ] || /usr/sbin/audit -s
else
	if /usr/sbin/service auditd onestart >/dev/null 2>&1; then
		/usr/bin/logger -t "${TAG}" "kernel audit started (classes lo,aa,ad; trail /var/audit)"
	else
		/usr/bin/logger -t "${TAG}" "auditd failed to start - is 'options AUDIT' in the kernel?"
	fi
fi
exit 0
AUDIT
	run $LINENO chmod 0755 "${_early}/06-durg-audit"
	NEW_FILES=$((NEW_FILES + 1))
	log "  auditd hook: ${_early#${COREDIR}/}/06-durg-audit"
fi

# ---- 5. TLS syslog ----------------------------------------------------
# The upstream destination template ALWAYS names a client key/certificate for
# TLS, but generate_certs.php only writes those files when a client
# certificate is selected - so a TLS destination with just a trusted server
# (the common case) would point syslog-ng at files that do not exist. Make the
# client key/cert conditional on a certificate being selected; the server is
# always verified against /etc/ssl/certs (the Trust > Authorities store).
if [ -n "${SYSLOG_TLS_HOST}" ]; then
	_sltpl="${COREDIR}/src/opnsense/service/templates/OPNsense/Syslog/syslog-ng-destinations.conf"
	[ -f "${_sltpl}" ] || die $LINENO "${_sltpl#${COREDIR}/} not found (upstream layout changed)"
	if grep -qF '{% if destination.certificate %}' "${_sltpl}"; then
		log "  syslog TLS template: client certificate already optional"
	else
		replace_exact "${_sltpl}" 1 \
'                key-file("/usr/local/etc/syslog-ng/cert.d/{{dest_key}}.key")' \
'{% if destination.certificate %}
                key-file("/usr/local/etc/syslog-ng/cert.d/{{dest_key}}.key")' \
			|| die $LINENO "syslog TLS template: key-file anchor not found exactly once (upstream changed)"
		replace_exact "${_sltpl}" 1 \
'                cert-file("/usr/local/etc/syslog-ng/cert.d/{{dest_key}}.crt")' \
'                cert-file("/usr/local/etc/syslog-ng/cert.d/{{dest_key}}.crt")
{% endif %}' \
			|| die $LINENO "syslog TLS template: cert-file anchor not found exactly once (upstream changed)"
		log "  syslog TLS template: client key/certificate only when a certificate is selected"
	fi
	sample_seed $LINENO '<Syslog version=' '<OPNsense>' \
"<Syslog version=\"1.0.2\"><destinations><destination uuid=\"d7e1c5a2-3b4f-4c6d-8e9f-0a1b2c3d4e5f\"><enabled>1</enabled><transport>tls4</transport><program/><level/><facility>${SYSLOG_TLS_FACILITY}</facility><hostname>${SYSLOG_TLS_HOST}</hostname><certificate/><port>${SYSLOG_TLS_PORT}</port><rfc5424>1</rfc5424><description>DURG-FW central audit collector</description></destination></destinations></Syslog>" \
		"TLS syslog to ${SYSLOG_TLS_HOST}:${SYSLOG_TLS_PORT} (${SYSLOG_TLS_FACILITY})"
fi

# ---- 6. file-integrity baseline --------------------------------------
if [ "${INTEGRITY_BASELINE}" = "1" ]; then
	_idir="${COREDIR}/src/opnsense/scripts/durg"
	_iact="${COREDIR}/src/opnsense/service/conf/actions.d"
	_isys="${COREDIR}/src/etc/rc.syshook.d/start"
	[ -d "${_iact}" ] || die $LINENO "${_iact#${COREDIR}/} not found"
	[ -d "${_isys}" ] || die $LINENO "${_isys#${COREDIR}/} not found"
	run $LINENO mkdir -p "${_idir}"
	cat > "${_idir}/integrity.sh" <<'INTEG'
#!/bin/sh
#
# DURG-FW file-integrity tool - installed by the DURG-FW core package.
#
#   integrity.sh baseline             record the present state of the protected trees
#   integrity.sh check                compare with the recorded baseline
#   integrity.sh auto                 baseline if none exists yet, otherwise check (used at boot)
#   integrity.sh verify-release SPEC  compare the core-owned files with the release spec
#                                     published beside the image (<name>-<ver>-core-integrity.mtree);
#                                     extra files are ignored (plugins add files), changed or missing ones are not
#
# Exit status: 0 clean, 1 differences, 2 no baseline, 3 tool error.
# Differences are logged to syslog (facility auth), so with a TLS syslog
# destination they reach the central collector - tamper evidence that the
# tampered unit cannot erase afterwards.
#
# What this is NOT: a defence against an attacker who already has root and
# rewrites both the files and /conf/durg-integrity. That is why verify-release
# exists - it checks against a spec that was signed offline at build time.
#
STATE="/conf/durg-integrity"
TREES="/usr/local/www /usr/local/opnsense /usr/local/etc/inc /usr/local/etc/rc.syshook.d /usr/local/etc/rc.loader.d /usr/local/etc/ssh/sshd_config.d /usr/local/etc/php /usr/local/etc/rc.d /etc/rc.d /etc/pam.d"
KEYS="type,uid,gid,mode,size,link,sha256digest"
PKGDB="/var/db/pkg/local.sqlite"
# runtime-generated files that are not tampering (python writes __pycache__)
EXCL="${STATE}/exclude"
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH

note() { /usr/bin/logger -p "$1" -t durg-integrity "$2"; echo "$2"; }
specname() { echo "$1" | sed -e 's#^/##' -e 's#/#_#g'; }
pkgstamp() { stat -f '%m' "${PKGDB}" 2>/dev/null || echo 0; }

write_exclude() {
	printf '%s\n' '__pycache__' '*.pyc' '*.pyo' > "${EXCL}"
}

do_baseline() {
	umask 077
	mkdir -p "${STATE}" || { note auth.err "cannot create ${STATE}"; exit 3; }
	write_exclude
	rc=0
	for t in ${TREES}; do
		[ -d "${t}" ] || continue
		n="$(specname "${t}")"
		if mtree -c -k "${KEYS}" -X "${EXCL}" -p "${t}" > "${STATE}/${n}.new" 2>/dev/null; then
			mv -f "${STATE}/${n}.new" "${STATE}/${n}.mtree"
		else
			rm -f "${STATE}/${n}.new"
			note auth.err "baseline of ${t} failed"
			rc=3
		fi
	done
	[ "${rc}" = 0 ] || exit 3
	pkgstamp > "${STATE}/pkgdb.stamp"
	date +%s > "${STATE}/created"
	note auth.notice "baseline recorded for the protected trees"
}

# unowned_paths - reads paths on stdin, prints those that no installed package
# owns (a directory stands for every file below it)
unowned_paths() {
	while read -r f; do
		f="${f%/}"
		if [ -d "${f}" ]; then find "${f}" -type f; else echo "${f}"; fi
	done | while read -r g; do
		pkg which -q "${g}" >/dev/null 2>&1 || echo "${g}"
	done
}

do_check() {
	if [ ! -f "${STATE}/created" ]; then
		echo "no baseline yet - run: configctl durg integrity baseline"
		exit 2
	fi
	stale=0
	[ "$(cat "${STATE}/pkgdb.stamp" 2>/dev/null)" = "$(pkgstamp)" ] || stale=1
	bad=0
	: > "${STATE}/last-check.new"
	: > "${STATE}/extras.new"
	for t in ${TREES}; do
		n="$(specname "${t}")"
		if [ ! -d "${t}" ]; then
			[ -f "${STATE}/${n}.mtree" ] && { echo "MISSING TREE ${t}" >> "${STATE}/last-check.new"; bad=1; }
			continue
		fi
		if [ ! -f "${STATE}/${n}.mtree" ]; then
			echo "NO BASELINE FOR ${t}" >> "${STATE}/last-check.new"
			bad=1
			continue
		fi
		out="$(mtree -X "${EXCL}" -f "${STATE}/${n}.mtree" -p "${t}" 2>&1)" || {
			bad=1
			printf '== %s ==\n%s\n' "${t}" "${out}" >> "${STATE}/last-check.new"
			printf '%s\n' "${out}" | sed -n -e 's/^[[:space:]]*extra: //p' -e 's#^\./##' \
				| while read -r p; do printf '%s/%s\n' "${t}" "${p#./}"; done >> "${STATE}/extras.new"
		}
	done
	mv -f "${STATE}/last-check.new" "${STATE}/last-check"
	if [ "${bad}" = 0 ]; then
		rm -f "${STATE}/extras.new"
		note auth.info "integrity check: clean"
		exit 0
	fi
	first="$(grep -v '^==' "${STATE}/last-check" | head -n 5 | tr '\n' ';')"
	if [ "${stale}" = 1 ]; then
		# The package database changed, so some differences are expected. That
		# must not become a way to hide tampering: files a package owns are
		# verified against the package checksums, and new files that NO package
		# owns still raise the alarm.
		reason=""
		pk="$(pkg check -sqa 2>&1 | head -n 3 | tr '\n' ';')"
		[ -z "${pk}" ] || reason="pkg check reports modified package files: ${pk}"
		un="$(unowned_paths < "${STATE}/extras.new" | head -n 5 | tr '\n' ' ')"
		[ -z "${un}" ] || reason="${reason} new files no package owns: ${un}"
		rm -f "${STATE}/extras.new"
		if [ -n "${reason}" ]; then
			note auth.alert "INTEGRITY CHECK FAILED (package database changed, but) ${reason}. See ${STATE}/last-check."
		else
			note auth.warning "integrity check: differences, all explained by package changes ('pkg check -sa' is clean). Re-run the baseline to accept them. ${first}"
		fi
		exit 1
	fi
	rm -f "${STATE}/extras.new"
	note auth.alert "INTEGRITY CHECK FAILED - protected files changed with no package change. See ${STATE}/last-check. ${first}"
	exit 1
}

do_release() {
	spec="$1"
	if [ -z "${spec}" ] || [ ! -f "${spec}" ]; then
		echo "usage: integrity.sh verify-release SPEC (the *-core-integrity.mtree file from the release)"
		exit 3
	fi
	out="$(mtree -e -f "${spec}" -p / 2>&1)"
	rc=$?
	if [ "${rc}" = 0 ]; then
		note auth.info "release check: the core-owned files match the release spec"
		exit 0
	fi
	echo "${out}"
	note auth.alert "RELEASE CHECK FAILED - files differ from the signed release spec"
	exit 1
}

case "${1:-}" in
baseline)       do_baseline ;;
check)          do_check ;;
auto)           if [ -f "${STATE}/created" ]; then do_check; else do_baseline; fi ;;
verify-release) do_release "${2:-}" ;;
*)              echo "usage: integrity.sh baseline | check | auto | verify-release SPEC"; exit 3 ;;
esac
INTEG
	run $LINENO chmod 0755 "${_idir}/integrity.sh"
	# kit .49 (build 120): appended (the rate-limit action may be in the file already); sections
	# [integrity.*] register "durg integrity check", the cron command (was [durg.integrity.*] =
	# "durg durg integrity check": the nightly check never ran, up to 26.7.4_119)
	cat >> "${_iact}/actions_durg.conf" <<'ACT'

[integrity.baseline]
command:/usr/local/opnsense/scripts/durg/integrity.sh
parameters:baseline
type:script_output
message:Recording the file-integrity baseline
description:DURG-FW record the file integrity baseline

[integrity.check]
command:/usr/local/opnsense/scripts/durg/integrity.sh
parameters:check
type:script_output
message:Checking file integrity
description:DURG-FW file integrity check
ACT
	cat > "${_isys}/94-durg-integrity" <<'BOOT'
#!/bin/sh
# DURG-FW: first boot records the file-integrity baseline, later boots compare
# it. Runs in the background and at low priority so it never delays start-up.
( /usr/bin/nice -n 15 /usr/local/opnsense/scripts/durg/integrity.sh auto >/dev/null 2>&1 & )
exit 0
BOOT
	run $LINENO chmod 0755 "${_isys}/94-durg-integrity"
	# daily scheduled check (Cron model, fixed uuid so the entry is stable)
	sample_seed $LINENO '<command>durg integrity check</command>' '<OPNsense>' \
'<cron version="1.0.4"><jobs><job uuid="c3f1a2b4-5d6e-4f70-8a91-b2c3d4e5f607"><origin>cron</origin><enabled>1</enabled><minutes>17</minutes><hours>3</hours><days>*</days><months>*</months><weekdays>*</weekdays><who>root</who><command>durg integrity check</command><parameters/><description>DURG-FW file integrity check</description></job></jobs></cron>' \
		"daily file-integrity check (03:17)"
	NEW_FILES=$((NEW_FILES + 3))
	log "  integrity tool: ${_idir#${COREDIR}/}/integrity.sh, actions_durg.conf, start/94-durg-integrity"
fi

# ---- 6b. TPM 2.0 at boot (kit 143) ---------------------------------------------------
# Talks to /dev/tpm0 with four TPM 2.0 commands (Startup, SelfTest, GetCapability, GetRandom); no TPM software stack.
# Lab test 12 Dec 2026 on KVM swtpm (TPM 2.0, CRB): driver attached, started, self-test passed, random delivered.
if [ "${TPM_CHECK}" = "1" ]; then
	step "TPM 2.0 check at boot"
	[ -f "${SCRIPT_DIR}/durg-tpm.py" ] || die $LINENO "durg-tpm.py is missing from the kit"
	_tpd="${COREDIR}/src/opnsense/scripts/durg"; _tpe="${COREDIR}/src/etc/rc.syshook.d/early"
	[ -d "${_tpe}" ] || die $LINENO "${_tpe#${COREDIR}/} not found"
	run $LINENO mkdir -p "${_tpd}"
	run $LINENO cp "${SCRIPT_DIR}/durg-tpm.py" "${_tpd}/tpm-status.py"
	run $LINENO chmod 0755 "${_tpd}/tpm-status.py"
	head -n 1 "${_tpd}/tpm-status.py" | grep -q '^#!/usr/local/bin/python3' || die $LINENO "tpm-status.py has no python3 interpreter line"
	cat > "${_tpe}/01-durg-tpm" <<'BOOT'
#!/bin/sh
# DURG-FW kit 143: TPM 2.0 at boot, before the self-tests and before first-boot keys are made. Loads the driver;
# with a TPM 2.0 starts it when the firmware did not, runs its self-test and mixes 32 bytes of its random generator
# into the entropy pool. Result: /var/run/durg-tpm.status, system log (durg-tpm). Never stops the boot.
kldstat -q -n tpm.ko 2>/dev/null || kldload -n tpm 2>/dev/null || true
/usr/bin/timeout 20 /usr/local/bin/python3 /usr/local/opnsense/scripts/durg/tpm-status.py --boot >/dev/null 2>&1 || true
exit 0
BOOT
	run $LINENO chmod 0755 "${_tpe}/01-durg-tpm"
	sh -n "${_tpe}/01-durg-tpm" || die $LINENO "01-durg-tpm does not parse"
	NEW_FILES=$((NEW_FILES + 2))
	log "  TPM 2.0 check at boot (rc.syshook.d/early/01-durg-tpm, scripts/durg/tpm-status.py)"
fi

# ---- 6a. cryptographic self-tests at boot (kit 136, EAL4 FPT_TST_EXT.1) --------------
if [ "${CRYPTO_SELFTEST}" = "1" ]; then
	step "Cryptographic self-tests at boot (FPT_TST_EXT.1)"
	[ -f "${SELFTEST_SCRIPT}" ] || die $LINENO "${SELFTEST_SCRIPT} not found - put it next to this script"
	php_lint $LINENO "${SELFTEST_SCRIPT}" "durg-selftest.php does not pass php -l"
	_std="${COREDIR}/src/opnsense/scripts/durg"; _sta="${COREDIR}/src/opnsense/service/conf/actions.d"; _ste="${COREDIR}/src/etc/rc.syshook.d/early"
	[ -d "${_ste}" ] || die $LINENO "${_ste#${COREDIR}/} not found"
	run $LINENO mkdir -p "${_std}"
	run $LINENO cp "${SELFTEST_SCRIPT}" "${_std}/selftest.php"
	run $LINENO chmod 0755 "${_std}/selftest.php"
	cat > "${_ste}/02-durg-selftest" <<'BOOT'
#!/bin/sh
# DURG-FW (FPT_TST_EXT.1): cryptographic self-tests of the OpenSSL library before any service starts.
# PASS: /var/run/durg-selftest.ok (time of the test). FAIL: the result is shown on the console and kept in
# /var/log/durg-selftest.log and /conf/durg-selftest.failed; no service is started and the unit powers off.
# Test only: DURG_SELFTEST_NO_POWEROFF=1 reports the failure and returns 1 instead of powering off.
LOG=/var/log/durg-selftest.log
rm -f /var/run/durg-selftest.ok
if /usr/local/bin/php /usr/local/opnsense/scripts/durg/selftest.php --boot > "${LOG}" 2>&1; then
	date -u '+%Y-%m-%dT%H:%M:%SZ' > /var/run/durg-selftest.ok
	rm -f /conf/durg-selftest.failed
	echo "DURG-FW cryptographic self-test: $(tail -n 1 "${LOG}" | sed 's/^.*: //')"
	exit 0
fi
cp "${LOG}" /conf/durg-selftest.failed 2>/dev/null
grep -E '^FAIL|self-test' "${LOG}"
echo ">>> DURG-FW: CRYPTOGRAPHIC SELF-TEST FAILED. The unit does not start its services."
echo ">>> The result is in /conf/durg-selftest.failed. Reinstall from verified media or contact support."
[ "${DURG_SELFTEST_NO_POWEROFF:-0}" = "1" ] && exit 1
echo ">>> Powering off in 30 seconds."
sleep 30
/sbin/shutdown -p now
sleep 600
exit 1
BOOT
	run $LINENO chmod 0755 "${_ste}/02-durg-selftest"
	cat >> "${_sta}/actions_durg.conf" <<'ACT'

[selftest]
command:/usr/local/opnsense/scripts/durg/selftest.php
parameters:
type:script_output
message:Running the cryptographic self-tests
description:DURG-FW cryptographic self-tests (on demand)
ACT
	NEW_FILES=$((NEW_FILES + 2))
	log "  self-tests: scripts/durg/selftest.php, rc.syshook.d/early/02-durg-selftest, configd action \"durg selftest\""
	trace "Cryptographic self-tests at boot (early/02-durg-selftest)"
fi

# ---- 6a2. revocation check of the TLS log channel (kit 136, EAL4 FIA_X509_EXT.1) ---------
if [ "${SYSLOG_TLS_REVOCATION}" = "1" ]; then
	step "Revocation check of the TLS log channel (FIA_X509_EXT.1)"
	_sym="${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Syslog/Syslog.xml"
	_syp="${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Syslog/Syslog.php"
	_syf="${COREDIR}/src/opnsense/mvc/app/controllers/OPNsense/Syslog/forms/dialogDestination.xml"
	_syt="${COREDIR}/src/opnsense/service/templates/OPNsense/Syslog/syslog-ng-destinations.conf"
	_syg="${COREDIR}/src/opnsense/scripts/syslog/generate_certs.php"
	_syc="${COREDIR}/src/etc/inc/plugins.inc.d/core.inc"
	for _f in "${_sym}" "${_syp}" "${_syf}" "${_syt}" "${_syg}" "${_syc}"; do [ -f "${_f}" ] || die $LINENO "revocation check: ${_f#${COREDIR}/} not found"; done
	if ! grep -qF 'DURG-FW: server CA and revocation check' "${_sym}"; then
		replace_exact "${_sym}" 1 '                <certificate type="CertificateField"/>' \
'                <certificate type="CertificateField"/>
                <!-- DURG-FW: server CA and revocation check (FIA_X509_EXT.1) -->
                <server_ca type="CertificateField">
                    <Type>ca</Type>
                </server_ca>
                <require_crl type="BooleanField">
                    <Default>1</Default>
                    <Required>Y</Required>
                </require_crl>' || die $LINENO "revocation check: model anchor not found exactly once in ${_sym#${COREDIR}/}"
	fi
	if ! grep -qF 'DURG-FW: the revocation check needs the server CA' "${_syp}"; then
		replace_exact "${_syp}" 1 "                    if (in_array(\$tagname, ['certificate', 'transport']) && in_array(\$transport, ['tls4', 'tls6'])) {" \
"                    /* DURG-FW: the revocation check needs the server CA */
                    if (in_array(\$tagname, ['server_ca', 'require_crl', 'transport']) && in_array(\$transport, ['tls4', 'tls6'])
                        && (string)\$parentNode->require_crl === '1' && empty((string)\$parentNode->server_ca)) {
                        \$messages->appendMessage(new Message(
                            gettext('Select the CA that issued the server certificate: the revocation check needs it and its CRL.'),
                            \$key
                        ));
                    }
                    if (in_array(\$tagname, ['certificate', 'transport']) && in_array(\$transport, ['tls4', 'tls6'])) {" \
			|| die $LINENO "revocation check: validation anchor not found exactly once in ${_syp#${COREDIR}/}"
	fi
	if ! grep -qF 'destination.server_ca' "${_syf}"; then
		replace_exact "${_syf}" 1 '    <id>destination.rfc5424</id>' \
'    <id>destination.server_ca</id>
    <style>transport_type_tls4 transport_type_tls6 transport_type</style>
    <label>Server CA</label>
    <type>dropdown</type>
    <help>The certificate authority that issued the certificate of the log server. Only this CA is trusted for this destination. Import it (and its CRL) under System: Trust.</help>
    <grid_view>
      <visible>false</visible>
    </grid_view>
  </field>
  <field>
    <id>destination.require_crl</id>
    <style>transport_type_tls4 transport_type_tls6 transport_type</style>
    <label>Require revocation check</label>
    <type>checkbox</type>
    <help>Connect only while a current certificate revocation list (CRL) of the server CA is installed (System: Trust: Revocation). A revoked server certificate, a missing or an expired CRL stops the transfer; the messages stay in the local logs.</help>
    <grid_view>
      <visible>false</visible>
    </grid_view>
  </field>
  <field>
    <id>destination.rfc5424</id>' || die $LINENO "revocation check: form anchor not found exactly once in ${_syf#${COREDIR}/}"
	fi
	if ! grep -qF 'syslog-ng/ca.d/' "${_syt}"; then
		replace_exact "${_syt}" 1 '                crl-dir("/etc/ssl/certs")' '' \
			|| die $LINENO "revocation check: crl-dir anchor not found exactly once in ${_syt#${COREDIR}/}"
		replace_exact "${_syt}" 1 '                ca-dir("/etc/ssl/certs")' \
'{%             if destination.require_crl|default("1") == "1" or destination.server_ca|default("") != "" %}
                ca-dir("/usr/local/etc/syslog-ng/ca.d/{{dest_key}}")
                crl-dir("/usr/local/etc/syslog-ng/ca.d/{{dest_key}}")
{%             else %}
                ca-dir("/etc/ssl/certs")
                crl-dir("/etc/ssl/certs")
{%             endif %}' || die $LINENO "revocation check: ca-dir anchor not found exactly once in ${_syt#${COREDIR}/}"
	fi
	if ! grep -qF 'DURG-FW: per-destination trust directory' "${_syg}"; then
		replace_exact "${_syg}" 1 '// cleanup old/unused certs' \
'/*
 * DURG-FW: per-destination trust directory (FIA_X509_EXT.1). It holds only the server CA of the destination and
 * its CRLs (OpenSSL hash names). With "Require revocation check" the CA is written only together with a current
 * CRL, so a missing or expired CRL leaves the directory empty and the TLS connection fails (fail closed); with a
 * CRL present OpenSSL checks the server certificate against it on every connection. The state per destination is
 * kept in ca.d/<id>.status (read by durg-verify.sh).
 */
$durg_base = "/usr/local/etc/syslog-ng/ca.d";
@mkdir($durg_base, 0700, true);
$durg_keep = [];
$durg_crls = [];
foreach ((OPNsense\Core\Config::getInstance()->object()->crl ?? []) as $durg_c) {
    if (!empty((string)$durg_c->text)) {
        $durg_crls[] = [(string)$durg_c->caref, base64_decode((string)$durg_c->text)];
    }
}
foreach ((new Syslog())->destinations->destination->iterateItems() as $id => $item) {
    if (!in_array($item->transport, ["tls4", "tls6"]) || $item->enabled->isEmpty()) {
        continue;
    }
    $durg_id = str_replace("-", "", $id);
    $durg_dir = "{$durg_base}/{$durg_id}";
    $durg_keep[] = $durg_id;
    @mkdir($durg_dir, 0700, true);
    foreach (glob("{$durg_dir}/*") as $durg_f) {
        @unlink($durg_f);
    }
    $durg_req = (string)$item->require_crl !== "0";
    $durg_caref = (string)$item->server_ca;
    $durg_ca = $durg_caref !== "" ? Store::getCACertificate($durg_caref) : false;
    $durg_state = "";
    if ($durg_ca === false) {
        $durg_state = $durg_req ? "refused: no server CA selected" : "system trust store (no server CA, revocation check off)";
    } else {
        $durg_tmp = tempnam("/tmp", "durgca");
        file_put_contents($durg_tmp, $durg_ca["cert"]);
        $durg_h = trim((string)shell_exec("/usr/local/bin/openssl x509 -noout -hash -in " . escapeshellarg($durg_tmp) . " 2>/dev/null"));
        $durg_n = 0;
        $durg_current = 0;
        foreach ($durg_crls as [$durg_cref, $durg_crl]) {
            if ($durg_cref !== $durg_caref) {
                continue;
            }
            file_put_contents($durg_tmp, $durg_crl);
            $durg_ok = trim((string)shell_exec("/usr/local/bin/openssl crl -noout -in " . escapeshellarg($durg_tmp) . " -CAfile /dev/stdin 2>&1 <<EOF\n" . $durg_ca["cert"] . "\nEOF"));
            $durg_next = trim((string)shell_exec("/usr/local/bin/openssl crl -noout -nextupdate -in " . escapeshellarg($durg_tmp) . " 2>/dev/null"));
            $durg_t = strtotime(preg_replace("/^nextUpdate=/", "", $durg_next));
            if (stripos($durg_ok, "verify OK") === false || $durg_t === false || $durg_t <= time()) {
                continue;
            }
            File::file_put_contents("{$durg_dir}/{$durg_h}.r{$durg_n}", $durg_crl, 0644);
            $durg_n++;
            $durg_current++;
        }
        @unlink($durg_tmp);
        if ($durg_req && $durg_current === 0) {
            $durg_state = "refused: no current, valid CRL of the server CA";
        } else {
            File::file_put_contents("{$durg_dir}/{$durg_h}.0", $durg_ca["cert"], 0644);
            $durg_state = $durg_current > 0 ? "ok: server CA with {$durg_current} current CRL(s)" : "server CA without CRL (revocation check off)";
        }
    }
    File::file_put_contents("{$durg_base}/{$durg_id}.status", $durg_state . "\n", 0644);
    if (strpos($durg_state, "refused") === 0) {
        syslog(LOG_ERR, "TLS log destination {$item->hostname}:{$item->port}: {$durg_state} - the transfer is refused until it is corrected (System: Trust)");
    }
}
foreach (glob("{$durg_base}/*") as $durg_f) {
    if (!in_array(preg_replace("/\\.status$/", "", basename($durg_f)), $durg_keep)) {
        is_dir($durg_f) ? (array_map("unlink", glob("{$durg_f}/*")) && @rmdir($durg_f)) : @unlink($durg_f);
    }
}

// cleanup old/unused certs' || die $LINENO "revocation check: generate_certs anchor not found exactly once in ${_syg#${COREDIR}/}"
	fi
	if ! grep -qF "'crl' => ['core_trust_crl', 'system_syslog_start']" "${_syc}"; then
		replace_exact "${_syc}" 1 "        'crl' => ['core_trust_crl']," "        'crl' => ['core_trust_crl', 'system_syslog_start'],   /* DURG-FW: a CRL change re-checks the TLS log destinations */" \
			|| die $LINENO "revocation check: crl event anchor not found exactly once in ${_syc#${COREDIR}/}"
	fi
	log "  TLS log destinations: server CA + required, current CRL (fail closed); CRL changes reconfigure syslog"
	trace "Revocation check of the TLS log channel (syslog-ng per-destination trust directory)"
fi

# ---- 6a3. key destruction on factory reset, per-unit RADIUS certificates, RNG health tests (kit 137) ---------
# Found by the 136 acceptance test SEC-10: the reset wiped /conf only, so the web GUI private key (and in other set-ups
# the IPsec, OpenVPN and syslog key copies) stayed on the disk; the FreeRADIUS certificates were made at image build.
if [ "${RESET_KEYWIPE}" = "1" ]; then
	step "Key destruction on factory reset (FCS_CKM.4)"
	[ -f "${KEYWIPE_SCRIPT}" ] || die $LINENO "${KEYWIPE_SCRIPT} not found - put it next to this script"
	sh -n "${KEYWIPE_SCRIPT}" || die $LINENO "durg-keywipe.sh does not parse"
	run $LINENO cp "${KEYWIPE_SCRIPT}" "${COREDIR}/src/sbin/durg-keywipe"
	run $LINENO chmod 0755 "${COREDIR}/src/sbin/durg-keywipe"
	_sysi="${COREDIR}/src/etc/inc/system.inc"
	[ -f "${_sysi}" ] || die $LINENO "${_sysi#${COREDIR}/} not found"
	if ! grep -qF "/usr/local/sbin/durg-keywipe --reset" "${_sysi}"; then
		replace_exact "${_sysi}" 1 "    mwexecf('/bin/rm -fr /conf/* /var/log/* /root/.history');" \
"    mwexecf('/usr/local/sbin/durg-keywipe --reset');   /* DURG-FW: private keys outside /conf (FCS_CKM.4) */
    mwexecf('/bin/rm -fr /conf/* /var/log/* /root/.history');" \
			|| die $LINENO "key destruction: reset_factory_defaults anchor not found exactly once in ${_sysi#${COREDIR}/}"
	fi
	NEW_FILES=$((NEW_FILES + 1))
	log "  factory reset: durg-keywipe destroys the private keys outside /conf before /conf is wiped"
	trace "Key destruction on factory reset (sbin/durg-keywipe, system.inc reset_factory_defaults)"
fi
if [ "${UNIT_RADIUS_CERTS}" = "1" ]; then
	step "FreeRADIUS certificates made per unit"
	[ -f "${UNITCERTS_HOOK}" ] || die $LINENO "${UNITCERTS_HOOK} not found - put it next to this script"
	sh -n "${UNITCERTS_HOOK}" || die $LINENO "durg-unitcerts.sh does not parse"
	run $LINENO cp "${UNITCERTS_HOOK}" "${COREDIR}/src/etc/rc.syshook.d/early/28-durg-unitcerts"
	run $LINENO chmod 0755 "${COREDIR}/src/etc/rc.syshook.d/early/28-durg-unitcerts"
	NEW_FILES=$((NEW_FILES + 1))
	log "  FreeRADIUS certificates: made once on each unit (rc.syshook.d/early/28-durg-unitcerts)"
	trace "Per-unit FreeRADIUS certificates (early/28-durg-unitcerts)"
fi
if [ "${RNG_HEALTHTEST}" = "1" ]; then
	step "Entropy source health tests (FCS_RBG_EXT.1)"
	set_loader_var $LINENO "${COREDIR}/src/etc/rc.loader.d/20-misc" kern.random.nist_healthtest_enabled "1"
	trace "NIST SP 800-90B health tests of the kernel entropy sources (kern.random.nist_healthtest_enabled=1)"
fi

# ---- 6b. scan-window expiry check (every minute) -----------------------
# One <cron> element only: the job goes into the integrity cron's <jobs> when that
# was seeded above, otherwise it creates the element.
if [ "${MGMT_RATE_TOOL}" = "1" ]; then
	_rl_job='<job uuid="e7a9b2c4-1d3f-4a56-9b78-c0d1e2f3a4b5"><origin>cron</origin><enabled>1</enabled><minutes>*</minutes><hours>*</hours><days>*</days><months>*</months><weekdays>*</weekdays><who>root</who><command>durg ratelimit expire</command><parameters/><description>DURG-FW end an expired scan window</description></job>'
	if grep -qF '<cron version=' "${_sample}"; then
		sample_seed $LINENO '<command>durg ratelimit expire</command>' '<jobs>' "${_rl_job}" "scan-window expiry check (every minute)"
	else
		sample_seed $LINENO '<command>durg ratelimit expire</command>' '<OPNsense>' \
			"<cron version=\"1.0.4\"><jobs>${_rl_job}</jobs></cron>" "scan-window expiry check (every minute)"
	fi
fi

# ---- 7. least-privilege assertions on the shipped configuration -------
if [ "${LEAST_PRIVILEGE}" = "1" ]; then
	[ -f "${_sample}" ] || die $LINENO "config.xml.sample not found - cannot assert least privilege"
	_lp_bad=""
	grep -q '<apikeys>' "${_sample}" && _lp_bad="${_lp_bad} [API keys are shipped]"
	grep -qE '<(passwordauth|permitrootlogin)[ />]' "${_sample}" && _lp_bad="${_lp_bad} [SSH password or root login is on]"
	awk '/<ssh>/{s=1} s&&/<enabled>/{f=1} /<\/ssh>/{s=0} END{exit !f}' "${_sample}" && _lp_bad="${_lp_bad} [SSH is enabled]"
	grep -qE '<(no_sshlockout|no_virusprot|noantilockout)[ />]' "${_sample}" && _lp_bad="${_lp_bad} [SSH lockout / rate-limit / anti-lockout rule disabled]"
	grep -q '<snmpd>' "${_sample}" && _lp_bad="${_lp_bad} [SNMP is configured]"
	[ -z "${_lp_bad}" ] || die $LINENO "LEAST_PRIVILEGE=1: the shipped configuration is not least-privilege:${_lp_bad}"
	log "  least privilege: no API keys, SSH off (key-only, no root login when enabled), lockout and rate-limit rules on"
	if [ -n "${EXTRA_PLUGINS}" ]; then
		log "  least privilege: pre-installed plugins: ${EXTRA_PLUGINS} (their code ships even while their services are off; set EXTRA_PLUGINS=\"\" for none)"
	fi
fi

# ---- 7b. no plugin service switched on in the shipped configuration (kit .45)
if [ "${PLUGINS_OFF_FIRST_BOOT}" = "1" ]; then
	[ -f "${_sample}" ] || die $LINENO "config.xml.sample not found - cannot assert plugins off"
	_po="$(awk 'BEGIN { RS = "<"; n = split("quagga proxy freeradius ClamAV cicap zerotier crowdsec lldpd IDS ntopng WazuhAgent", t, " "); for (i = 1; i <= n; i++) want[t[i]] = 1 }
		{
			name = $0; sub(/[ >\/\n\t].*$/, "", name)
			if (cur == "" && (name in want)) { cur = name; ing = 0 }
			else if (cur != "" && substr($0, 1, 1) == "/" && substr($0, 2, length(cur)) == cur) { cur = ""; next }
			if (cur != "" && name == "general") { ing = 1 } else if (cur != "" && substr($0, 1, 8) == "/general") { ing = 0 }
			if (cur != "" && $0 ~ /^enabled>1/ && (cur != "IDS" || ing)) on[cur] = 1
		}
		END { for (k in on) printf "%s ", k }' "${_sample}")"
	[ -z "${_po}" ] || die $LINENO "PLUGINS_OFF_FIRST_BOOT=1: the shipped configuration enables plugin service(s): ${_po}- remove the seed or set PLUGINS_OFF_FIRST_BOOT=0"
	log "  no plugin service is enabled in the shipped configuration (enable each at commissioning)"
fi

# =====================================================================
# CIS-STYLE FREEBSD HARDENING PROFILE (kit .30)
# =====================================================================
# Controls from the CIS FreeBSD Benchmark topics that a firewall can take
# without losing a function. Controls that would break DURG-FW (securelevel,
# noexec /tmp, umask 027 for daemons, cron.allow, password ageing of root) are
# NOT applied; DURG-FW-CIS-FreeBSD-profile.md lists each one and why.
if [ "${CIS_HARDENING}" = "1" ]; then
	step "CIS FreeBSD hardening profile"
	# FreeBSD grep (libc regex) rejects repetition counts above 255 ("invalid repetition count(s)"),
	# so the length is checked with a count and the characters with a plain class.
	_cb_len="$(printf '%s' "${CIS_BANNER}" | wc -c | tr -d ' ')"
	{ [ "${_cb_len}" -ge 10 ] && [ "${_cb_len}" -le 400 ] \
		&& ! printf '%s' "${CIS_BANNER}" | grep -q "[\"'\\\\\`\$]"; } \
		|| die $LINENO "CIS_BANNER: 10..400 characters, no quotes, backslash, backtick or dollar sign"
	_early="${COREDIR}/src/etc/rc.syshook.d/early"
	_sshd_d="${COREDIR}/src/etc/ssh/sshd_config.d"
	[ -d "${_early}" ] || die $LINENO "${_early#${COREDIR}/} not found"
	[ -d "${_sshd_d}" ] || die $LINENO "${_sshd_d#${COREDIR}/} not found"
	cat > "${_early}/07-durg-cis" <<'CIS'
#!/bin/sh
#
# DURG-FW CIS-style FreeBSD hardening - installed by the DURG-FW core package,
# run early at every boot. Idempotent. A sysctl is set only when this kernel has
# it and the administrator has not set it under System: Settings: Tunables.
# Nothing here changes securelevel, mounts, the firewall or any service.
#
CONFIG="/conf/config.xml"
TAG="durg-cis"
OK=0; SKIP=0

while read -r NAME VALUE; do
	case "${NAME}" in ""|"#"*) continue ;; esac
	if ! /sbin/sysctl -N "${NAME}" > /dev/null 2>&1; then SKIP=$((SKIP + 1)); continue; fi
	if [ -f "${CONFIG}" ] && grep -qF "<tunable>${NAME}</tunable>" "${CONFIG}"; then SKIP=$((SKIP + 1)); continue; fi
	if /sbin/sysctl "${NAME}=${VALUE}" > /dev/null 2>&1; then OK=$((OK + 1)); else SKIP=$((SKIP + 1)); fi
done << EOF
# no core files from set-uid programs; ordinary users cannot mount filesystems
kern.sugid_coredump 0
vfs.usermount 0
# RFC 5961 blind-reset protection; no ICMPv6 node-information replies
net.inet.tcp.restrict_rst 1
net.inet6.icmp6.nodeinfo 0
# only root may touch idle-priority scheduling
security.bsd.unprivileged_idprio 0
EOF

# mode owner:group path - only for files that exist
while read -r MODE OWN FILE; do
	case "${MODE}" in ""|"#"*) continue ;; esac
	[ -e "${FILE}" ] || continue
	[ -L "${FILE}" ] && continue
	/bin/chmod "${MODE}" "${FILE}" 2>/dev/null && /usr/sbin/chown "${OWN}" "${FILE}" 2>/dev/null && OK=$((OK + 1))
done << EOF
600 root:wheel /etc/master.passwd
644 root:wheel /etc/passwd
644 root:wheel /etc/group
600 root:wheel /etc/crontab
644 root:wheel /etc/fstab
644 root:wheel /etc/ttys
600 root:wheel /boot/loader.conf
600 root:wheel /boot/loader.conf.local
600 root:wheel /etc/ssh/ssh_host_rsa_key
600 root:wheel /etc/ssh/ssh_host_ecdsa_key
600 root:wheel /etc/ssh/ssh_host_ed25519_key
644 root:wheel /etc/ssh/ssh_host_rsa_key.pub
644 root:wheel /etc/ssh/ssh_host_ecdsa_key.pub
644 root:wheel /etc/ssh/ssh_host_ed25519_key.pub
EOF

# no crash dumps lying around for other users to read
[ -d /var/crash ] && /bin/chmod 0700 /var/crash

# at(1) is for root only (cron is left alone: the GUI's Cron page writes the jobs)
if [ -d /var/at ]; then
	[ -f /var/at/at.allow ] || { echo root > /var/at/at.allow && /bin/chmod 0600 /var/at/at.allow; }
	/bin/rm -f /var/at/at.deny
fi

# toor: FreeBSD's spare UID-0 account (locked, no shell). CIS: root is the only UID 0.
# pw userdel without -r: the home directory (/root, shared with root) stays.
if /usr/sbin/pw usershow toor > /dev/null 2>&1; then
	/usr/sbin/pw userdel toor > /dev/null 2>&1 && OK=$((OK + 1))
fi

/usr/bin/logger -t "${TAG}" "${OK} settings applied, ${SKIP} skipped" 2>/dev/null
exit 0
CIS
	run $LINENO chmod 0755 "${_early}/07-durg-cis"
	cat > "${_sshd_d}/20-durg-cis.conf" <<'SSHD'
# DURG-FW CIS-style sshd options - installed by the DURG-FW core package.
# Only options every OpenSSH 8+ knows (an unknown one stops sshd from starting).
X11Forwarding no
HostbasedAuthentication no
IgnoreRhosts yes
StrictModes yes
Banner /usr/local/etc/ssh/sshd_config.d/20-durg-banner.txt
SSHD
	printf '%s\n' "${CIS_BANNER}" > "${_sshd_d}/20-durg-banner.txt"
	NEW_FILES=$((NEW_FILES + 3))
	log "  hook: ${_early#${COREDIR}/}/07-durg-cis; sshd: ${_sshd_d#${COREDIR}/}/20-durg-cis.conf + banner"
fi

# kit .48: OPNsense rewrites /etc/ttys (and fills in /etc/master.passwd when it is missing) from
# templates in rc.subr.d/recover at EVERY boot, so a change made only in the FreeBSD base is undone.
# The templates get the same changes: console insecure (single-user mode asks for the root
# password) and no toor account.
_rcv="${COREDIR}/src/etc/rc.subr.d/recover"
if [ -f "${_rcv}" ]; then
	if [ "${SINGLE_USER_PASSWORD}" = "1" ]; then
		if grep -qE '^console[[:space:]].*[[:space:]]secure[[:space:]]*$' "${_rcv}"; then
			run $LINENO sed -i '' -E 's/^(console[[:space:]].*[[:space:]])secure[[:space:]]*$/\1insecure/' "${_rcv}"
		fi
		grep -qE '^console[[:space:]].*[[:space:]]insecure[[:space:]]*$' "${_rcv}" \
			|| die $LINENO "${_rcv#${COREDIR}/}: console template not changed to insecure"
		log "  ${_rcv#${COREDIR}/}: /etc/ttys template - console insecure (rewritten at every boot)"
	fi
	if [ "${CIS_HARDENING}" = "1" ] && grep -q '^toor:' "${_rcv}"; then
		run $LINENO sed -i '' '/^toor:/d' "${_rcv}"
		log "  ${_rcv#${COREDIR}/}: master.passwd template - toor removed"
	fi
else
	warn "src/etc/rc.subr.d/recover not found - the console and toor settings may be undone at boot"
fi

# =====================================================================
# PACKAGE REPOSITORY NAME (source of "Writing firmware settings: OPNsense")
# =====================================================================
if [ "${RENAME_PKG_REPO}" = "1" ]; then
	step "Package repository name: OPNsense -> ${PKG_REPO_ID}"
	# system_firmware_configure() prints the configured repository names at
	# boot. The name comes from opnsense-update (PRODUCT="OPNsense", rebuilt
	# later in this script) and from the repository files core ships.
	_repos="${COREDIR}/src/etc/pkg/repos"
	if ! ls "${_repos}"/OPNsense.conf.sample* >/dev/null 2>&1; then
		# 26.x defines its repositories in mvc/app/models/OPNsense/Core/
		# repositories/*.xml instead; this stage only knows the older layout.
		warn "No ${_repos#${COREDIR}/}/OPNsense.conf.sample* in this core - repository keeps its upstream name (RENAME_PKG_REPO now 0)"
		trace ""
		trace "== Repository rename skipped: no src/etc/pkg/repos/OPNsense.conf.sample* =="
		ls "${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Core/repositories" >> "${TRACE_FILE}" 2>&1 || true
		RENAME_PKG_REPO=0
	fi
fi
if [ "${RENAME_PKG_REPO}" = "1" ]; then
	for _f in "${_repos}"/OPNsense*; do
		[ -e "${_f}" ] || continue
		_new="${PKG_REPO_ID}${_f##*/OPNsense}"
		run $LINENO git -C "${COREDIR}" mv "${_f#${COREDIR}/}" "src/etc/pkg/repos/${_new}"
		log "  ${_f##*/} -> ${_new}"
	done
	if [ -d "${COREDIR}/src/etc/pkg/fingerprints/OPNsense" ]; then
		run $LINENO git -C "${COREDIR}" mv src/etc/pkg/fingerprints/OPNsense "src/etc/pkg/fingerprints/${PKG_REPO_ID}"
		log "  fingerprints/OPNsense -> fingerprints/${PKG_REPO_ID}"
	fi
	_id="$(esc_hash "${PKG_REPO_ID}")"
	# repository definitions: the repository key and its fingerprint path
	for _f in "${_repos}/${PKG_REPO_ID}"*; do
		[ -f "${_f}" ] || continue
		run $LINENO sed -i '' -E \
			-e "s#^(\"?)OPNsense(-aux)?(\"?[[:space:]]*:)#\1${_id}\2\3#" \
			-e "s#fingerprints/OPNsense#fingerprints/${_id}#g" \
			"${_f}"
	done
	# everything else: only exact path, file-name and pkg -r forms
	for _f in $(grep -rlE 'repos/OPNsense|fingerprints/OPNsense|OPNsense(-aux)?\.conf|-r OPNsense([^A-Za-z0-9_-]|$)' \
		"${COREDIR}/src" "${COREDIR}"/+* "${COREDIR}/Makefile" "${COREDIR}"/Mk/*.mk 2>/dev/null | sort -u); do
		log "  updating ${_f#${COREDIR}/}"
		run $LINENO sed -i '' -E \
			-e "s#repos/OPNsense#repos/${_id}#g" \
			-e "s#fingerprints/OPNsense#fingerprints/${_id}#g" \
			-e "s#OPNsense(-aux)?\.conf#${_id}\1.conf#g" \
			-e "s#-r OPNsense([^A-Za-z0-9_-]|\$)#-r ${_id}\1#g" \
			"${_f}"
	done
	_left="$(grep -rlE 'repos/OPNsense|fingerprints/OPNsense|OPNsense(-aux)?\.conf|-r OPNsense([^A-Za-z0-9_-]|$)' \
		"${COREDIR}/src" "${COREDIR}"/+* "${COREDIR}/Makefile" "${COREDIR}"/Mk/*.mk 2>/dev/null || true)"
	[ -z "${_left}" ] || die $LINENO "Repository name still referenced in: ${_left}"
	grep -qsE "^\"?${PKG_REPO_ID}\"?[[:space:]]*:" "${_repos}/${PKG_REPO_ID}.conf.sample" "${_repos}/${PKG_REPO_ID}.conf.sample.in" \
		|| die $LINENO "${PKG_REPO_ID}.conf.sample does not define repository ${PKG_REPO_ID}"
	trace ""
	trace "== After the rename: repository files =="
	ls -l "${_repos}" >> "${TRACE_FILE}" 2>&1 || true
	trace "== Other quoted OPNsense strings in firmware code (review; not changed) =="
	grep -rnE "[\"']OPNsense[\"']" "${COREDIR}/src/opnsense/scripts/firmware" \
		"${COREDIR}/src/opnsense/mvc/app/controllers/OPNsense/Core/Api/FirmwareController.php" 2>/dev/null \
		| sed "s#^${COREDIR}/##" >> "${TRACE_FILE}" || true
	NEW_FILES=$((NEW_FILES + 1))
fi

# =====================================================================
# BOOT FIRMWARE LABEL ("Writing firmware settings: <name>")
# =====================================================================
# system_firmware_configure() prints the name of each repo-config script in
# scripts/firmware/repos/ (extension stripped). Upstream ships OPNsense.php,
# so the console shows "OPNsense". Renaming the file changes the boot label;
# the script content and the pkg repository it configures are unchanged.
if [ -n "${BOOT_FW_LABEL}" ]; then
	printf '%s' "${BOOT_FW_LABEL}" | grep -qE '^[A-Za-z0-9][A-Za-z0-9 _-]*$' \
		|| die $LINENO "BOOT_FW_LABEL must be letters, digits, spaces, _ or - (no dot: the boot label is cut at the first dot)"
	_repodir="${COREDIR}/src/opnsense/scripts/firmware/repos"
	_want="${_repodir}/${BOOT_FW_LABEL}.php"
	if [ -f "${_want}" ]; then
		log "Boot firmware label already ${BOOT_FW_LABEL}"
	elif [ -f "${_repodir}/OPNsense.php" ]; then
		if [ "$(ls "${_repodir}"/*.php 2>/dev/null | wc -l | tr -d ' ')" = "1" ]; then
			run $LINENO git -C "${COREDIR}" mv "src/opnsense/scripts/firmware/repos/OPNsense.php" \
				"src/opnsense/scripts/firmware/repos/${BOOT_FW_LABEL}.php"
			NEW_FILES=$((NEW_FILES + 1))
			log "Boot firmware label: \"Writing firmware settings: ${BOOT_FW_LABEL}\" (repos/${BOOT_FW_LABEL}.php)"
		else
			warn "${_repodir#${COREDIR}/} has more than one *.php - boot label left as is"
		fi
	else
		warn "${_repodir#${COREDIR}/}/OPNsense.php not found - boot firmware label unchanged"
	fi
fi

# =====================================================================
# GUI: LOCAL MANUAL (Help menu and documentation links stay on the firewall)
# =====================================================================
if [ "${GUI_LOCAL_HELP}" = "1" ]; then
	step "GUI: local manual at ${LOCAL_HELP_URL}"
	[ -d "${COREDIR}/src/www" ] || die $LINENO "src/www not found in core"
	_www="${COREDIR}/src/www${DURG_WEB_DIR}"
	run $LINENO mkdir -p "${_www}/help"
	run $LINENO cp -Rp "${LOGO_SOURCE_DIR}/help/." "${_www}/help/"
	grep -q 'name="durg-help"' "${_www}/help/index.html" \
		|| die $LINENO "${LOGO_SOURCE_DIR}/help/index.html lacks <meta name=\"durg-help\" ...> (start from the kit template)"
	NEW_FILES=$((NEW_FILES + 1))
	[ -f "${_menu}" ] || die $LINENO "${_menu#${COREDIR}/} not found"
	if [ "$(xml_tool sel -t -v 'count(/menu/Help)' "${_menu}")" -gt 0 ]; then
		warn "A <Help> menu is still present (GUI_REMOVE_HELP=0?) - adding the manual to it"
	else
		run $LINENO xml_tool ed -L -s '/menu' -t elem -n Help -v '' \
			-i '/menu/Help' -t attr -n order -v 80 \
			-i '/menu/Help' -t attr -n cssClass -v 'fa fa-support' \
			"${_menu}"
	fi
	run $LINENO xml_tool ed -L -s '/menu/Help[1]' -t elem -n Manual -v '' \
		-i '/menu/Help[1]/Manual[last()]' -t attr -n VisibleName -v "${NEW_NAME_NOSPACE} Manual" \
		-i '/menu/Help[1]/Manual[last()]' -t attr -n order -v 5 \
		-i '/menu/Help[1]/Manual[last()]' -t attr -n url -v "${LOCAL_HELP_URL}" \
		-i '/menu/Help[1]/Manual[last()]' -t attr -n cssClass -v 'fa fa-book fa-fw' \
		-i '/menu/Help[1]/Manual[last()]' -t attr -n IsExternal -v Y \
		"${_menu}"
	run $LINENO xmllint --noout "${_menu}"
	log "Help: ${NEW_NAME_NOSPACE} Manual -> ${LOCAL_HELP_URL} (a static page; it opens without a GUI session)"
	_acl="${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Core/ACL/ACL.xml"
	if [ -f "${_acl}" ] && [ "$(xml_tool sel -t -v 'count(/acl)' "${_acl}")" = "1" ]; then
		run $LINENO xml_tool ed -L -s '/acl' -t elem -n page-durg-help -v '' \
			-s '/acl/page-durg-help' -t elem -n name -v "Help: ${NEW_NAME_NOSPACE} manual" \
			-s '/acl/page-durg-help' -t elem -n patterns -v '' \
			-s '/acl/page-durg-help/patterns' -t elem -n pattern -v "${DURG_WEB_DIR#/}/help/*" \
			"${_acl}"
		run $LINENO xmllint --noout "${_acl}"
		log "ACL page-durg-help lets you show the manual in the menu of non-admin users"
	else
		warn "Core ACL.xml layout not recognised - only administrators see the manual in the menu"
	fi
	: > "${CACHE_DIR}/core-links.txt"
	rewrite_doc_links "${CACHE_DIR}/core-links.txt" "${COREDIR}/src/opnsense/mvc/app/views" \
		"${COREDIR}/src/opnsense/mvc/app/controllers" "${COREDIR}/src/www"
fi

# =====================================================================
# GUI: LOGIN PAGE (brand board: split panel, brand colours)
# =====================================================================
if [ "${GUI_LOGIN_BRANDING}" = "1" ]; then
	step "GUI: ${NEW_NAME_NOSPACE} login page"
	# The login page is printed by display_login_form() in authgui.inc:
	# src/www/authgui.inc in 26.x, src/etc/inc/authgui.inc in older cores.
	# The stage adds one stylesheet link and one brand panel; the form, its
	# field names and the authentication code stay untouched. The login page
	# is cosmetic, so a layout this stage does not recognise is skipped with
	# a warning instead of stopping the build.
	_auth=""
	for _c in "${COREDIR}/src/www/authgui.inc" "${COREDIR}/src/etc/inc/authgui.inc"; do
		if [ -f "${_c}" ]; then
			_auth="${_c}"
			break
		fi
	done
	_www="${COREDIR}/src/www${DURG_WEB_DIR}"
	_llogo=""
	for _c in "${LOGO_SOURCE_DIR}/gui/login-logo.svg" "${LOGO_SOURCE_DIR}/gui/login-logo.png" "${_png}"; do
		if [ -f "${_c}" ]; then
			_llogo="login-logo.${_c##*.}"
			_llogo_src="${_c}"
			break
		fi
	done
	_panel="<div class=\"durg-login-brand\">"
	if [ -n "${_llogo}" ]; then
		_panel="${_panel}<img class=\"durg-login-brand__logo\" src=\"${DURG_WEB_DIR}/${_llogo}\" alt=\"${NEW_NAME_NOSPACE}\">"
	fi
	_panel="${_panel}<div class=\"durg-login-brand__name\">${NEW_NAME_NOSPACE}</div>"
	_panel="${_panel}<div class=\"durg-login-brand__tagline\">${LOGIN_TAGLINE}</div><ul class=\"durg-login-brand__points\">"
	_oldifs="${IFS}"
	IFS=';'
	for _pt in ${LOGIN_POINTS}; do
		_panel="${_panel}<li>${_pt}</li>"
	done
	IFS="${_oldifs}"
	DURG_LOGIN_PANEL="${_panel}</ul></div>"
	DURG_LOGIN_LINK="<link rel=\"stylesheet\" type=\"text/css\" href=\"<?= cache_safe('${DURG_WEB_DIR}/login.css') ?>\">"
	export DURG_LOGIN_PANEL DURG_LOGIN_LINK
	if [ -z "${_auth}" ]; then
		warn "No authgui.inc in src/www or src/etc/inc - login page left unchanged (GUI_LOGIN_BRANDING now 0)"
		GUI_LOGIN_BRANDING=0
	elif ! awk '
		/^function display_login_form/ { inside = 1 }
		inside && /^function / && !/^function display_login_form/ { inside = 0 }
		inside && /^[ \t]*<\/head>[ \t]*$/ { heads++; if (heads == 1) print ENVIRON["DURG_LOGIN_LINK"] }
		{ print }
		inside && /^[ \t]*<body class="page-login">[ \t]*$/ { bodies++; if (bodies == 1) print ENVIRON["DURG_LOGIN_PANEL"] }
		END { if (heads != 1 || bodies != 1) exit 3 }
	' "${_auth}" > "${_auth}.durg"; then
		rm -f "${_auth}.durg"
		warn "display_login_form() in ${_auth#${COREDIR}/} does not have exactly one </head> and one <body class=\"page-login\"> line - login page left unchanged (GUI_LOGIN_BRANDING now 0)"
		trace ""
		trace "== Login page not branded: layout of ${_auth#${COREDIR}/} not recognised =="
		GUI_LOGIN_BRANDING=0
	else
		run $LINENO mv "${_auth}.durg" "${_auth}"
		run $LINENO mkdir -p "${_www}"
		run $LINENO cp -f "${LOGO_SOURCE_DIR}/gui/durg-login.css" "${_www}/login.css"
		if [ -n "${_llogo}" ]; then
			run $LINENO cp -f "${_llogo_src}" "${_www}/${_llogo}"
		fi
		log "Login page (${_auth#${COREDIR}/}): ${DURG_WEB_DIR}/login.css, brand panel ${_llogo:+with ${_llogo}}"
		NEW_FILES=$((NEW_FILES + 1))
	fi
fi

# =====================================================================
# CRASH REPORTER (no reports to upstream servers)
# =====================================================================
step "Crash reporter: ${DURG_CRASH_URL:-sending disabled}"
# Upstream 26.7.4 src/www/crash_reporter.php posts reports to
# https://crash.opnsense.org/. The URL becomes a constant set here; with no
# collector configured, sending is disabled and the page says so.
_cr="${COREDIR}/src/www/crash_reporter.php"
[ -f "${_cr}" ] || die $LINENO "src/www/crash_reporter.php not found"
DURG_CRASH_URL_V="${DURG_CRASH_URL}"
DURG_CRASH_HOST="$(printf '%s' "${DURG_CRASH_URL}" | sed -E 's#^https://([^/:]+).*#\1#')"
DURG_CRASH_PRODUCT="${NEW_NAME_NOSPACE}"
export DURG_CRASH_URL_V DURG_CRASH_HOST DURG_CRASH_PRODUCT
if ! awk '
	function swap(old, new,    i) {
		i = index($0, old)
		if (i == 0)
			return 0
		$0 = substr($0, 1, i - 1) new substr($0, i + length(old))
		return 1
	}
	BEGIN {
		q = sprintf("%c", 39)
		url = ENVIRON["DURG_CRASH_URL_V"]
		host = ENVIRON["DURG_CRASH_HOST"]
		name = ENVIRON["DURG_CRASH_PRODUCT"]
	}
	{
		match($0, /^[ \t]*/)
		ind = substr($0, 1, RLENGTH)
	}
	$0 == "require_once " q "guiconfig.inc" q ";" {
		print
		print "define(" q "DURG_CRASH_COLLECTOR" q ", " q url q "); /* " name ": set at build time; empty disables sending */"
		hit["define"]++
		next
	}
	index($0, "curl_setopt($ch, CURLOPT_URL, " q "https://crash.opnsense.org/" q ");") {
		print ind "curl_setopt($ch, CURLOPT_URL, DURG_CRASH_COLLECTOR);"
		hit["url"]++
		next
	}
	/^function upload_crash_report\(\$files, \$agent\)$/ { infn = 1 }
	infn && /^[ \t]*\{[ \t]*$/ {
		print
		print "    if (DURG_CRASH_COLLECTOR === " q q ") {"
		print "        return false;"
		print "    }"
		infn = 0
		hit["guard"]++
		next
	}
	$0 == "$is_prod = empty($config[" q "system" q "][" q "deployment" q "]);" {
		print "$is_prod = empty($config[" q "system" q "][" q "deployment" q "]) && DURG_CRASH_COLLECTOR !== " q q ";"
		hit["prod"]++
		next
	}
	index($0, "$message = gettext(" q "Development deployment is configured so crash reports cannot be sent." q ");") {
		print ind "$message = DURG_CRASH_COLLECTOR === " q q " ?"
		print ind "    gettext(" q "Sending crash reports is disabled on this firewall. Copy the details below for your support team." q ") :"
		print ind "    gettext(" q "Development deployment is configured so crash reports cannot be sent." q ");"
		hit["message"]++
		next
	}
	{
		if (swap("Would you like to submit this crash report to the developers?",
		    "Would you like to send this crash report to the " name " crash collector" (host == "" ? "" : " (" host ")") "?"))
			hit["ask"]++
		if (swap("You can help us further by adding your contact information and a problem description. ",
		    "A contact address and a short problem description help your support team. "))
			hit["help"]++
		if (swap("Please note that providing your contact information greatly improves the chances of bugs being fixed.",
		    "Reports go only to the collector named above, never to upstream servers."))
			hit["note"]++
		print
	}
	END {
		n = split("define url guard prod message ask help note", k, " ")
		for (i = 1; i <= n; i++)
			if (hit[k[i]] != 1) {
				printf "crash_reporter.php: expected one \"%s\" change, made %d\n", k[i], hit[k[i]] > "/dev/stderr"
				bad = 1
			}
		exit bad ? 3 : 0
	}
' "${_cr}" > "${_cr}.durg"; then
	rm -f "${_cr}.durg"
	die $LINENO "crash_reporter.php differs from 26.7.4 (messages above) - crash reporter unchanged"
fi
run $LINENO mv "${_cr}.durg" "${_cr}"
log "Crash reports: ${DURG_CRASH_URL:-not sent (DURG_CRASH_URL is empty)}"
_crash_left="$(grep -rl 'crash\.opnsense\.org' "${COREDIR}/src" 2>/dev/null || true)"
if [ -n "${_crash_left}" ]; then
	warn "crash.opnsense.org still referenced in: ${_crash_left}"
fi

# =====================================================================
# WEB GUI HARDENING (lighttpd configuration generator, PHP session settings)
# =====================================================================
# plugins.inc.d/webgui.inc writes the lighttpd configuration from a PHP
# heredoc containing 'server.tag = "OPNsense"'. That line becomes an empty
# server tag (no Server header), followed by one setenv.set-response-header
# line with the security headers. set-response-header is a different key from
# the add-response-header that upstream uses for its optional HSTS setting,
# so the two never collide. HSTS stays an administrator setting: with the
# default self-signed certificate, browsers would refuse the GUI outright.
if [ "${GUI_SECURITY_HEADERS}" = "1" ]; then
	step "Web GUI hardening"
	_wg="${COREDIR}/src/etc/inc/plugins.inc.d/webgui.inc"
	[ -f "${_wg}" ] || die $LINENO "${_wg#${COREDIR}/} not found - set GUI_SECURITY_HEADERS=0 or check the core layout"
	case "${GUI_CSP}" in
		*'"'*|*'$'*|*'\'*) die $LINENO "GUI_CSP must not contain double quotes, \$ or backslashes" ;;
	esac
	if grep -q 'setenv.set-response-header' "${_wg}"; then
		die $LINENO "${_wg#${COREDIR}/} already sets setenv.set-response-header - review before adding headers"
	fi
	_hdrs='setenv.set-response-header = ( "X-Content-Type-Options" => "nosniff", "X-Frame-Options" => "SAMEORIGIN", "Referrer-Policy" => "same-origin", "Permissions-Policy" => "camera=(), microphone=(), geolocation=(), payment=(), usb=()", "Content-Security-Policy" => "'"${GUI_CSP}"'" )'
	_rc=0
	DURG_HDRS="${_hdrs}" awk '
		{
			line = $0
			if (hd != "") {
				t = line
				sub(/^[ \t]+/, "", t)
				sub(/;[ \t]*$/, "", t)
				if (t == hd)
					hd = ""
			} else if (match(line, /<<<[ \t]*["\047]?[A-Za-z_][A-Za-z0-9_]*/)) {
				hd = substr(line, RSTART, RLENGTH)
				sub(/^<<<[ \t]*["\047]?/, "", hd)
			}
			if (line ~ /^[ \t]*server\.tag[ \t]*=/) {
				if (hd == "")
					bad = 1
				match(line, /^[ \t]*/)
				ind = substr(line, 1, RLENGTH)
				print ind "server.tag = \"\""
				print ind ENVIRON["DURG_HDRS"]
				done++
				next
			}
			print
		}
		END {
			if (bad) exit 4
			if (done != 1) exit 3
		}
	' "${_wg}" > "${_wg}.durg" || _rc=$?
	case "${_rc}" in
		0) cat "${_wg}.durg" > "${_wg}" ;;
		3) rm -f "${_wg}.durg"; die $LINENO "expected exactly one server.tag line in ${_wg#${COREDIR}/}" ;;
		4) rm -f "${_wg}.durg"; die $LINENO "server.tag in ${_wg#${COREDIR}/} is not inside a heredoc - headers not added (would break PHP)" ;;
		*) rm -f "${_wg}.durg"; die $LINENO "cannot rewrite ${_wg#${COREDIR}/}" ;;
	esac
	rm -f "${_wg}.durg"
	grep -q 'mod_setenv' "${_wg}" || warn "mod_setenv not named in ${_wg#${COREDIR}/} - check the headers on the running firewall (durg-verify.sh --runtime)"
	log "lighttpd: server.tag empty, security headers added (${_wg#${COREDIR}/})"
	log "  CSP: ${GUI_CSP}"

	# PHP: no X-Powered-By, session cookies HttpOnly, strict session ids.
	# Secure is not forced here: upstream already sets it for HTTPS sessions,
	# and forcing it would break GUI access over plain HTTP.
	_phpd="${COREDIR}/src/etc/php"
	run $LINENO mkdir -p "${_phpd}"
	cat > "${_phpd}/99-durg-hardening.ini" <<'INI'
; DURG-FW web GUI hardening - installed by the DURG-FW core package
expose_php = Off
session.cookie_httponly = 1
session.use_strict_mode = 1
session.use_only_cookies = 1
session.cookie_samesite = Lax
; PHP2Shell interim mitigations - php-src GHSA-6wmf-4rv5-p3rp (CVE-2026-109619,
; "RCE via stale global state", CWE-416 use-after-free). A persistent worker
; keeps a global reference to request-owned memory that is freed before the ref
; is cleared; a later request on the same worker reads the stale state. The
; advisory's CONFIRMED paths are the session upload-progress lifecycle (validated
; on mod_php and FPM) and - on PHP 8.5 - fatal-error backtrace state, which is
; "the basis of the confirmed mod_php RCE". The advisory is explicit that there
; is NO complete configuration mitigation; the only reliable fix is the patched
; PHP, which DURG-FW enforces with PHP_MIN_VERSION >= 8.5.12. These two lines
; remove the two confirmed producers as defence in depth.
session.upload_progress.enabled = 0
session.upload_progress.cleanup = 1
fatal_error_backtraces = Off
; Note: CVE-2026-109618 (GHSA-w8hw-w9fx-j79w, "RCE via OOM corruption" via
; multipart request handling) is NOT closed by php.ini; the advisory's only
; complete mitigation is the patched PHP - again enforced by PHP_MIN_VERSION.
INI
	NEW_FILES=$((NEW_FILES + 1))
	log "PHP: ${_phpd#${COREDIR}/}/99-durg-hardening.ini (expose_php Off, HttpOnly, strict sessions, session.upload_progress Off [CVE-2026-109618/9])"
	# display_errors: the GUI php.ini (configd template) and the boot-time copy
	# written by rc.subr.d/recover both say "on" upstream (GUI_DISPLAY_ERRORS)
	if [ "${GUI_DISPLAY_ERRORS}" = "0" ]; then
		for _de in "${COREDIR}/src/opnsense/service/templates/OPNsense/WebGui/php.ini" "${COREDIR}/src/etc/rc.subr.d/recover"; do
			apply_edit "${_de}" 1 "display_errors=on" "display_errors=off" \
				"PHP: display_errors off (${_de#${COREDIR}/})" \
				"PHP: display_errors=on not found exactly once in ${_de#${COREDIR}/}" \
				|| die $LINENO "GUI_DISPLAY_ERRORS=0: display_errors line not found exactly once in ${_de#${COREDIR}/} (upstream changed)"
			echo "${_de}" >> "${CACHE_DIR}/core-modified.txt"
		done
	fi

	# Also set it in the authoritative GUI php.ini template (generated by configd),
	# so the web GUI PHP - the actual multipart upload surface - definitely has the
	# session.upload_progress handler disabled regardless of ini scan-dir behaviour.
	_guiphpini="${COREDIR}/src/opnsense/service/templates/OPNsense/WebGui/php.ini"
	if [ -f "${_guiphpini}" ]; then
		if grep -qF 'session.upload_progress.enabled' "${_guiphpini}"; then
			log "  GUI php.ini already sets session.upload_progress"
		elif grep -qF 'upload_max_filesize = 200M' "${_guiphpini}"; then
			replace_exact "${_guiphpini}" 1 \
				'upload_max_filesize = 200M' \
				'upload_max_filesize = 200M
; DURG-FW: CVE-2026-109618/109619 mitigation - disable the session.upload_progress handler
session.upload_progress.enabled = 0
session.upload_progress.cleanup = 1' \
				&& log "  GUI php.ini: session.upload_progress disabled (CVE-2026-109618/9)" \
				|| die $LINENO "could not add session.upload_progress to ${_guiphpini#${COREDIR}/}"
		else
			warn "GUI php.ini anchor not found - session.upload_progress NOT set there (VERIFY upstream template)"
		fi
	fi
	trace "Web GUI hardening: server.tag empty, security headers, PHP session settings"
fi

# =====================================================================
# WEB GUI TRANSPORT HARDENING (force HTTPS + TLS >= 1.2 floor)
# =====================================================================
# Two independent, exact-match edits of plugins.inc.d/webgui.inc:
#   GUI_FORCE_HTTPS - webgui_configure_do() is made to serve the GUI over HTTPS
#       and keep the HTTP->HTTPS redirect even when the stored <protocol> says
#       http, so an operator can no longer expose the GUI over cleartext. The
#       existing https branch then auto-creates a self-signed certificate if
#       none is configured, so the change never leaves the GUI without a cert.
#   GUI_TLS_MIN_12 - upstream lowers the lighttpd TLS floor to "TLSv1" (TLS 1.0)
#       whenever a custom cipher list contains any non-TLS1.3 suite. That floor
#       is pinned to TLS 1.2 so SSLv3 / TLS 1.0 / TLS 1.1 can never be
#       negotiated (protocol-downgrade / POODLE protection). The default branch
#       (no custom ciphers) already ships MinProtocol TLSv1.2.
if [ "${GUI_FORCE_HTTPS}" = "1" ] || [ "${GUI_TLS_MIN_12}" = "1" ] || [ "${WPAD_DISABLE}" = "1" ]; then
	step "Web GUI transport hardening"
	_wg="${COREDIR}/src/etc/inc/plugins.inc.d/webgui.inc"
	[ -f "${_wg}" ] || die $LINENO "${_wg#${COREDIR}/} not found - cannot apply transport hardening"

	if [ "${GUI_FORCE_HTTPS}" = "1" ]; then
		_fh_old="    if (!plugins_argument_map(\$interface_map)) {"
		_fh_new="    /* DURG-FW: force the web GUI onto HTTPS regardless of the stored
     * protocol selection and keep the HTTP->HTTPS redirect enabled; the https
     * branch below auto-creates a self-signed certificate if none is set. */
    \$config['system']['webgui']['protocol'] = 'https';
    unset(\$config['system']['webgui']['disablehttpredirect']);

    if (!plugins_argument_map(\$interface_map)) {"
		if grep -qF "DURG-FW: force the web GUI onto HTTPS" "${_wg}"; then
			log "lighttpd: web GUI already forced to HTTPS + redirect (${_wg#${COREDIR}/})"
		elif replace_exact "${_wg}" 1 "${_fh_old}" "${_fh_new}"; then
			log "lighttpd: web GUI forced to HTTPS + HTTP->HTTPS redirect (${_wg#${COREDIR}/})"
		else
			die $LINENO "GUI_FORCE_HTTPS: the webgui_configure_do guard line was not found exactly once in ${_wg#${COREDIR}/} (upstream layout changed)"
		fi
	fi

	if [ "${GUI_TLS_MIN_12}" = "1" ]; then
		apply_edit "${_wg}" 1 \
			"            \$tlsminproto = empty(\$tls_suites_selected) ? 'TLSv1.3' : 'TLSv1';" \
			"            \$tlsminproto = empty(\$tls_suites_selected) ? 'TLSv1.3' : 'TLSv1.2'; /* DURG-FW: never below TLS 1.2 */" \
			"lighttpd: TLS floor pinned to >= TLS 1.2 for custom cipher lists (${_wg#${COREDIR}/})" \
			"GUI_TLS_MIN_12: tlsminproto line not found in ${_wg#${COREDIR}/} (upstream layout changed)" \
			|| die $LINENO "GUI_TLS_MIN_12 edit failed"
		grep -q '"MinProtocol" => "TLSv1.2"' "${_wg}" || \
			warn "default TLS branch MinProtocol is not TLSv1.2 in ${_wg#${COREDIR}/} - review upstream"
	fi

	# WPAD / PAC: deny the proxy auto-config file at the web server. It is served
	# unauthenticated (webgui.inc mime map) whenever the Web Proxy + WPAD are
	# enabled; an unauthenticated, auto-trusted proxy-configuration channel is an
	# unnecessary attack surface (WPAD spoofing -> MITM) on a hardened appliance,
	# so /wpad.dat (and wpad.da / proxy.pac) are refused by lighttpd (403).
	# mod_access is already loaded and lighttpd already defines url.access-deny
	# (for "~", ".core", ".inc"); the PAC suffixes are APPENDED to that existing
	# list rather than added as a second directive - a second url.access-deny
	# would override, not extend, the first and would re-expose those files.
	if [ "${WPAD_DISABLE}" = "1" ]; then
		_wd_old='( "~", , ".core", ".inc" )'
		_wd_new='( "~", , ".core", ".inc", "wpad.dat", "wpad.da", "proxy.pac" )    # DURG-FW: deny WPAD/PAC proxy auto-config (unauthenticated discovery surface)'
		if grep -qF "DURG-FW: deny WPAD/PAC proxy auto-config" "${_wg}"; then
			log "lighttpd: /wpad.dat already denied (${_wg#${COREDIR}/})"
		elif replace_exact "${_wg}" 1 "${_wd_old}" "${_wd_new}"; then
			log "lighttpd: /wpad.dat, /wpad.da and /proxy.pac appended to url.access-deny (${_wg#${COREDIR}/})"
		else
			die $LINENO "WPAD_DISABLE: the upstream url.access-deny list ( \"~\", , \".core\", \".inc\" ) was not found exactly once in ${_wg#${COREDIR}/} (upstream layout changed)"
		fi
		grep -q 'mod_access' "${_wg}" || warn "mod_access not named in ${_wg#${COREDIR}/} - url.access-deny may be ignored (check durg-verify.sh --runtime)"
	fi
	trace "Web GUI transport hardening: force HTTPS=${GUI_FORCE_HTTPS}, TLS>=1.2=${GUI_TLS_MIN_12}, WPAD deny=${WPAD_DISABLE}"
fi

# =====================================================================
# WEB GUI TLS POLICY (kit .45)
# =====================================================================
# Upstream's default branch (no cipher list chosen in the GUI) already refuses
# TLS 1.0/1.1 and non-AEAD suites, but leaves the cipher choice to the client and
# sets no curve list. GUI_TLS_POLICY pins one reviewed profile there. A cipher list
# the administrator picks in the GUI still wins (its floor is TLS 1.2, see above).
if [ "${GUI_TLS_POLICY}" != "upstream" ]; then
	step "Web GUI TLS policy: ${GUI_TLS_POLICY}"
	_wg="${COREDIR}/src/etc/inc/plugins.inc.d/webgui.inc"
	[ -f "${_wg}" ] || die $LINENO "${_wg#${COREDIR}/} not found - set GUI_TLS_POLICY=upstream or check the core layout"
	case "${GUI_TLS_POLICY}" in
	intermediate)
		_tp_min="TLSv1.2"; _tp_cs='ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL:!MD5:!3DES:!RC4'
		_tp_suites=""; _tp_groups="X25519:secp384r1:prime256v1" ;;
	modern)
		_tp_min="TLSv1.3"; _tp_cs=""
		_tp_suites="TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"; _tp_groups="X25519:secp384r1:prime256v1" ;;
	nist)
		_tp_min="TLSv1.2"; _tp_cs='ECDHE+AESGCM:!aNULL:!eNULL:!MD5:!3DES:!RC4'
		_tp_suites="TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"; _tp_groups="secp384r1:prime256v1" ;;
	esac
	if grep -qF "DURG-FW: TLS policy ${GUI_TLS_POLICY}" "${_wg}"; then
		log "lighttpd: TLS policy ${GUI_TLS_POLICY} already applied"
	else
		grep -qF "DURG-FW: TLS policy" "${_wg}" && die $LINENO "${_wg#${COREDIR}/} already carries a different DURG-FW TLS policy - start from a clean core checkout"
		# the three lines of the upstream default heredoc; each must exist exactly once
		_tp_a='    "MinProtocol" => "TLSv1.2",'
		_tp_b='    "Options" => "-ServerPreference,-KTLS",'
		_tp_c='    "CipherString" => "EECDH+AESGCM:AES256+EECDH:CHACHA20:!SHA1:!SHA256:!SHA384"'
		for _tp_l in "${_tp_a}" "${_tp_b}" "${_tp_c}"; do
			[ "$(grep -cF -- "${_tp_l}" "${_wg}")" = "1" ] \
				|| die $LINENO "GUI_TLS_POLICY: expected exactly one '${_tp_l}' in ${_wg#${COREDIR}/} (upstream layout changed; set GUI_TLS_POLICY=upstream and review)"
		done
		_tp_tail="    \"Groups\" => \"${_tp_groups}\""
		[ -z "${_tp_suites}" ] || _tp_tail="    \"Ciphersuites\" => \"${_tp_suites}\",
${_tp_tail}"
		if [ -n "${_tp_cs}" ]; then
			_tp_cnew="    \"CipherString\" => \"${_tp_cs}\",
${_tp_tail}"
		else
			_tp_cnew="${_tp_tail}"
		fi
		replace_exact "${_wg}" 1 "${_tp_a}" "    # DURG-FW: TLS policy ${GUI_TLS_POLICY}
    \"MinProtocol\" => \"${_tp_min}\"," || die $LINENO "GUI_TLS_POLICY: MinProtocol edit failed"
		replace_exact "${_wg}" 1 "${_tp_b}" '    "Options" => "ServerPreference,-KTLS",' || die $LINENO "GUI_TLS_POLICY: Options edit failed"
		replace_exact "${_wg}" 1 "${_tp_c}" "${_tp_cnew}" || die $LINENO "GUI_TLS_POLICY: CipherString edit failed"
		php_lint $LINENO "${_wg}" "${_wg#${COREDIR}/} no longer parses after the TLS policy edit"
		log "lighttpd: TLS policy ${GUI_TLS_POLICY} (min ${_tp_min}, groups ${_tp_groups}, server cipher preference)"
	fi
fi

# =====================================================================
# WEB GUI PHP: cgi.fix_pathinfo = 0 (kit .45)
# =====================================================================
if [ "${GUI_PHP_PATHINFO_OFF}" = "1" ]; then
	_pp="${COREDIR}/src/opnsense/service/templates/OPNsense/WebGui/php.ini"
	[ -f "${_pp}" ] || die $LINENO "${_pp#${COREDIR}/} not found - set GUI_PHP_PATHINFO_OFF=0 or check the core layout"
	if grep -qE '^[[:space:]]*cgi\.fix_pathinfo[[:space:]]*=[[:space:]]*0' "${_pp}"; then
		log "GUI php.ini: cgi.fix_pathinfo already 0"
	else
		grep -qF 'cgi.fix_pathinfo' "${_pp}" && die $LINENO "${_pp#${COREDIR}/} already sets cgi.fix_pathinfo to something else - review it"
		[ "$(grep -cx 'file_uploads = On' "${_pp}")" = "1" ] \
			|| die $LINENO "${_pp#${COREDIR}/}: expected exactly one 'file_uploads = On' line (upstream layout changed)"
		replace_exact "${_pp}" 1 'file_uploads = On' 'file_uploads = On
; DURG-FW: php-cgi must not guess the script from a longer path
cgi.fix_pathinfo = 0' || die $LINENO "could not add cgi.fix_pathinfo to ${_pp#${COREDIR}/}"
		log "GUI php.ini: cgi.fix_pathinfo = 0"
	fi
fi

# =====================================================================
# MANAGEMENT BLOCK TIME (kit .41)
# =====================================================================
# Upstream keeps a source in table sshlockout for 3600 s (static alias, 'expire').
# MGMT_BLOCK_MINUTES shortens that, so a false positive heals quickly. The same
# table also holds the 5-failed-logins lockout, so that lockout follows it.
_bm_f="${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Firewall/static_aliases/core.json"
if [ "${MGMT_BLOCK_MINUTES}" != "60" ]; then
	[ -f "${_bm_f}" ] || die $LINENO "MGMT_BLOCK_MINUTES: ${_bm_f#${COREDIR}/} not found (upstream layout changed)"
	_bm_s=$((MGMT_BLOCK_MINUTES * 60))
	if grep -qE "^[[:space:]]*\"expire\": \"${_bm_s}\"" "${_bm_f}" && [ "$(awk '/"name": "sshlockout"/{f=1} f&&/"expire":/{print; exit}' "${_bm_f}" | tr -cd '0-9')" = "${_bm_s}" ]; then
		log "sshlockout block time already ${MGMT_BLOCK_MINUTES} min"
	else
		[ "$(grep -c '"name": "sshlockout"' "${_bm_f}")" = 1 ] \
			|| die $LINENO "MGMT_BLOCK_MINUTES: expected exactly one sshlockout entry in ${_bm_f#${COREDIR}/} (upstream layout changed)"
		awk -v n="${_bm_s}" '/"name": "sshlockout"/{f=1} f&&/"expire":/{sub(/"expire": "[0-9]*"/, "\"expire\": \"" n "\""); f=0} {print}' "${_bm_f}" > "${_bm_f}.durg" \
			&& cat "${_bm_f}.durg" > "${_bm_f}" && rm -f "${_bm_f}.durg"
		[ "$(awk '/"name": "sshlockout"/{f=1} f&&/"expire":/{print; exit}' "${_bm_f}" | tr -cd '0-9')" = "${_bm_s}" ] \
			|| die $LINENO "MGMT_BLOCK_MINUTES: could not set the sshlockout expiry in ${_bm_f#${COREDIR}/}"
		log "sshlockout block time ${MGMT_BLOCK_MINUTES} min (${_bm_f#${COREDIR}/})"
	fi
fi

# =====================================================================
# WEB GUI INPUT AND REDIRECT HARDENING (kit .36)
# =====================================================================
# 1. GUI_MAX_UPLOAD_MB - upstream lets an unauthenticated client send a 200 MB
#    request body (lighttpd server.max-request-size 209715 kB, PHP
#    upload_max_filesize / post_max_size 200M). The limit is applied in the GUI
#    lighttpd, the captive-portal API dispatcher and the GUI php.ini. The
#    values are replaced by a pattern, so the setting can be changed on a later
#    build. The legitimate uploads (configuration restore, certificates,
#    images) are far below the default of 25 MB.
# 2. GUI_HTTP_REDIRECT - the plain-HTTP listener built the redirect target from
#    the client Host header, answered with a permanent (cacheable) 301, and
#    gave no redirect at all to a request that has no Host header (the GUI was
#    then served over HTTP). The target is now fixed (GUI_HTTP_REDIRECT_HOST,
#    else the listener address, else the firewall's own name), always sent, and
#    the code is a temporary 302.
# 3. GUI_CAPTIVE_TEMPLATE_UPLOAD=0 - the captive-portal template upload takes a
#    ZIP with no extension, size or member-name limits. It is switched off, so
#    only the built-in default template exists.
if [ "${GUI_MAX_UPLOAD_MB}" != "0" ] || [ "${GUI_HTTP_REDIRECT}" = "1" ] || [ "${GUI_CAPTIVE_TEMPLATE_UPLOAD}" != "1" ]; then
	step "Web GUI input and redirect hardening"

	if [ "${GUI_MAX_UPLOAD_MB}" != "0" ]; then
		_kb=$((GUI_MAX_UPLOAD_MB * 1024))
		for _uf in \
			"src/etc/inc/plugins.inc.d/webgui.inc" \
			"src/opnsense/service/templates/OPNsense/Captiveportal/lighttpd-api-dispatcher.conf"; do
			_uf="${COREDIR}/${_uf}"
			[ -f "${_uf}" ] || { warn "${_uf#${COREDIR}/} not found - request size not limited there"; continue; }
			[ "$(grep -cE '^server\.max-request-size    = [0-9]+' "${_uf}")" = "1" ] \
				|| die $LINENO "GUI_MAX_UPLOAD_MB: expected exactly one server.max-request-size line in ${_uf#${COREDIR}/} (upstream layout changed)"
			sed -i '' -E "s/^(server\.max-request-size    = )[0-9]+/\1${_kb}/" "${_uf}"
			grep -qE "^server\.max-request-size    = ${_kb}( |\$)" "${_uf}" || die $LINENO "could not set the request size in ${_uf#${COREDIR}/}"
			log "request size limit ${GUI_MAX_UPLOAD_MB} MB (${_uf#${COREDIR}/})"
		done
		_pi="${COREDIR}/src/opnsense/service/templates/OPNsense/WebGui/php.ini"
		[ -f "${_pi}" ] || die $LINENO "${_pi#${COREDIR}/} not found - cannot limit PHP uploads"
		for _pk in upload_max_filesize post_max_size; do
			[ "$(grep -cE "^${_pk} = [0-9]+M\$" "${_pi}")" = "1" ] \
				|| die $LINENO "GUI_MAX_UPLOAD_MB: expected exactly one ${_pk} line in ${_pi#${COREDIR}/} (upstream layout changed)"
			sed -i '' -E "s/^(${_pk} = )[0-9]+M\$/\1${GUI_MAX_UPLOAD_MB}M/" "${_pi}"
			grep -qx "${_pk} = ${GUI_MAX_UPLOAD_MB}M" "${_pi}" || die $LINENO "could not set ${_pk} in ${_pi#${COREDIR}/}"
		done
		log "PHP upload_max_filesize and post_max_size ${GUI_MAX_UPLOAD_MB}M (${_pi#${COREDIR}/})"
	fi

	if [ "${GUI_HTTP_REDIRECT}" = "1" ]; then
		_wg="${COREDIR}/src/etc/inc/plugins.inc.d/webgui.inc"
		[ -f "${_wg}" ] || die $LINENO "${_wg#${COREDIR}/} not found - cannot fix the HTTP redirect"
		if grep -qF 'durg_gui_redirect_host(' "${_wg}"; then
			# re-run: only the configured host may have changed
			[ "$(grep -cF "\$durg_redirect_host = durg_gui_redirect_host(\$listener, '" "${_wg}")" = "1" ] \
				|| die $LINENO "webgui.inc carries a partial redirect edit - restore it (git checkout -- src/etc/inc/plugins.inc.d/webgui.inc) and build again"
			sed -i '' -E "s/(\\\$durg_redirect_host = durg_gui_redirect_host\(\\\$listener, ')[^']*('\);)/\1${GUI_HTTP_REDIRECT_HOST}\2/" "${_wg}"
			grep -qF "durg_gui_redirect_host(\$listener, '${GUI_HTTP_REDIRECT_HOST}');" "${_wg}" \
				|| die $LINENO "could not update the redirect host in ${_wg#${COREDIR}/}"
			log "HTTP->HTTPS redirect already fixed (host '${GUI_HTTP_REDIRECT_HOST:-auto}')"
		else
			_rfn="${_wg}.rfn"
			cat > "${_rfn}" <<'DURGRFN'
/* DURG-FW: host used in the HTTP->HTTPS redirect. It comes from the settings
 * and the box's own configuration, never from the request, so a forged Host
 * header cannot steer the browser to another site. */
function durg_gui_redirect_host($listener, $configured)
{
    global $config;

    $candidates = [$configured];
    if (!in_array($listener, ['0.0.0.0', '::'], true)) {
        $candidates[] = $listener;
    }
    $candidates[] = ($config['system']['hostname'] ?? '') . '.' . ($config['system']['domain'] ?? '');
    $candidates[] = $config['system']['hostname'] ?? '';
    foreach ($candidates as $host) {
        $host = trim((string)$host, '.');
        if ($host === '') {
            continue;
        }
        if (is_ipaddrv6($host)) {
            return '[' . $host . ']';
        }
        if (is_ipaddrv4($host) || preg_match('/^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/D', $host)) {
            return $host;
        }
    }
    return 'localhost';
}
DURGRFN
			_fnl='function webgui_generate_config($port, $cert, $key, $ca, $listeners, $confdir)'
			_rnew="$(cat "${_rfn}"; printf 'x')"; _rnew="${_rnew%x}${_fnl}"
			rm -f "${_rfn}"
			replace_exact "${_wg}" 1 "${_fnl}" "${_rnew}" || die $LINENO "GUI_HTTP_REDIRECT: webgui_generate_config() line not found exactly once (upstream layout changed)"
			replace_exact "${_wg}" 1 '        foreach ($listeners as $listener) {' '        foreach ($listeners as $listener) {
            /* DURG-FW: fixed HTTP->HTTPS redirect target (never the Host header) */
            $durg_redirect_host = durg_gui_redirect_host($listener, '"'${GUI_HTTP_REDIRECT_HOST}'"');' \
				|| die $LINENO "GUI_HTTP_REDIRECT: the redirect listener loop was not found exactly once (upstream layout changed)"
			replace_exact "${_wg}" 1 '    \$HTTP["host"] =~ "(.*)" {' '    \$HTTP["url"] =~ "^/" {' \
				|| die $LINENO "GUI_HTTP_REDIRECT: the Host condition was not found exactly once (upstream layout changed)"
			replace_exact "${_wg}" 1 '        url.redirect = ( "^/(.*)" => "https://%1{$redirectport}/$1" )' '        url.redirect-code = 302
        url.redirect = ( "^/(.*)" => "https://{$durg_redirect_host}{$redirectport}/$1" )' \
				|| die $LINENO "GUI_HTTP_REDIRECT: the url.redirect line was not found exactly once (upstream layout changed)"
			log "HTTP->HTTPS redirect: fixed target (host '${GUI_HTTP_REDIRECT_HOST:-auto}'), 302, also without a Host header (${_wg#${COREDIR}/})"
		fi
		php_lint $LINENO "${_wg}" "${_wg#${COREDIR}/} no longer passes php -l after the redirect edit"
	fi

	if [ "${GUI_CAPTIVE_TEMPLATE_UPLOAD}" != "1" ]; then
		_ct="${COREDIR}/src/opnsense/mvc/app/controllers/OPNsense/CaptivePortal/Api/TemplateController.php"
		if [ ! -f "${_ct}" ]; then
			warn "${_ct#${COREDIR}/} not found - captive portal template upload not disabled"
		elif grep -qF 'DURG-FW: custom captive portal templates' "${_ct}"; then
			log "captive portal template upload already disabled"
		else
			replace_exact "${_ct}" 1 '        if (!$this->request->isPost() || !$this->request->hasPost("name")) {' '        /* DURG-FW: custom captive portal templates (ZIP upload) are disabled; the built-in default template is used */
        if ($this->request->isPost()) {
            return ["error" => "Custom captive portal templates are disabled on this appliance (DURG-FW). The built-in default template is used."];
        }
        if (!$this->request->isPost() || !$this->request->hasPost("name")) {' \
				|| die $LINENO "GUI_CAPTIVE_TEMPLATE_UPLOAD: the save_template guard was not found exactly once (upstream layout changed)"
			php_lint $LINENO "${_ct}" "${_ct#${COREDIR}/} no longer passes php -l"
			log "captive portal: custom template upload disabled (${_ct#${COREDIR}/})"
		fi
	fi
	trace "Web GUI input: upload limit ${GUI_MAX_UPLOAD_MB} MB, fixed HTTP redirect=${GUI_HTTP_REDIRECT}, captive template upload=${GUI_CAPTIVE_TEMPLATE_UPLOAD}"
fi

# =====================================================================
# ADMIN PASSWORD HASHING (bcrypt work factor)
# =====================================================================
# OPNsense hashes GUI/admin passwords with bcrypt cost 11 in two places:
# the MVC model (Auth/User.php) and the legacy path (etc/inc/auth.inc). The
# same hash is pushed to the FreeBSD OS user (pw -H 0), so the scheme must stay
# crypt(3)-compatible (bcrypt $2y$ or SHA-512 $6$ - never Argon2). Raise the
# work factor here when GUI_PW_HASH_COST != 11; verify auto-detects it on login.
if [ "${GUI_PW_HASH_COST}" != "11" ] && [ "${GUI_PW_COMPLIANCE_SHA512}" != "1" ]; then
	step "Admin password hashing (bcrypt cost ${GUI_PW_HASH_COST})"
	for _pf in \
		"${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Auth/User.php" \
		"${COREDIR}/src/etc/inc/auth.inc"; do
		[ -f "${_pf}" ] || { warn "${_pf#${COREDIR}/} not found - bcrypt cost not changed there"; continue; }
		apply_edit "${_pf}" 1 \
			"PASSWORD_BCRYPT, [ 'cost' => 11 ]" \
			"PASSWORD_BCRYPT, [ 'cost' => ${GUI_PW_HASH_COST} ]" \
			"bcrypt cost -> ${GUI_PW_HASH_COST} (${_pf#${COREDIR}/})" \
			"bcrypt cost site not found in ${_pf#${COREDIR}/} (upstream changed) - left at 11" || true
	done
fi

# =====================================================================
# CONSOLE MENU IDLE TIMEOUT
# =====================================================================
# system.autologout (seeded above) only covers the [t]csh shell you drop into
# from "8) Shell" and SSH csh sessions - it does NOT cover sitting idle at the
# console menu itself (opnsense-shell, /bin/sh, reads with no timeout). Add a
# timeout to the menu's read so an idle menu logs out too. The menu runs under
# set -e, so a read timeout (non-zero) exits the menu back to the login prompt.
if [ "${CONSOLE_IDLE_TIMEOUT}" != "0" ]; then
	_osh="${COREDIR}/src/sbin/opnsense-shell"
	_cto_sec=$((CONSOLE_IDLE_TIMEOUT * 60))
	if [ -f "${_osh}" ]; then
		apply_edit "${_osh}" 1 \
			'read -p "Enter an option: " OPCODE' \
			"read -t ${_cto_sec} -p \"Enter an option: \" OPCODE" \
			"console menu idle timeout ${CONSOLE_IDLE_TIMEOUT} min (${_osh#${COREDIR}/})" \
			"console menu prompt not found in ${_osh#${COREDIR}/} (upstream changed) - menu timeout not added" || true
	else
		warn "${_osh#${COREDIR}/} not found - console menu idle timeout not added"
	fi
fi

# =====================================================================
# GUI LANGUAGE (English only)
# =====================================================================
# The GUI language dropdown, the per-user language picker and the setup wizard
# all read get_locale_list() (etc/inc/system.inc), which hardcodes ~21 locales.
# Returning right after the English entry makes English the only selectable
# language everywhere; the remaining entries become unreachable (harmless). A
# single-line edit keeps it exact-match and idempotent. config default is en_US.
if [ "${GUI_ENGLISH_ONLY}" = "1" ]; then
	step "GUI language (English only)"
	_sinc="${COREDIR}/src/etc/inc/system.inc"
	if [ -f "${_sinc}" ]; then
		apply_edit "${_sinc}" 1 \
			"    \$locales['en_US'] = gettext('English');" \
			"    \$locales['en_US'] = gettext('English'); return \$locales; /* DURG-FW: English is the only GUI language */" \
			"GUI language list restricted to English (${_sinc#${COREDIR}/})" \
			"get_locale_list() English entry not found in ${_sinc#${COREDIR}/} (upstream changed) - language list unchanged" || true
	else
		warn "${_sinc#${COREDIR}/} not found - GUI language not restricted"
	fi
fi

# =====================================================================
# MENU NAMES (kit .42): en_US gettext catalog
# =====================================================================
# The left menu shows gettext(<tag name from Menu.xml>), and OPNsense ships no
# en_US catalog (its language package builds only the translated languages), so
# a catalog for en_US renames the menu without touching any upstream XML. It is
# one new file, /usr/local/share/locale/en_US/LC_MESSAGES/OPNsense.mo. Core's
# src/Makefile installs only listed trees, so a 'locale' tree is added to it
# (two exact-match edits). The word list is LOGO_SOURCE_DIR/gui/menu-names.map.
if [ "${GUI_MENU_NAMES}" = "1" ]; then
	step "Menu names (en_US gettext catalog)"
	_mn_map="${LOGO_SOURCE_DIR}/gui/menu-names.map"
	_mn_menu="${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Core/Menu/Menu.xml"
	_mn_mk="${COREDIR}/src/Makefile"
	_mn_dir="${COREDIR}/src/locale/en_US/LC_MESSAGES"
	[ -f "${_mn_map}" ] || die $LINENO "GUI_MENU_NAMES=1 needs ${_mn_map} (kit: durg-assets/gui/)"
	[ -f "${_mn_menu}" ] || die $LINENO "GUI_MENU_NAMES: ${_mn_menu#${COREDIR}/} not found (upstream layout changed)"
	[ -f "${_mn_mk}" ] || die $LINENO "GUI_MENU_NAMES: ${_mn_mk#${COREDIR}/} not found (upstream layout changed)"
	command -v msgfmt >/dev/null 2>&1 || die $LINENO "GUI_MENU_NAMES=1 needs msgfmt (pkg install gettext-tools)"
	_mn_tmp="$(mktemp -d "${TMPDIR:-/tmp}/durg-menu.XXXXXX")" || die $LINENO "cannot create a temporary directory"
	{
		printf '%s\n' 'msgid ""' 'msgstr ""' \
			'"Project-Id-Version: DURG-FW menu names\n"' \
			'"Language: en_US\n"' \
			'"MIME-Version: 1.0\n"' \
			'"Content-Type: text/plain; charset=UTF-8\n"' \
			'"Content-Transfer-Encoding: 8bit\n"' ''
	} > "${_mn_tmp}/en_US.po"
	_mn_seen=" "; _mn_count=0
	while IFS='|' read -r _mn_id _mn_str; do
		case "${_mn_id}" in ''|'#'*) continue ;; esac
		printf '%s' "${_mn_id}" | grep -qE '^[A-Za-z]+$' \
			|| die $LINENO "menu-names.map: '${_mn_id}' is not a plain menu tag name"
		# xmlstarlet (Help/License removal) re-indents Menu.xml, so the entry
		# is looked up by structure, not by leading spaces.
		if command -v xmlstarlet >/dev/null 2>&1 || command -v xml >/dev/null 2>&1; then
			[ "$(xml_tool sel -t -v "count(/menu/${_mn_id})" "${_mn_menu}" 2>/dev/null)" = "1" ]
		else
			[ "$(grep -cE "^[[:space:]]+<${_mn_id}[ >/]" "${_mn_menu}")" -ge 1 ]
		fi \
			|| die $LINENO "menu-names.map: '${_mn_id}' is not a top-level menu entry in ${_mn_menu#${COREDIR}/} (upstream changed)"
		printf '%s' "${_mn_str}" | grep -qE '^[A-Za-z][A-Za-z0-9 ()-]{1,31}$' \
			|| die $LINENO "menu-names.map: new name for ${_mn_id} ('${_mn_str}') must be 2-32 characters: letters, digits, spaces, ( ) and -"
		case "${_mn_seen}" in *" ${_mn_id} "*) die $LINENO "menu-names.map: ${_mn_id} appears twice" ;; esac
		_mn_seen="${_mn_seen}${_mn_id} "
		printf 'msgid "%s"\nmsgstr "%s"\n\n' "${_mn_id}" "${_mn_str}" >> "${_mn_tmp}/en_US.po"
		_mn_count=$((_mn_count + 1))
	done < "${_mn_map}"
	[ "${_mn_count}" -ge 1 ] || die $LINENO "menu-names.map holds no entries"
	msgfmt --strict -o "${_mn_tmp}/OPNsense.mo" "${_mn_tmp}/en_US.po" || die $LINENO "msgfmt failed on the generated menu catalog"
	[ -s "${_mn_tmp}/OPNsense.mo" ] || die $LINENO "msgfmt produced an empty catalog"
	run $LINENO mkdir -p "${_mn_dir}"
	if [ -f "${_mn_dir}/OPNsense.mo" ] && cmp -s "${_mn_tmp}/OPNsense.mo" "${_mn_dir}/OPNsense.mo"; then
		log "menu catalog already current (${_mn_count} names)"
	else
		run $LINENO cp "${_mn_tmp}/OPNsense.mo" "${_mn_dir}/OPNsense.mo"
		log "menu catalog written: ${_mn_count} names (${_mn_dir#${COREDIR}/}/OPNsense.mo)"
	fi
	rm -rf "${_mn_tmp}"
	NEW_FILES=$((NEW_FILES + 1))
	# core's src/Makefile installs only the trees listed in TREES
	if grep -qE '^TREES=.*[[:space:]]locale([[:space:]]|$)' "${_mn_mk}"; then
		:
	else
		[ "$(grep -cE '^TREES=[[:space:]]*bin etc libexec man opnsense root sbin www$' "${_mn_mk}")" = 1 ] \
			|| die $LINENO "GUI_MENU_NAMES: the TREES line in ${_mn_mk#${COREDIR}/} is not the expected one (upstream changed)"
		run $LINENO sed -i '' -E 's/^(TREES=[[:space:]]*bin etc libexec )man /\1locale man /' "${_mn_mk}"
		grep -qE '^TREES=.*[[:space:]]locale[[:space:]]' "${_mn_mk}" || die $LINENO "GUI_MENU_NAMES: could not add the locale tree to ${_mn_mk#${COREDIR}/}"
	fi
	if grep -qE '^ROOT_locale=' "${_mn_mk}"; then
		:
	else
		[ "$(grep -c '^ROOT_man=' "${_mn_mk}")" = 1 ] \
			|| die $LINENO "GUI_MENU_NAMES: expected exactly one ROOT_man line in ${_mn_mk#${COREDIR}/} (upstream changed)"
		awk '{print} /^ROOT_man=/{print "ROOT_locale=\t/usr/local/share"}' "${_mn_mk}" > "${_mn_mk}.durg" \
			&& cat "${_mn_mk}.durg" > "${_mn_mk}" && rm -f "${_mn_mk}.durg"
		grep -qE '^ROOT_locale=[[:space:]]*/usr/local/share$' "${_mn_mk}" || die $LINENO "GUI_MENU_NAMES: could not add ROOT_locale to ${_mn_mk#${COREDIR}/}"
	fi
	log "core installs src/locale into /usr/local/share/locale (run make plist-fix for the new file)"
	trace "Menu names: ${_mn_count} en_US entries from ${_mn_map}"
fi

# =====================================================================
# ASLR / EXPLOIT-MITIGATION AUDIT TOOL (kit .44)
# =====================================================================
# One read-only script, shipped in the core package so a unit can audit itself:
#   sh /usr/local/opnsense/scripts/durg/aslr-audit.sh [-a] [-l] [-s]
# The build also runs it on every image tree (hook below, "ASLR audit hook").
if [ "${ASLR_AUDIT}" = "1" ]; then
	step "ASLR audit tool"
	_adir="${COREDIR}/src/opnsense/scripts/durg"
	run $LINENO mkdir -p "${_adir}"
	run $LINENO cp "${ASLR_SCRIPT}" "${_adir}/aslr-audit.sh"
	run $LINENO chmod 0755 "${_adir}/aslr-audit.sh"
	sh -n "${_adir}/aslr-audit.sh" || die $LINENO "aslr-audit.sh does not parse"
	NEW_FILES=$((NEW_FILES + 1))
	log "ASLR audit tool: ${_adir#${COREDIR}/}/aslr-audit.sh"
fi

# =====================================================================
# LOGIN PAGE CAPTCHA (on by default since kit .35; patches core login code)
# =====================================================================
# This patches the web GUI login path (authgui.inc). A local image CAPTCHA only
# slows naive automated floods and is weaker than MFA (GUI_MFA_TOTP); it also
# stops scripted web logins, so a login scan needs the break-glass switch:
# durg-captcha off --for 2h --reason "...". The inject fails LOUD if an anchor
# moved upstream, runs php -l on the result, and never ships silently without it.
if [ "${GUI_LOGIN_CAPTCHA}" = "1" ]; then
	step "Login page CAPTCHA (local alphanumeric image)"
	[ -f "${LOGINCAP_SCRIPT}" ] || die $LINENO "${LOGINCAP_SCRIPT} not found - put it next to this script"
	_lcv="$(sed -n 's|^// KIT_VERSION="\(.*\)"$|\1|p' "${LOGINCAP_SCRIPT}" | head -n 1)"
	[ "${_lcv}" = "${DURG_KIT_VERSION}" ] || die $LINENO "${LOGINCAP_SCRIPT} is from kit ${_lcv:-unknown}, this script is ${DURG_KIT_VERSION}"
	php_lint $LINENO "${LOGINCAP_SCRIPT}" "durg-login-captcha.php does not pass php -l"
	_lcd="${COREDIR}/src/opnsense/mvc/app/library/OPNsense/Durg"
	run $LINENO mkdir -p "${_lcd}"
	run $LINENO cp "${LOGINCAP_SCRIPT}" "${_lcd}/LoginCaptcha.php"
	run $LINENO chmod 0644 "${_lcd}/LoginCaptcha.php"
	NEW_FILES=$((NEW_FILES + 1))
	log "login CAPTCHA image class installed: ${_lcd#${COREDIR}/}/LoginCaptcha.php"
	inject_local_captcha $LINENO "${COREDIR}/src/www/authgui.inc"
	trace "Login CAPTCHA injected into src/www/authgui.inc"
fi

# =====================================================================
# PICTURE PIPELINE HARDENING (stored-XSS via System > General "Picture")
# =====================================================================
# Validates the uploaded picture as a genuine raster image (PNG/JPEG/GIF) and
# serves ?getpic= with a bytes-derived Content-Type + attachment + nosniff, so a
# crafted "picture" (e.g. an SVG/HTML file) cannot be stored or rendered as an
# active document. Exact-match, idempotent, and fails LOUD if an anchor moved.
if [ "${GUI_HARDEN_PICTURE}" = "1" ]; then
	step "Picture pipeline hardening (System > General)"
	harden_picture_pipeline $LINENO "${COREDIR}/src/www/system_general.php"
	trace "Picture pipeline hardened in src/www/system_general.php"
fi

# =====================================================================
# UPLOAD GUARD CLASS (kit .48, build 115)
# =====================================================================
# OPNsense\Durg\UploadGuard holds the one set of upload and request rules. The
# legacy pages below (configuration restore, NTP leap file, logo) call it for
# their file; with GUI_REQUEST_GUARD=1 every API call does too (next steps).
if [ "${GUI_REQUEST_GUARD}" = "1" ] || [ "${GUI_HARDEN_CONFIG_RESTORE}" = "1" ] || [ "${GUI_HARDEN_UPLOADS}" = "1" ] || [ "${GUI_UPLOAD_GUARDS}" = "1" ]; then
	step "Upload guard class (one rule set for web pages and API)"
	[ -f "${UPLOADGUARD_SCRIPT}" ] || die $LINENO "${UPLOADGUARD_SCRIPT} not found - put it next to this script"
	_ugv="$(sed -n 's|^// KIT_VERSION="\(.*\)"$|\1|p' "${UPLOADGUARD_SCRIPT}" | head -n 1)"
	[ "${_ugv}" = "${DURG_KIT_VERSION}" ] || die $LINENO "${UPLOADGUARD_SCRIPT} is from kit ${_ugv:-unknown}, this script is ${DURG_KIT_VERSION}"
	php_lint $LINENO "${UPLOADGUARD_SCRIPT}" "durg-upload-guard.php does not pass php -l"
	_ugd="${COREDIR}/src/opnsense/mvc/app/library/OPNsense/Durg"
	run $LINENO mkdir -p "${_ugd}"
	run $LINENO cp "${UPLOADGUARD_SCRIPT}" "${_ugd}/UploadGuard.php"
	run $LINENO chmod 0644 "${_ugd}/UploadGuard.php"
	NEW_FILES=$((NEW_FILES + 1))
	log "upload guard installed: ${_ugd#${COREDIR}/}/UploadGuard.php"
	trace "Upload guard class: src/opnsense/mvc/app/library/OPNsense/Durg/UploadGuard.php"
fi

# =====================================================================
# CONFIG RESTORE UPLOAD HARDENING (fail-closed .xml/content gate)
# =====================================================================
# System > Configuration > Backups restore accepts any uploaded file and only
# rejects it deep in the XML parse. This adds a mandatory pre-processing gate
# (single .xml extension, non-empty, size cap, well-formed <opnsense>, no XXE)
# so malicious/blank files are rejected before the restore pipeline runs.
if [ "${GUI_HARDEN_CONFIG_RESTORE}" = "1" ]; then
	step "Config restore upload hardening (System > Configuration > Backups)"
	harden_config_restore $LINENO "${COREDIR}/src/www/diag_backup.php"
	trace "Config restore upload hardened in src/www/diag_backup.php"
fi

# =====================================================================
# REMAINING UPLOAD SURFACES (NTP leap file + shared grid import dialog)
# =====================================================================
# services_ntpd.php: validate the leap-second upload (plain-text NIST format)
# before it is stored in config. opnsense_ui.js: the shared SimpleFileUploadDlg
# used by every MVC grid import reads the file in-browser and POSTs its text -
# there is no server-side file, so per-field model validation is authoritative;
# this adds a client-side empty/extension guard as defence in depth.
if [ "${GUI_HARDEN_UPLOADS}" = "1" ]; then
	step "Upload surface hardening (NTP leap file + grid import dialog)"
	harden_ntpd_leapfile $LINENO "${COREDIR}/src/www/services_ntpd.php"
	harden_import_dialog $LINENO "${COREDIR}/src/opnsense/www/js/opnsense_ui.js"
	trace "NTP leap file + shared grid import dialog hardened"
fi

# =====================================================================
# UPLOAD GUARDS (CSV imports, import dialog size, logo sanitiser)
# =====================================================================
# Builds on the GUI_HARDEN_* steps above. Server side, because a client check is
# bypassed by any direct API call:
#  1. ApiMutableModelControllerBase::importCsv - the one function behind every
#     grid "Import" (about 14 endpoints): size, no NUL bytes, valid UTF-8, no
#     program code, row cap, and at least one header that matches a field of the
#     list being imported.
#  2. The import dialog gets the same size cap (shown before anything is sent).
#  3. The System > General logo: size and pixel caps, and the file is rebuilt by
#     OPNsense\Durg\ImageSanitizer (pure PHP; the image has no GD). getimagesize()
#     reads only the header, so a GIF/PNG/JPEG header followed by anything was
#     stored in config.xml untouched.
if [ "${GUI_UPLOAD_GUARDS}" = "1" ]; then
	step "Upload guards (CSV imports, import dialog, logo)"
	[ -f "${IMAGESAN_SCRIPT}" ] || die $LINENO "${IMAGESAN_SCRIPT} not found - put it next to this script"
	_isv="$(sed -n 's|^// KIT_VERSION="\(.*\)"$|\1|p' "${IMAGESAN_SCRIPT}" | head -n 1)"
	[ "${_isv}" = "${DURG_KIT_VERSION}" ] || die $LINENO "${IMAGESAN_SCRIPT} is from kit ${_isv:-unknown}, this script is ${DURG_KIT_VERSION}"
	php_lint $LINENO "${IMAGESAN_SCRIPT}" "durg-image-sanitizer.php does not pass php -l"

	_isd="${COREDIR}/src/opnsense/mvc/app/library/OPNsense/Durg"
	run $LINENO mkdir -p "${_isd}"
	run $LINENO cp "${IMAGESAN_SCRIPT}" "${_isd}/ImageSanitizer.php"
	run $LINENO chmod 0644 "${_isd}/ImageSanitizer.php"
	NEW_FILES=$((NEW_FILES + 1))
	log "logo sanitiser installed: ${_isd#${COREDIR}/}/ImageSanitizer.php"

	# ---- 1. importCsv
	_acb="${COREDIR}/src/opnsense/mvc/app/controllers/OPNsense/Base/ApiMutableModelControllerBase.php"
	[ -f "${_acb}" ] || die $LINENO "${_acb#${COREDIR}/} not found"
	_ug_a="$(cat <<'UGEOF'
        /* DURG-FW upload guard: size and encoding of the offered CSV text */
        $durg_fail = null;
        if (!is_string($payload)) {
            $durg_fail = 'No data was received.';
        } elseif (strlen($payload) > @@KB@@ * 1024) {
            $durg_fail = 'The file is larger than @@KB@@ kB.';
        } elseif (strpos($payload, "\0") !== false) {
            $durg_fail = 'The file is not a text file (binary data found).';
        } elseif (preg_match('//u', $payload) !== 1) {
            $durg_fail = 'The file is not valid UTF-8 text.';
        } elseif (stripos($payload, '<?php') !== false || strpos($payload, '<?=') !== false) {
            $durg_fail = 'The file contains program code, not CSV data.';
        }
        if ($durg_fail !== null) {
            return ['status' => 'failed', 'validations' => [['sequence' => 0, 'field' => 'file', 'message' => $durg_fail]], 'fieldnames' => []];
        }
        /* parse csv data to array structure */
UGEOF
)"
	_ug_a="$(printf '%s\n' "${_ug_a}" | sed "s/@@KB@@/${GUI_UPLOAD_CSV_MAX_KB}/g")"
	apply_edit_m "${_acb}" 1 \
		'        /* parse csv data to array structure */' "${_ug_a}" \
		'DURG-FW upload guard: size and encoding' \
		"CSV import guard: size, encoding, program code (${GUI_UPLOAD_CSV_MAX_KB} kB)" \
		"importCsv: the 'parse csv data' anchor was not found exactly once (upstream changed)" \
		|| die $LINENO "GUI_UPLOAD_GUARDS: importCsv anchor 1 not found exactly once in ${_acb#${COREDIR}/}"
	_ug_b="$(cat <<'UGEOF'
        fclose($stream);
        /* DURG-FW upload guard: rows and columns */
        $durg_fail = null;
        $durg_known = ['@uuid'];
        $durg_node = $this->getModel()->getNodeByReference($path);
        if ($durg_node !== null && method_exists($durg_node, 'getTemplateNode')) {
            foreach ($durg_node->getTemplateNode()->iterateItems() as $durg_key => $durg_unused) {
                $durg_known[] = $durg_key;
            }
        }
        if (count($data) > @@ROWS@@) {
            $durg_fail = 'The file has more than @@ROWS@@ rows.';
        } elseif (count($durg_known) > 1 && count(array_intersect($heading, $durg_known)) === 0) {
            $durg_fail = 'No column of this file matches a field of this list. Is it the right file?';
        }
        if ($durg_fail !== null) {
            return ['status' => 'failed', 'validations' => [['sequence' => 0, 'field' => 'file', 'message' => $durg_fail]], 'fieldnames' => []];
        }
UGEOF
)"
	_ug_b="$(printf '%s\n' "${_ug_b}" | sed "s/@@ROWS@@/${GUI_UPLOAD_CSV_MAX_ROWS}/g")"
	apply_edit_m "${_acb}" 1 \
		'        fclose($stream);' "${_ug_b}" \
		'DURG-FW upload guard: rows and columns' \
		"CSV import guard: rows (${GUI_UPLOAD_CSV_MAX_ROWS}) and header columns" \
		"importCsv: fclose anchor not found" \
		|| die $LINENO "GUI_UPLOAD_GUARDS: importCsv anchor 2 not found exactly once in ${_acb#${COREDIR}/}"
	php_lint $LINENO "${_acb}" "${_acb#${COREDIR}/} no longer passes php -l"

	# ---- 2. import dialog: size cap (the extension and empty-file checks are GUI_HARDEN_UPLOADS)
	_uj="${COREDIR}/src/opnsense/www/js/opnsense_ui.js"
	_ug_j="$(cat <<'UGEOF'
                    /* DURG-FW: size cap */
                    if (durg_f.size > @@KB@@ * 1024) {
                        error_output.append($("<tr/>").append($("<td/>").append($("<i class='fa fa-fw fa-times text-danger'/>")), $("<td style='min-width:5px;'/>"), $("<td/>").text("Rejected: the file is larger than @@KB@@ kB.")));
                        return;
                    }
                    if (durg_f.size === 0) {
UGEOF
)"
	_ug_j="$(printf '%s\n' "${_ug_j}" | sed "s/@@KB@@/${GUI_UPLOAD_CSV_MAX_KB}/g")"
	apply_edit_m "${_uj}" 1 \
		'                    if (durg_f.size === 0) {' "${_ug_j}" \
		'DURG-FW: size cap' \
		"import dialog: size cap ${GUI_UPLOAD_CSV_MAX_KB} kB" \
		"import dialog: the empty-file check from GUI_HARDEN_UPLOADS was not found" \
		|| die $LINENO "GUI_UPLOAD_GUARDS: import dialog anchor not found exactly once in ${_uj#${COREDIR}/}"

	# ---- 3. logo
	_sg="${COREDIR}/src/www/system_general.php"
	apply_edit "${_sg}" 1 \
		"\$_FILES['pictfile']['size'] > (10 * 1024 * 1024)" \
		"\$_FILES['pictfile']['size'] > (${GUI_LOGO_MAX_KB} * 1024)" \
		"logo size limit ${GUI_LOGO_MAX_KB} kB" \
		"logo size check not found (upstream changed)" \
		|| die $LINENO "GUI_UPLOAD_GUARDS: logo size check not found in ${_sg#${COREDIR}/}"
	apply_edit "${_sg}" 1 \
		'Please upload something smaller than 10MB.' \
		"Please upload something smaller than ${GUI_LOGO_MAX_KB} kB." \
		"logo size message" "logo size message not found (upstream changed)" \
		|| die $LINENO "GUI_UPLOAD_GUARDS: logo size message not found in ${_sg#${COREDIR}/}"
	_ug_l="$(cat <<'UGEOF'
/* DURG-FW upload guard: logo rebuilt by the sanitiser (nothing hidden after the image data) */
                    $durg_ug = \OPNsense\Durg\UploadGuard::nameError((string)($_FILES['pictfile']['name'] ?? ''), ['png', 'jpg', 'jpeg', 'gif']);
                    $durg_clean = $durg_ug === null ? \OPNsense\Durg\ImageSanitizer::clean($data, @@PX@@) : false;
                    if ($durg_ug !== null) {
                        $input_errors[] = $durg_ug;
                    } elseif ($durg_clean === false) {
                        $input_errors[] = gettext("The image is damaged, carries extra data or is larger than @@PX@@ x @@PX@@ pixels. Upload a plain PNG, JPEG or GIF.");
                    } else {
                        $pconfig['picture'] = base64_encode($durg_clean);
                    }
UGEOF
)"
	_ug_l="$(printf '%s\n' "${_ug_l}" | sed "s/@@PX@@/${GUI_LOGO_MAX_PIXELS}/g")"
	apply_edit_m "${_sg}" 1 \
		"\$pconfig['picture'] = base64_encode(\$data);" "${_ug_l}" \
		'DURG-FW upload guard: logo rebuilt' \
		"logo rebuilt by the sanitiser (max ${GUI_LOGO_MAX_PIXELS} x ${GUI_LOGO_MAX_PIXELS} px)" \
		"logo: the picture store line was not found exactly once (upstream or GUI_HARDEN_PICTURE changed)" \
		|| die $LINENO "GUI_UPLOAD_GUARDS: logo store line not found exactly once in ${_sg#${COREDIR}/}"
	php_lint $LINENO "${_sg}" "${_sg#${COREDIR}/} no longer passes php -l"
	trace "Upload guards: CSV ${GUI_UPLOAD_CSV_MAX_KB} kB / ${GUI_UPLOAD_CSV_MAX_ROWS} rows, logo ${GUI_LOGO_MAX_KB} kB / ${GUI_LOGO_MAX_PIXELS} px"
fi

# =====================================================================
# REQUEST GUARD ON EVERY API CALL + NO ENDPOINT ENUMERATION (kit .48, build 115)
# =====================================================================
# The MVC pages talk to the API, so this is also the web side of every grid
# import, template upload, certificate import and settings form:
#  1. ApiControllerBase: after the body is parsed (API key and GUI session
#     alike) UploadGuard::apiRequestError() decides; a refusal is a 400 with the
#     reason (shown by the GUI's error dialog) and a syslog line.
#  2. ApiControllerBase: a GUI-session call without a login gets the same 401
#     JSON answer as a failed API key (upstream: 302 to the login page).
#  3. api.php: an unknown endpoint answers 401 too unless the caller is logged
#     in, so a scanner cannot list which endpoints (features, plugins) exist.
#  4. Import dialog (browser): a name with an executable middle extension or
#     control characters is refused before it is read (the server rules stay
#     authoritative).
if [ "${GUI_REQUEST_GUARD}" = "1" ]; then
	step "Request guard: one rule set for every API call, no endpoint enumeration"
	_acb="${COREDIR}/src/opnsense/mvc/app/controllers/OPNsense/Base/ApiControllerBase.php"
	[ -f "${_acb}" ] || die $LINENO "${_acb#${COREDIR}/} not found"
	apply_edit_m "${_acb}" 1 \
'                                $dispatchError = $this->parseJsonBodyData();' \
'                                $dispatchError = $this->parseJsonBodyData();
                                /* DURG-FW request guard: body, upload and field rules (OPNsense\Durg\UploadGuard) */
                                if ($dispatchError == null && ($durg_err = \OPNsense\Durg\UploadGuard::apiRequestError($this->request)) !== null) {
                                    return \OPNsense\Durg\UploadGuard::reject($this->response, $durg_err);
                                }' \
		'DURG-FW request guard: body, upload and field rules' \
		"API key calls: request guard" \
		"API key path: parseJsonBodyData anchor not found exactly once (upstream changed)" \
		|| die $LINENO "GUI_REQUEST_GUARD: API key anchor not found exactly once in ${_acb#${COREDIR}/}"
	apply_edit_m "${_acb}" 1 \
'            $this->parseJsonBodyData();' \
'            $this->parseJsonBodyData();
            /* DURG-FW request guard (GUI session): the same rules as for API keys (an empty JSON body stays
             * allowed here as upstream - ajaxCall() without data sends one - except on set/add/import calls) */
            $durg_err = \OPNsense\Durg\UploadGuard::apiRequestError($this->request);
            if ($durg_err !== null) {
                return \OPNsense\Durg\UploadGuard::reject($this->response, $durg_err);
            }' \
		'DURG-FW request guard (GUI session)' \
		"GUI session calls: request guard" \
		"GUI session path: parseJsonBodyData anchor not found exactly once (upstream changed)" \
		|| die $LINENO "GUI_REQUEST_GUARD: GUI session anchor not found exactly once in ${_acb#${COREDIR}/}"
	apply_edit_m "${_acb}" 1 \
'            if (!$this->doAuth()) {' \
'            /* DURG-FW: one answer for every unauthenticated API call (no redirect, no endpoint enumeration) */
            if (!$this->session->has("Username")) {
                $this->getLogger("audit")->error(sprintf(
                    "no active session, API call refused (\"%s\" @ %s)",
                    $_SERVER["REQUEST_URI"],
                    $_SERVER["REMOTE_ADDR"]
                ));
                return \OPNsense\Durg\UploadGuard::unauthenticated($this->response);
            }
            if (!$this->doAuth()) {' \
		'DURG-FW: one answer for every unauthenticated API call' \
		"GUI session calls without a login: uniform 401" \
		"doAuth anchor not found exactly once (upstream changed)" \
		|| die $LINENO "GUI_REQUEST_GUARD: doAuth anchor not found exactly once in ${_acb#${COREDIR}/}"
	php_lint $LINENO "${_acb}" "${_acb#${COREDIR}/} no longer passes php -l"
	echo "${_acb}" >> "${CACHE_DIR}/core-modified.txt"

	_apx="${COREDIR}/src/opnsense/www/api.php"
	[ -f "${_apx}" ] || die $LINENO "${_apx#${COREDIR}/} not found"
	apply_edit_m "${_apx}" 1 \
"    error_output(404, \$e, gettext('Endpoint not found'));" \
"    /* DURG-FW: without a login a missing endpoint looks like a protected one (no enumeration) */
    if (!\\OPNsense\\Durg\\UploadGuard::requestIsAuthenticated()) {
        \\OPNsense\\Durg\\UploadGuard::unauthenticated();
    } else {
        error_output(404, \$e, gettext('Endpoint not found'));
    }" \
		'DURG-FW: without a login a missing endpoint looks like a protected one' \
		"api.php: unknown endpoints answer 401 without a login" \
		"api.php: DispatchException anchor not found exactly once (upstream changed)" \
		|| die $LINENO "GUI_REQUEST_GUARD: DispatchException anchor not found exactly once in ${_apx#${COREDIR}/}"
	php_lint $LINENO "${_apx}" "${_apx#${COREDIR}/} no longer passes php -l"
	echo "${_apx}" >> "${CACHE_DIR}/core-modified.txt"

	_uj="${COREDIR}/src/opnsense/www/js/opnsense_ui.js"
	if [ "${GUI_HARDEN_UPLOADS}" = "1" ] && [ -f "${_uj}" ]; then
		apply_edit_m "${_uj}" 1 \
'                    if (params.binary !== true && durg_allow.indexOf(durg_ext) === -1) {' \
'                    /* DURG-FW request guard: no executable middle extension, no control or text-direction characters */
                    var durg_bad = ["php", "phtml", "phar", "pht", "phps", "inc", "cgi", "pl", "py", "rb", "sh", "bash", "exe", "dll", "bat", "cmd", "ps1", "js", "jsp", "asp", "aspx", "htaccess"];
                    if (durg_f.name.toLowerCase().split(".").slice(1, -1).some(function (p) { return durg_bad.indexOf(p.trim()) !== -1; })
                        || /[\x00-\x1f\x7f‎‏‪-‮⁦-⁩]/.test(durg_f.name)) {
                        error_output.append($("<tr/>").append($("<td/>").append($("<i class=\x27fa fa-fw fa-times text-danger\x27/>")), $("<td style=\x27min-width:5px;\x27/>"), $("<td/>").text("Rejected: double or executable extension, or control characters in the file name.")));
                        return;
                    }
                    if (params.binary !== true && durg_allow.indexOf(durg_ext) === -1) {' \
			'DURG-FW request guard: no executable middle extension' \
			"import dialog: double/executable extensions refused" \
			"import dialog: extension check anchor not found exactly once (upstream changed)" \
			|| die $LINENO "GUI_REQUEST_GUARD: import dialog anchor not found exactly once in ${_uj#${COREDIR}/}"
		echo "${_uj}" >> "${CACHE_DIR}/core-modified.txt"
	fi
	trace "Request guard: ApiControllerBase (API key + session) and api.php (uniform 401)"
fi

# =====================================================================
# VERSION ENUMERATION: DNS, NTP and the GUI's asset tags (kit .48, build 115)
# =====================================================================
# Upstream leaves these to a GUI tick box (an administrator can switch them
# back on); with HIDE_SERVICE_VERSIONS=1 they are compiled into the templates:
#  - Unbound: hide-version and hide-identity always (version.bind, id.server)
#  - Dnsmasq: no-ident always (version.bind, hostname.bind)
#  - ntpd: noquery always for everyone but localhost (ntpq "rv" names the
#    ntpd version; the status page uses localhost and keeps working)
#  - GUI asset tags (?v=...): upstream hashes the package time, which is the
#    same on every unit of a release and so names the release on the login
#    page; the hash now also covers this unit's /etc/hostid.
if [ "${HIDE_SERVICE_VERSIONS}" = "1" ]; then
	step "Version enumeration: DNS, NTP and GUI asset tags"
	_ubt="${COREDIR}/src/opnsense/service/templates/OPNsense/Unbound/core/advanced.conf"
	apply_edit "${_ubt}" 1 \
		'hide-identity: {{ set_boolean(OPNsense.unboundplus.advanced.hideidentity) }}' \
		'hide-identity: yes' \
		"Unbound: hide-identity always" "Unbound: hide-identity line not found exactly once (upstream changed)" \
		|| die $LINENO "HIDE_SERVICE_VERSIONS: hide-identity not found in ${_ubt#${COREDIR}/}"
	apply_edit "${_ubt}" 1 \
		'hide-version: {{ set_boolean(OPNsense.unboundplus.advanced.hideversion) }}' \
		'hide-version: yes' \
		"Unbound: hide-version always" "Unbound: hide-version line not found exactly once (upstream changed)" \
		|| die $LINENO "HIDE_SERVICE_VERSIONS: hide-version not found in ${_ubt#${COREDIR}/}"
	echo "${_ubt}" >> "${CACHE_DIR}/core-modified.txt"
	_dmt="${COREDIR}/src/opnsense/service/templates/OPNsense/Dnsmasq/dnsmasq.conf"
	apply_edit "${_dmt}" 1 \
		"{% if dnsmasq.no_ident == '1' %}" \
		"{% if true %}{# DURG-FW: no-ident always (HIDE_SERVICE_VERSIONS) #}" \
		"Dnsmasq: no-ident always" "Dnsmasq: no_ident condition not found exactly once (upstream changed)" \
		|| die $LINENO "HIDE_SERVICE_VERSIONS: no_ident condition not found in ${_dmt#${COREDIR}/}"
	echo "${_dmt}" >> "${CACHE_DIR}/core-modified.txt"
	_nti="${COREDIR}/src/etc/inc/plugins.inc.d/ntpd.inc"
	apply_edit "${_nti}" 1 \
		"    if (empty(\$config['ntpd']['query'])) {" \
		"    if (true) { /* DURG-FW: noquery always - ntpq/ntpdc queries name the ntpd version (HIDE_SERVICE_VERSIONS) */" \
		"ntpd: noquery always (localhost excepted)" "ntpd: query condition not found exactly once (upstream changed)" \
		|| die $LINENO "HIDE_SERVICE_VERSIONS: noquery condition not found in ${_nti#${COREDIR}/}"
	php_lint $LINENO "${_nti}" "${_nti#${COREDIR}/} no longer passes php -l"
	echo "${_nti}" >> "${CACHE_DIR}/core-modified.txt"
	for _cs in "${COREDIR}/src/www/guiconfig.inc" "${COREDIR}/src/opnsense/www/index.php"; do
		apply_edit "${_cs}" 1 \
			"substr(md5(\$info['mtime']), 0, 16)" \
			"substr(md5(\$info['mtime'] . '|' . @file_get_contents('/etc/hostid')), 0, 16)" \
			"GUI asset tags differ per unit (${_cs#${COREDIR}/})" \
			"asset tag hash not found exactly once in ${_cs#${COREDIR}/} (upstream changed)" \
			|| die $LINENO "HIDE_SERVICE_VERSIONS: asset tag hash not found in ${_cs#${COREDIR}/}"
		php_lint $LINENO "${_cs}" "${_cs#${COREDIR}/} no longer passes php -l"
		echo "${_cs}" >> "${CACHE_DIR}/core-modified.txt"
	done
	trace "Version enumeration: Unbound hide-version/identity, dnsmasq no-ident, ntpd noquery, per-unit asset tags"
fi

# =====================================================================
# STRICT API BODY (auditor finding: mass assignment)
# =====================================================================
# Upstream ignores request fields the model does not define (they are never
# stored) but answers "saved". On the user, group and privilege endpoints and
# on the HA-sync settings an unknown field is now an error and nothing is
# saved. The system-managed fields uid, gid, scope and pwd_changed_at may be
# sent only with the value the record already has (the GUI round-trips them),
# so a client cannot change them. Only these four controllers opt in; every
# other API endpoint keeps the upstream behaviour (plugin forms may post
# helper fields). Checked against the 26.7.4 forms: the user, group and
# HA-sync forms post model fields only; the privilege form also posts id,
# name and match.
if [ "${GUI_API_STRICT_BODY}" = "1" ]; then
	step "Strict API request bodies (user, group, privilege, HA sync)"
	_acb="${COREDIR}/src/opnsense/mvc/app/controllers/OPNsense/Base/ApiMutableModelControllerBase.php"
	[ -f "${_acb}" ] || die $LINENO "${_acb#${COREDIR}/} not found"
	_sb_a="$(cat <<'SBEOF'
    protected static $internalModelClass = null;

    /**
     * @var bool DURG-FW strict body: unknown request fields are an error (a controller opts in by overriding this)
     */
    protected static $durgStrictBody = false;

    /**
     * @var array DURG-FW strict body: request fields that are allowed although they are not model fields
     */
    protected static $durgBodyExtra = [];

    /**
     * DURG-FW strict body: reject unknown fields, and changes to system-managed fields.
     * @param string $post_field key of the posted structure
     * @param object $node model or node the data is meant for
     * @return array|null a failed result with validations, or null when the body is acceptable
     */
    protected function durgStrictBody($post_field, $node)
    {
        if (empty(static::$durgStrictBody)) {
            return null;
        }
        $data = $this->request->getPost($post_field);
        if ($data === null) {
            return null;
        }
        $issues = [];
        if (!is_array($data)) {
            $issues[$post_field] = gettext('The request body must be a list of fields.');
        } else {
            $model = [];
            foreach ($node->iterateItems() as $key => $unused) {
                $model[(string)$key] = true;
            }
            foreach ($data as $key => $value) {
                $key = (string)$key;
                if (!isset($model[$key]) && !in_array($key, static::$durgBodyExtra, true)) {
                    $shown = substr(preg_replace('/[^\x20-\x7E]/', '?', $key), 0, 64);
                    $issues[$post_field . '.' . $shown] = gettext('Unknown field.');
                }
            }
            foreach (['uid', 'gid', 'scope', 'pwd_changed_at'] as $key) {
                if (isset($model[$key]) && array_key_exists($key, $data)) {
                    if (is_array($data[$key]) || (string)$data[$key] !== (string)$node->$key) {
                        $issues[$post_field . '.' . $key] = gettext('This field is set by the system and cannot be changed.');
                    }
                }
            }
        }
        return empty($issues) ? null : ['result' => 'failed', 'validations' => $issues];
    }
SBEOF
)"
	apply_edit_m "${_acb}" 1 \
		'    protected static $internalModelClass = null;' "${_sb_a}" \
		'DURG-FW strict body: unknown request fields are an error' \
		"strict API body: helper added to the base controller" \
		"strict API body: the internalModelClass anchor was not found exactly once (upstream changed)" \
		|| die $LINENO "GUI_API_STRICT_BODY: base controller anchor not found exactly once in ${_acb#${COREDIR}/}"
	apply_edit_m "${_acb}" 1 \
		'            $node = $tmp->Add();' \
'            $node = $tmp->Add();
            /* DURG-FW strict body: add */
            $durg_sb = $this->durgStrictBody($post_field, $node);
            if ($durg_sb !== null) {
                return $durg_sb;
            }' \
		'DURG-FW strict body: add' \
		"strict API body: checked in addBase" \
		"strict API body: addBase anchor not found exactly once (upstream changed)" \
		|| die $LINENO "GUI_API_STRICT_BODY: addBase anchor not found exactly once in ${_acb#${COREDIR}/}"
	apply_edit_m "${_acb}" 1 \
		'                $node->setNodes($this->request->getPost($post_field));' \
'                /* DURG-FW strict body: set */
                $durg_sb = $this->durgStrictBody($post_field, $node);
                if ($durg_sb !== null) {
                    return $durg_sb;
                }
                $node->setNodes($this->request->getPost($post_field));' \
		'DURG-FW strict body: set' \
		"strict API body: checked in setBase" \
		"strict API body: setBase anchor not found exactly once (upstream changed)" \
		|| die $LINENO "GUI_API_STRICT_BODY: setBase anchor not found exactly once in ${_acb#${COREDIR}/}"
	apply_edit_m "${_acb}" 1 \
		'            $mdl->setNodes($this->request->getPost(static::$internalModelName));' \
'            /* DURG-FW strict body: setAction */
            $durg_sb = $this->durgStrictBody(static::$internalModelName, $mdl);
            if ($durg_sb !== null) {
                return $durg_sb;
            }
            $mdl->setNodes($this->request->getPost(static::$internalModelName));' \
		'DURG-FW strict body: setAction' \
		"strict API body: checked in setAction" \
		"strict API body: setAction anchor not found exactly once (upstream changed)" \
		|| die $LINENO "GUI_API_STRICT_BODY: setAction anchor not found exactly once in ${_acb#${COREDIR}/}"
	php_lint $LINENO "${_acb}" "${_acb#${COREDIR}/} no longer passes php -l"

	_sb_dir="${COREDIR}/src/opnsense/mvc/app/controllers/OPNsense"
	for _sb_c in \
		"Auth/Api/UserController.php|    protected static \$internalModelClass = 'OPNsense\\Auth\\User';|" \
		"Auth/Api/GroupController.php|    protected static \$internalModelClass = 'OPNsense\\Auth\\Group';|" \
		"Auth/Api/PrivController.php|    protected static \$internalModelClass = 'OPNsense\\Auth\\Priv';|'id', 'name', 'match'" \
		"Core/Api/HasyncController.php|    protected static \$internalModelClass = 'OPNsense\\Core\\Hasync';|"
	do
		_sb_f="${_sb_dir}/${_sb_c%%|*}"; _sb_r="${_sb_c#*|}"; _sb_anchor="${_sb_r%%|*}"; _sb_extra="${_sb_r#*|}"
		[ -f "${_sb_f}" ] || die $LINENO "GUI_API_STRICT_BODY: ${_sb_f#${COREDIR}/} not found"
		apply_edit_m "${_sb_f}" 1 "${_sb_anchor}" "${_sb_anchor}
    protected static \$durgStrictBody = true;
    protected static \$durgBodyExtra = [${_sb_extra}]; /* DURG-FW strict body */" \
			'DURG-FW strict body */' \
			"strict API body: ${_sb_f#${_sb_dir}/} opted in" \
			"strict API body: model class line not found in ${_sb_f#${_sb_dir}/} (upstream changed)" \
			|| die $LINENO "GUI_API_STRICT_BODY: anchor not found exactly once in ${_sb_f#${COREDIR}/}"
		php_lint $LINENO "${_sb_f}" "${_sb_f#${COREDIR}/} no longer passes php -l"
	done
	trace "Strict API bodies: user, group, privilege, HA sync"
fi

# =====================================================================
# CRON JOB PARAMETER VALIDATION (reject markup/control in parameters)
# =====================================================================
# The Cron "parameters" field accepts any character upstream; tighten it so
# markup/script/control bytes cannot be stored in a job. command stays an
# allow-listed configd action; unknown JSON keys are already dropped by the model.
if [ "${GUI_HARDEN_CRON_PARAMS}" = "1" ]; then
	step "Cron job parameter validation"
	harden_cron_parameters $LINENO "${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Cron/Cron.xml"
	trace "Cron parameters validation tightened"
fi

# =====================================================================
# DESCRIPTION FIELD VALIDATION (central: no markup/control in any description)
# =====================================================================
# One edit to the base DescriptionField validator rejects HTML/markup and control
# characters in the "Description" of every model that uses it (~37), so an auditor
# cannot store <tags> in a description anywhere in the GUI/API.
if [ "${GUI_HARDEN_DESC_FIELD}" = "1" ]; then
	step "Description field validation (central, all models)"
	harden_description_field $LINENO "${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Base/FieldTypes/DescriptionField.php"
	trace "Base DescriptionField validator tightened"
fi

# =====================================================================
# PASSWORD-PAGE BANNER FORMAT STRING (CWE-134)
# =====================================================================
# Remove the one user-controlled printf format string a scanner keeps flagging.
if [ "${GUI_HARDEN_PW_SAVEMSG}" = "1" ]; then
	step "Password page banner format-string fix"
	harden_pw_savemsg $LINENO "${COREDIR}/src/www/system_usermanager_passwordmg.php"
	trace "pw savemsg format-string pinned"
fi

# =====================================================================
# DASHBOARD LIVE LOG WIDGET - stored XSS (raw log line via .html())
# =====================================================================
# LiveLog.js renders each log line with jQuery .html(); a crafted string in a
# log (DNS query, username, User-Agent) would execute in the admin's dashboard
# under the GUI's unsafe-inline CSP. Log lines are plain text, so .text() renders
# them identically but safely. Exact-match, idempotent, fail-loud if it moved.
if [ "${GUI_HARDEN_LIVELOG_XSS}" = "1" ]; then
	step "Dashboard Live Log widget XSS fix"
	_ll="${COREDIR}/src/opnsense/www/js/widgets/LiveLog.js"
	if [ ! -f "${_ll}" ]; then
		warn "${_ll#${COREDIR}/} not found - Live Log XSS fix skipped (VERIFY upstream layout)"
	elif grep -qF '.text(entry.line)); /* DURG-FW' "${_ll}"; then
		log "Live Log widget already renders log lines as text"
	elif replace_exact "${_ll}" 1 \
		'        $row.append($('"'"'<span></span>'"'"').html(entry.line));' \
		'        $row.append($('"'"'<span></span>'"'"').text(entry.line)); /* DURG-FW: render the log line as TEXT, not HTML - a crafted string in a log (DNS query, username, User-Agent) would otherwise execute as stored XSS in the dashboard */'; then
		log "Live Log widget: log lines rendered with .text() (stored-XSS fixed)"
		trace "LiveLog.js .html(entry.line) -> .text(entry.line)"
	else
		die $LINENO "Live Log XSS anchor not found exactly once in ${_ll#${COREDIR}/} (upstream changed) - review before shipping"
	fi
fi

# =====================================================================
# OWASP A06 - vulnerable / outdated components: Bootstrap XSS defense
# =====================================================================
# kit 142 (EAL4 G-FW-8, release note K10): Bootstrap 3.4.1 with the Debian LTS backports of CVE-2024-6484
# (carousel), CVE-2024-6485 (button data-loading-text) and CVE-2025-1647 (tooltip sanitizer, DOM clobbering)
# - durg-assets-src/bootstrap-3.4.1-cve/: the official 3.4.1 dist file + the three patches of twitter-bootstrap3
# 3.4.1+dfsg-7 (served unminified as bootstrap.min.js too) - and moment 2.30.1 (CVE-2022-24785, CVE-2022-31129).
# Installed before the library-version step below, which still removes their version banners.
_k142="${SCRIPT_DIR}/durg-assets-src"
for _pin in "bootstrap-3.4.1-cve/bootstrap-3.4.1-durg1.js e9e41fce82ad5217f145e58cc3bb6351ab7d25cd1989a5e19b3da6f1acec7ca3" \
	"moment-2.30.1/moment-with-locales-2.30.1.min.js 69ad644b0ab4b3c39486a909655430e53a3436ef05b207b127e74da669d97325"; do
	_pf="${_k142}/${_pin%% *}"
	[ -f "${_pf}" ] || die $LINENO "kit 142: ${_pf#${SCRIPT_DIR}/} missing next to this script"
	[ "$(file_sha256 "${_pf}")" = "${_pin##* }" ] || die $LINENO "kit 142: ${_pf#${SCRIPT_DIR}/} does not match its pinned SHA-256"
done
for _t in bootstrap.js bootstrap.min.js moment-with-locales.min.js; do
	[ -f "${COREDIR}/src/opnsense/www/js/${_t}" ] || die $LINENO "kit 142: src/opnsense/www/js/${_t} not found (upstream changed)"
done
run $LINENO install -m 0644 "${_k142}/bootstrap-3.4.1-cve/bootstrap-3.4.1-durg1.js" "${COREDIR}/src/opnsense/www/js/bootstrap.js"
run $LINENO install -m 0644 "${_k142}/bootstrap-3.4.1-cve/bootstrap-3.4.1-durg1.js" "${COREDIR}/src/opnsense/www/js/bootstrap.min.js"
run $LINENO install -m 0644 "${_k142}/moment-2.30.1/moment-with-locales-2.30.1.min.js" "${COREDIR}/src/opnsense/www/js/moment-with-locales.min.js"
grep -q 'Could not sanitize CVE-2025-1647' "${COREDIR}/src/opnsense/www/js/bootstrap.min.js" || die $LINENO "kit 142: patched Bootstrap not in place"
printf '%s\n' "${COREDIR}/src/opnsense/www/js/bootstrap.js" "${COREDIR}/src/opnsense/www/js/bootstrap.min.js" \
	"${COREDIR}/src/opnsense/www/js/moment-with-locales.min.js" >> "${CACHE_DIR}/core-modified.txt"
log "GUI libraries: Bootstrap 3.4.1 + CVE-2024-6484/6485, CVE-2025-1647 backports; moment 2.30.1 (kit 142)"
trace "GUI JavaScript libraries: Bootstrap CVE backports, moment 2.30.1 (G-FW-8)"

# The GUI bundles Bootstrap 3.4.1 - end-of-life, but the FINAL security-patched
# 3.x: the known Bootstrap 3 XSS CVEs (CVE-2018-14040/14041/14042, CVE-2019-8331)
# were all fixed in 3.4.0/3.4.1, so there is no UNPATCHED Bootstrap CVE. Its one
# XSS-prone feature (tooltip/popover HTML templating) is defended by Bootstrap's
# own sanitize/whiteList. Assert the shipped bundle still carries that defense so
# a future core can't silently regress it. (php85 is floored separately by
# PHP_MIN_VERSION; together these make A06 "no component with an unpatched CVE".)
_bsjs="${COREDIR}/src/opnsense/www/js/bootstrap.min.js"
if [ -f "${_bsjs}" ]; then
	if grep -q 'sanitize' "${_bsjs}"; then
		log "A06: bundled Bootstrap (3.4.x) keeps the sanitize/whiteList XSS defense"
	else
		warn "A06: bundled Bootstrap has no 'sanitize' - review the tooltip/popover XSS surface before shipping"
	fi
fi

# =====================================================================
# FIRMWARE PAGE, INTRUSION DETECTION AND DASHBOARD
# =====================================================================
# Targeted edits of exact upstream strings. An edit whose string is not found
# exactly as expected is skipped with a warning (never applied by guesswork);
# durg-verify.sh reports every skipped edit as FAIL.
step "Firmware page, IDS rulesets and dashboard"
_lcname="$(printf '%s' "${NEW_NAME_NOSPACE}" | tr '[:upper:]' '[:lower:]')"

# -- base and kernel sets: scripts/firmware/query.sh prints them with a
#    hard-coded repository "OPNsense" (pkg lists everything else itself).
#    Applied whether or not RENAME_PKG_REPO is set: the image's packages are
#    listed under PKG_REPO_ID either way.
if [ -n "${PKG_REPO_ID}" ]; then
	_f="${COREDIR}/src/opnsense/scripts/firmware/query.sh"
	apply_edit "${_f}" 1 'REPO="OPNsense"' "REPO=\"${PKG_REPO_ID}\"" \
		"Firmware: base and kernel sets listed in repository ${PKG_REPO_ID}" \
		"${_f#${COREDIR}/}: REPO=\"OPNsense\" not found once - base/kernel still show OPNsense" || true

	# Plugins from our own repository are first-party: upstream trusts only
	# "OPNsense", so DURG-FW plugins showed tier 4 and a "Third party
	# software" warning on install.
	_f="${COREDIR}/src/opnsense/mvc/app/controllers/OPNsense/Core/Api/FirmwareController.php"
	apply_edit "${_f}" 1 "['OPNsense', 'SunnyValley']" "['OPNsense', '${PKG_REPO_ID}', 'SunnyValley']" \
		"Firmware: plugins from ${PKG_REPO_ID} get their support tier" \
		"${_f#${COREDIR}/}: trusted repository list not found - ${PKG_REPO_ID} plugins show tier 4" || true
	_f="${COREDIR}/src/opnsense/mvc/app/views/OPNsense/Core/firmware.volt"
	[ "${FIRMWARE_PAGE}" = "off" ] || apply_edit "${_f}" 1 "\$(this).data('repository') !== 'OPNsense'" \
		"\$(this).data('repository') !== 'OPNsense' && \$(this).data('repository') !== '${PKG_REPO_ID}'" \
		"Firmware: no third-party warning for ${PKG_REPO_ID} plugins" \
		"${_f#${COREDIR}/}: install check not found - ${PKG_REPO_ID} plugins ask as third-party software" || true
fi

# -- package names and comments: display only. The table cells show
#    "opnsense-update" as "durg-fw-update" and "OPNsense" in comments as the
#    product name; buttons, actions and pkg(8) keep the real names.
_f="${COREDIR}/src/opnsense/mvc/app/views/OPNsense/Core/firmware.volt"
if [ "${FIRMWARE_PAGE}" = "off" ]; then
	:	# the page is removed further down
elif [ -f "${_f}" ] && grep -q 'durg_display_name' "${_f}"; then
	log "Firmware: package names and comments shown as ${_lcname}-* / ${NEW_NAME_NOSPACE} (already applied)"
elif [ -f "${_f}" ]; then
	cat > "${CACHE_DIR}/durg-display.js" <<EOF
    /* ${NEW_NAME_NOSPACE}: display only - package actions keep the real package names */
    function durg_display_name(name) {
        return String(name).replace(/^opnsense-/, '${_lcname}-');
    }
    function durg_display_text(text) {
        return String(text).replace(/\bOPNsense\b/g, '${NEW_NAME_NOSPACE}');
    }
EOF
	_ok=1
	cp -p "${_f}" "${_f}.bak"
	replace_exact "${_f}" 1 "'<td>' + row['name'] + '</td>' +" "'<td>' + durg_display_name(row['name']) + '</td>' +" || _ok=0
	replace_exact "${_f}" 2 "'<tr><td>'+row['name']+'</td>' +" "'<tr><td>'+durg_display_name(row['name'])+'</td>' +" || _ok=0
	replace_exact "${_f}" 1 "'<td>' + row['comment'] + '</td>' +" "'<td>' + durg_display_text(row['comment']) + '</td>' +" || _ok=0
	replace_exact "${_f}" 1 "'<td>' + bold_on + row['comment'] + bold_off + '</td>' +" "'<td>' + bold_on + durg_display_text(row['comment']) + bold_off + '</td>' +" || _ok=0
	if [ "${_ok}" = "1" ] && [ "$(grep -c '^<script>$' "${_f}")" = "1" ]; then
		awk -v js="${CACHE_DIR}/durg-display.js" '
			{ print }
			$0 == "<script>" { while ((getline l < js) > 0) print l }
		' "${_f}" > "${_f}.durg" && cat "${_f}.durg" > "${_f}"
		rm -f "${_f}.durg" "${_f}.bak"
		log "Firmware: package names and comments shown as ${_lcname}-* / ${NEW_NAME_NOSPACE}"
	else
		cat "${_f}.bak" > "${_f}"
		rm -f "${_f}.bak"
		warn "${_f#${COREDIR}/}: package table layout not recognised - names and comments unchanged"
	fi
	rm -f "${CACHE_DIR}/durg-display.js"
fi

# -- Intrusion Detection: the App-detect rulesets are listed with the prefix
#    from scripts/suricata/metadata/rules/opnsense.xml (display only; enabled
#    rulesets are stored by file name, so existing selections stay valid)
_f="${COREDIR}/src/opnsense/scripts/suricata/metadata/rules/opnsense.xml"
if [ -f "${_f}" ]; then
	apply_edit "${_f}" 1 'prefix="OPNsense-App-detect"' "prefix=\"${NEW_NAME_NOSPACE}-App-detect\"" \
		"IDS: App-detect rulesets listed as ${NEW_NAME_NOSPACE}-App-detect/..." \
		"${_f#${COREDIR}/}: prefix OPNsense-App-detect not found - IDS list unchanged" || true
	if [ -n "${DURG_APPDETECT_URL}" ]; then
		apply_edit "${_f}" 1 'url="https://rulesets.opnsense.org/suricata/"' "url=\"${DURG_APPDETECT_URL%/}/\"" \
			"IDS: App-detect rules downloaded from ${DURG_APPDETECT_URL%/}/" \
			"${_f#${COREDIR}/}: download location not found - App-detect rules still come from rulesets.opnsense.org" || true
	fi
fi
_other="$(grep -rln 'OPNsense-App-detect' "${COREDIR}/src" 2>/dev/null || true)"
[ -z "${_other}" ] || warn "OPNsense-App-detect still named in: ${_other}"

# -- Dashboard Announcements: DashboardController fetches the upstream forum
#    RSS feed. With DURG_NEWS_FEED_URL it reads that feed instead; without
#    it, no feed is fetched and the widget is removed (dashboards that
#    already contain it simply drop it).
_f="${COREDIR}/src/opnsense/mvc/app/controllers/OPNsense/Core/Api/DashboardController.php"
if [ -f "${_f}" ] && ! grep -q 'forum\.opnsense\.org' "${_f}"; then
	log "Dashboard: information feed already replaced"
elif [ -f "${_f}" ]; then
	_rc=0
	DURG_FEED="${DURG_NEWS_FEED_URL}" awk '
		/function productInfoFeedAction/ { inf = 1 }
		inf && /CURLOPT_URL/ && /opnsense\.org/ {
			match($0, /^[ \t]*/)
			ind = substr($0, 1, RLENGTH)
			if (ENVIRON["DURG_FEED"] != "")
				print ind "curl_setopt($ch, CURLOPT_URL, \047" ENVIRON["DURG_FEED"] "\047);"
			else
				print ind "return $result; /* no external information feed */"
			done++
			inf = 0
			next
		}
		{ print }
		END { if (done != 1) exit 3 }
	' "${_f}" > "${_f}.durg" || _rc=$?
	if [ "${_rc}" = "0" ]; then
		cat "${_f}.durg" > "${_f}"
		log "Dashboard: information feed ${DURG_NEWS_FEED_URL:-disabled (no external request)}"
	else
		warn "${_f#${COREDIR}/}: feed request not found - Announcements still contacts the upstream forum"
	fi
	rm -f "${_f}.durg"
fi
if [ -z "${DURG_NEWS_FEED_URL}" ]; then
	_w="$(grep -l 'product_info_feed\|productInfoFeed' "${COREDIR}"/src/opnsense/www/js/widgets/*.js 2>/dev/null || true)"
	if [ -z "${_w}" ] && [ ! -e "${COREDIR}/src/opnsense/www/js/widgets/Announcements.js" ]; then
		log "Dashboard: Announcements widget already removed"
	elif [ "$(printf '%s\n' "${_w}" | grep -c .)" = "1" ]; then
		run $LINENO git -C "${COREDIR}" rm -q "${_w#${COREDIR}/}"
		NEW_FILES=$((NEW_FILES + 1))
		log "Dashboard: Announcements widget removed (${_w#${COREDIR}/})"
	else
		warn "Announcements widget file not identified (${_w:-none}) - widget kept"
	fi
fi
trace "Firmware/IDS/dashboard: repository ${PKG_REPO_ID}, App-detect prefix ${NEW_NAME_NOSPACE}, feed ${DURG_NEWS_FEED_URL:-none}"

# -- System: Firmware, by FIRMWARE_PAGE:
#      full    : unchanged
#      plugins : only the Plugins and Packages tabs (menu and page). The
#                Updates panel stays hidden and opens by itself to show the
#                progress of an install or removal. Status, Settings and
#                Changelog are gone, and the firmware settings API refuses
#                changes, so no one can point the firewall at another mirror.
#      off     : no menu group, page controller or view
#    In plugins and off mode the dashboard drops its "Updates" row, which
#    linked to the Status tab. The firmware API stays: console updates
#    (option 12), configd and the Plugins/Packages tabs use it.
_menu="${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Core/Menu/Menu.xml"
_view="${COREDIR}/src/opnsense/mvc/app/views/OPNsense/Core/firmware.volt"
_api="${COREDIR}/src/opnsense/mvc/app/controllers/OPNsense/Core/Api/FirmwareController.php"
if [ "${FIRMWARE_PAGE}" = "off" ]; then
	if grep -q '<Firmware cssClass=' "${_menu}"; then
		if [ "$(grep -c '<Firmware cssClass=' "${_menu}")" = "1" ] && [ "$(grep -c '</Firmware>' "${_menu}")" = "1" ]; then
			awk '/<Firmware cssClass=/ { skip = 1 } !skip { print } /<\/Firmware>/ { skip = 0 }' "${_menu}" > "${_menu}.durg"
			cat "${_menu}.durg" > "${_menu}"
			rm -f "${_menu}.durg"
			log "Firmware: System: Firmware menu removed"
		else
			warn "${_menu#${COREDIR}/}: Firmware menu block not recognised - menu kept"
		fi
	else
		log "Firmware: System: Firmware menu already removed"
	fi
	for _p in src/opnsense/mvc/app/controllers/OPNsense/Core/FirmwareController.php \
		src/opnsense/mvc/app/views/OPNsense/Core/firmware.volt; do
		if [ -e "${COREDIR}/${_p}" ]; then
			run $LINENO git -C "${COREDIR}" rm -q "${_p}"
			NEW_FILES=$((NEW_FILES + 1))
			log "Firmware: removed ${_p} (/ui/core/firmware now shows 'page not found')"
		fi
	done
elif [ "${FIRMWARE_PAGE}" = "plugins" ]; then
	# menu: keep only Plugins and Packages in the Firmware group
	if [ "$(grep -c '<Firmware cssClass=' "${_menu}")" = "1" ] && [ "$(grep -c '</Firmware>' "${_menu}")" = "1" ]; then
		awk '
			/<Firmware cssClass=/ { inb = 1; print; next }
			/<\/Firmware>/ { inb = 0; print; next }
			inb && !/firmware#plugins"|firmware#packages"/ { next }
			inb { kept++ }
			{ print }
			END { if (kept != 2) exit 3 }
		' "${_menu}" > "${_menu}.durg" && cat "${_menu}.durg" > "${_menu}" \
			&& log "Firmware: menu shows only Plugins and Packages" \
			|| warn "${_menu#${COREDIR}/}: Plugins/Packages entries not found - menu unchanged"
		rm -f "${_menu}.durg"
	else
		warn "${_menu#${COREDIR}/}: Firmware menu block not recognised - menu unchanged"
	fi
	# page: tab headers Status, Settings and Changelog removed, Updates hidden,
	# Plugins opens first. Applied all together or not at all.
	if [ -f "${_view}" ] && grep -q '<li id="plugintab" class="active">' "${_view}"; then
		log "Firmware: page shows only Plugins and Packages (already applied)"
	elif [ -f "${_view}" ]; then
		cp -p "${_view}" "${_view}.bak"
		_ok=1
		for _id in statustab settingstab changelogtab; do
			[ "$(grep -c "<li id=\"${_id}\"" "${_view}")" = "1" ] || _ok=0
		done
		if [ "${_ok}" = "1" ]; then
			awk '!/<li id="(statustab|settingstab|changelogtab)"/' "${_view}" > "${_view}.durg" && cat "${_view}.durg" > "${_view}"
			rm -f "${_view}.durg"
		fi
		replace_exact "${_view}" 1 '<li id="updatetab">' '<li id="updatetab" style="display:none">' || _ok=0
		replace_exact "${_view}" 1 '<li id="plugintab">' '<li id="plugintab" class="active">' || _ok=0
		replace_exact "${_view}" 1 '<div id="status" class="tab-pane active table-responsive">' '<div id="status" class="tab-pane table-responsive">' || _ok=0
		replace_exact "${_view}" 1 '<div id="plugins" class="tab-pane table-responsive">' '<div id="plugins" class="tab-pane active table-responsive">' || _ok=0
		if [ "${_ok}" = "1" ]; then
			rm -f "${_view}.bak"
			# no system updates from this page: the Update/Upgrade buttons go and
			# the #checkupdate link no longer starts a check. The panel itself
			# stays: it shows the progress of plugin installs and removals.
			_up=1
			for _b in 'id="upgrade">' 'id="upgrade_maj">'; do
				[ "$(grep -cF "${_b}" "${_view}")" = "1" ] || _up=0
			done
			if [ "${_up}" = "1" ]; then
				awk 'index($0, "id=\"upgrade\">") == 0 && index($0, "id=\"upgrade_maj\">") == 0' "${_view}" > "${_view}.durg" \
					&& cat "${_view}.durg" > "${_view}"
				rm -f "${_view}.durg"
			fi
			replace_exact "${_view}" 1 "} else if (window.location.hash == '#checkupdate') {" \
				"} else if (false) { /* no update check in the GUI */" || _up=0
			if [ "${_up}" = "1" ]; then
				log "Firmware: no Update/Upgrade buttons and no automatic update check"
			else
				warn "${_view#${COREDIR}/}: update buttons or #checkupdate not found as expected - check the page"
			fi
			# the empty-list hint pointed at the removed "Check for updates" button
			replace_exact "${_view}" 1 "{{ lang._('Check for updates to view available plugins.') }}" \
				"{{ lang._('No plugins available: the update server could not be reached.') }}" \
				|| warn "${_view#${COREDIR}/}: empty plugin list hint not found - it still mentions Check for updates"
			log "Firmware: page shows only Plugins and Packages (install progress in the hidden Updates panel)"
		else
			cat "${_view}.bak" > "${_view}"
			rm -f "${_view}.bak"
			warn "${_view#${COREDIR}/}: tab layout not recognised - all tabs kept"
		fi
	fi
	# API: the firmware settings (mirror, flavour, type) cannot be changed and
	# no system update can be checked for or started (setAction, checkAction,
	# updateAction, upgradeAction). Plugin install/remove, package lock,
	# reinstall and the information calls stay. Console option 12 and
	# opnsense-update do not use this API.
	if grep -q '/\* durg firmware lock \*/' "${_api}" 2>/dev/null; then
		log "Firmware: settings and update API locked (already applied)"
	elif [ -f "${_api}" ]; then
		_rc=0
		awk '
			{ print }
			match($0, /public function (set|check|update|upgrade)Action\(\)/) {
				want = ($0 ~ /setAction/) ? "set" : "update"; next
			}
			want != "" && /^[ \t]*\{[ \t]*$/ {
				match($0, /^[ \t]*/)
				msg = (want == "set") ? "Firmware settings are fixed in this edition." : "System updates are installed from the console in this edition."
				print substr($0, 1, RLENGTH) "    return [\x27status\x27 => \x27failure\x27, \x27status_msg\x27 => [gettext(\x27" msg "\x27)]]; /* durg firmware lock */"
				want = ""; n++
			}
			END { if (n != 4) exit 3 }
		' "${_api}" > "${_api}.durg" || _rc=$?
		if [ "${_rc}" = "0" ]; then
			cat "${_api}.durg" > "${_api}"
			log "Firmware: API refuses settings changes and system update check/update/upgrade"
		else
			warn "${_api#${COREDIR}/}: set/check/update/upgrade actions not all found - firmware API not locked"
		fi
		rm -f "${_api}.durg"
	fi
fi
if [ "${FIRMWARE_PAGE}" != "full" ]; then
	_f="${COREDIR}/src/opnsense/www/js/widgets/SystemInformation.js"
	apply_edit "${_f}" 1 \
		"value = \$('<a>').attr('href', '/ui/core/firmware#checkupdate').text(value).prop('outerHTML');" \
		"continue; /* no firmware update check in the GUI */" \
		"Dashboard: System Information has no Updates row" \
		"${_f#${COREDIR}/}: Updates row not found - it still links to the firmware status page" || true
fi

# -- Certificates: the self-signed web GUI certificate (created on first
#    boot) and the defaults of System: Trust when creating a CA or certificate
_f="${COREDIR}/src/etc/inc/plugins.inc.d/webgui.inc"
apply_edit "${_f}" 1 '/C=NL/ST=Zuid-Holland/L=Middelharnis/O="%s" self-signed web certificate"' \
	"/C=${CERT_COUNTRY}/ST=${CERT_STATE}/L=${CERT_CITY}/O=${CERT_ORG}/OU=\"%s\" self-signed web certificate\"" \
	"Certificates: web GUI certificate C=${CERT_COUNTRY}, ST=${CERT_STATE}, L=${CERT_CITY}, O=${CERT_ORG}" \
	"${_f#${COREDIR}/}: certificate subject not found - web certificate keeps C=NL" || true
for _x in Ca Cert; do
	_f="${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Trust/${_x}.xml"
	[ -f "${_f}" ] || continue
	if grep -q "<Default>${CERT_CITY}</Default>" "${_f}"; then
		log "Certificates: System: Trust ${_x} defaults already set"
		continue
	fi
	_rc=0
	C="${CERT_COUNTRY}" ST="${CERT_STATE}" L="${CERT_CITY}" OG="${CERT_ORG}" awk '
		/<(city|state|organization|country) type=/ {
			f = $0; sub(/^[ \t]*</, "", f); sub(/ .*/, "", f); field = f
		}
		field != "" && /<Default>/ && field == "country" {
			sub(/<Default>[^<]*<\/Default>/, "<Default>" ENVIRON["C"] "</Default>"); n++
		}
		{ print }
		field != "" && /<Mask>/ && field != "country" {
			match($0, /^[ \t]*/)
			v = (field == "city") ? ENVIRON["L"] : (field == "state") ? ENVIRON["ST"] : ENVIRON["OG"]
			print substr($0, 1, RLENGTH) "<Default>" v "</Default>"; n++
		}
		/<\/(city|state|organization|country)>/ { field = "" }
		END { if (n != 4) exit 3 }
	' "${_f}" > "${_f}.durg" || _rc=$?
	if [ "${_rc}" = "0" ]; then
		cat "${_f}.durg" > "${_f}"
		log "Certificates: System: Trust ${_x} defaults ${CERT_COUNTRY} / ${CERT_STATE} / ${CERT_CITY} / ${CERT_ORG}"
	else
		warn "${_f#${COREDIR}/}: subject fields not recognised - Trust ${_x} defaults unchanged"
	fi
	rm -f "${_f}.durg"
done

# =====================================================================
# CONSOLE BANNER (configd template Auth/motd.in)
# =====================================================================
# Upstream prints a box with links to opnsense.org, its forum, GitHub and
# Reddit next to an ASCII logo before the console menu. The template lines
# with upstream links become Website / Support / Manual lines in the same
# box, the logo art beside and below the box is removed, and the greeting
# becomes "Hello, this is DURG-FW" (no version), padded to the box width.
# Other template logic ({% %}, {{ }}) is left as it is.
_motd="${COREDIR}/src/opnsense/service/templates/OPNsense/Auth/motd.in"
[ -f "${_motd}" ] || _motd="${COREDIR}/src/opnsense/service/templates/OPNsense/Auth/motd"
if [ -f "${_motd}" ]; then
	step "Console banner"
	MOTD_NAME="${NEW_NAME_NOSPACE}" MOTD_WWW="${DURG_WEBSITE}" MOTD_MAIL="${DURG_EMAIL}"
	export MOTD_NAME MOTD_WWW MOTD_MAIL
	if ! awk '
		function boxline(orig, text,    i1, i2, w, rest, t) {
			i1 = index(orig, "|")
			if (i1 == 0)
				return "  " text
			rest = substr(orig, i1 + 1)
			i2 = index(rest, "|")
			if (i2 == 0)
				return "  " text
			w = i2 - 1
			t = text
			if (length(t) > w)
				t = substr(t, 1, w)
			return substr(orig, 1, i1) sprintf("%-" w "s", t) "|"
		}
		BEGIN {
			n = 0
			if (ENVIRON["MOTD_WWW"] != "")
				L[++n] = sprintf("  %-14s%s", "Website:", ENVIRON["MOTD_WWW"])
			if (ENVIRON["MOTD_MAIL"] != "")
				L[++n] = sprintf("  %-14s%s", "Support:", ENVIRON["MOTD_MAIL"])
			L[++n] = sprintf("  %-14s%s", "Manual:", "Help > " ENVIRON["MOTD_NAME"] " Manual")
		}
		NR == FNR {
			# first pass: inner width of the first plain box line ("|  ...  |")
			if (!W && $0 !~ /%%|\{/) {
				j1 = index($0, "|")
				if (j1 > 0) {
					j2 = index(substr($0, j1 + 1), "|")
					if (j2 > 0)
						W = j2 - 1
				}
			}
			next
		}
		/Hello, this is/ && !/\{%/ {
			s = $0
			g = s
			sub(/Hello, this is.*$/, "", g)
			i1 = index(g, "|")
			txt = "Hello, this is " ENVIRON["MOTD_NAME"]
			if (i1 > 0) {
				txt = substr(g, i1 + 1) txt
				w = W ? W : length(txt)
				print substr(g, 1, i1) sprintf("%-" w "s", txt) "|"
			} else {
				print g txt
			}
			changed++
			next
		}
		/\{%|\{\{|\{#/ { print; next }
		/opnsense\.org|github\.com\/opnsense|reddit\.com\/r\/opnsense/ {
			if (!done) {
				for (i = 1; i <= n; i++)
					print boxline($0, L[i])
				done = 1
			}
			changed++
			next
		}
		{
			s = $0
			i1 = index(s, "|")
			if (i1 > 0) {
				i2 = index(substr(s, i1 + 1), "|")
				if (i2 > 0) {
					inner = substr(s, i1 + 1, i2 - 1)
					if (inner ~ /OPNsense/) {
						w = length(inner)
						gsub(/OPNsense/, ENVIRON["MOTD_NAME"], inner)
						sub(/[ \t]+$/, "", inner)
						if (length(inner) < w)
							inner = sprintf("%-" w "s", inner)
						changed++
					}
					print substr(s, 1, i1) inner "|"
					next
				}
			}
			if (s ~ /OPNsense/) {
				gsub(/OPNsense/, ENVIRON["MOTD_NAME"], s)
				changed++
			}
			if (match(s, /^[ \t]*-+/)) {
				print substr(s, 1, RLENGTH)
				next
			}
			if (s !~ /[A-Za-z0-9]/ && s ~ /[^ \t]/)
				next
			print s
		}
		END { if (!changed) exit 3 }
	' "${_motd}" "${_motd}" > "${_motd}.durg"; then
		rm -f "${_motd}.durg"
		die $LINENO "${_motd#${COREDIR}/}: nothing replaced - layout differs, banner unchanged"
	fi
	cat "${_motd}.durg" > "${_motd}"
	rm -f "${_motd}.durg"
	if grep -qE 'opnsense\.org|github\.com/opnsense|reddit\.com/r/opnsense' "${_motd}"; then
		die $LINENO "upstream links remain in ${_motd#${COREDIR}/}"
	fi
	if grep -vE '\{[%{#]' "${_motd}" | grep -q 'OPNsense'; then
		die $LINENO "the product name OPNsense remains in ${_motd#${COREDIR}/}"
	fi
	log "Console banner (${_motd#${COREDIR}/}) is now:"
	sed 's/^/    /' "${_motd}"
else
	warn "No Auth/motd template in core - console banner unchanged"
fi

# =====================================================================
# REMAINING USER-VISIBLE STRINGS (core, and plugins built here)
# =====================================================================
if [ "${STRINGS_CLEANUP}" = "1" ]; then
	step "Remaining user-visible OPNsense words"
	write_brand_awk
	if [ -f "${VERIFY_SCRIPT}" ]; then
		sed -n '/^#--- durg-brand.awk begin/,/^#--- durg-brand.awk end/p' "${VERIFY_SCRIPT}" > "${CACHE_DIR}/verify-brand.awk"
		cmp -s "${BRAND_AWK}" "${CACHE_DIR}/verify-brand.awk" \
			|| warn "durg-verify.sh carries a different string engine - use both scripts from the same kit"
	fi
	: > "${CACHE_DIR}/core-modified.txt"
	log "Core (namespaces, config keys, API routes, package origins and service names are kept):"
	brand_fix_tree "${CACHE_DIR}/core-modified.txt" "${COREDIR}/src" "${COREDIR}"/+*

	# Model XMLs are excluded from brand_fix_tree (they hold config keys, enum
	# value= codes, mount paths //OPNsense/... and namespace refs that must not
	# change). A few carry user-visible LABEL text, though. The HA "Sync
	# compatibility" dropdown labels (Hasync.xml) are the only such labels in the
	# whole models tree, so rebrand just their text - the >OPNsense<-prefixed
	# label - leaving every value= code and element name untouched.
	_hasync="${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Core/Hasync.xml"
	if [ -f "${_hasync}" ]; then
		if grep -qF ">${NEW_NAME} 26.7 or above<" "${_hasync}"; then
			log "HA sync compatibility labels already rebranded (${_hasync#${COREDIR}/})"
		elif replace_exact "${_hasync}" 3 ">OPNsense " ">${NEW_NAME} "; then
			echo "${_hasync}" >> "${CACHE_DIR}/core-modified.txt"
			log "HA sync compatibility labels rebranded OPNsense -> ${NEW_NAME} (value= codes kept)"
		else
			warn "HA sync labels: expected 3 '>OPNsense ' labels in ${_hasync#${COREDIR}/} (upstream changed) - skipped"
		fi
	fi

	# Window-title fallback: default.volt uses {{ headTitle|default("OPNsense") }}
	# as the <title> when a page sets no title of its own. Most pages set one, but
	# the fallback still shows OPNsense, so rebrand just that literal.
	_deflt="${COREDIR}/src/opnsense/mvc/app/views/layouts/default.volt"
	if [ -f "${_deflt}" ]; then
		apply_edit "${_deflt}" 1 'default("OPNsense")' "default(\"${NEW_NAME}\")" \
			"window-title fallback rebranded OPNsense -> ${NEW_NAME} (${_deflt#${COREDIR}/})" \
			"title fallback: default(\"OPNsense\") not found in ${_deflt#${COREDIR}/} (upstream changed) - skipped" \
			&& echo "${_deflt}" >> "${CACHE_DIR}/core-modified.txt"
	fi

	# Captive portal: its own lighttpd announces "Server: OPNsense" (HIDE_SERVICE_VERSIONS)
	if [ "${HIDE_SERVICE_VERSIONS}" = "1" ]; then
		_cpz="${COREDIR}/src/opnsense/service/templates/OPNsense/Captiveportal/lighttpd-zone.conf"
		apply_edit "${_cpz}" 1 \
			'server.tag               = "OPNsense"' \
			'server.tag               = ""' \
			"captive portal: no Server name (${_cpz#${COREDIR}/})" \
			"captive portal: server.tag not found exactly once (upstream changed)" \
			|| die $LINENO "HIDE_SERVICE_VERSIONS: server.tag line not found in ${_cpz#${COREDIR}/}"
		echo "${_cpz}" >> "${CACHE_DIR}/core-modified.txt"
	fi

	if [ "${PLUGIN_STRATEGY}" = "A" ]; then
		_bpd=""
		if [ "${PLUGINS_SCOPE}" = "all" ]; then
			_bpd="$(find "${PLUGINSDIR}" -mindepth 3 -maxdepth 3 -name Makefile -path "${PLUGINSDIR}/*/*/Makefile" \
				| sed 's#/Makefile$##' | sort)"
		else
			for _p in ${EXTRA_PLUGINS}; do
				_d="$(plugin_dir "${_p}")"
				_d="${_d%@*}"
				case " ${_bpd} " in
					*" ${PLUGINSDIR}/${_d} "*) ;;
					*) [ -z "${_d}" ] || _bpd="${_bpd} ${PLUGINSDIR}/${_d}" ;;
				esac
			done
		fi
		for _d in ${_bpd}; do
			log "Plugin ${_d#${PLUGINSDIR}/}:"
			brand_fix_tree "${PLUGINS_MODIFIED}" "${_d}/src" "${_d}/Makefile" "${_d}/pkg-descr"
			if [ "${GUI_ASSET_RENAME}" = "1" ]; then
				webasset_rename_tree $LINENO "${PLUGINS_MODIFIED}" "${_d}/src"
			fi
			if [ "${GUI_LOCAL_HELP}" = "1" ]; then
				rewrite_doc_links "${PLUGINS_MODIFIED}" "${_d}/src"
			fi
			if [ "${GUI_HIDE_LIB_VERSIONS}" = "1" ] && [ -d "${_d}/src" ]; then
				# the plugin's own JavaScript/CSS libraries announce no version either
				_lvpf="$(find "${_d}/src" -type f \( -name '*.js' -o -name '*.css' \) -path '*/www/*' -exec perl "${ASSETVER_SCRIPT}" {} + 2>&1)" \
					|| die $LINENO "durg-asset-versions.pl failed in ${_d#${PLUGINSDIR}/}: ${_lvpf}"
				if [ -n "${_lvpf}" ]; then
					printf '%s\n' "${_lvpf}" >> "${PLUGINS_MODIFIED}"
					log "  library versions removed from $(printf '%s\n' "${_lvpf}" | wc -l | tr -d ' ') file(s)"
				fi
			fi
		done
		# WPAD / PAC template: the proxy (squid) plugin ships a Proxy Auto-Config
		# template whose comment header reads "PAC file created via OPNsense".
		# lighttpd serves it unauthenticated at /wpad.dat (see webgui.inc mime map)
		# whenever the Web Proxy + WPAD are enabled, so it discloses the upstream
		# product despite the rebrand. Service templates are intentionally excluded
		# from the string engine (they contain Jinja), so this one comment line is
		# rebranded explicitly here and committed with the other plugin changes.
		if [ "${WPAD_REBRAND}" = "1" ]; then
			for _pac in "${PLUGINSDIR}"/*/squid/src/opnsense/service/templates/OPNsense/Proxy/wpad.dat; do
				[ -f "${_pac}" ] || continue
				if apply_edit "${_pac}" 1 \
					"  PAC file created via OPNsense" \
					"  PAC file created via ${NEW_NAME}" \
					"proxy PAC: wpad.dat template rebranded to ${NEW_NAME} (${_pac#${PLUGINSDIR}/})" \
					"proxy PAC: 'created via OPNsense' not found in ${_pac#${PLUGINSDIR}/} (upstream template changed)"; then
					echo "${_pac}" >> "${PLUGINS_MODIFIED}"
				fi
			done
		fi
		# Web Proxy custom error-page template (ZIP, sent as base64 to
		# /api/proxy/template/set): no size cap, and the deploy script (root)
		# reads every entry into memory. Off by default: the setting call is
		# refused and an already stored template is ignored, so only the built-in
		# error pages are used.
		if [ "${GUI_SQUID_TEMPLATE_UPLOAD}" != "1" ]; then
			_sq_done=0
			for _sq in "${PLUGINSDIR}"/*/squid/src/opnsense/mvc/app/controllers/OPNsense/Proxy/Api/TemplateController.php; do
				[ -f "${_sq}" ] || continue
				_sql="${_sq%/mvc/app/*}/scripts/proxy/lib/__init__.py"
				[ -f "${_sql}" ] || die $LINENO "${_sql#${PLUGINSDIR}/} not found (os-squid layout changed)"
				_ug_s="$(cat <<'UGEOF'
        /* DURG-FW: custom proxy error-page templates are disabled; the built-in pages are used */
        if ($this->request->isPost()) {
            return ["result" => "failed", "error" => "Custom error page templates are disabled on this appliance (DURG-FW). The built-in error pages are used."];
        }
        if ($this->request->isPost() && $this->request->hasPost("content")) {
UGEOF
)"
				apply_edit_m "${_sq}" 1 \
					'        if ($this->request->isPost() && $this->request->hasPost("content")) {' "${_ug_s}" \
					'DURG-FW: custom proxy error-page templates are disabled' \
					"proxy: custom error-page template upload disabled (${_sq#${PLUGINSDIR}/})" \
					"proxy: the template set anchor was not found exactly once (os-squid changed)" \
					|| die $LINENO "GUI_SQUID_TEMPLATE_UPLOAD: setAction anchor not found exactly once in ${_sq#${PLUGINSDIR}/}"
				php_lint $LINENO "${_sq}" "${_sq#${PLUGINSDIR}/} no longer passes php -l"
				apply_edit "${_sql}" 1 \
					"            self._install_overlay = 'install' not in error_cfg or error_cfg['install'] != 'opnsense'" \
					"            self._install_overlay = False  # DURG-FW: a stored custom error-page template is never installed (GUI_SQUID_TEMPLATE_UPLOAD=0)" \
					"proxy: a stored custom error-page template is ignored (${_sql#${PLUGINSDIR}/})" \
					"proxy: the overlay switch was not found (os-squid changed)" \
					|| die $LINENO "GUI_SQUID_TEMPLATE_UPLOAD: overlay switch not found exactly once in ${_sql#${PLUGINSDIR}/}"
				echo "${_sq}" >> "${PLUGINS_MODIFIED}"
				echo "${_sql}" >> "${PLUGINS_MODIFIED}"
				_sq_done=1
			done
			[ "${_sq_done}" = "1" ] || log "os-squid is not in the plugin sources: nothing to patch for the error-page template"
		fi
		# kit .53 (C1): the transparent proxy needs a port-forward rule the administrator adds; say so on the page
		for _pv in "${PLUGINSDIR}"/*/squid/src/opnsense/mvc/app/views/OPNsense/Proxy/index.volt; do
			[ -f "${_pv}" ] || continue
			apply_edit_m "${_pv}" 1 \
				'<ul class="nav nav-tabs" role="tablist" id="maintabs">' \
				'<div class="alert alert-info" role="alert" style="margin-bottom: 10px" id="durg_proxy_hint">
    {{ lang._("Transparent mode: the proxy only receives the web traffic that a port-forward rule sends to it. Add it under Security Policies: NAT: Port Forward - interface LAN, protocol TCP, destination any, port 80, redirect target 127.0.0.1 port 3128 (port 443 to 3129 only with SSL inspection).") }}
</div>
<ul class="nav nav-tabs" role="tablist" id="maintabs">' \
				'durg_proxy_hint' \
				"proxy page: hint for the transparent-mode port-forward rule (${_pv#${PLUGINSDIR}/})" \
				"proxy page: the tab list anchor not found exactly once (os-squid changed)" \
				|| die $LINENO "could not add the transparent-proxy hint to ${_pv#${PLUGINSDIR}/}"
			echo "${_pv}" >> "${PLUGINS_MODIFIED}"
		done
		# Version disclosure (HIDE_SERVICE_VERSIONS): proxy defaults, SNMP sysDescr,
		# LLDP system description. Defaults apply to new configurations only.
		if [ "${HIDE_SERVICE_VERSIONS}" = "1" ]; then
			for _px in "${PLUGINSDIR}"/*/squid/src/opnsense/mvc/app/models/OPNsense/Proxy/Proxy.xml; do
				[ -f "${_px}" ] || continue
				apply_edit "${_px}" 1 \
					'            <suppressVersion type="BooleanField"/>' \
					'            <suppressVersion type="BooleanField"><Default>1</Default></suppressVersion>' \
					"proxy: version string suppressed by default (${_px#${PLUGINSDIR}/})" \
					"proxy: suppressVersion field not found exactly once (os-squid changed)" \
					|| die $LINENO "HIDE_SERVICE_VERSIONS: suppressVersion not found in ${_px#${PLUGINSDIR}/}"
				apply_edit "${_px}" 1 \
					'            <useViaHeader type="BooleanField"/>' \
					'            <useViaHeader type="BooleanField"><Default>0</Default></useViaHeader>' \
					"proxy: no Via header by default (${_px#${PLUGINSDIR}/})" \
					"proxy: useViaHeader field not found exactly once (os-squid changed)" \
					|| die $LINENO "HIDE_SERVICE_VERSIONS: useViaHeader not found in ${_px#${PLUGINSDIR}/}"
				echo "${_px}" >> "${PLUGINS_MODIFIED}"
			done
			for _sn in "${PLUGINSDIR}"/*/net-snmp/src/opnsense/service/templates/OPNsense/Netsnmp/snmpd.conf; do
				[ -f "${_sn}" ] || continue
				apply_edit_m "${_sn}" 1 \
					"{% if OPNsense.netsnmp.general.enableagentx == '1' %}" \
					"$(printf 'sysDescr %s\n\n%s' "${NEW_NAME}" "{% if OPNsense.netsnmp.general.enableagentx == '1' %}")" \
					"sysDescr ${NEW_NAME}" \
					"SNMP: sysDescr reads ${NEW_NAME} (${_sn#${PLUGINSDIR}/})" \
					"SNMP: agentx anchor not found exactly once (os-net-snmp changed)" \
					|| die $LINENO "HIDE_SERVICE_VERSIONS: anchor not found in ${_sn#${PLUGINSDIR}/}"
				echo "${_sn}" >> "${PLUGINS_MODIFIED}"
			done
			# kit 136: service and configuration-sync names without package names (the GUI and DURG-CMS show
			# functional names only): FRRouting Daemon / Netsnmp / chrony daemon
			for _pd in "frr|FRRouting Daemon|Dynamic Routing" "net-snmp|Netsnmp|SNMP Agent" "chrony|chrony daemon|Time Synchronisation"; do
				_pdp="${_pd%%|*}"; _pdr="${_pd#*|}"; _pdo="${_pdr%%|*}"; _pdn="${_pdr#*|}"
				for _pdf in "${PLUGINSDIR}"/*/"${_pdp}"/src/etc/inc/plugins.inc.d/*.inc; do
					[ -f "${_pdf}" ] || continue
					grep -qF "gettext('${_pdo}')" "${_pdf}" || grep -qF "gettext('${_pdn}')" "${_pdf}" || continue
					if grep -qF "gettext('${_pdo}')" "${_pdf}"; then
						replace_exact "${_pdf}" 1 "gettext('${_pdo}')" "gettext('${_pdn}')" \
							|| die $LINENO "HIDE_SERVICE_VERSIONS: description '${_pdo}' not found exactly once in ${_pdf#${PLUGINSDIR}/}"
						log "service name: '${_pdo}' -> '${_pdn}' (${_pdf#${PLUGINSDIR}/})"
					else
						log "service name: '${_pdn}' (${_pdf#${PLUGINSDIR}/}, already applied)"
					fi
					echo "${_pdf}" >> "${PLUGINS_MODIFIED}"
				done
			done
			# kit 138: the built-in blocklist alias of the security monitoring agent named the product in its description
			for _wz in "${PLUGINSDIR}"/*/wazuh-agent/src/opnsense/mvc/app/models/OPNsense/Firewall/static_aliases/wazuh_agent.json; do
				[ -f "${_wz}" ] || continue
				apply_edit "${_wz}" 1 '"description": "Wazuh Agent blocklist (internal)"' \
					'"description": "Security monitoring agent blocklist (internal)"' \
					"alias description: security monitoring agent blocklist (${_wz#${PLUGINSDIR}/})" \
					"wazuh alias description not found exactly once (os-wazuh-agent changed)" \
					|| die $LINENO "HIDE_SERVICE_VERSIONS: wazuh alias description not found in ${_wz#${PLUGINSDIR}/}"
				echo "${_wz}" >> "${PLUGINS_MODIFIED}"
			done
			for _ll in "${PLUGINSDIR}"/*/lldpd/src/opnsense/service/templates/OPNsense/Lldpd/lldpd.conf; do
				[ -f "${_ll}" ] || continue
				apply_edit_m "${_ll}" 1 \
					"{% endif %}" \
					"$(printf 'configure system description "%s"\nconfigure system platform "%s"\n%s' "${NEW_NAME}" "${NEW_NAME}" "{% endif %}")" \
					"configure system description" \
					"LLDP: system description and platform read ${NEW_NAME} (${_ll#${PLUGINSDIR}/})" \
					"LLDP: template layout changed (os-lldpd)" \
					|| die $LINENO "HIDE_SERVICE_VERSIONS: lldpd.conf template layout changed in ${_ll#${PLUGINSDIR}/}"
				echo "${_ll}" >> "${PLUGINS_MODIFIED}"
			done
			# c-icap virus page: no antivirus engine version, no c-icap version comment
			for _ct in "${PLUGINSDIR}"/*/c-icap/src/opnsense/service/templates/OPNsense/CICAP/VIRUS_FOUND \
				"${PLUGINSDIR}"/*/c-icap/src/opnsense/service/templates/OPNsense/CICAP/VIR_MODE_VIRUS_FOUND; do
				[ -f "${_ct}" ] || continue
				if grep -qF '%VVV' "${_ct}"; then
					replace_exact "${_ct}" 1 '<br>Antivirus engine: <b> %VVV </b>' '' \
						|| die $LINENO "HIDE_SERVICE_VERSIONS: engine version line not found exactly once in ${_ct#${PLUGINSDIR}/} (os-c-icap changed)"
					log "c-icap: virus page names no engine version (${_ct#${PLUGINSDIR}/})"
				fi
				! grep -qF '%VVV' "${_ct}" || die $LINENO "HIDE_SERVICE_VERSIONS: %VVV left in ${_ct#${PLUGINSDIR}/}"
				echo "${_ct}" >> "${PLUGINS_MODIFIED}"
			done
			for _ct in "${PLUGINSDIR}"/*/c-icap/src/opnsense/service/templates/OPNsense/CICAP/VIR_MODE_HEAD; do
				[ -f "${_ct}" ] || continue
				apply_edit "${_ct}" 1 \
					'<!--C-ICAP/"VERSION" virus_scan module -->' '<!-- virus scan -->' \
					"c-icap: no version comment (${_ct#${PLUGINSDIR}/})" \
					"c-icap: version comment not found exactly once (os-c-icap changed)" \
					|| die $LINENO "HIDE_SERVICE_VERSIONS: version comment not found in ${_ct#${PLUGINSDIR}/}"
				echo "${_ct}" >> "${PLUGINS_MODIFIED}"
			done
		fi
		# The tools build plugins from the committed state of a branch, so
		# edits in the working tree alone never reach the packages. Like
		# core, they are committed on a local DURG-FW branch.
		if [ -s "${PLUGINS_MODIFIED}" ]; then
			git -C "${PLUGINSDIR}" rev-parse --abbrev-ref HEAD > "${PLUGINS_BRANCH_FILE}"
			run $LINENO git -C "${PLUGINSDIR}" checkout -q -B "${DURG_CORE_BRANCH}"
			sort -u "${PLUGINS_MODIFIED}" | sed "s#^${PLUGINSDIR}/##" > "${CACHE_DIR}/plugins-commit.txt"
			run $LINENO git -C "${PLUGINSDIR}" add -f $(cat "${CACHE_DIR}/plugins-commit.txt")
			if git -C "${PLUGINSDIR}" diff --cached --quiet; then
				log "Plugin files listed but unchanged - nothing to commit"
			else
				run $LINENO git -C "${PLUGINSDIR}" -c user.name="DURG-FW Build" -c user.email="${DURG_EMAIL}" \
					commit -q -m "DURG-FW ${DURG_VERSION:-}: plugin texts"
			fi
			PLUGINS_BRANCH_ARG="PLUGINSBRANCH=${DURG_CORE_BRANCH}"
			log "Plugin changes committed on ${DURG_CORE_BRANCH} in ${PLUGINSDIR} ($(wc -l < "${CACHE_DIR}/plugins-commit.txt" | tr -d ' ') file(s))"
		fi
	fi
	# Safety net: the engine must never touch program code. These forms
	# only occur in code (property access, static access).
	_dmg="$(grep -rnHE -e "->${NEW_NAME_NOSPACE}" -e "${NEW_NAME_NOSPACE}\?->" -e "::${NEW_NAME_NOSPACE}" \
		-e "${NEW_NAME_NOSPACE}::" "${COREDIR}/src" ${_bpd:-} 2>/dev/null | head -n 5 || true)"
	if [ -n "${_dmg}" ]; then
		printf '%s\n' "${_dmg}"
		die $LINENO "the string engine changed program code (lines above) - stopping before it is built"
	fi
	_left="$(brand_report "${COREDIR}/src" "${COREDIR}"/+* | head -n 20)"
	if [ -n "${_left}" ]; then
		printf '%s\n' "${_left}"
		die $LINENO "user-visible OPNsense words remain in core (lines above)"
	fi
	trace ""
	trace "== Remaining strings: files changed in core =="
	sed "s#^${COREDIR}/##" "${CACHE_DIR}/core-modified.txt" >> "${TRACE_FILE}"
	trace "== Upstream web addresses still referenced in core (review) =="
	grep -rhoE 'https?://[A-Za-z0-9.-]*opnsense\.(org|com)[^"'"'"'<> )]*' "${COREDIR}/src" 2>/dev/null \
		| sort | uniq -c | sort -rn | head -n 40 >> "${TRACE_FILE}" || true
	log "Core: $(wc -l < "${CACHE_DIR}/core-modified.txt" | tr -d ' ') file(s) changed; details in ${TRACE_FILE}"
fi

# =====================================================================
# DEEP PACKET INSPECTION: APPLICATION CONTROL RULESET (Suricata)
# =====================================================================
run $LINENO rm -rf "${CACHE_DIR}/publish/rules"
if [ "${DPI_APPCONTROL}" = "1" ]; then
	step "DPI: ${NEW_NAME_NOSPACE} Application Control ruleset"
	# OPNsense offers every XML file in this directory as a ruleset under
	# Services: Intrusion Detection: Download. The rules use Suricata's own
	# TLS, QUIC and DNS keywords, so no further inspection engine is linked.
	_mdir="${COREDIR}/src/opnsense/scripts/suricata/metadata/rules"
	[ -d "${_mdir}" ] || die $LINENO "${_mdir#${COREDIR}/} not found in core"
	_ddoc="${DPI_RULES_URL}"
	if [ "${GUI_LOCAL_HELP}" = "1" ]; then
		_ddoc="${LOCAL_HELP_URL}#dpi"
	fi
	_ndpi_xml=""
	if [ "${DPI_NDPI}" = "1" ]; then
		_ndpi_xml="
        <file description=\"ndpi-apps\">${DPI_NDPI_RULES_FILE}</file>"
	fi
	cat > "${_mdir}/durg-appcontrol.xml" <<EOF
<?xml version="1.0"?>
<ruleset documentation_url="${_ddoc}">
    <location url="${DPI_RULES_URL}" prefix="durg"/>
    <files>
        <file description="app-control">${DPI_RULES_FILE}</file>${_ndpi_xml}
    </files>
</ruleset>
EOF
	run $LINENO xmllint --noout "${_mdir}/durg-appcontrol.xml"
	NEW_FILES=$((NEW_FILES + 1))
	run $LINENO mkdir -p "${CACHE_DIR}/publish/rules"
	run $LINENO cp -f "${LOGO_SOURCE_DIR}/dpi/${DPI_RULES_FILE}" "${CACHE_DIR}/publish/rules/${DPI_RULES_FILE}"
	if [ "${DPI_NDPI}" = "1" ]; then
		run $LINENO cp -f "${LOGO_SOURCE_DIR}/dpi/${DPI_NDPI_RULES_FILE}" "${CACHE_DIR}/publish/rules/${DPI_NDPI_RULES_FILE}"
		# Suricata loads the nDPI plugin from the generated suricata.yaml
		_syaml="${COREDIR}/src/opnsense/service/templates/OPNsense/IDS/suricata.yaml"
		[ -f "${_syaml}" ] || die $LINENO "${_syaml#${COREDIR}/} not found in core"
		if grep -q '^plugins:' "${_syaml}"; then
			die $LINENO "the suricata.yaml template already has a plugins: section - add ${NDPI_PLUGIN} to it by hand"
		fi
		printf '\n# %s: nDPI application detection (nDPI by ntop, used with written permission)\nplugins:\n  - %s\n' \
			"${NEW_NAME_NOSPACE}" "${NDPI_PLUGIN}" >> "${_syaml}"
		log "suricata.yaml loads ${NDPI_PLUGIN}; ruleset durg/ndpi-apps: ${DPI_RULES_URL}${DPI_NDPI_RULES_FILE}"
		warn "Publish ${CACHE_DIR}/publish/rules/${DPI_NDPI_RULES_FILE} at ${DPI_RULES_URL}${DPI_NDPI_RULES_FILE} as well"
		_hlp="${COREDIR}/src/www${DURG_WEB_DIR}/help/index.html"
		if [ "${GUI_LOCAL_HELP}" = "1" ] && [ -f "${_hlp}" ]; then
			if grep -q '<!-- durg-ndpi-credits -->' "${_hlp}"; then
				awk '{
					if (index($0, "<!-- durg-ndpi-credits -->")) {
						print "\t\t<p>Application detection by nDPI&reg; from ntop (www.ntop.org), used with permission. Inspection engine: Suricata by the OISF (suricata.io).</p>"
					} else
						print
				}' "${_hlp}" > "${_hlp}.durg" && mv "${_hlp}.durg" "${_hlp}"
			else
				warn "The manual has no <!-- durg-ndpi-credits --> line - add the nDPI credits to it by hand"
			fi
		fi
	fi
	_nrules="$(grep -cE '^(alert|drop|pass|reject) ' "${CACHE_DIR}/publish/rules/${DPI_RULES_FILE}")"
	log "Ruleset durg/app-control: ${_nrules} rules; firewalls download ${DPI_RULES_URL}${DPI_RULES_FILE}"
	warn "Publish ${CACHE_DIR}/publish/rules/${DPI_RULES_FILE} at ${DPI_RULES_URL}${DPI_RULES_FILE} (a copy goes into the release archive)"
	trace ""
	trace "== DPI: ruleset durg/app-control, ${_nrules} rules, ${DPI_RULES_URL}${DPI_RULES_FILE} =="
fi

# =====================================================================
# DATA LOSS PREVENTION (kit .31): DURG-FW DLP kit for Suricata and ClamAV
# =====================================================================
# DLP_RULES=1 ships the Suricata ruleset (as a downloadable ruleset durg/dlp, in
# the signature bundle, and switched OFF by a default policy until an operator
# decides), the zone variables and inspection limits it needs in the IDS
# suricata.yaml template, and keeps classified text out of the logs.
# DLP_CLAMAV=1 ships the ClamAV markings signatures through the same bundle.
# With both at 0 nothing below runs and nothing is changed.
DLP_ON=0
DLP_RULES_SHA=""
DLP_HASHLIST_SHA=""
DLP_YARA_SHA=""
DLP_NRULES=0
DLP_POLICY_SEEDED=0
DLP_STAGE="${CACHE_DIR}/dlp"
dlp_sha256() { openssl dgst -sha256 -r "$1" | cut -d' ' -f1; }

# dlp_set_limit <file> <key> <value> <label> - raise a size setting of the form
# "    key: 100kb" to <value>; an upstream value that is already as large is kept.
dlp_set_limit() {
	_dl_f="$1"; _dl_k="$2"; _dl_v="$3"; _dl_l="$4"
	[ "$(grep -cE "^[[:space:]]+${_dl_k}: " "${_dl_f}")" = "1" ] \
		|| die $LINENO "suricata.yaml: '${_dl_k}:' not found exactly once (upstream changed)"
	_dl_line="$(grep -E "^[[:space:]]+${_dl_k}: " "${_dl_f}")"
	_dl_cur="${_dl_line#*: }"; _dl_cur="$(printf '%s' "${_dl_cur}" | tr -d ' \t')"
	_dl_cb="$(dlp_bytes "${_dl_cur}")" || die $LINENO "suricata.yaml: cannot read the value of '${_dl_k}:' ('${_dl_cur}')"
	_dl_nb="$(dlp_bytes "${_dl_v}")" || die $LINENO "DLP: bad size '${_dl_v}' for ${_dl_k}"
	if [ "${_dl_cb}" -ge "${_dl_nb}" ]; then
		log "  ${_dl_l}: ${_dl_k} stays ${_dl_cur} (not smaller than ${_dl_v})"
	else
		_dl_ind="${_dl_line%%[![:space:]]*}"
		replace_exact "${_dl_f}" 1 "${_dl_line}" "${_dl_ind}${_dl_k}: ${_dl_v}" \
			|| die $LINENO "suricata.yaml: cannot set ${_dl_k} (the line is not unique)"
		log "  ${_dl_l}: ${_dl_k} ${_dl_cur} -> ${_dl_v}"
	fi
}

if [ "${DLP_RULES}" = "1" ] || [ "${DLP_CLAMAV}" = "1" ]; then
	step "DLP: data loss prevention (Suricata rules ${DLP_RULES}, ClamAV markings ${DLP_CLAMAV})"
	DLP_ON=1
	run $LINENO rm -rf "${DLP_STAGE}"
	run $LINENO mkdir -p "${DLP_STAGE}"

	# ---- the files, copied as bytes and checked after the copy
	if [ "${DLP_RULES}" = "1" ]; then
		# The rules hold UTF-8 (Hindi) inside pcre and hex content: copied verbatim, never edited
		run $LINENO cp "${DLP_KIT_DIR}/rules/${DLP_RULES_FILE}" "${DLP_STAGE}/${DLP_RULES_FILE}"
		DLP_RULES_SHA="$(dlp_sha256 "${DLP_KIT_DIR}/rules/${DLP_RULES_FILE}")"
		[ "$(dlp_sha256 "${DLP_STAGE}/${DLP_RULES_FILE}")" = "${DLP_RULES_SHA}" ] \
			|| die $LINENO "${DLP_STAGE}/${DLP_RULES_FILE}: SHA-256 differs from the kit's file after copying"
		DLP_NRULES="$(LC_ALL=C grep -cE '^alert ' "${DLP_STAGE}/${DLP_RULES_FILE}")"
		# the list of registered documents: comment header only (the kit's copy holds a test hash)
		cat > "${DLP_STAGE}/${DLP_HASHLIST_FILE}" <<'HASHES'
# DURG-FW DLP: registered documents. One SHA-256 per line (64 hex digits).
# Used by the DLP rules 1900040-1900042 (filesha256). This list is empty on delivery.
# Add a document:  openssl dgst -sha256 FILE   (or: sha256 -q FILE), then load the list
# with durg-sigpack.sh --add-hashlist ... --push, or: configctl durgsig load PACK.tgz
HASHES
		DLP_HASHLIST_SHA="$(dlp_sha256 "${DLP_STAGE}/${DLP_HASHLIST_FILE}")"
		log "DLP rules: ${DLP_NRULES} rules, ${DLP_RULES_FILE} sha256 ${DLP_RULES_SHA}"
		log "DLP hash list: ${DLP_HASHLIST_FILE} (comment header only) sha256 ${DLP_HASHLIST_SHA}"
	fi
	if [ "${DLP_CLAMAV}" = "1" ]; then
		run $LINENO cp "${DLP_KIT_DIR}/clamav/${DLP_YARA_FILE}" "${DLP_STAGE}/${DLP_YARA_FILE}"
		DLP_YARA_SHA="$(dlp_sha256 "${DLP_KIT_DIR}/clamav/${DLP_YARA_FILE}")"
		[ "$(dlp_sha256 "${DLP_STAGE}/${DLP_YARA_FILE}")" = "${DLP_YARA_SHA}" ] \
			|| die $LINENO "${DLP_STAGE}/${DLP_YARA_FILE}: SHA-256 differs from the kit's file after copying"
		log "DLP ClamAV signatures: ${DLP_YARA_FILE} sha256 ${DLP_YARA_SHA}"
		[ "${BUNDLE_SIGNATURES}" = "1" ] \
			|| die $LINENO "DLP_CLAMAV=1 needs BUNDLE_SIGNATURES=1: the signature bundle is the way the file reaches the image and the way it is updated"
	fi
	[ "${DLP_RULES}" != "1" ] || [ "${BUNDLE_SIGNATURES}" = "1" ] \
		|| warn "DLP_RULES=1 with BUNDLE_SIGNATURES=0: the rules are NOT in the image; units download ${DLP_RULES_FILE} from ${DLP_RULES_URL} (the registered-documents list is then created empty by the rule installer)"

	# ---- the kit's tests (DLP_TEST: 1 = must pass, warn = report, 0 = skip). The lint ran in the checks at the start.
	_dlp_fail=""
	_dlp_res="rule lint $( [ "${DLP_RULES}" = "1" ] && echo ok || echo "n/a (rules off)" )"
	if [ "${DLP_TEST}" != "0" ]; then
		_dlp_sur="$(command -v suricata || true)"
		_dlp_tdir="${CACHE_DIR}/dlp-test"
		run $LINENO rm -rf "${_dlp_tdir}"
		if [ "${DLP_RULES}" = "1" ]; then
			_dlp_sv=""
			[ -z "${_dlp_sur}" ] || _dlp_sv="$("${_dlp_sur}" -V 2>/dev/null | sed -n 's/.*version \([0-9][0-9.]*\).*/\1/p' | head -n 1)"
			case "${_dlp_sv}" in
			8.0.*)
				[ -f "${DLP_KIT_DIR}/run-tests.sh" ] || die $LINENO "${DLP_KIT_DIR}/run-tests.sh not found"
				run $LINENO mkdir -p "${_dlp_tdir}"
				run $LINENO cp -R "${DLP_KIT_DIR}/." "${_dlp_tdir}/"
				_dlp_rc=0
				( cd "${_dlp_tdir}" && sh run-tests.sh "${_dlp_sur}" ) > "${CACHE_DIR}/dlp-suricata-tests.log" 2>&1 || _dlp_rc=$?
				sed 's/^/    /' "${CACHE_DIR}/dlp-suricata-tests.log"
				_dlp_sum="$(grep -E '^Passed [0-9]+, failed [0-9]+' "${CACHE_DIR}/dlp-suricata-tests.log" | head -n 1 | sed 's/\. .*//' || true)"
				if [ "${_dlp_rc}" = "0" ]; then
					_dlp_res="${_dlp_res}; Suricata ${_dlp_sv}: ${_dlp_sum:-passed}"
				else
					_dlp_res="${_dlp_res}; Suricata ${_dlp_sv}: FAILED (${_dlp_sum:-load test or suite failed}; ${CACHE_DIR}/dlp-suricata-tests.log)"
					_dlp_fail="${_dlp_fail} suricata-suite"
				fi
				# the list as shipped (comment header only) must load with the ruleset: an empty hash list is untested upstream
				_dlp_sd="${_dlp_tdir}/shipped"
				run $LINENO mkdir -p "${_dlp_sd}/out"
				run $LINENO cp "${DLP_STAGE}/${DLP_RULES_FILE}" "${DLP_STAGE}/${DLP_HASHLIST_FILE}" "${_dlp_sd}/"
				if "${_dlp_sur}" -T -c "${_dlp_tdir}/tests/suricata-test.yaml" --set "default-rule-path=${_dlp_sd}" \
					--set "classification-file=${_dlp_tdir}/tests/classification.config" \
					-S "${_dlp_sd}/${DLP_RULES_FILE}" -l "${_dlp_sd}/out" > "${CACHE_DIR}/dlp-shipped-load.log" 2>&1; then
					_dlp_res="${_dlp_res}; ruleset loads with the shipped (empty) hash list"
				else
					_dlp_res="${_dlp_res}; ruleset does NOT load with the shipped hash list (${CACHE_DIR}/dlp-shipped-load.log)"
					_dlp_fail="${_dlp_fail} shipped-hash-list"
					grep -iE 'error|failed' "${CACHE_DIR}/dlp-shipped-load.log" | head -n 5 | sed 's/^/    /'
				fi
				;;
			*)
				warn "DLP: Suricata 8.0.x not found on this host (${_dlp_sur:-no suricata}${_dlp_sv:+ $_dlp_sv}) - the kit's Suricata tests (run-tests.sh) were NOT run"
				_dlp_res="${_dlp_res}; Suricata tests NOT run"
				;;
			esac
		fi
		if [ "${DLP_CLAMAV}" = "1" ]; then
			_dlp_cs="$(command -v clamscan || true)"
			if [ -n "${_dlp_cs}" ] && [ -f "${DLP_KIT_DIR}/run-clamav-tests.sh" ]; then
				run $LINENO rm -rf "${_dlp_tdir}-clam"
				run $LINENO mkdir -p "${_dlp_tdir}-clam"
				run $LINENO cp -R "${DLP_KIT_DIR}/." "${_dlp_tdir}-clam/"
				_dlp_rc=0
				( cd "${_dlp_tdir}-clam" && sh run-clamav-tests.sh "${_dlp_cs}" ) > "${CACHE_DIR}/dlp-clamav-tests.log" 2>&1 || _dlp_rc=$?
				sed 's/^/    /' "${CACHE_DIR}/dlp-clamav-tests.log"
				_dlp_sum="$(grep -E '^Passed [0-9]+, failed [0-9]+' "${CACHE_DIR}/dlp-clamav-tests.log" | head -n 1 | sed 's/\. .*//' || true)"
				if [ "${_dlp_rc}" = "0" ]; then
					_dlp_res="${_dlp_res}; ClamAV: ${_dlp_sum:-passed}"
				else
					_dlp_res="${_dlp_res}; ClamAV: FAILED (${_dlp_sum:-load test or suite failed}; ${CACHE_DIR}/dlp-clamav-tests.log)"
					_dlp_fail="${_dlp_fail} clamav-suite"
				fi
			else
				warn "DLP: clamscan not found on this host - the kit's ClamAV tests (run-clamav-tests.sh) were NOT run"
				_dlp_res="${_dlp_res}; ClamAV tests NOT run"
			fi
		fi
	else
		_dlp_res="${_dlp_res}; tests skipped (DLP_TEST=0)"
	fi
	DLP_TEST_RESULT="${_dlp_res}"
	if [ -n "${_dlp_fail}" ]; then
		if [ "${DLP_TEST}" = "1" ]; then
			die $LINENO "DLP tests failed (${_dlp_fail# }): ${_dlp_res}. See the logs in ${CACHE_DIR}; set DLP_TEST=warn to build anyway and report"
		fi
		warn "DLP tests failed (${_dlp_fail# }) - DLP_TEST=warn, building anyway: ${_dlp_res}"
	fi
	log "DLP tests: ${DLP_TEST_RESULT}"

	if [ "${DLP_RULES}" = "1" ]; then
		# ---- the ruleset as a downloadable ruleset (durg/dlp), like the application control one
		_mdir="${COREDIR}/src/opnsense/scripts/suricata/metadata/rules"
		[ -d "${_mdir}" ] || die $LINENO "${_mdir#${COREDIR}/} not found in core"
		_ddoc="${DLP_RULES_URL}"
		if [ "${GUI_LOCAL_HELP}" = "1" ]; then
			_ddoc="${LOCAL_HELP_URL}#dlp"
		fi
		cat > "${_mdir}/durg-dlp.xml" <<XMLEOF
<?xml version="1.0"?>
<ruleset documentation_url="${_ddoc}">
    <location url="${DLP_RULES_URL}" prefix="durg"/>
    <files>
        <file description="dlp">${DLP_RULES_FILE}</file>
    </files>
</ruleset>
XMLEOF
		run $LINENO xmllint --noout "${_mdir}/durg-dlp.xml"
		NEW_FILES=$((NEW_FILES + 1))
		run $LINENO mkdir -p "${CACHE_DIR}/publish/rules/dlp"
		run $LINENO cp -f "${DLP_STAGE}/${DLP_RULES_FILE}" "${CACHE_DIR}/publish/rules/dlp/${DLP_RULES_FILE}"
		[ "$(dlp_sha256 "${CACHE_DIR}/publish/rules/dlp/${DLP_RULES_FILE}")" = "${DLP_RULES_SHA}" ] \
			|| die $LINENO "publish/rules/dlp/${DLP_RULES_FILE}: SHA-256 differs from the kit's file after copying"
		log "Ruleset durg/dlp: ${DLP_NRULES} rules; firewalls download ${DLP_RULES_URL}${DLP_RULES_FILE}"
		warn "Publish ${CACHE_DIR}/publish/rules/dlp/${DLP_RULES_FILE} at ${DLP_RULES_URL}${DLP_RULES_FILE} (a copy goes into the release archive)"

		# ---- the IDS suricata.yaml TEMPLATE (never a generated file)
		_syaml="${COREDIR}/src/opnsense/service/templates/OPNsense/IDS/suricata.yaml"
		[ -f "${_syaml}" ] || die $LINENO "${_syaml#${COREDIR}/} not found (upstream layout changed)"
		# 1. the zone address groups, next to HOME_NET and EXTERNAL_NET
		_dlp_ins=""
		for _z in SECRET_NET:DLP_SECRET_NET RESTRICTED_NET:DLP_RESTRICTED_NET UNCLASS_NET:DLP_UNCLASS_NET; do
			_zk="${_z%%:*}"; eval "_zv=\${${_z#*:}}"
			_zl="    ${_zk}: \"[$(dlp_csv "${_zv}")]\""
			if [ "$(grep -cE "^    ${_zk}: " "${_syaml}")" = "1" ]; then
				_zc="$(grep -E "^    ${_zk}: " "${_syaml}")"
				if [ "${_zc}" = "${_zl}" ]; then
					log "  address-groups: ${_zk} already ${_zl#*: }"
				else
					replace_exact "${_syaml}" 1 "${_zc}" "${_zl}" || die $LINENO "suricata.yaml: cannot update ${_zk}"
					log "  address-groups: ${_zk} now ${_zl#*: }"
				fi
			elif grep -qE "^    ${_zk}: " "${_syaml}"; then
				die $LINENO "suricata.yaml defines ${_zk} more than once"
			else
				_dlp_ins="${_dlp_ins}
${_zl}"
			fi
		done
		if [ -n "${_dlp_ins}" ]; then
			replace_exact "${_syaml}" 1 '    EXTERNAL_NET: "!$HOME_NET"' '    EXTERNAL_NET: "!$HOME_NET"
    # DURG-FW DLP: classification zones used by the DLP rules (set at build time)'"${_dlp_ins}" \
				|| die $LINENO "suricata.yaml: the EXTERNAL_NET address-group line was not found exactly once (upstream changed)"
			log "  address-groups: SECRET_NET, RESTRICTED_NET, UNCLASS_NET added to the template"
		fi
		# 2. enough of each transfer is inspected (an upstream value that is larger is kept)
		dlp_set_limit "${_syaml}" "request-body-limit" "${DLP_HTTP_BODY_LIMIT}" "http"
		dlp_set_limit "${_syaml}" "request-body-minimal-inspect-size" "32kb" "http"
		dlp_set_limit "${_syaml}" "request-body-inspect-window" "4kb" "http"
		dlp_set_limit "${_syaml}" "content-limit" "1mb" "smtp"
		for _k in decode-mime decode-base64 decode-quoted-printable; do
			[ "$(grep -cE "^[[:space:]]+${_k}: " "${_syaml}")" = "1" ] \
				|| die $LINENO "suricata.yaml: '${_k}:' not found exactly once (upstream changed)"
			if grep -qE "^[[:space:]]+${_k}: yes[[:space:]]*$" "${_syaml}"; then
				log "  smtp mime: ${_k}: yes"
			else
				_kl="$(grep -E "^[[:space:]]+${_k}: " "${_syaml}")"
				replace_exact "${_syaml}" 1 "${_kl}" "${_kl%%[! ]*}${_k}: yes" || die $LINENO "suricata.yaml: cannot set ${_k}: yes"
				log "  smtp mime: ${_k} set to yes"
			fi
		done
		[ "$(grep -cE '^    depth: ' "${_syaml}")" = "1" ] \
			|| die $LINENO "suricata.yaml: the stream reassembly 'depth:' line was not found exactly once (upstream changed)"
		dlp_set_limit "${_syaml}" "depth" "${DLP_STREAM_DEPTH}" "stream reassembly"
		# 3. classified text never reaches the logs: eve alert payload, printable payload and packet are OFF
		#    whatever the GUI option "log package payload" says (both eve outputs: file and syslog)
		if grep -q 'DURG-FW DLP: eve alert' "${_syaml}"; then
			log "  eve alert: payload logging already forced off"
		else
			replace_exact "${_syaml}" 1 "{% if not helpers.empty('OPNsense.IDS.general.LogPayload') %}" \
"{# DURG-FW DLP: eve alert payload, printable payload and packet logging are forced OFF (classified text must never reach the logs) #}
             payload: no
             payload-printable: no
             packet: no
{% if false and not helpers.empty('OPNsense.IDS.general.LogPayload') %}" \
				|| die $LINENO "suricata.yaml: the eve alert payload condition was not found exactly once (upstream changed)"
			replace_exact "${_syaml}" 1 "{%     if not helpers.empty('OPNsense.IDS.general.LogPayload') %}" \
"{# DURG-FW DLP: eve alert (syslog output) payload logging forced OFF #}
             payload: no
             payload-printable: no
             packet: no
{%     if false and not helpers.empty('OPNsense.IDS.general.LogPayload') %}" \
				|| die $LINENO "suricata.yaml: the syslog eve alert payload condition was not found exactly once (upstream changed)"
			log "  eve alert: payload, payload-printable and packet logging forced OFF in both eve outputs, even if the GUI option 'log package payload' is set"
		fi

		# ---- the rule installer: hash lists next to the rules (filesha256 finds them through default-rule-path)
		_ir="${COREDIR}/src/opnsense/scripts/suricata/installRules.py"
		[ -f "${_ir}" ] || die $LINENO "installRules.py not found in core (upstream layout changed)"
		if grep -q 'DURG-FW DLP: hash lists' "${_ir}"; then
			log "  installRules.py: hash-list copy already added"
		else
			replace_exact "${_ir}" 1 "    # flush all written rule filenames into yaml file" \
"    # DURG-FW DLP: hash lists for the filesha256 keyword sit next to the rule files in
    # rule_target_dir (the default-rule-path of suricata.yaml). They are not rule files:
    # the rule list above only globs *.rules, so a hash list is never loaded as rules.
    for hash_list in glob.glob('%s*.sha256' % rule_source_directory):
        if os.path.isfile(hash_list) and not os.path.islink(hash_list):
            with open(hash_list, 'rb') as f_src:
                hash_data = f_src.read()
            with open('%s/%s' % (rule_target_dir, os.path.basename(hash_list)), 'wb') as f_dst:
                f_dst.write(hash_data)
    # a ruleset that names a hash list the unit does not have would not load at all: provide an empty one
    if os.path.isfile('%s/durg-dlp.rules' % rule_target_dir) and \\
            not os.path.exists('%s/durg-registered-docs.sha256' % rule_target_dir):
        with open('%s/durg-registered-docs.sha256' % rule_target_dir, 'w') as f_dst:
            f_dst.write('# DURG-FW DLP: registered documents, one SHA-256 per line (empty)' + chr(10))

    # flush all written rule filenames into yaml file" \
				|| die $LINENO "installRules.py: the 'flush all written rule filenames' line was not found exactly once (upstream changed)"
			log "  installRules.py: *.sha256 hash lists are copied next to the installed rules"
		fi
		python3 -m py_compile "${_ir}" \
			|| die $LINENO "the patched installRules.py no longer compiles"
		find "${COREDIR}/src/opnsense/scripts/suricata" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true

		# ---- the local manual: a Data loss prevention section
		_hlp="${COREDIR}/src/www${DURG_WEB_DIR}/help/index.html"
		if [ "${GUI_LOCAL_HELP}" = "1" ] && [ -f "${_hlp}" ]; then
			if grep -q 'id="dlp"' "${_hlp}"; then
				log "  manual: Data loss prevention section already present"
			else
				cat > "${DLP_STAGE}/help-section.html" <<'DLPHELP'
	<section id="dlp">
		<style>#dlp table { border-collapse: collapse; width: 100%; font-size: 14px; } #dlp th, #dlp td { border: 1px solid #D1D5DB; padding: 4px 8px; text-align: left; vertical-align: top; }</style>
		<h2>Data loss prevention</h2>
		<p>The DURG-FW DLP ruleset <code>durg/dlp</code> (58 rules, ids 1900001 to 1900158) makes Suricata raise an <em>alert</em> when
		classified or personal data leaves the zone it belongs to. It reads clear-text traffic only: HTTP, mail without STARTTLS, FTP, SMB and NFS.
		HTTPS uploads and the inside of Office and PDF files are covered by the ClamAV path (c-icap for web uploads, Rspamd for mail), not by these rules.
		The rules only alert. Intrusion detection is off on a new unit and the DLP rules are shipped switched off by a policy; nothing is inspected until an operator turns it on.</p>

		<h3>Marking policy</h3>
		<ul>
			<li>Write the level in <strong>capitals</strong>: TOP SECRET, SECRET, CONFIDENTIAL, RESTRICTED. Lower case is ignored, and whole words only are matched (SECRETARY, SECRETARIAT and CONFIDENTIALITY do not alert).</li>
			<li>Put the marking at the top and at the bottom of every page (<strong>twice per document</strong>). A single stray word does not alert. <strong>TOP SECRET alerts on one occurrence.</strong></li>
			<li>Hindi terms are recognised as whole words: &#x92A;&#x930;&#x92E;&#x20;&#x917;&#x941;&#x92A;&#x94D;&#x924; (TOP SECRET), &#x917;&#x941;&#x92A;&#x94D;&#x924; (SECRET), &#x917;&#x94B;&#x92A;&#x928;&#x940;&#x92F; (CONFIDENTIAL), &#x92A;&#x94D;&#x930;&#x924;&#x93F;&#x92C;&#x902;&#x927;&#x93F;&#x924; (RESTRICTED). Confirm the exact terms with your security office.</li>
			<li>Optional exact marker <code>DRDO-CLASS:&lt;LEVEL&gt;</code>, for example <code>DRDO-CLASS:SECRET</code>. It is the most precise rule once a labelling tool stamps every new document.</li>
			<li>Direction counts: SECRET alerts when it leaves the SECRET zone; CONFIDENTIAL and RESTRICTED when they reach the unclassified zone; TOP SECRET anywhere.</li>
		</ul>

		<h3>Zone variables</h3>
		<p>The rules use three network lists that are fixed when the firmware is built: <code>$SECRET_NET</code> (networks cleared to SECRET),
		<code>$RESTRICTED_NET</code> (cleared to RESTRICTED and CONFIDENTIAL) and <code>$UNCLASS_NET</code> (unclassified). They appear in the Suricata
		configuration next to <code>$HOME_NET</code>. Suricata refuses the whole ruleset if one of them is undefined, so they are always present.
		The SECRET rules look at traffic from <code>$SECRET_NET</code> to anywhere outside it; the CONFIDENTIAL and RESTRICTED rules at traffic into <code>$UNCLASS_NET</code> from anywhere else; the TOP SECRET, PAN, Aadhaar and registered-document rules at traffic from <code>$HOME_NET</code> outwards, so keep <code>$HOME_NET</code> (Services: Intrusion Detection: Settings: Home networks) set to all your internal networks, and do not let the three zone lists overlap.
		To change the zone networks, ask the build team for a new firmware.</p>

		<h3>Rule groups</h3>
		<table>
			<tr><th>Ids</th><th>Detects</th><th>Protocols</th></tr>
			<tr><td>1900001-1900007</td><td><code>DRDO-CLASS:SECRET</code> marker leaving the SECRET zone</td><td>HTTP body and files, mail text and attachments, FTP, SMB, NFS</td></tr>
			<tr><td>1900008-1900009</td><td><code>DRDO-CLASS:TOP SECRET</code> marker anywhere</td><td>HTTP, mail</td></tr>
			<tr><td>1900010-1900011</td><td>CONFIDENTIAL / RESTRICTED marker into the unclassified zone</td><td>HTTP body and files</td></tr>
			<tr><td>1900012-1900013</td><td>SECRET / CONFIDENTIAL printed banner on its own line</td><td>HTTP</td></tr>
			<tr><td>1900020-1900025</td><td>Password-protected ZIP, encrypted PDF; any 7-Zip or RAR leaving SECRET</td><td>HTTP, mail</td></tr>
			<tr><td>1900030-1900032</td><td>PAN numbers in bulk, Aadhaar numbers with context</td><td>HTTP, mail</td></tr>
			<tr><td>1900040-1900042</td><td>Registered documents by SHA-256</td><td>HTTP, mail, SMB</td></tr>
			<tr><td>1900050-1900051</td><td>CAD and engineering files into the unclassified zone</td><td>HTTP, SMB</td></tr>
			<tr><td>1900060-1900061</td><td>Large files leaving SECRET (over 20 MB on HTTP, 100 MB on SMB)</td><td>HTTP, SMB</td></tr>
			<tr><td>1900101-1900104</td><td>TOP SECRET, one occurrence, anywhere</td><td>HTTP body and files, mail text and attachments</td></tr>
			<tr><td>1900110-1900115</td><td>SECRET twice (header and footer) leaving the SECRET zone</td><td>HTTP, mail, FTP, SMB</td></tr>
			<tr><td>1900120-1900123</td><td>CONFIDENTIAL twice into the unclassified zone</td><td>HTTP, mail, SMB</td></tr>
			<tr><td>1900130-1900133</td><td>RESTRICTED twice into the unclassified zone (not &quot;RESTRICTED AREA&quot;)</td><td>HTTP, mail, SMB</td></tr>
			<tr><td>1900140-1900141</td><td>Level in a mail subject as [LEVEL] or (LEVEL)</td><td>Mail</td></tr>
			<tr><td>1900150-1900158</td><td>Hindi markings</td><td>HTTP, mail</td></tr>
		</table>

		<h3>False-positive guards</h3>
		<ul>
			<li>Capitals and whole words only; lower case and look-alike words are ignored.</li>
			<li>SECRET, CONFIDENTIAL and RESTRICTED need two occurrences; a standard footer or one stray word does not alert.</li>
			<li>Known phrases are excluded, for example RESTRICTED AREA and its Hindi equivalent.</li>
			<li>Hindi words must not touch another Devanagari letter, so common words and names that contain them do not alert.</li>
			<li>Direction counts: SECRET, CONFIDENTIAL and RESTRICTED text that stays inside its own zone is not reported.</li>
			<li>A recurring false match (a signboard, a standard footer) is handled with an exclusion after review, not by loosening a rule.</li>
		</ul>

		<h3>Monitor first, then enforce</h3>
		<ol>
			<li>Under Services: Intrusion Detection: Policy, switch off the shipped policy <em>DURG-FW DLP (shipped disabled)</em> (or delete it). The rules now alert. Enable intrusion detection and apply.</li>
			<li>Run in alert mode for two to four weeks. Review every alert in the SIEM (Wazuh) and note the recurring false matches.</li>
			<li>Add exclusions for the recurring matches. Re-run the kit tests after every change to the rules.</li>
			<li>Only then change chosen rules to Drop, on boundary links only, with IPS mode (network cards with netmap support, hardware offloading off). Use a policy for the ruleset with the rule ids you chose.</li>
		</ol>
		<p>Alerts never carry the matched text: payload, printable payload and packet logging are switched off in the Suricata configuration whenever this ruleset is present, even if the &quot;log package payload&quot; option is ticked. Classified text must never reach the logs.</p>

		<h3>Registering a document</h3>
		<p>Rules 1900040 to 1900042 alert when a file whose SHA-256 is on the list <code>durg-registered-docs.sha256</code> is transferred. The list is empty on delivery.
		On any trusted machine run <code>openssl dgst -sha256 FILE</code> (on FreeBSD also <code>sha256 -q FILE</code>), add the 64 hex digits as one line to the list file, and load it
		with the signature tool: <code>durg-sigpack.sh --no-suricata --no-clamav --add-hashlist durg-registered-docs.sha256 --push admin@firewall</code>
		(or copy a pack to the unit and run <code>configctl durgsig load /tmp/pack.tgz</code>). A list that holds hashes is never replaced by an empty one. Only the hash is stored, never the document.</p>

		<p class="note"><strong>Handle with care.</strong> Rules that name project code words reveal those words to anyone who can read the rule file.
		Keep such rules classified at the network&#39;s level, and prefer markings and SHA-256 lists. Do not copy this ruleset or its alerts to a network of a lower classification.</p>
DLPHELP
				if [ "${DLP_CLAMAV}" = "1" ]; then
					cat >> "${DLP_STAGE}/help-section.html" <<'DLPHELP'

		<h3>Markings inside Office and PDF files (ClamAV)</h3>
		<p>The signature file <code>durg-dlp-markings.yar</code> is installed in the ClamAV database directory (<code>/var/db/clamav</code>). ClamAV looks inside DOCX, XLSX, PPTX and PDF files and
		reports the classification markings it finds, for c-icap (web uploads) and Rspamd (mail). freshclam only manages the databases it downloads and leaves this file alone;
		the signature tool replaces it when you load a new pack. ClamAV supports only part of the YARA language, so the file is tested before every release.</p>
DLPHELP
				fi
				printf '\t</section>\n\n' >> "${DLP_STAGE}/help-section.html"
				if grep -q '<!-- durg-dlp -->' "${_hlp}"; then
					_anchor='<!-- durg-dlp -->'
				else
					_anchor='<section id="troubleshooting">'
				fi
				if [ "$(grep -cF "${_anchor}" "${_hlp}")" = "1" ]; then
					LC_ALL=C awk -v sf="${DLP_STAGE}/help-section.html" -v an="${_anchor}" '
						index($0, an) { while ((getline l < sf) > 0) print l; if (an == "<!-- durg-dlp -->") next }
						index($0, "<a href=\"#troubleshooting\">") { print "\t<a href=\"#dlp\">Data loss prevention</a>" }
						{ print }' "${_hlp}" > "${_hlp}.durg" && mv "${_hlp}.durg" "${_hlp}"
					grep -q 'href="#dlp"' "${_hlp}" || warn "The manual has no <a href=\"#troubleshooting\"> link - add <a href=\"#dlp\">Data loss prevention</a> to its menu by hand"
					log "  manual: Data loss prevention section added"
				else
					warn "The manual has neither <!-- durg-dlp --> nor <section id=\"troubleshooting\"> exactly once - add the Data loss prevention section by hand"
				fi
			fi
		fi
	fi
	trace ""
	trace "== DLP: Suricata rules ${DLP_RULES} (${DLP_NRULES} rules, sha256 ${DLP_RULES_SHA:-n/a}), hash list sha256 ${DLP_HASHLIST_SHA:-n/a}, ClamAV markings ${DLP_CLAMAV} (sha256 ${DLP_YARA_SHA:-n/a}) =="
	if [ "${DLP_RULES}" = "1" ]; then
		trace "   zones: secret [$(dlp_csv "${DLP_SECRET_NET}")] restricted [$(dlp_csv "${DLP_RESTRICTED_NET}")] unclassified [$(dlp_csv "${DLP_UNCLASS_NET}")]; http body ${DLP_HTTP_BODY_LIMIT}; stream depth ${DLP_STREAM_DEPTH}; payload logging forced off"
		trace "   url: ${DLP_RULES_URL}${DLP_RULES_FILE}"
	fi
	trace "   tests: ${DLP_TEST_RESULT}"
fi

# =====================================================================
# SIGNATURE BUNDLE (kit .28): Suricata rules and ClamAV databases in the image
# =====================================================================
# The signatures are fetched and checked by durg-sigpack.sh, staged under
# CACHE_DIR/sigbundle, and copied INTO each installer image's file tree by a
# small hook added to the tools' setup_extras() (see "Signature bundle hook"
# before the image builds). The installer copies that tree to the disk, the same
# way it carries the boot loader settings the stock hooks write. They are not
# put in the core package: the ClamAV databases alone are about 300 MB.
SIGBUNDLE_DIR="${CACHE_DIR}/sigbundle"
SIGBUNDLE_ON=0
SIGBUNDLE_SUMS=""
SIGBUNDLE_INFO=""
SIGBUNDLE_SURI=0
SIGBUNDLE_CLAM=0
run $LINENO rm -rf "${SIGBUNDLE_DIR}" "${CACHE_DIR}/publish/suricata" "${CACHE_DIR}/publish/clamav"
if [ "${BUNDLE_SIGNATURES}" = "1" ]; then
	step "Signature bundle: Suricata rules and ClamAV databases"
	_mdir="${COREDIR}/src/opnsense/scripts/suricata/metadata/rules"
	_etx="${_mdir}/et-open.xml"
	[ -f "${_etx}" ] || die $LINENO "${_etx#${COREDIR}/} not found in core (upstream layout changed)"
	_et_loc="$(sed -n 's/.*<location url="\([^"]*\)".*/\1/p' "${_etx}" | head -n 1)"
	_et_ver="$(sed -n 's/.*<version url="\([^"]*\)".*/\1/p' "${_etx}" | head -n 1)"
	_et_base="${_et_loc%/*}/"
	[ "${_et_loc##*/}" = "emerging.rules.tar.gz" ] && [ "${_et_ver}" = "${_et_base}version.txt" ] \
		|| die $LINENO "et-open.xml no longer names <base>/emerging.rules.tar.gz and <base>/version.txt (location '${_et_loc}', version '${_et_ver}') - the bundle needs updating for this release"

	# ---- sigload tool + configd action (also the way to push updates later)
	_sdir="${COREDIR}/src/opnsense/scripts/durg"
	_sact="${COREDIR}/src/opnsense/service/conf/actions.d"
	run $LINENO mkdir -p "${_sdir}" "${_sact}"
	cat > "${_sdir}/sigload.sh" <<'SIGLOAD'
#!/bin/sh
# DURG-FW signature loader: installs a signature pack (Suricata rules and
# ClamAV databases) made by durg-sigpack.sh. Used at build time (-r ROOTFS) and
# on a running firewall (as root, e.g. after pushing a pack over SSH):
#
#   sigload.sh [-r ROOT] [--no-reload] [--force] PACK.tgz | PACKDIR
#   configctl durgsig load /tmp/pack.tgz
#
# Every file is checked against SHA256SUMS before anything is installed, and a
# file that SHA256SUMS does not list is refused. The sums come WITH the pack, so
# they catch damage and mixed-up packs; they do not prove who made the pack.
# That comes from the SSH login that delivered it. ClamAV checks the digital
# signature of its own databases when it loads them.

PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH

ROOT=""; RELOAD=1; FORCE=0; PACK=""
while [ $# -gt 0 ]; do
	case "$1" in
	-r)          ROOT="${2:-}"; [ -n "${ROOT}" ] || { echo "sigload: -r needs a directory" >&2; exit 2; }; shift 2 ;;
	--no-reload) RELOAD=0; shift ;;
	--force)     FORCE=1; shift ;;
	-*)          echo "sigload: unknown option $1" >&2; exit 2 ;;
	*)           [ -z "${PACK}" ] || { echo "sigload: one pack at a time" >&2; exit 2; }; PACK="$1"; shift ;;
	esac
done
[ -n "${PACK}" ] || { echo "usage: sigload.sh [-r ROOT] [--no-reload] [--force] PACK.tgz|PACKDIR" >&2; exit 2; }
[ -n "${ROOT}" ] && RELOAD=0
ROOT="${ROOT%/}"

say() { printf 'sigload: %s\n' "$*"; }
note() { say "$*"; command -v logger >/dev/null 2>&1 && logger -t durg-sigload -p daemon.notice -- "$*" 2>/dev/null; return 0; }
fail() { printf 'sigload: ERROR: %s\n' "$*" >&2; command -v logger >/dev/null 2>&1 && logger -t durg-sigload -p daemon.err -- "$*" 2>/dev/null; exit 1; }
command -v openssl >/dev/null 2>&1 || fail "openssl not found"

W="$(mktemp -d "${TMPDIR:-/tmp}/durg-sigload.XXXXXX")" || fail "cannot create a work directory"
trap 'rm -rf "${W}"' EXIT INT TERM

# ---- unpack (a tar.gz must hold only plain files and directories, inside itself)
if [ -d "${PACK}" ]; then
	D="${PACK}"
elif [ -f "${PACK}" ]; then
	tar -tzf "${PACK}" > "${W}/list" 2>/dev/null || fail "${PACK}: not a readable tar.gz"
	if grep -qE '(^/|(^|/)\.\.(/|$))' "${W}/list"; then
		fail "${PACK}: holds absolute or '..' paths - refused"
	fi
	tar -tvzf "${PACK}" 2>/dev/null | cut -c1 | grep -qvE '^[-d]$' && fail "${PACK}: holds links or special files - refused"
	mkdir "${W}/d" && tar -xzf "${PACK}" -C "${W}/d" || fail "cannot unpack ${PACK}"
	D="${W}/d"
else
	fail "${PACK}: no such file or directory"
fi

# ---- integrity: every listed file matches; nothing unlisted is present
[ -f "${D}/SHA256SUMS" ] || fail "the pack has no SHA256SUMS - refused"
_n=0
while IFS= read -r _l; do
	[ -n "${_l}" ] || continue
	_h="${_l%%  *}"; _f="${_l#*  }"
	case "${_f}" in ''|/*|*..*|*[!A-Za-z0-9._/-]*) fail "SHA256SUMS lists a bad path: ${_f}" ;; esac
	printf '%s' "${_h}" | grep -qE '^[0-9a-f]{64}$' || fail "SHA256SUMS: bad checksum for ${_f}"
	[ -f "${D}/${_f}" ] && [ ! -L "${D}/${_f}" ] || fail "SHA256SUMS lists ${_f}, which is not in the pack"
	[ "$(openssl dgst -sha256 -r "${D}/${_f}" | cut -d' ' -f1)" = "${_h}" ] || fail "${_f}: checksum does not match - the pack is damaged or altered"
	_n=$((_n + 1))
done < "${D}/SHA256SUMS"
[ "${_n}" -gt 0 ] || fail "SHA256SUMS is empty"
( cd "${D}" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' ) | while IFS= read -r _f; do
	awk -v f="${_f}" '{ sub(/^[^ ]+  /, ""); if ($0 == f) ok = 1 } END { exit !ok }' "${D}/SHA256SUMS" || { echo "${_f}" >> "${W}/extra"; }
done
[ ! -s "${W}/extra" ] || fail "files in the pack that SHA256SUMS does not list: $(tr '\n' ' ' < "${W}/extra")"
( cd "${D}" && find . ! -type f ! -type d ) | grep -q . && fail "the pack holds links or special files - refused"
note "pack verified: ${_n} files"

INFO_DIR="${ROOT}/usr/local/share/durg"
INFO="${INFO_DIR}/sigbundle.info"
info_get() { [ -f "$2" ] && sed -n "s/^$1=//p" "$2" | tail -n 1; }
isnum() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; }

DID_SURI=0; DID_CLAM=0

# ---- Suricata rules ------------------------------------------------------
if [ -d "${D}/suricata/rules" ]; then
	new_v="$(tr -d '[:space:]' < "${D}/suricata/version.txt" 2>/dev/null)"
	old_v="$(info_get suricata_version "${INFO}")"
	SKIP_ET=0
	if [ "${FORCE}" != "1" ] && isnum "${new_v}" && isnum "${old_v}" && [ "${new_v}" -lt "${old_v}" ]; then
		SKIP_ET=1
		say "Suricata: pack ET version ${new_v} is older than the installed ${old_v} - ET files skipped (use --force); abuse.ch, community and local files are still installed"
	fi
	if true; then
		RD="${ROOT}/usr/local/etc/suricata/rules"
		mkdir -p "${RD}" || fail "cannot create ${RD}"
		# OPNsense skips a download when this hash equals the one it computes from
		# the remote version.txt: md5 of "null\n{}\n" + the version.txt bytes
		# (no login, no extra headers), written as the file's first line.
		if [ -s "${D}/suricata/version.txt" ]; then
			hash="$({ printf 'null\n{}\n'; cat "${D}/suricata/version.txt"; } | openssl md5 -r | cut -d' ' -f1)"
		else
			hash=""
		fi
		cnt=0
		for _f in "${D}"/suricata/rules/*.rules; do
			[ -f "${_f}" ] || continue
			_b="${_f##*/}"
			_t="${RD}/.${_b}.durg-new"
			_is_et=0; grep -qxF "${_b}" "${D}/suricata/et.list" 2>/dev/null && _is_et=1
			[ "${_is_et}" = "1" ] && [ "${SKIP_ET}" = "1" ] && continue
			if [ -n "${hash}" ] && [ "${_is_et}" = "1" ]; then
				{ printf '#@opnsense_download_hash:%s\n' "${hash}"; cat "${_f}"; } > "${_t}" || fail "cannot write ${_t}"
			else
				cat "${_f}" > "${_t}" || fail "cannot write ${_t}"
			fi
			chmod 0644 "${_t}"; mv -f "${_t}" "${RD}/${_b}" || fail "cannot install ${_b}"
			cnt=$((cnt + 1))
		done
		# dataset lists of the extra rule sets (loaded by the rules from this directory)
		for _f in "${D}"/suricata/rules/*.lst; do
			[ -f "${_f}" ] || continue
			_b="${_f##*/}"; _t="${RD}/.${_b}.durg-new"
			cat "${_f}" > "${_t}" || fail "cannot write ${_t}"
			chmod 0644 "${_t}"; mv -f "${_t}" "${RD}/${_b}" || fail "cannot install ${_b}"
		done
		[ "${cnt}" -gt 0 ] && DID_SURI=1
		note "Suricata: ${cnt} rule files installed in ${RD#${ROOT}} (ET version ${new_v:-none})"
	fi
fi

#DLPBEGIN
# ---- Suricata hash lists (filesha256) ------------------------------------
# They sit next to the rule files, under their own names (*.sha256), so they are
# never loaded as rules. Suricata finds them through default-rule-path
# (opnsense.rules); installRules.py copies them there again from rules/.
# A list that holds hashes is never replaced by one that holds none (a pack made
# for the rules only) unless --force is given; the old list is kept as .bak.
if [ -d "${D}/suricata/hashlists" ]; then
	HL1="${ROOT}/usr/local/etc/suricata/rules"
	HL2="${ROOT}/usr/local/etc/suricata/opnsense.rules"
	mkdir -p "${HL1}" "${HL2}" || fail "cannot create ${HL1} / ${HL2}"
	for _f in "${D}"/suricata/hashlists/*.sha256; do
		[ -f "${_f}" ] || continue
		_b="${_f##*/}"
		_nn="$(LC_ALL=C grep -cE '^[0-9A-Fa-f]{64}' "${_f}" || true)"; _nn="${_nn:-0}"
		_on=0
		[ -f "${HL1}/${_b}" ] && { _on="$(LC_ALL=C grep -cE '^[0-9A-Fa-f]{64}' "${HL1}/${_b}" || true)"; _on="${_on:-0}"; }
		if [ "${FORCE}" != "1" ] && [ "${_on}" -gt 0 ] && [ "${_nn}" -eq 0 ]; then
			say "hash list ${_b}: the installed list has ${_on} entries, the pack's has none - kept (use --force to replace it)"
			continue
		fi
		if [ "${_on}" -gt 0 ] && ! cmp -s "${_f}" "${HL1}/${_b}"; then
			cp -p "${HL1}/${_b}" "${HL1}/${_b}.bak" 2>/dev/null || true
		fi
		for _hd in "${HL1}" "${HL2}"; do
			_t="${_hd}/.${_b}.durg-new"
			cat "${_f}" > "${_t}" || fail "cannot write ${_t}"
			chmod 0644 "${_t}"; mv -f "${_t}" "${_hd}/${_b}" || fail "cannot install ${_b}"
		done
		DID_SURI=1
		note "Suricata hash list ${_b}: ${_nn} entries installed"
	done
fi

#DLPEND
# ---- ClamAV databases ----------------------------------------------------
cvd_ver() { [ -f "$1" ] && head -c 512 "$1" | tr -d '\000' | cut -d: -f3; }
if [ -d "${D}/clamav" ]; then
	CD="${ROOT}/var/db/clamav"
	mkdir -p "${CD}" || fail "cannot create ${CD}"
	for _f in "${D}"/clamav/*.cvd; do
		[ -f "${_f}" ] || continue
		_b="${_f##*/}"; _n="${_b%.cvd}"
		head -c 10 "${_f}" | grep -q '^ClamAV-VDB' || fail "${_b}: not a ClamAV database"
		pv="$(cvd_ver "${_f}")"; isnum "${pv}" || fail "${_b}: unreadable version"
		# freshclam turns NAME.cvd into NAME.cld after an incremental update: the
		# installed version is the higher of the two.
		iv=0
		for _e in cvd cld; do
			_x="$(cvd_ver "${CD}/${_n}.${_e}")"
			isnum "${_x}" && [ "${_x}" -gt "${iv}" ] && iv="${_x}"
		done
		if [ "${FORCE}" != "1" ] && [ "${iv}" -ge "${pv}" ]; then
			say "ClamAV ${_n}: installed version ${iv} is not older than the pack's ${pv} - kept"
			continue
		fi
		_t="${CD}/.${_b}.durg-new"
		cat "${_f}" > "${_t}" || fail "cannot write ${_t}"
		chmod 0644 "${_t}"
		if [ -z "${ROOT}" ] && id clamav >/dev/null 2>&1; then
			chown clamav:clamav "${_t}" 2>/dev/null || true
		fi
		mv -f "${_t}" "${CD}/${_b}" || fail "cannot install ${_b}"
		rm -f "${CD}/${_n}.cld"
		DID_CLAM=1
		note "ClamAV ${_n}: ${iv} -> ${pv}"
	done
	#DLPBEGIN
	# DURG-FW signature files (YARA): freshclam only manages the databases it
	# downloads (main, daily, bytecode and its own custom URLs) and leaves other
	# files in this directory alone; clamd loads every file it recognises here.
	for _f in "${D}"/clamav/*.yar "${D}"/clamav/*.yara; do
		[ -f "${_f}" ] || continue
		_b="${_f##*/}"
		head -c 10 "${_f}" | grep -q '^ClamAV-VDB' && fail "${_b}: a ClamAV database, not a signature source file"
		if [ -f "${CD}/${_b}" ] && cmp -s "${_f}" "${CD}/${_b}"; then
			say "ClamAV ${_b}: already installed, unchanged"
			continue
		fi
		_t="${CD}/.${_b}.durg-new"
		cat "${_f}" > "${_t}" || fail "cannot write ${_t}"
		chmod 0644 "${_t}"
		if [ -z "${ROOT}" ] && id clamav >/dev/null 2>&1; then
			chown clamav:clamav "${_t}" 2>/dev/null || true
		fi
		mv -f "${_t}" "${CD}/${_b}" || fail "cannot install ${_b}"
		DID_CLAM=1
		note "ClamAV signature file ${_b} installed in ${CD#${ROOT}}"
	done
	#DLPEND
fi

# ---- kit .51: rule library (read-only copy of every shipped rule file) ----------
# Suricata loads only the ENABLED rule sets (installRules.py); a set switched off is never deleted from the
# rules folder and can be switched on again from here without a download (air-gapped units).
if [ -d "${ROOT}/usr/local/etc/suricata/rules" ]; then
	LIB="${ROOT}/usr/local/share/durg/rules-library"
	mkdir -p "${LIB}" || fail "cannot create ${LIB}"
	for _f in "${ROOT}/usr/local/etc/suricata/rules"/*.rules "${ROOT}/usr/local/etc/suricata/rules"/*.lst; do
		[ -f "${_f}" ] || continue
		_b="${_f##*/}"
		cmp -s "${_f}" "${LIB}/${_b}" 2>/dev/null && continue
		cat "${_f}" > "${LIB}/.${_b}.durg-new" && chmod 0444 "${LIB}/.${_b}.durg-new" && mv -f "${LIB}/.${_b}.durg-new" "${LIB}/${_b}" \
			|| fail "cannot copy ${_b} to the rule library"
	done
	note "rule library: $(ls "${LIB}" | wc -l | tr -d ' ') files in ${LIB#${ROOT}}"
fi

# ---- what is installed (read by durg-verify.sh and by people) ------------
mkdir -p "${INFO_DIR}" || fail "cannot create ${INFO_DIR}"
# kit 133: a file list in the record names every file of that kind that is installed: the files the record named
# before (an earlier pack or the image) plus the files of this pack, each only while it is still on disk. A pack
# never deletes files, so a pack without abuse.ch, community, extra or local rules leaves those lists as they were.
_inst() {   # KEY PACKLIST DIR -> the KEY=... line, or nothing when no such file is installed
	_l="$( { [ -f "${INFO}" ] && sed -n "s/^$1=//p" "${INFO}" | head -n 1 | tr ' ' '\n'; [ -s "$2" ] && cat "$2"; } \
		| grep -v '^$' | awk '!seen[$0]++' | while IFS= read -r _x; do [ -s "$3/${_x}" ] && printf '%s ' "${_x}"; done | sed 's/ $//')"
	[ -z "${_l}" ] || echo "$1=${_l}"
}
_RD="${ROOT}/usr/local/etc/suricata/rules"
# the ET lines describe the ET files that are installed: a pack without ET, or
# with an older ET than the installed one, leaves them as they were
_et_keep=0
{ [ "${SKIP_ET:-0}" = "1" ] || [ ! -s "${D}/suricata/et.list" ]; } && _et_keep=1
{
	if [ "${_et_keep}" = "1" ]; then
		grep -vE '^(suricata_version|suricata_(list|local_list|abuse_list|community_list|extra_list|extra_data|hashlist_files)|clamav_yara_files)=' "${D}/PACK-INFO" 2>/dev/null
		[ -f "${INFO}" ] && grep -E '^(suricata_version|suricata_list)=' "${INFO}"
	else
		grep -vE '^(suricata_(local_list|abuse_list|community_list|extra_list|extra_data|hashlist_files)|clamav_yara_files)=' "${D}/PACK-INFO" 2>/dev/null
	fi
	echo "installed=$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
	echo "installed_by=$( [ -n "${ROOT}" ] && echo build || echo sigload )"
	[ "${_et_keep}" = "0" ] && [ -s "${D}/suricata/et.list" ] && echo "suricata_list=$(tr '\n' ' ' < "${D}/suricata/et.list" | sed 's/ $//')"
	_inst suricata_local_list "${D}/suricata/local.list" "${_RD}"
	_inst suricata_abuse_list "${D}/suricata/abuse.list" "${_RD}"
	_inst suricata_community_list "${D}/suricata/community.list" "${_RD}"
	_inst suricata_extra_list "${D}/suricata/extra.list" "${_RD}"
	_inst suricata_extra_data "${D}/suricata/extra-data.list" "${_RD}"
	#DLPBEGIN
	_inst suricata_hashlist_files "${D}/suricata/hashlist.list" "${_RD}"
	_inst clamav_yara_files "${D}/clamav/yara.list" "${ROOT}/var/db/clamav"
	#DLPEND
	true
} > "${INFO}.new" && mv -f "${INFO}.new" "${INFO}" || fail "cannot write ${INFO}"
chmod 0644 "${INFO}"

# ---- tell the running services ---------------------------------------------
if [ "${RELOAD}" = "1" ]; then
	if [ "${DID_SURI}" = "1" ]; then
		if [ -x /usr/local/opnsense/scripts/suricata/installRules.py ]; then
			/usr/local/opnsense/scripts/suricata/installRules.py >/dev/null 2>&1 \
				&& note "Suricata: rules installed into opnsense.rules" \
				|| say "WARNING: installRules.py failed - open Services: Intrusion Detection and press Apply"
		fi
		if pgrep -x suricata >/dev/null 2>&1; then
			pkill -USR2 suricata && note "Suricata: reloading rules (live, no restart)"
		fi
	fi
	if [ "${DID_CLAM}" = "1" ] && pgrep -x clamd >/dev/null 2>&1; then
		pkill -USR2 clamd && note "ClamAV: reloading databases"
	fi
fi
note "done"
exit 0
SIGLOAD
	# The hash-list and YARA handling belongs to the DLP kit: without DLP_RULES/DLP_CLAMAV the
	# shipped loader is exactly what it was before (the marked blocks are cut out); with either,
	# only the marker lines are removed.
	if [ "${DLP_RULES}" = "1" ] || [ "${DLP_CLAMAV}" = "1" ]; then _dlp_keep=1; else _dlp_keep=0; fi
	LC_ALL=C awk -v keep="${_dlp_keep}" '
		/^[ \t]*#DLPBEGIN$/ { if (keep == 0) skip = 1; next }
		/^[ \t]*#DLPEND$/   { skip = 0; next }
		!skip { print }' "${_sdir}/sigload.sh" > "${_sdir}/sigload.sh.durg" \
		&& mv "${_sdir}/sigload.sh.durg" "${_sdir}/sigload.sh" \
		|| die $LINENO "cannot prepare sigload.sh"
	run $LINENO chmod 0755 "${_sdir}/sigload.sh"
	cat > "${_sact}/actions_durgsig.conf" <<'ACT'
[load]
command:/usr/local/opnsense/scripts/durg/sigload.sh
parameters:%s
type:script_output
message:Loading signature pack %s
description:DURG-FW load a signature pack (Suricata rules, ClamAV databases)
ACT
	NEW_FILES=$((NEW_FILES + 2))
	log "  loader: ${_sdir#${COREDIR}/}/sigload.sh, configd action 'durgsig load'"

	# ---- a mirror of your own for the Suricata rules
	if [ -n "${SURICATA_MIRROR_URL}" ]; then
		apply_edit "${_etx}" 1 "<location url=\"${_et_loc}\"" "<location url=\"${SURICATA_MIRROR_URL}emerging.rules.tar.gz\"" \
			"  et-open.xml: archive now downloaded from ${SURICATA_MIRROR_URL}" "et-open.xml: location line not found exactly once" \
			|| die $LINENO "et-open.xml: cannot point the archive at SURICATA_MIRROR_URL"
		apply_edit "${_etx}" 1 "<version url=\"${_et_ver}\"" "<version url=\"${SURICATA_MIRROR_URL}version.txt\"" \
			"  et-open.xml: version file now read from ${SURICATA_MIRROR_URL}" "et-open.xml: version line not found exactly once" \
			|| die $LINENO "et-open.xml: cannot point the version file at SURICATA_MIRROR_URL"
	fi

	# ---- abuse.ch and community rule sets: the file table comes from durg-sigpack.sh;
	# every file must be one OPNsense knows (else the rule updater would delete it)
	_ssx="${_mdir}/sslbl.xml"; _opx="${_mdir}/opnsense.xml"
	_sp_tab=""
	if [ "${BUNDLE_SURICATA}" = "1" ] && { [ "${BUNDLE_ABUSE_CH}" != "none" ] || [ "${BUNDLE_COMMUNITY}" != "none" ]; }; then
		[ -f "${SIGPACK_SCRIPT}" ] || die $LINENO "${SIGPACK_SCRIPT} not found - put durg-sigpack.sh next to this script"
		_sp_tab="$(sh "${SIGPACK_SCRIPT}" --list-sets)" || die $LINENO "durg-sigpack.sh --list-sets failed (is durg-sigpack.sh the same kit version?)"
		if [ "${BUNDLE_ABUSE_CH}" != "none" ]; then
			[ -f "${_ssx}" ] || die $LINENO "${_ssx#${COREDIR}/} not found in core (upstream layout changed)"
			for _a in ${BUNDLE_ABUSE_CH}; do
				_row="$(printf '%s\n' "${_sp_tab}" | grep "^abuse|${_a}|" || true)"
				[ -n "${_row}" ] || die $LINENO "durg-sigpack.sh does not know the abuse.ch set '${_a}'"
				_url="$(printf '%s' "${_row}" | cut -d'|' -f3)"; _fn="$(printf '%s' "${_row}" | cut -d'|' -f4)"
				grep -qF ">${_fn}</file>" "${_ssx}" \
					|| die $LINENO "sslbl.xml does not list ${_fn} - the rule updater would remove the bundled file; the set names changed upstream"
				grep -qF "url=\"${_url}\"" "${_ssx}" \
					|| warn "this core's sslbl.xml names a different download URL for ${_fn} than durg-sigpack.sh ($(awk -v fn="${_fn}" '/[ \t]url="[^"]*"/ { if (match($0, /[ \t]url="[^"]*"/)) last = substr($0, RSTART + 6, RLENGTH - 7) } index($0, ">" fn "</file>") { print last; exit }' "${_ssx}")) - the bundle is fetched with sigpack's URL, but later updates on the unit use the one in the core"
			done
		fi
		if [ "${BUNDLE_COMMUNITY}" != "none" ]; then
			[ -f "${_opx}" ] || die $LINENO "${_opx#${COREDIR}/} not found in core (upstream layout changed)"
			_crow="$(printf '%s\n' "${_sp_tab}" | grep '^community|' | head -n 1)"
			for _fn in $(printf '%s' "${_crow}" | cut -d'|' -f3); do
				grep -qF ">${_fn}</file>" "${_opx}" \
					|| die $LINENO "opnsense.xml does not list ${_fn} - the rule updater would remove the bundled file; the set names changed upstream"
			done
		fi
	fi
	# ---- extra rule sets from archives: their OPNsense metadata (from the content
	# plugins) goes into the core, so the rule manager lists the files and keeps them
	_xsets=""
	if [ "${BUNDLE_SURICATA}" = "1" ]; then
		for _x in ${BUNDLE_EXTRA_RULESETS}; do [ "${_x}" = "none" ] || _xsets="${_xsets:+${_xsets} }${_x}"; done
	fi
	for _x in ${_xsets}; do
		if [ "${_x}" = "agentic" ]; then
			# kit 142: no content plugin exists - the metadata is written here; updates come from your mirror
			# (or as DURG-CMS signature packs); the bundled file is the pinned release v2.16.0
			cat > "${_mdir}/threatdefence-agentic.xml" <<AGXML
<?xml version="1.0" encoding="utf-8"?>
<ruleset documentation_url="https://github.com/ThreatDefence/agentic-attack-detections">
  <location url="https://${PKG_MIRROR_HOST}/rules/" prefix="threatdefence"/>
  <files>
    <file description="AI agent attack frameworks (ThreatDefence, MIT)">agentic-attack-detections.rules</file>
  </files>
</ruleset>
AGXML
			echo "${_mdir}/threatdefence-agentic.xml" >> "${CACHE_DIR}/core-modified.txt"
			NEW_FILES=$((NEW_FILES + 1))
			log "  agentic: metadata threatdefence-agentic.xml written (updates: https://${PKG_MIRROR_HOST}/rules/agentic-attack-detections.rules)"
			continue
		fi
		case "${_x}" in
		ptopen)       _xsrc="${PLUGINSDIR}/security/intrusion-detection-content-pt-open/src/opnsense/scripts/suricata/metadata/rules/pt-open.xml" ;;
		antiphishing) _xsrc="${PLUGINSDIR}/security/intrusion-detection-content-at-antiphishing/src/opnsense/scripts/suricata/metadata/rules/julioliraup-antiphing.xml" ;;
		esac
		[ -f "${_xsrc}" ] || die $LINENO "${_xsrc#${PLUGINSDIR}/} not found - the plugins checkout has no metadata for ${_x}"
		run $LINENO cp -f "${_xsrc}" "${_mdir}/${_xsrc##*/}"
		echo "${_mdir}/${_xsrc##*/}" >> "${CACHE_DIR}/core-modified.txt"
		NEW_FILES=$((NEW_FILES + 1))
		if [ "${_x}" = "ptopen" ]; then
			# the old host uses the Russian Trusted CA and only redirects to ptrules.com
			apply_edit "${_mdir}/pt-open.xml" 1 \
				'url="https://rules.ptsecurity.com/files/ptopen.rules.tar.gz"' \
				'url="https://ptrules.com/files/ptopen.rules.tar.gz"' \
				"  pt-open.xml: downloads from ptrules.com" "pt-open.xml: download URL not found exactly once" \
				|| warn "pt-open.xml: download URL changed upstream - check it"
		fi
		log "  ${_x}: metadata ${_xsrc##*/} added to the core rule-set list"
	done
	# ---- a mirror of your own for the abuse.ch / community files
	if [ -n "${RULES_MIRROR_URL}" ] && [ -n "${_sp_tab}" ]; then
		if [ "${BUNDLE_ABUSE_CH}" != "none" ]; then
			for _a in ${BUNDLE_ABUSE_CH}; do
				_row="$(printf '%s\n' "${_sp_tab}" | grep "^abuse|${_a}|")"
				_fn="$(printf '%s' "${_row}" | cut -d'|' -f4)"
				# the URL this core's sslbl.xml really names for the file (26.7.x and
				# later differ: URLhaus/ThreatFox moved behind an Auth-Key)
				_url="$(awk -v fn="${_fn}" '/[ \t]url="[^"]*"/ { if (match($0, /[ \t]url="[^"]*"/)) last = substr($0, RSTART + 6, RLENGTH - 7) } index($0, ">" fn "</file>") { print last; exit }' "${_ssx}")"
				[ -n "${_url}" ] || die $LINENO "sslbl.xml: no download URL found for ${_fn}"
				apply_edit "${_ssx}" 1 "url=\"${_url}\"" "url=\"${RULES_MIRROR_URL}${_fn}\"" \
					"  sslbl.xml: ${_fn} now downloaded from ${RULES_MIRROR_URL}" "sslbl.xml: the URL of ${_fn} not found exactly once" \
					|| die $LINENO "sslbl.xml: cannot point ${_fn} at RULES_MIRROR_URL"
			done
		fi
		if [ "${BUNDLE_COMMUNITY}" != "none" ]; then
			apply_edit "${_opx}" 1 '<location url="https://rulesets.opnsense.org/suricata/"' "<location url=\"${RULES_MIRROR_URL}\"" \
				"  opnsense.xml: application-detection rules now downloaded from ${RULES_MIRROR_URL}" "opnsense.xml: location line not found exactly once" \
				|| die $LINENO "opnsense.xml: cannot point the rule files at RULES_MIRROR_URL"
		fi
	fi

	# ---- which Suricata rule files
	_sp_sets="default"; _sp_avail=""
	_et_names="$(sed -n 's|.*>\([A-Za-z0-9._-]*\.rules\)</file>.*|\1|p' "${_etx}")"
	case "${SURICATA_RULESETS}" in
	default) ;;
	all)     _sp_sets="$(printf '%s\n' "${_et_names}" | tr '\n' ' ')"
	         _sp_avail=" --rulesets-available" ;;   # et-open.xml may list files ET no longer ships
	*)       _sp_sets="${SURICATA_RULESETS}" ;;
	esac
	_sp_args="--out ${SIGBUNDLE_DIR} --suricata-url ${_et_base} --clamav-fallback ${CACHE_DIR}/clamav-last --abuse-fallback ${CACHE_DIR}/abusech-last"
	[ -z "${SIGNATURE_SRC_DIR}" ] || _sp_args="${_sp_args} --src ${SIGNATURE_SRC_DIR}"
	if [ "${BUNDLE_SURICATA}" = "1" ]; then
		SIGBUNDLE_SURI=1
		_sp_args="${_sp_args} --abuse-ch $(printf '%s' "${BUNDLE_ABUSE_CH}" | tr ' ' ',') --community ${BUNDLE_COMMUNITY}"
		[ -z "${ABUSE_CH_TOKEN_FILE}" ] || _sp_args="${_sp_args} --abuse-token-file ${ABUSE_CH_TOKEN_FILE}"
		[ -z "${_xsets}" ] || _sp_args="${_sp_args} --extra $(printf '%s' "${_xsets}" | tr ' ' ',')"
		[ -z "${_xsets}" ] || [ -z "${EXTRA_RULESETS_DIR}" ] || _sp_args="${_sp_args} --extra-dir ${EXTRA_RULESETS_DIR}"
	else
		_sp_args="${_sp_args} --no-suricata"
	fi
	# ---- ClamAV only when its plugin is part of this image
	case " ${EXTRA_PLUGINS} " in
	*" os-clamav "*) _have_clam=1 ;;
	*)               _have_clam=0 ;;
	esac
	if [ "${BUNDLE_CLAMAV}" = "1" ] && [ "${_have_clam}" = "1" ]; then
		SIGBUNDLE_CLAM=1
		# the build fetches from the official network (or SIGNATURE_SRC_DIR); the
		# mirror setting only decides where the FIREWALLS update from
	else
		_sp_args="${_sp_args} --no-clamav"
		[ "${BUNDLE_CLAMAV}" != "1" ] || warn "BUNDLE_CLAMAV=1 but os-clamav is not in EXTRA_PLUGINS - the ClamAV databases are not bundled"
	fi
	if [ "${DPI_APPCONTROL}" = "1" ]; then
		_sp_args="${_sp_args} --add-rules ${LOGO_SOURCE_DIR}/dpi/${DPI_RULES_FILE}"
		[ "${DPI_NDPI}" != "1" ] || _sp_args="${_sp_args} --add-rules ${LOGO_SOURCE_DIR}/dpi/${DPI_NDPI_RULES_FILE}"
	fi
	# the DLP rules, their hash list and the ClamAV markings: the checked copies staged in CACHE_DIR/dlp
	if [ "${DLP_RULES}" = "1" ]; then
		_sp_args="${_sp_args} --add-rules ${DLP_STAGE}/${DLP_RULES_FILE} --add-hashlist ${DLP_STAGE}/${DLP_HASHLIST_FILE}"
	fi
	if [ "${DLP_CLAMAV}" = "1" ]; then
		_sp_args="${_sp_args} --add-yara ${DLP_STAGE}/${DLP_YARA_FILE}"
	fi

	if [ "${SIGBUNDLE_SURI}" = "0" ] && [ "${SIGBUNDLE_CLAM}" = "0" ] && [ "${DPI_APPCONTROL}" != "1" ] && [ "${DLP_RULES}" != "1" ] && [ "${DLP_CLAMAV}" != "1" ]; then
		warn "BUNDLE_SIGNATURES=1 but there is nothing to bundle (Suricata off, no os-clamav, no application-control rules)"
	else
		[ -f "${SIGPACK_SCRIPT}" ] || die $LINENO "${SIGPACK_SCRIPT} not found - put durg-sigpack.sh next to this script"
		_sp_rc=0
		# shellcheck disable=SC2086
		if [ "${SIGBUNDLE_SURI}" = "1" ]; then
			sh "${SIGPACK_SCRIPT}" ${_sp_args}${_sp_avail} --rulesets "${_sp_sets}" || _sp_rc=$?
		else
			sh "${SIGPACK_SCRIPT}" ${_sp_args} || _sp_rc=$?
		fi
		if [ "${_sp_rc}" != "0" ]; then
			if [ "${SIGNATURES_REQUIRED}" = "1" ]; then
				die $LINENO "could not fetch/verify the signatures (durg-sigpack.sh exit ${_sp_rc}). Fix the network (the build host needs https access to $(printf '%s' "${_et_base}" | cut -d/ -f3) and database.clamav.net), supply SIGNATURE_SRC_DIR, or set SIGNATURES_REQUIRED=0 to build without them"
			fi
			warn "signatures NOT bundled (SIGNATURES_REQUIRED=0): this image starts with no Suricata rules and no ClamAV databases"
			SIGBUNDLE_SURI=0; SIGBUNDLE_CLAM=0
		else
			SIGBUNDLE_ON=1
			# the last verified ClamAV databases: used if a later build hits a rate limit (429) or an outage
			if ls "${SIGBUNDLE_DIR}/pack/clamav/"*.cvd >/dev/null 2>&1; then
				mkdir -p "${CACHE_DIR}/clamav-last" && cp -p "${SIGBUNDLE_DIR}/pack/clamav/"*.cvd "${CACHE_DIR}/clamav-last/" \
					|| warn "could not keep a copy of the ClamAV databases in ${CACHE_DIR}/clamav-last"
			fi
			# the same for the abuse.ch lists (their export API has cut transfers short, 2026-11-26)
			if ls "${SIGBUNDLE_DIR}/pack/suricata/rules/"abuse.ch.*.rules >/dev/null 2>&1; then
				mkdir -p "${CACHE_DIR}/abusech-last" && cp -p "${SIGBUNDLE_DIR}/pack/suricata/rules/"abuse.ch.*.rules "${CACHE_DIR}/abusech-last/" \
					|| warn "could not keep a copy of the abuse.ch lists in ${CACHE_DIR}/abusech-last"
			fi
			grep -q '_fallback=' "${SIGBUNDLE_DIR}/pack/PACK-INFO" 2>/dev/null \
				&& warn "ClamAV databases from the last verified copy (download refused, see above); the unit updates them itself"
		fi
	fi
fi

if [ "${SIGBUNDLE_ON}" = "1" ]; then
	_pk="${SIGBUNDLE_DIR}/pack"
	# every bundled rule file must be one OPNsense knows (else the rule updater would delete it)
	_ids_files=""
	if [ -s "${_pk}/suricata/et.list" ]; then
		while IFS= read -r _rf; do
			printf '%s\n' "${_et_names}" | grep -qxF "${_rf}" \
				|| die $LINENO "bundled rule file ${_rf} is not listed in et-open.xml - the rule updater would remove it; choose names from that file"
			_ids_files="${_ids_files} ${_rf}"
		done < "${_pk}/suricata/et.list"
	fi
	if [ -s "${_pk}/suricata/local.list" ]; then
		while IFS= read -r _rf; do
			_ids_files="${_ids_files} ${_rf}"
		done < "${_pk}/suricata/local.list"
	fi
	# abuse.ch / community files: kept by the rule updater only while they are enabled
	for _lst in abuse:sslbl.xml community:opnsense.xml; do
		_lf="${_pk}/suricata/${_lst%%:*}.list"; _lx="${_mdir}/${_lst#*:}"
		[ -s "${_lf}" ] || continue
		while IFS= read -r _rf; do
			grep -qF ">${_rf}</file>" "${_lx}" \
				|| die $LINENO "bundled rule file ${_rf} is not listed in ${_lst#*:} - the rule updater would remove it"
			_ids_files="${_ids_files} ${_rf}"
		done < "${_lf}"
	done
	# extra rule sets: each rule file must be in a metadata file of the core
	if [ -s "${_pk}/suricata/extra.list" ]; then
		while IFS= read -r _rf; do
			grep -qF ">${_rf}</file>" "${_mdir}"/*.xml \
				|| die $LINENO "bundled rule file ${_rf} is not listed in any rule-set metadata of the core - the rule updater would remove it"
			_ids_files="${_ids_files} ${_rf}"
		done < "${_pk}/suricata/extra.list"
	fi
	# ---- seed the rule-set selection, so the bundled files are the ones the updater keeps
	if [ -n "${_ids_files}" ]; then
		_ids_ver="$(sed -n 's|.*<version>\(.*\)</version>.*|\1|p' "${COREDIR}/src/opnsense/mvc/app/models/OPNsense/IDS/IDS.xml" | head -n 1)"
		printf '%s' "${_ids_ver}" | grep -qE '^[0-9]+(\.[0-9]+)*$' || die $LINENO "IDS model version not readable (got '${_ids_ver}')"
		_ids_xml="<IDS version=\"${_ids_ver}\"><files>"
		for _rf in ${_ids_files}; do
			_h="$(printf 'durg-ids-%s' "${_rf}" | openssl md5 -r | cut -d' ' -f1)"
			_u="$(printf '%s' "${_h}" | cut -c1-8)-$(printf '%s' "${_h}" | cut -c9-12)-4$(printf '%s' "${_h}" | cut -c14-16)-8$(printf '%s' "${_h}" | cut -c18-20)-$(printf '%s' "${_h}" | cut -c21-32)"
			_ids_xml="${_ids_xml}<file uuid=\"${_u}\"><filename>${_rf}</filename><enabled>1</enabled></file>"
		done
		_dlp_pol_xml=""
		if [ "${DLP_RULES}" = "1" ]; then
			# The DLP rules are SELECTABLE but not ENABLED: every *.rules file in the rules folder is loaded
			# whenever intrusion detection runs, and a rule-set that is not ticked is deleted by the next
			# rule download. So the file stays ticked and a policy switches all its rules off. An operator
			# enables them by switching this policy off (Services: Intrusion Detection: Policy).
			printf '%s\n' ${_ids_files} | grep -qxF "${DLP_RULES_FILE}" \
				|| die $LINENO "${DLP_RULES_FILE} is not part of the signature bundle (durg-sigpack.sh did not list it)"
			_h="$(printf 'durg-ids-%s' "${DLP_RULES_FILE}" | openssl md5 -r | cut -d' ' -f1)"
			_dlp_fu="$(printf '%s' "${_h}" | cut -c1-8)-$(printf '%s' "${_h}" | cut -c9-12)-4$(printf '%s' "${_h}" | cut -c14-16)-8$(printf '%s' "${_h}" | cut -c18-20)-$(printf '%s' "${_h}" | cut -c21-32)"
			_h="$(printf 'durg-ids-policy-%s' "${DLP_RULES_FILE}" | openssl md5 -r | cut -d' ' -f1)"
			_dlp_pu="$(printf '%s' "${_h}" | cut -c1-8)-$(printf '%s' "${_h}" | cut -c9-12)-4$(printf '%s' "${_h}" | cut -c14-16)-8$(printf '%s' "${_h}" | cut -c18-20)-$(printf '%s' "${_h}" | cut -c21-32)"
			_dlp_pol_xml="<policies><policy uuid=\"${_dlp_pu}\"><enabled>1</enabled><prio>900</prio><rulesets>${_dlp_fu}</rulesets><new_action>disable</new_action><description>DURG-FW DLP (shipped disabled)</description></policy></policies>"
			DLP_POLICY_SEEDED=1
		fi
		_ids_xml="${_ids_xml}</files>${_dlp_pol_xml}</IDS>"
		sample_seed $LINENO '<IDS version=' '<OPNsense>' "${_ids_xml}" \
			"Suricata rule sets: $(printf '%s\n' ${_ids_files} | wc -l | tr -d ' ') files enabled (intrusion detection itself stays OFF until you switch it on)$( [ "${DLP_POLICY_SEEDED}" = "1" ] && echo "; the DLP rules are switched off by the policy 'DURG-FW DLP (shipped disabled)'" )"
	fi
	# ---- ClamAV: where the firewalls update from
	if [ "${SIGBUNDLE_CLAM}" = "1" ] && { [ -n "${CLAMAV_MIRROR}" ] || [ "${CLAMAV_FRESHCLAM}" = "1" ]; }; then
		_clx="${PLUGINSDIR}/security/clamav/src/opnsense/mvc/app/models/OPNsense/ClamAV/General.xml"
		[ -f "${_clx}" ] || die $LINENO "${_clx} not found - the plugins checkout has no os-clamav"
		_cl_ver="$(sed -n 's|.*<version>\(.*\)</version>.*|\1|p' "${_clx}" | head -n 1)"
		printf '%s' "${_cl_ver}" | grep -qE '^[0-9]+(\.[0-9]+)*$' || die $LINENO "ClamAV model version not readable (got '${_cl_ver}')"
		grep -q '<fc_databasemirror ' "${_clx}" && grep -q '<fc_enabled ' "${_clx}" \
			|| die $LINENO "the ClamAV model has no fc_databasemirror/fc_enabled field (plugin changed)"
		_cl_xml="<clamav><general version=\"${_cl_ver}\">"
		[ -z "${CLAMAV_MIRROR}" ] || _cl_xml="${_cl_xml}<fc_databasemirror>${CLAMAV_MIRROR}</fc_databasemirror>"
		[ "${CLAMAV_FRESHCLAM}" != "1" ] || _cl_xml="${_cl_xml}<fc_enabled>1</fc_enabled>"
		_cl_xml="${_cl_xml}</general></clamav>"
		sample_seed $LINENO '<clamav><general version=' '<OPNsense>' "${_cl_xml}" \
			"ClamAV updates: mirror '${CLAMAV_MIRROR:-database.clamav.net}', freshclam $( [ "${CLAMAV_FRESHCLAM}" = "1" ] && echo on || echo off )"
	fi
	# ---- files for your own mirror, and the record that goes into the release
	if [ -n "${SURICATA_MIRROR_URL}" ] && [ "${SIGBUNDLE_SURI}" = "1" ]; then
		run $LINENO mkdir -p "${CACHE_DIR}/publish/suricata"
		run $LINENO cp -f "${SIGBUNDLE_DIR}/raw/emerging.rules.tar.gz" "${SIGBUNDLE_DIR}/raw/version.txt" "${CACHE_DIR}/publish/suricata/"
		warn "Publish ${CACHE_DIR}/publish/suricata/ at ${SURICATA_MIRROR_URL} (emerging.rules.tar.gz + version.txt)"
	fi
	if [ -n "${RULES_MIRROR_URL}" ] && [ "${SIGBUNDLE_SURI}" = "1" ] && [ -n "${_sp_tab}" ]; then
		# publish/rules/ is shared with the application-control (and DLP) files that
		# earlier steps put there: add to it, never clear it
		run $LINENO mkdir -p "${CACHE_DIR}/publish/rules"
		for _lst in abuse community; do
			[ -s "${_pk}/suricata/${_lst}.list" ] || continue
			while IFS= read -r _rf; do
				run $LINENO cp -f "${SIGBUNDLE_DIR}/raw/${_rf}" "${CACHE_DIR}/publish/rules/${_rf}"
			done < "${_pk}/suricata/${_lst}.list"
		done
		warn "Publish ${CACHE_DIR}/publish/rules/ at ${RULES_MIRROR_URL} (abuse.ch and community rule files, under these names); refresh with durg-sigpack.sh"
	fi
	if [ -n "${CLAMAV_MIRROR}" ] && [ "${SIGBUNDLE_CLAM}" = "1" ]; then
		run $LINENO mkdir -p "${CACHE_DIR}/publish/clamav"
		run $LINENO cp -f "${SIGBUNDLE_DIR}/raw/main.cvd" "${SIGBUNDLE_DIR}/raw/daily.cvd" "${SIGBUNDLE_DIR}/raw/bytecode.cvd" "${CACHE_DIR}/publish/clamav/"
		warn "Publish ${CACHE_DIR}/publish/clamav/ at ${CLAMAV_MIRROR} (main.cvd, daily.cvd, bytecode.cvd); keep it fresh with durg-sigpack.sh"
	fi
	log "Signature bundle: $(tr '\n' ' ' < "${_pk}/PACK-INFO" | sed 's/created=[^ ]* //')"
	trace ""
	trace "== SIGNATURE BUNDLE =="
	trace "$(cat "${_pk}/PACK-INFO")"
fi

# =====================================================================
# SURICATA JA4 (kit .30)
# =====================================================================
# Upstream's template already asks Suricata to COMPUTE JA3 and JA4 for every TLS
# flow (app-layer tls: ja3-fingerprints / ja4-fingerprints), but writes JA4 to
# the eve "tls" event only when "extended" is ticked or "ja4" is picked in the
# custom field list. This makes the eve output always carry it, so the logs
# (and anything reading them: SIEM, the dashboard) have the fingerprint without
# an operator having to find the option. Needs Suricata 7.0.3 or newer.
if [ "${SURICATA_JA4}" = "1" ]; then
	step "Suricata: JA4 TLS fingerprints"
	_syaml="${COREDIR}/src/opnsense/service/templates/OPNsense/IDS/suricata.yaml"
	[ -f "${_syaml}" ] || die $LINENO "${_syaml#${COREDIR}/} not found (upstream layout changed)"
	_ja4_old="            ja4: {{ 'on' if not helpers.empty('OPNsense.IDS.general.eveLog.tls.extended') or 'ja4' in tls_custom.split(',') else 'off' }}"
	if grep -qE '^[[:space:]]+ja4: on[[:space:]]*$' "${_syaml}"; then
		log "  eve tls event: ja4 already always on"
	else
		replace_exact "${_syaml}" 1 "${_ja4_old}" "            ja4: on" \
			|| die $LINENO "suricata.yaml: the eve tls 'ja4:' line was not found exactly once (upstream changed)"
		log "  eve tls event: ja4: on (was: only with 'extended' or a custom ja4 field)"
	fi
	if grep -qE '^[[:space:]]+ja4-fingerprints: yes[[:space:]]*$' "${_syaml}"; then
		log "  app-layer tls: ja4-fingerprints: yes (computed for every TLS flow)"
	elif grep -qE '^[[:space:]]+ja4-fingerprints:' "${_syaml}" && [ "$(grep -cE '^[[:space:]]+ja4-fingerprints:' "${_syaml}")" = "1" ]; then
		run $LINENO sed -i '' -E 's/^([[:space:]]+)ja4-fingerprints:.*/\1ja4-fingerprints: yes/' "${_syaml}"
		log "  app-layer tls: ja4-fingerprints set to yes"
	else
		die $LINENO "suricata.yaml has no single app-layer 'ja4-fingerprints:' line (upstream changed) - add 'ja4-fingerprints: yes' under app-layer: protocols: tls: by hand"
	fi
	[ "${DPI_APPCONTROL}" != "1" ] || log "  application control and ja4.hash rules can now use the same fingerprints"
fi

step "Legal notices (separate file, not shown in the GUI)"
# BSD-2-Clause asks binary redistributions to reproduce the copyright
# notice and licence "in the documentation and/or other materials provided
# with the distribution". This file does that: it is part of the core
# package (every installed firewall has it) and is copied next to the ISO.
# VERIFY: core installs src/opnsense/* under /usr/local/opnsense/.
run $LINENO mkdir -p "${COREDIR}/$(dirname "${LEGAL_REL}")"
write_legal_notices $LINENO "${COREDIR}/${LEGAL_REL}"
NEW_FILES=$((NEW_FILES + 1))
log "On the firewall: ${LEGAL_TARGET}"
if [ "${DPI_APPCONTROL}" = "1" ]; then
	{
		printf '\n'
		printf '%s\n' "==============================================================================="
		printf '%s\n' "Deep packet inspection components"
		printf '%s\n' "==============================================================================="
		printf '%s\n' "Suricata - Copyright (C) Open Information Security Foundation (OISF),"
		printf '%s\n' "https://suricata.io - GNU General Public License, version 2."
		if [ "${DPI_NDPI}" = "1" ]; then
			printf '\n'
			printf '%s\n' "nDPI(R) - Copyright (C) ntop, https://www.ntop.org - GNU Lesser General"
			printf '%s\n' "Public License, version 3. nDPI ${DPI_NDPI_VERSION} is built into the Suricata nDPI"
			printf '%s\n' "plugin (${NDPI_PLUGIN}) and used with the written permission"
			printf '%s\n' "of its authors: ${DPI_NDPI_PERMISSION}."
			printf '%s\n' "The nDPI source code used for this build is archived with every release"
			printf '%s\n' "and is available on request. nDPI is a registered trademark of ntop."
		fi
	} >> "${COREDIR}/${LEGAL_REL}"
	log "Credits for Suricata$( [ "${DPI_NDPI}" = "1" ] && echo " and nDPI (ntop)" ) added to ${LEGAL_NAME}"
fi
if [ "${GUI_THEME_FONT}" = "1" ]; then
	{
		printf '\n'
		printf '%s\n' "==============================================================================="
		printf '%s\n' "Web GUI typeface"
		printf '%s\n' "==============================================================================="
		printf '%s\n' "Inter - Copyright (c) 2016 The Inter Project Authors (https://github.com/rsms/inter)."
		printf '%s\n' "SIL Open Font License, Version 1.1. The licence text is installed with the"
		printf '%s\n' "font files (themes/${THEME_DIR##*/}/build/fonts/Inter/LICENSE.Inter.txt)."
	} >> "${COREDIR}/${LEGAL_REL}"
	log "Credit for Inter added to ${LEGAL_NAME}"
fi
if [ "${GUI_THEME_ICONS}" = "1" ]; then
	{
		printf '\n'
		printf '%s\n' "==============================================================================="
		printf '%s\n' "Web GUI icons"
		printf '%s\n' "==============================================================================="
		printf '%s\n' "Material Design Icons - Copyright Pictogrammers (https://pictogrammers.com) and the"
		printf '%s\n' "Material Design Icons contributors. Apache License, Version 2.0. The licence text is"
		printf '%s\n' "installed with the theme (themes/${THEME_DIR##*/}/build/fonts/Icons/LICENSE.MaterialDesignIcons.txt)."
	} >> "${COREDIR}/${LEGAL_REL}"
	log "Credit for Material Design Icons added to ${LEGAL_NAME}"
fi

if [ "${GUI_ASSET_RENAME}" = "1" ]; then
	step "Web asset names (opnsense* -> durgfw*)"
	write_webasset_sed
	_wa_before="${WEBASSET_RENAMED}"
	webasset_rename_tree $LINENO "${CACHE_DIR}/core-modified.txt" "${COREDIR}/src"
	if [ "${WEBASSET_RENAMED}" -gt "${_wa_before}" ]; then
		NEW_FILES=$((NEW_FILES + 1))   # file names changed: the core plist is regenerated at the commit
	else
		die $LINENO "no web asset was renamed in core - upstream changed its file names; extend the kit or set GUI_ASSET_RENAME=0"
	fi
	for _f in js/durgfw.js js/durgfw_ui.js js/durgfw_bootgrid.js css/durgfw-bootgrid.css; do
		[ -f "${COREDIR}/src/opnsense/www/${_f}" ] || die $LINENO "src/opnsense/www/${_f} missing after the asset rename"
	done
	log "Web assets: ${WEBASSET_RENAMED} file(s) renamed, ${WEBASSET_REWRITTEN} file(s) rewritten in core and plugins"
fi

if [ "${GUI_HIDE_LIB_VERSIONS}" = "1" ]; then
	step "Library versions: the GUI's JavaScript and CSS libraries do not announce their version"
	# Web scanners (Wappalyzer, retire.js, Nessus web checks) read the version of
	# each bundled library from its banner comment, its runtime constant
	# ($.fn.jquery, Chart.version, $.fn.tooltip.Constructor.VERSION, d3.version,
	# moment.version ...) and versioned file names. All three are emptied in the
	# served GUI and the captive portal. Copyright and licence lines stay. This
	# hides the versions; it does not change the libraries (see LEGAL-NOTICES /
	# SBOM for the real versions). Checked consumers: bootstrap-select,
	# bootstrap-dialog and Bootstrap's jQuery check treat an empty version as
	# the 3.x / supported case.
	_lvroots="${COREDIR}/src/opnsense/www ${COREDIR}/src/www ${COREDIR}/src/opnsense/scripts/captiveportal"
	cat > "${CACHE_DIR}/libver.sed" <<'SED'
s/([A-Za-z@][A-Za-z0-9@\/._-]*) v[0-9]+\.[0-9]+(\.[0-9]+)?([-+][0-9A-Za-z.]+)?/\1/g
s/(Font Awesome (Free|Pro)) [0-9]+\.[0-9]+\.[0-9]+/\1/g
s/([A-Za-z][A-Za-z0-9._-]*) version:? [0-9]+\.[0-9]+\.[0-9]+/\1/g
s/(JqTree) [0-9]+\.[0-9]+\.[0-9]+/\1/g
s/^([[:space:]]*(\/\/!?|\*)[[:space:]]*)@?version[[:space:]]*:?[[:space:]]*v?[0-9]+\.[0-9]+(\.[0-9]+)?.*$/\1/
/^[[:space:]]*\* v[0-9]+\.[0-9]+(\.[0-9]+)?:/d
s/(^|[^A-Za-z0-9_$])(version|VERSION)([[:space:]]*[:=][[:space:]]*)(["'])[0-9]+\.[0-9]+\.[0-9]+(["'])/\1\2\3\4\5/g
s/\.datepicker\.version=(["'])[0-9]+\.[0-9]+\.[0-9]+(["'])/.datepicker.version=\1\2/g
s/var f="[0-9]+\.[0-9]+\.[0-9]+",S=function/var f="",S=function/
SED
	_lv=0
	# shellcheck disable=SC2086
	for _f in $(find ${_lvroots} -type f \( -name '*.js' -o -name '*.css' \) 2>/dev/null); do
		if grep -qE "[A-Za-z@][A-Za-z0-9@/._-]* v[0-9]+\.[0-9]+\.[0-9]+|Font Awesome (Free|Pro) [0-9]|[A-Za-z] version:? [0-9]+\.[0-9]+\.[0-9]+|JqTree [0-9]|(version|VERSION)[[:space:]]*[:=][[:space:]]*.[0-9]+\.[0-9]+\.[0-9]+|datepicker\.version=.[0-9]|var f=.[0-9]+\.[0-9]+\.[0-9]+" "${_f}" || grep -qE '^[[:space:]]*\* v[0-9]+\.[0-9]+' "${_f}"; then
			run $LINENO sed -i '' -E -f "${CACHE_DIR}/libver.sed" "${_f}"
			printf '%s\n' "${_f}" >> "${CACHE_DIR}/core-modified.txt"
			_lv=$((_lv + 1))
		fi
	done
	[ "${_lv}" -gt 0 ] || die $LINENO "no library with a version banner found in the GUI - upstream changed; extend the kit or set GUI_HIDE_LIB_VERSIONS=0"
	# versioned file names: jquery-<x.y.z>.min.js -> jquery.min.js (GUI and captive portal)
	_jq="$(find "${COREDIR}/src/opnsense/www/js" -name 'jquery-[0-9]*.min.js' -type f | head -n 1)"
	[ -n "${_jq}" ] || die $LINENO "src/opnsense/www/js/jquery-<version>.min.js not found - upstream changed; extend the kit or set GUI_HIDE_LIB_VERSIONS=0"
	_jqn="${_jq##*/}"
	_cpd="${COREDIR}/src/opnsense/scripts/captiveportal/htdocs_default"
	run $LINENO git -C "${COREDIR}" mv "src/opnsense/www/js/${_jqn}" src/opnsense/www/js/jquery.min.js
	if [ -f "${_cpd}/js/${_jqn}" ]; then
		run $LINENO git -C "${COREDIR}" mv "${_cpd#${COREDIR}/}/js/${_jqn}" "${_cpd#${COREDIR}/}/js/jquery.min.js"
	fi
	# an unused jQuery 1.x copy in the captive portal (not loaded by index.html; known XSS CVEs)
	for _old in "${_cpd}"/js/jquery-1.*.min.js; do
		[ -f "${_old}" ] || continue
		grep -q "${_old##*/}" "${_cpd}/index.html" && die $LINENO "${_old##*/} is loaded by the captive portal page - not removing it"
		run $LINENO git -C "${COREDIR}" rm -q -f "${_old#${COREDIR}/}"
		sed -i '' "/${_old##*/}/d" "${_cpd}/exclude.list"
		log "  removed the unused ${_old##*/} from the captive portal"
	done
	for _r in $(grep -rlF "${_jqn}" "${COREDIR}/src" 2>/dev/null); do
		run $LINENO sed -i '' "s/${_jqn}/jquery.min.js/g" "${_r}"
		printf '%s\n' "${_r}" >> "${CACHE_DIR}/core-modified.txt"
		case "${_r}" in *.php|*.inc) php_lint $LINENO "${_r}" "${_r#${COREDIR}/} no longer passes php -l after the jQuery rename" ;; esac
	done
	NEW_FILES=$((NEW_FILES + 1))   # file names changed: the core plist is regenerated at the commit
	_left="$(grep -rnE "jquery-[0-9]+\.[0-9]+\.[0-9]+" ${_lvroots} 2>/dev/null | head -n 5 || true)"
	[ -z "${_left}" ] || { printf '%s\n' "${_left}" | cut -c1-160 | sed 's/^/    /'; die $LINENO "versioned jQuery file names are still referenced (lines above)"; }
	# shellcheck disable=SC2086
	_left="$(find ${_lvroots} -type f \( -name '*.js' -o -name '*.css' \) -exec grep -nHE "[A-Za-z@][A-Za-z0-9@/._-]* v[0-9]+\.[0-9]+\.[0-9]+|Font Awesome (Free|Pro) [0-9]|[A-Za-z] version:? [0-9]+\.[0-9]+\.[0-9]+|JqTree [0-9]|(version|VERSION)[[:space:]]*[:=][[:space:]]*.[0-9]+\.[0-9]+\.[0-9]+|datepicker\.version=.[0-9]|var f=.[0-9]+\.[0-9]+\.[0-9]+" {} + 2>/dev/null | cut -c1-160 | head -n 10 || true)"
	if [ -n "${_left}" ]; then
		printf '%s\n' "${_left}" | sed 's/^/    /'
		die $LINENO "library version strings remain (lines above)"
	fi
	# the forms the sed rules above do not cover (bare x.y.z after a name, "nvd3 version", jqTree and
	# GridStack constants, source-map references), and no source map is served
	# shellcheck disable=SC2086
	_lvp="$(find ${_lvroots} -type f \( -name '*.js' -o -name '*.css' \) -exec perl "${ASSETVER_SCRIPT}" {} + 2>&1)" \
		|| die $LINENO "durg-asset-versions.pl failed: ${_lvp}"
	[ -z "${_lvp}" ] || printf '%s\n' "${_lvp}" >> "${CACHE_DIR}/core-modified.txt"
	# shellcheck disable=SC2086
	for _m in $(find ${_lvroots} -type f -name '*.map' 2>/dev/null); do
		run $LINENO git -C "${COREDIR}" rm -q -f "${_m#${COREDIR}/}"
		NEW_FILES=$((NEW_FILES + 1))
	done
	# shellcheck disable=SC2086
	_left="$(find ${_lvroots} -type f \( -name '*.js' -o -name '*.css' \) -exec perl "${ASSETVER_SCRIPT}" -c {} + 2>&1 | head -n 10)"
	if [ -n "${_left}" ]; then
		printf '%s\n' "${_left}" | sed 's/^/    /'
		die $LINENO "library versions remain after durg-asset-versions.pl (files above)"
	fi
	grep -q 'Copyright' "${COREDIR}/src/opnsense/www/js/bootstrap.min.js" || die $LINENO "bootstrap.min.js lost its copyright line"
	log "Library versions: ${_lv} file(s) no longer announce a version, $(printf '%s' "${_lvp}" | grep -c . || true) more by durg-asset-versions.pl; ${_jqn} -> jquery.min.js; no source maps (copyright and licence lines kept)"
fi

step "Checking the GUI for upstream names"
_leftover=""
for _f in $(find "${COREDIR}/src" -name '*.volt' -type f 2>/dev/null); do
	if [ -n "$(visible_upstream "${_f}")" ]; then
		_leftover="${_leftover} ${_f#${COREDIR}/}"
	fi
done
if [ -n "${_leftover}" ]; then
	log "Templates that still show OPNsense or Deciso to users ($(echo ${_leftover} | wc -w | tr -d ' ') file(s)):"
	for _f in ${_leftover}; do log "    ${_f}"; done | head -n 25
	log "  durg-audit.sh lists each line; these are rebranded in the next phase."
else
	log "No template shows OPNsense or Deciso any more"
fi

step "Checking for unintended internal URLs"
_bad="$(grep -rIl -i 'durg\.internal' "${COREDIR}/src" "${COREDIR}/Makefile" 2>/dev/null || true)"
if [ -n "${_bad}" ]; then
	printf '%s\n' "${_bad}" | sed "s#^${COREDIR}/#    #"
	die $LINENO "durg.internal is referenced in core (files above) - check DURG_WEBSITE, DURG_DOCS_URL and DURG_FORUM_URL"
fi
log "No durg.internal reference in core"

# =====================================================================
# kit .49 (build 119): boot and service faults seen on the installed 26.7.4_118
# =====================================================================
step "Boot and service fixes (kit .49)"
# a) OpenSSH. Core writes "PubkeyAcceptedAlgorithms +ssh-mldsa44-ed25519@openssh.com"; the shipped
#    OpenSSH (openssh-portable 10.6p2, HARDEN_PORTS_REFS) calls that key type ssh-mldsa44-ed25519, so
#    sshd refused its configuration ("line 13: Bad key types") and SSH never started. The names are
#    checked against the packaged sshd once the packages set is final ("SSH algorithm names" below).
_osi="${COREDIR}/src/etc/inc/plugins.inc.d/openssh.inc"
[ -f "${_osi}" ] || die $LINENO "${_osi#${COREDIR}/} not found (upstream layout changed)"
if grep -qF '+ssh-mldsa44-ed25519@openssh.com' "${_osi}"; then
	replace_exact "${_osi}" 1 'PubkeyAcceptedAlgorithms +ssh-mldsa44-ed25519@openssh.com\n' 'PubkeyAcceptedAlgorithms +ssh-mldsa44-ed25519\n' \
		|| die $LINENO "openssh.inc: the PubkeyAcceptedAlgorithms line is not there exactly once (upstream changed)"
	log "openssh.inc: ML-DSA key type named as the shipped OpenSSH names it (ssh-mldsa44-ed25519)"
else
	log "openssh.inc: no ssh-mldsa44-ed25519@openssh.com name (already changed or upstream changed)"
fi
# b) OpenSSL configuration. "RANDFILE = $ENV::HOME/.rnd" makes openssl req fail when $HOME is not
#    writable (exit 1, "Cannot write random bytes"): on the live install media the boot could not make
#    the self-signed web GUI certificate. OpenSSL 3 seeds itself from the kernel; the line goes.
_cnf=""
for _c in "${COREDIR}/src/etc/ssl/opnsense.cnf" "${COREDIR}/src/etc/ssl/durgfw.cnf"; do
	[ -f "${_c}" ] && _cnf="${_c}" && break
done
[ -n "${_cnf}" ] || die $LINENO "core OpenSSL configuration (src/etc/ssl/*.cnf) not found"
if grep -qE '^RANDFILE[[:space:]]*=[[:space:]]*\$ENV::HOME/\.rnd[[:space:]]*$' "${_cnf}"; then
	run $LINENO sed -i '' -E '/^RANDFILE[[:space:]]*=[[:space:]]*\$ENV::HOME\/\.rnd[[:space:]]*$/d' "${_cnf}"
	! grep -qE '^RANDFILE[[:space:]]*=[[:space:]]*\$ENV::HOME' "${_cnf}" || die $LINENO "${_cnf#${COREDIR}/}: RANDFILE line still there"
	log "${_cnf#${COREDIR}/}: no RANDFILE in \$HOME (certificate creation works on read-only media)"
fi
# c) c-icap. The plugin's start hook restarted c-icap on every boot even when it is switched off
#    (PLUGINS_OFF_FIRST_BOOT): "Cannot 'restart' c_icap. Set c_icap_enable to YES". It now restarts
#    only an enabled service.
for _ci in "${PLUGINSDIR}"/*/c-icap/src/etc/rc.syshook.d/start/50-c-icap; do
	[ -f "${_ci}" ] || continue
	# kit 126: restart only after clamd answers (it loads 100+ MB of signatures after boot). Restarting at once
	# left c-icap without a working engine: every file passed unscanned until the next c-icap restart
	# (found in the 125 acceptance test, WEB-03). Waits in the background, so boot is not delayed.
	apply_edit_m "${_ci}" 1 '/usr/local/etc/rc.d/c-icap restart' \
		'/usr/local/etc/rc.d/c-icap enabled || exit 0
if /usr/local/etc/rc.d/clamav_clamd enabled >/dev/null 2>&1; then
	( i=0; while [ "${i}" -lt 300 ]; do
		[ "$(printf '"'"'zPING\0'"'"' | /usr/bin/nc -w 2 127.0.0.1 3310 2>/dev/null | tr -d '"'"'\0'"'"')" = PONG ] && break
		sleep 5; i=$((i + 5)); done
	  /usr/local/etc/rc.d/c-icap restart; logger -t c-icap "restarted after clamd answered (${i} s)" ) >/dev/null 2>&1 &
else
	/usr/local/etc/rc.d/c-icap restart
fi' \
		'restarted after clamd answered' \
		"c-icap start hook restarts an enabled service after clamd is ready (${_ci#${PLUGINSDIR}/})" \
		"${_ci#${PLUGINSDIR}/}: restart line not found exactly once (os-c-icap changed)" \
		|| die $LINENO "could not change the c-icap start hook"
	sh -n "${_ci}" || die $LINENO "${_ci#${PLUGINSDIR}/} no longer parses"
done
# kit 127: the boot hook above covers boot only. "Reload all services" (console 11) and antivirus Apply restart
# c-icap before clamd, which left c-icap without a working engine (found in the 126 acceptance test: EICAR passed
# until c-icap was restarted). clamd's rc script leaves start_postcmd free, so an rc.conf.d file restarts c-icap
# in the background once the new clamd answers - on every clamd start, whatever started it.
for _cv in "${PLUGINSDIR}"/*/clamav/src/etc; do
	[ -d "${_cv}" ] || continue
	run $LINENO mkdir -p "${_cv}/rc.conf.d"
	cat > "${_cv}/rc.conf.d/clamav_clamd" <<'DURG_CLAMD_EOF'
# DURG-FW: after clamd (re)starts, restart c-icap once clamd answers - a c-icap started against a clamd that is
# then restarted serves files unscanned (boot order, "Reload all services", antivirus Apply).
clamav_clamd_restart_cicap()
{
	[ -x /usr/local/etc/rc.d/c-icap ] && /usr/local/etc/rc.d/c-icap enabled >/dev/null 2>&1 || return 0
	( _w=0
	  while [ "${_w}" -lt 300 ]; do
		[ "$(printf 'zPING\0' | /usr/bin/nc -w 2 127.0.0.1 3310 2>/dev/null | tr -d '\0')" = PONG ] && break
		sleep 3; _w=$((_w + 3))
	  done
	  /usr/local/etc/rc.d/c-icap restart >/dev/null 2>&1
	  logger -t c-icap "restarted after clamd answered (${_w} s)" ) </dev/null >/dev/null 2>&1 &
	return 0
}
start_postcmd=clamav_clamd_restart_cicap
DURG_CLAMD_EOF
	sh -n "${_cv}/rc.conf.d/clamav_clamd" || die $LINENO "${_cv#${PLUGINSDIR}/}/rc.conf.d/clamav_clamd does not parse"
	log "clamd start restarts c-icap once clamd answers (${_cv#${PLUGINSDIR}/}/rc.conf.d/clamav_clamd)"
done
# kit 128: the web proxy's Apply (configd "proxy reload") and the remote-ACL download call "rc.d/squid reload",
# but the squid 6 port disabled that command (workaround for squid bug 5390: "unknown directive 'reload'").
# The running proxy kept its old rules until a restart (found in the 127 acceptance test, WEB-02: a domain
# added to the blacklist was still served). Restart squid instead; a restart applies the new configuration.
for _pa in "${PLUGINSDIR}"/www/squid/src/opnsense/service/conf/actions.d/actions_proxy.conf; do
	[ -f "${_pa}" ] || continue
	_n="$(grep -c '/usr/local/etc/rc.d/squid reload' "${_pa}" || true)"
	if [ "${_n}" -gt 0 ]; then
		run $LINENO sed -i '' 's#/usr/local/etc/rc.d/squid reload#/usr/local/etc/rc.d/squid restart#' "${_pa}"
		! grep -q '/usr/local/etc/rc.d/squid reload' "${_pa}" || die $LINENO "${_pa#${PLUGINSDIR}/}: squid reload still there"
		log "web proxy Apply restarts squid (${_n} reload calls; the squid port has no reload command)"
	fi
done
# e) templates of services that are off until configured. The boot step "Generating configuration"
#    (template_ctl.py *) printed "templates...failed" at every boot of 26.7.4_118/119: suricata.yaml
#    reads IDS.general, which the shipped IDS section (rule files only) does not have, and the
#    pre-installed Wazuh agent has no section at all (its model needs a server address, so no default
#    can be saved). Both templates now write nothing until the service has its settings; a save on its
#    GUI page writes the section and the full file (tested on 26.7.4_119: 370 / 132 lines).
for _tg in "${COREDIR}/src/opnsense/service/templates/OPNsense/IDS/suricata.yaml|OPNsense.IDS.general" \
	$(for _w in "${PLUGINSDIR}"/*/wazuh-agent/src/opnsense/service/templates/OPNsense/WazuhAgent/ossec.conf; do [ -f "${_w}" ] && printf '%s|OPNsense.WazuhAgent.general ' "${_w}"; done); do
	_tf="${_tg%%|*}"; _tn="${_tg#*|}"
	[ -f "${_tf}" ] || { warn "${_tf} not found - template guard not added"; continue; }
	_tl="{% if helpers.exists('${_tn}') %}"
	if [ "$(head -n 1 "${_tf}")" = "${_tl}" ]; then
		log "template guard already in ${_tf##*/templates/}"
		continue
	fi
	{ printf '%s\n' "${_tl}"; cat "${_tf}"; printf '%s\n' '{% endif %}'; } > "${_tf}.durg" && cat "${_tf}.durg" > "${_tf}" && rm -f "${_tf}.durg" \
		|| die $LINENO "could not guard ${_tf}"
	[ "$(grep -c '{% if helpers.exists' "${_tf}")" -ge 1 ] && [ "$(tail -n 1 "${_tf}")" = '{% endif %}' ] || die $LINENO "${_tf}: guard not in place"
	log "template ${_tf##*/templates/} writes nothing until ${_tn} exists (no boot template failure)"
done
# the boot template step must not fail on anything else either (checked on the unit by durg-verify --runtime)

# d) console menu: option 9 is named for what it shows, not for the tool
_osh="${COREDIR}/src/sbin/opnsense-shell"
[ -f "${_osh}" ] || _osh="${COREDIR}/src/sbin/durgfw-shell"
apply_edit "${_osh}" 1 '9) pfTop"' '9) Firewall live view"' \
	"console menu: 9) Firewall live view" "${_osh#${COREDIR}/}: '9) pfTop' not found exactly once (upstream changed)" \
	|| die $LINENO "could not rename console menu option 9"

# =====================================================================
# kit .50 (build 121): log noise seen on the installed 26.7.4_120
# =====================================================================
step "Log noise fixes (kit .50)"
# The firmware "remote packages" and "tiers" queries (configd: firmware remote / tiers; called by
# the firmware page and by DURG-CMS reading the firmware info) refresh the package catalogue first.
# A unit that cannot reach its package mirror (air-gapped, or a mirror name that does not resolve)
# wrote "Script action stderr returned pkg: An error occurred while fetching package" to the configd
# log at every call. The refresh is now quiet: the query still returns nothing in that case, and the
# firmware page's own update check ("Check for updates") still reports a mirror that cannot be reached.
_fq="${COREDIR}/src/opnsense/scripts/firmware/query.sh"
[ -f "${_fq}" ] || die $LINENO "${_fq#${COREDIR}/} not found (upstream layout changed)"
apply_edit "${_fq}" 2 '${PKG} update -q && ${PKG} rquery' '${PKG} update -q 2>/dev/null && ${PKG} rquery' \
	"firmware query.sh: remote and tiers queries refresh the catalogue quietly (no configd log error without a mirror)" \
	"${_fq#${COREDIR}/}: the two '\${PKG} update -q && \${PKG} rquery' lines are not there (upstream changed)" \
	|| die $LINENO "could not quiet the firmware remote query"
sh -n "${_fq}" || die $LINENO "${_fq#${COREDIR}/} no longer parses"

# =====================================================================
# kit .51 (build 122): components, rule library, IDS memory, AI assistant
# =====================================================================
step "Components, rule library and AI assistant (kit .51)"
# a) Suricata pattern matcher: the model default (26.7.4_121 with "ac" and the full rule set ran out of memory at
#    7 GB and the kernel also killed Unbound; ac-ks with the standard set: about 3.6 GB)
_idsx="${COREDIR}/src/opnsense/mvc/app/models/OPNsense/IDS/IDS.xml"
if [ -n "${IDS_MPM_DEFAULT}" ]; then
	# (replace_exact matches one line at a time: single-line anchors, multi-line replacements)
	apply_edit_m "${_idsx}" 1 '            <MPMAlgo type="OptionField">' "            <MPMAlgo type=\"OptionField\">
                <Default>${IDS_MPM_DEFAULT}</Default>" "<Default>${IDS_MPM_DEFAULT}</Default>" \
		"IDS: default pattern matcher ${IDS_MPM_DEFAULT}" "IDS.xml: MPMAlgo field not found exactly once (upstream changed)" \
		|| die $LINENO "could not set the IDS pattern matcher default"
	run $LINENO xmllint --noout "${_idsx}"
fi
# b) rule library: only ENABLED rule sets are installed for Suricata; a set switched off stays on disk
if [ "${RULES_LIBRARY}" = "1" ]; then
	_sd="${COREDIR}/src/opnsense/scripts/suricata"
	apply_edit_m "${_sd}/installRules.py" 1 '    rule_updates = RuleCache.list_local_changes()' '    rule_updates = RuleCache.list_local_changes()

    # DURG-FW kit .51: install only the rule sets enabled in the configuration. A set switched off stays in
    # the rules folder and in the rule library (read-only copy of every shipped rule file), so it can be
    # switched on again without a download; an enabled set missing from the folder is restored from the
    # library. Files without a rule-set entry (local and user rules) are always installed.
    import configparser
    import shutil
    durg_library = "/usr/local/share/durg/rules-library"
    durg_known, durg_enabled = set(), set()
    if os.path.exists("/usr/local/etc/suricata/rule-updater.config"):
        durg_cnf = configparser.ConfigParser()
        durg_cnf.read("/usr/local/etc/suricata/rule-updater.config")
        for durg_sec in durg_cnf.sections():
            if durg_sec == "__properties__":
                continue
            durg_known.add(durg_sec.strip())
            if durg_cnf.has_option(durg_sec, "enabled") and durg_cnf.getint(durg_sec, "enabled") == 1:
                durg_enabled.add(durg_sec.strip())
    for durg_name in durg_enabled:
        durg_src = os.path.join(durg_library, durg_name)
        durg_dst = os.path.join(rule_source_directory, durg_name)
        if not os.path.isfile(durg_dst) and os.path.isfile(durg_src):
            shutil.copyfile(durg_src, durg_dst)' 'DURG-FW kit .51: install only the rule sets enabled' \
		"installRules.py: only enabled rule sets are installed; switched-off sets stay in the rule library" \
		"installRules.py: list_local_changes line not found exactly once (upstream changed)" \
		|| die $LINENO "could not patch installRules.py"
	apply_edit_m "${_sd}/installRules.py" 1 '    for filename in RuleCache.list_local():' '    for filename in RuleCache.list_local():
        if os.path.basename(filename) in durg_known and os.path.basename(filename) not in durg_enabled:
            continue' 'not in durg_enabled:' \
		"installRules.py: rule sets switched off are skipped" \
		"installRules.py: install loop not found exactly once (upstream changed)" \
		|| die $LINENO "could not patch installRules.py (loop)"
	apply_edit "${_sd}/rule-updater.py" 1 \
		"                        if os.path.isfile(full_path):" \
		"                        if os.path.isfile(full_path) and not os.path.isfile(os.path.join('/usr/local/share/durg/rules-library', rule['filename'])):" \
		"rule-updater.py: never deletes a rule file of the rule library" \
		"rule-updater.py: the remove of a switched-off rule file not found exactly once (upstream changed)" \
		|| die $LINENO "could not patch rule-updater.py"
	for _py in installRules.py rule-updater.py; do
		python3 -m py_compile "${_sd}/${_py}" 2>/dev/null || { command -v python3 >/dev/null 2>&1 && die $LINENO "${_py} no longer compiles"; }
	done
fi
# c) components: installer step (added with the installer), first-boot apply, console option 15, command line
if [ "${COMPONENTS}" = "1" ]; then
	run $LINENO mkdir -p "${COREDIR}/src/sbin" "${COREDIR}/src/opnsense/scripts/durg" "${COREDIR}/src/etc/rc.syshook.d/early"
	run $LINENO cp "${FEATURES_SCRIPT}" "${COREDIR}/src/sbin/durg-features"
	run $LINENO chmod 0755 "${COREDIR}/src/sbin/durg-features"
	run $LINENO cp "${FEATURES_PHP}" "${COREDIR}/src/opnsense/scripts/durg/features.php"
	run $LINENO chmod 0755 "${COREDIR}/src/opnsense/scripts/durg/features.php"
	php_lint $LINENO "${COREDIR}/src/opnsense/scripts/durg/features.php" "features.php does not parse"
	cat > "${COREDIR}/src/etc/rc.syshook.d/early/30-durg-features" <<'FEATHOOK'
#!/bin/sh
# DURG-FW kit .51: apply the components chosen in the installer, once, before the services start
[ -f /conf/durg-features.conf ] || exit 0
/usr/local/sbin/durg-features apply --boot /conf/durg-features.conf
FEATHOOK
	run $LINENO chmod 0755 "${COREDIR}/src/etc/rc.syshook.d/early/30-durg-features"
	sh -n "${COREDIR}/src/etc/rc.syshook.d/early/30-durg-features" || die $LINENO "30-durg-features does not parse"
	# kit 128 (EAL4 gap G-FW-4): the installer copies the live system, so the web GUI certificate and the SSH host
	# keys of a new installation were those made at the live boot. At the first boot (installer choice still
	# pending) both are removed; the web GUI makes a new self-signed certificate. Kit 133: the new SSH host keys are made
	# here too (as openssh.inc makes them), so they exist while SSH is still switched off and "sshd -t" passes.
	# Tested on a 4.0.27 unit: new certificate and keys at the simulated first boot, nothing at later boots.
	cat > "${COREDIR}/src/etc/rc.syshook.d/early/29-durg-firstkeys" <<'FIRSTKEYS'
#!/bin/sh
# DURG-FW kit 128 (EAL4 gap G-FW-4): first boot of a new installation - the web GUI certificate and the SSH host
# keys are made on this unit. The installer copies the live system, so both were those made at the live boot.
# Runs once, only while the installer's component choice is still pending (/conf/durg-features.conf with
# chosen=installer): never on the live media, never after an update (keys pinned by DURG-CMS stay unchanged).
grep -qs '^chosen=installer' /conf/durg-features.conf || exit 0
[ -f /conf/.durg-firstboot-keys ] && exit 0
rm -f /conf/sshd/ssh_host_*
# the new host keys are made now, as sshd makes them (openssh.inc), so they exist while SSH is still switched off
mkdir -p /conf/sshd
for _t in rsa ecdsa ed25519 mldsa44-ed25519; do
	_k="/conf/sshd/ssh_host_$(echo "${_t}" | tr - _)_key"
	/usr/local/bin/ssh-keygen -q -t "${_t}" -N "" -f "${_k}" < /dev/null \
		|| echo "First boot: the ${_t} SSH host key could not be made now; sshd makes it when SSH is switched on."
done
/usr/local/bin/php -r '
require_once("config.inc"); require_once("util.inc");
global $config;
$ref = $config["system"]["webgui"]["ssl-certref"] ?? "";
if ($ref !== "" && !empty($config["cert"]) && is_array($config["cert"])) {
    foreach ($config["cert"] as $i => $c) {
        if (($c["refid"] ?? "") === $ref) { unset($config["cert"][$i]); }
    }
    $config["cert"] = array_values($config["cert"]);
}
unset($config["system"]["webgui"]["ssl-certref"]);
write_config("first boot: web GUI certificate and SSH host keys are made for this installation");
'
touch /conf/.durg-firstboot-keys
echo "First boot: a new web GUI certificate and new SSH host keys are made for this installation."
FIRSTKEYS
	run $LINENO chmod 0755 "${COREDIR}/src/etc/rc.syshook.d/early/29-durg-firstkeys"
	sh -n "${COREDIR}/src/etc/rc.syshook.d/early/29-durg-firstkeys" || die $LINENO "29-durg-firstkeys does not parse"
	NEW_FILES=$((NEW_FILES + 1))
	NEW_FILES=$((NEW_FILES + 3))
	_osh="${COREDIR}/src/sbin/opnsense-shell"
	if [ -f "${_osh}" ]; then
		apply_edit "${_osh}" 1 \
			'CMD_SETTIME="/usr/local/sbin/durg-set-time"' \
			'CMD_SETTIME="/usr/local/sbin/durg-set-time"; CMD_FEATURES="/usr/local/sbin/durg-features menu"' \
			"console menu: CMD_FEATURES" "opnsense-shell: CMD_SETTIME not found (option 14 missing) - option 15 not added" \
			|| die $LINENO "console option 15: CMD_SETTIME line missing"
		apply_edit_m "${_osh}" 1 '	${CMD_SETTIME}' '	${CMD_SETTIME}
	;;
15)
	${CMD_FEATURES}' '	${CMD_FEATURES}' "console menu case 15" "opnsense-shell: case 14 command not found exactly once" \
			|| die $LINENO "console option 15 not wired"
		apply_edit_m "${_osh}" 1 'echo "                                        14) Set date and time"' 'echo "                                        14) Set date and time"
echo "                                        15) Change components"' '15) Change components' \
			"console menu line: 15) Change components" "opnsense-shell: menu line 14 not found exactly once" \
			|| die $LINENO "console option 15 not listed"
		sh -n "${_osh}" || die $LINENO "opnsense-shell no longer parses"
	else
		die $LINENO "${_osh#${COREDIR}/} not found - console option 15 not added"
	fi
	log "Components: installer step durg-features, first-boot hook early/30-durg-features, console option 15, /usr/local/sbin/durg-features"
fi
# d) AI assistant: plugin (installed, OFF unless chosen), pinned model-signing key, model pack in the image
if [ "${AI_ASSIST}" = "1" ]; then
	_aidst="${PLUGINSDIR}/security/durg-ai"
	run $LINENO rm -rf "${_aidst}"
	run $LINENO mkdir -p "${_aidst}"
	run $LINENO cp -R "${AI_PLUGIN_SRC}/" "${_aidst}/"
	# no compiled Python from a test run on another machine (wrong interpreter, not part of the source)
	find "${_aidst}" \( -name __pycache__ -o -name '*.pyc' -o -name '*.pyo' \) -prune -exec rm -rf {} +
	run $LINENO mkdir -p "${_aidst}/src/etc/durgai"
	run $LINENO install -m 0444 "${AI_MODEL_SIGNING_PUBKEY}" "${_aidst}/src/etc/durgai/model-signing.pub"
	# a release plugin (os-durg-ai), not the development variant (os-durg-ai-devel) the plugin source declares
	if grep -q '^PLUGIN_DEVEL=' "${_aidst}/Makefile"; then
		run $LINENO sed -i '' -e '/^PLUGIN_DEVEL=/d' "${_aidst}/Makefile"
	fi
	if [ -n "${AI_MODEL_PACK}" ]; then
		run $LINENO mkdir -p "${_aidst}/src/share/durgai/packs"
		# kit 141: functional file names in the image - the third-party model name is never shown on a unit
		# (the licence text keeps the model's copyright notice, as its licence requires)
		run $LINENO install -m 0444 "${AI_MODEL_PACK}" "${_aidst}/src/share/durgai/packs/durg-ai-lm.tar"
		_aml="${AI_MODEL_PACK%.tar}.LICENSE.txt"
		[ -f "${_aml}" ] || die $LINENO "AI_MODEL_PACK: the model licence ${_aml} is missing (it ships with the model)"
		run $LINENO install -m 0444 "${_aml}" "${_aidst}/src/share/durgai/packs/durg-ai-lm.LICENSE.txt"
		log "  model pack in the image: /usr/local/share/durgai/packs/durg-ai-lm.tar (from ${AI_MODEL_PACK##*/}), licence durg-ai-lm.LICENSE.txt"
	fi
	echo "${_aidst}" >> "${PLUGINS_MODIFIED}"
	if [ "${AI_RACCT}" = "1" ]; then
		set_loader_var $LINENO "${COREDIR}/src/etc/rc.loader.d/20-misc" kern.racct.enable "1"
	else
		warn "AI_RACCT=0: the local model will refuse to start (no enforceable memory cap)"
	fi
	grep -q '<durgai>' "${COREDIR}/src/etc/config.xml.sample" 2>/dev/null && die $LINENO "AI_ASSIST: the shipped config must not pre-enable DURG AI"
	# the anomaly detectors read the eve flow, dns and tls events; the IDS template logs alerts only.
	# They are logged while the AI anomaly detection is on (more eve volume), never otherwise.
	_aiy="${COREDIR}/src/opnsense/service/templates/OPNsense/IDS/suricata.yaml"
	apply_edit_m "${_aiy}" 1 '        - ssh' "        - ssh
{% if helpers.exists('OPNsense.durgai.anomaly.enabled') and OPNsense.durgai.anomaly.enabled == '1' %}
        - flow
        - dns:
            enabled: yes
{%   if helpers.empty('OPNsense.IDS.general.eveLog.tls.enable') %}
        - tls:
            extended: yes
{%   endif %}
{% endif %}" "OPNsense.durgai.anomaly.enabled" \
		"IDS template: eve flow, dns and tls events while the AI anomaly detection is on" \
		"suricata.yaml: the eve '- ssh' type not found exactly once (upstream changed)" \
		|| die $LINENO "could not add the AI eve event types"
	# kit .52 (os-durg-ai 0.4): "Explain with AI" on the IDS alert details and "Draft rule with AI" on
	# Firewall: Rules. The layout loads the plugin's script only while the plugin is installed.
	_aiv="${COREDIR}/src/opnsense/mvc/app/views/layouts/default.volt"
	apply_edit_m "${_aiv}" 1 '  </body>' '    {% if file_exists("/usr/local/opnsense/www/js/durgai_hooks.js") %}
    <script src="{{ cache_safe('"'"'/ui/js/durgai_hooks.js'"'"') }}"></script>
    {% endif %}
  </body>' "durgai_hooks.js" \
		"layout: AI buttons on the IDS alert details and Firewall: Rules (only while os-durg-ai is installed)" \
		"default.volt: '  </body>' not found exactly once (upstream changed)" \
		|| die $LINENO "could not add the AI page buttons to the layout"
	log "AI assistant: security/durg-ai (shipped OFF; on when chosen in the installer or on its page), model-signing key pinned"
fi

# =====================================================================
# ROOT PASSWORD AND SETUP WIZARD (kit .53)
# =====================================================================
# One password rule set everywhere, asked once: the installer step is required and checked by the
# policy (installer_rootpass_required); the console password resets use the same policy check as
# the web login; every non-alphanumeric character counts as "special"; the setup wizard no longer
# asks for the root password; its texts name the "Skip wizard" button (clicking the logo only
# reloaded the wizard) and the finish page drops the upstream donation text.
log "Root password and setup wizard (kit .53):"
_pwl="${COREDIR}/src/opnsense/mvc/app/library/OPNsense/Auth/Local.php"
apply_edit "${_pwl}" 1 \
	"preg_match_all('/[!@#\$%^&*()\-_=+{};:,<.>]/', \$new_password, \$o)" \
	"preg_match_all('/[^A-Za-z0-9]/', \$new_password, \$o)" \
	"password policy: every character that is not a letter or digit counts as special" \
	"Auth/Local.php: the special-character pattern not found exactly once (upstream changed)" \
	|| die $LINENO "could not widen the password policy special characters"
_pwc="${COREDIR}/src/opnsense/scripts/shell/password.php"
apply_edit "${_pwc}" 3 \
	'local_user_set_password($admin_user, $password);' \
	'$durg_pw_err = (new \OPNsense\Auth\Local())->checkPolicy($admin_user["name"], "", $password); if (count($durg_pw_err)) { echo "\nPassword not accepted (password policy):\n - " . implode("\n - ", $durg_pw_err) . "\n"; exit(1); } local_user_set_password($admin_user, $password);' \
	"console root password (installer, console option 3, durgfw-shell password): password policy enforced" \
	"scripts/shell/password.php: local_user_set_password not found exactly 3 times (upstream changed)" \
	|| die $LINENO "could not add the password policy to the console password reset"
php_lint $LINENO "${_pwc}" "password.php no longer parses after the policy edit"
# B1: the policy also applies when an administrator sets or resets another user's password (GUI and API);
# before, only the user's own change was checked and a weak password was forced to change at its first login
_pwu="${COREDIR}/src/opnsense/mvc/app/controllers/OPNsense/Auth/Api/UserController.php"
apply_edit_m "${_pwu}" 1 \
	'$password = $node->password->getValue();' \
	'$password = $node->password->getValue();
                /* DURG-FW: the password policy also applies when an administrator sets a password */
                $durg_pw_err = (new \OPNsense\Auth\Local())->checkPolicy((string)$node->name, "", $password);
                if (count($durg_pw_err)) {
                    throw new UserException(implode("\n", $durg_pw_err), gettext("Password policy"));
                }' \
	'DURG-FW: the password policy also applies when an administrator sets a password' \
	"user manager: password policy enforced when an administrator sets a password" \
	"Auth/Api/UserController.php: the password read line not found exactly once (upstream changed)" \
	|| die $LINENO "could not add the password policy to the user manager"
php_lint $LINENO "${_pwu}" "UserController.php no longer parses"
_wzc="${COREDIR}/src/opnsense/mvc/app/controllers/OPNsense/Core/InitialSetupController.php"
apply_edit "${_wzc}" 1 \
	"'The wizard may be stopped at any time by clicking the logo image at the top of the screen.'" \
	"'The wizard may be stopped at any time with the \"Skip wizard\" button at the bottom of the page.'" \
	"setup wizard: welcome text names the Skip wizard button" \
	"InitialSetupController: the 'stopped at any time' text not found exactly once (upstream changed)" \
	|| die $LINENO "could not fix the setup wizard welcome text"
grep -qF "getForm('wizard_root_password')" "${_wzc}" || die $LINENO "InitialSetupController: no root password step found (upstream changed)"
apply_edit "${_wzc}" 1 \
	"\$this->view->pick('OPNsense/Core/initial_setup');" \
	"/* DURG-FW: no root password step - it is set, policy-checked, in the installer */ \$this->view->all_tabs = array_filter(\$this->view->all_tabs, function (\$t) { return !isset(\$t['form']) || \$t['form'] !== \$this->getForm('wizard_root_password'); }); \$this->view->pick('OPNsense/Core/initial_setup');" \
	"setup wizard: root password step removed" \
	"InitialSetupController: the view pick line not found exactly once (upstream changed)" \
	|| die $LINENO "could not remove the root password step from the setup wizard"
php_lint $LINENO "${_wzc}" "InitialSetupController.php no longer parses"
_wzm="${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Core/InitialSetup.php"
apply_edit "${_wzm}" 1 \
	'/* update root password */' \
	'return; /* DURG-FW: the wizard never sets the root password (installer, policy-checked) */' \
	"setup wizard: the model never writes the root password (also not through its API)" \
	"InitialSetup.php: '/* update root password */' not found exactly once (upstream changed)" \
	|| die $LINENO "could not disable the wizard root password write"
php_lint $LINENO "${_wzm}" "InitialSetup.php no longer parses"
_wzv="${COREDIR}/src/opnsense/mvc/app/views/OPNsense/Core/initial_setup.volt"
apply_edit "${_wzv}" 1 "{{ lang._('Abort') }}" "{{ lang._('Skip wizard') }}" \
	"setup wizard: button Abort renamed Skip wizard" \
	"initial_setup.volt: the Abort label not found exactly once (upstream changed)" \
	|| die $LINENO "could not rename the wizard Abort button"
_wzi="${COREDIR}/src/www/index.php"
apply_edit "${_wzi}" 1 \
	"gettext('To bypass the wizard, click on the logo in the upper left corner.')" \
	"gettext('To skip the wizard, press \"Skip wizard\" at the bottom of the wizard page.')" \
	"setup wizard: start page names the Skip wizard button (the logo only reloaded the wizard)" \
	"index.php: the 'bypass the wizard' text not found exactly once (upstream changed)" \
	|| die $LINENO "could not fix the wizard start text"
apply_edit "${_wzi}" 1 \
	"'Please consider donating to the project to help us with our overhead costs. ' ." \
	"'Next steps: create personal administrator accounts, switch on two-factor login and back up the configuration. ' ." \
	"setup wizard: finish page lists the next steps (no donation text)" \
	"index.php: the donation text not found exactly once (upstream changed)" \
	|| die $LINENO "could not replace the wizard donation text"
apply_edit "${_wzi}" 1 \
	"'See %sour website%s to donate or purchase available %s support services.')," \
	"'The %3\$s manual is under %1\$sHelp%2\$s.')," \
	"setup wizard: finish page points to the manual" \
	"index.php: the 'our website' text not found exactly once (upstream changed)" \
	|| die $LINENO "could not replace the wizard support text"
if [ "${GUI_LOCAL_HELP}" = "1" ]; then
	apply_edit "${_wzi}" 1 \
		"'<a target=\"_new\" href=\"' . \$product->website() . '\">', '</a>', \$product->name()) . \"</p>\\n\";" \
		"'<a href=\"${LOCAL_HELP_URL}\">', '</a>', \$product->name()) . \"</p>\\n\";" \
		"setup wizard: finish page links the local manual" \
		"index.php: the website link of the finish page not found exactly once (upstream changed)" \
		|| die $LINENO "could not link the local manual on the wizard finish page"
fi
if [ "${FIRMWARE_PAGE}" != "full" ]; then
	apply_edit "${_wzi}" 1 \
		"echo sprintf(gettext('Or click to %scheck for updates%s.'), '<a href=\"/ui/core/firmware#checkupdate\">', '</a>'). \"</p>\\n\";" \
		"echo \"</p>\\n\"; /* DURG-FW: no update check on the Firmware page (FIRMWARE_PAGE=${FIRMWARE_PAGE}) */" \
		"setup wizard: finish page has no link to the removed update check" \
		"index.php: the 'check for updates' line not found exactly once (upstream changed)" \
		|| die $LINENO "could not remove the update link of the wizard finish page"
fi
php_lint $LINENO "${_wzi}" "index.php no longer parses"
# C1: IPsec connections need WAN rules the administrator adds; say so next to "Enable IPsec"
_ipv="${COREDIR}/src/opnsense/mvc/app/views/OPNsense/IPsec/connections.volt"
apply_edit_m "${_ipv}" 1 \
	"<label for=\"enable\"><strong>{{ lang._('Enable IPsec') }}</strong></label>" \
	"<label for=\"enable\"><strong>{{ lang._('Enable IPsec') }}</strong></label>
          <span class=\"text-muted\" style=\"margin-left: 12px\" id=\"durg_ipsec_hint\">{{ lang._('The firewall rules for IPsec are not created automatically: allow UDP 500, UDP 4500 and ESP from each peer on WAN (Security Policies: Rules).') }}</span>" \
	'durg_ipsec_hint' \
	"IPsec page: hint for the WAN rules (UDP 500/4500, ESP)" \
	"connections.volt: the Enable IPsec label not found exactly once (upstream changed)" \
	|| die $LINENO "could not add the IPsec firewall-rule hint"

# =====================================================================
# FUNCTIONAL NAMES IN THE WEB GUI (kit .52)
# =====================================================================
# Names of the software behind a service (Unbound, ClamAV, Squid, Kea, FreeRADIUS ...) are replaced
# by what the service does, only in displayed text: XML labels, help, titles, menu and privilege
# names, and gettext()/lang._() strings. Runs after every other GUI edit (also the AI plugin copy),
# so nothing added later brings a name back. The list of changed strings is kept in the cache.
if [ "${GUI_FUNCTIONAL_NAMES}" = "1" ]; then
	step "Functional names in the web GUI (kit .52)"
	[ -f "${GUI_NAMES_TOOL}" ] || die $LINENO "GUI_FUNCTIONAL_NAMES=1 needs ${GUI_NAMES_TOOL}"
	_gn_py="$(command -v python3 2>/dev/null || ls /usr/local/bin/python3.[0-9]* 2>/dev/null | grep -v config | sort -V | tail -n 1)"
	[ -n "${_gn_py}" ] && [ -x "${_gn_py}" ] || die $LINENO "GUI_FUNCTIONAL_NAMES=1 needs python3 (python3.x in /usr/local/bin)"
	_gn_out="$("${_gn_py}" -X utf8 -I "${GUI_NAMES_TOOL}" --list "${CACHE_DIR}/gui-names-changes.txt" "${COREDIR}/src" "${PLUGINSDIR}" 2>&1)" \
		|| die $LINENO "durg-gui-names.py failed: ${_gn_out}"
	log "${_gn_out} (list: ${CACHE_DIR}/gui-names-changes.txt)"
	# Diagnostics > Services lists the internal service id (clamd, suricata, unbound ...) next to the
	# description: the column stays available but hidden; the description now says what it does
	apply_edit "${COREDIR}/src/opnsense/mvc/app/views/OPNsense/Core/service.volt" 1 \
		'<th data-column-id="name" data-type="string">' \
		'<th data-column-id="name" data-type="string" data-visible="false">' \
		"Services list: internal service names hidden (description shown)" \
		"service.volt: name column not found exactly once (upstream changed)" \
		|| die $LINENO "could not hide the service name column"
	# a second pass must find nothing (all names replaced, the tool is idempotent)
	_gn_left="$("${_gn_py}" -X utf8 -I "${GUI_NAMES_TOOL}" --dry-run "${COREDIR}/src" "${PLUGINSDIR}" 2>&1)"
	case "${_gn_left}" in
	*": 0 strings in "*) log "  second pass: no software names left in GUI text" ;;
	*) die $LINENO "durg-gui-names.py is not idempotent: ${_gn_left}" ;;
	esac
	for _gn_f in $(awk '/^[^ ]/ { print }' "${CACHE_DIR}/gui-names-changes.txt" | sort -u); do
		case "${_gn_f}" in
		*.php|*.inc) php_lint $LINENO "${_gn_f}" "GUI names: ${_gn_f} no longer passes php -l" ;;
		*.xml) xmllint --noout "${_gn_f}" 2>/dev/null || { command -v xmllint >/dev/null 2>&1 && die $LINENO "GUI names: ${_gn_f} is no longer valid XML"; } ;;
		esac
	done
fi

# =====================================================================
# COMMIT + VERSION TAG
# =====================================================================
step "Committing DURG changes and tagging ${DURG_VERSION}"
# kit .48: the expected values travel with durg-verify.sh, so a unit checks itself against its own build
if [ -f "${COREDIR}/src/opnsense/scripts/durg/durg-verify.sh" ]; then
	[ -f "${COREDIR}/src/opnsense/scripts/durg/verify.env" ] || NEW_FILES=$((NEW_FILES + 1))
	verify_env_all "${COREDIR}/src/opnsense/scripts/durg/verify.env" || die $LINENO "could not write the runtime verify.env"
	run $LINENO chmod 0444 "${COREDIR}/src/opnsense/scripts/durg/verify.env"
	log "  scripts/durg/verify.env: expected values for durg-verify.sh --runtime on the unit"
fi
if [ "${RENAME_ALL}" = "1" ]; then
	step "Complete rename: OPNsense -> DurgFW (core, plugins, ports, tools, FreeBSD tree)"
	[ -f "${RENAME_SCRIPT}" ] || die $LINENO "${RENAME_SCRIPT} not found - copy durg-rename.sh next to this script"
	_rn_args="-e ${DURG_EMAIL} -w ${DURG_WEBSITE%/}/ -m https://${PKG_MIRROR_HOST}"
	_notices="${CACHE_DIR}/moved-notices.txt"
	: > "${_notices}"
	# -- core: pages and lists that only make sense for the upstream project
	_lv="${COREDIR}/src/opnsense/mvc/app/views/OPNsense/Core/license.volt"
	if [ -f "${_lv}" ]; then
		cat > "${_lv}" <<'LICV'
<div class="content-box" style="padding: 1em;">
    <p>{{ product_name }} - licences and copyright notices of the software it contains are in
    <code>/usr/local/durgfw/legal/</code> (LEGAL-NOTICES.txt, AUTHORS-AND-COPYRIGHTS.txt).</p>
</div>
LICV
		log "  license.volt: points to the legal folder"
	fi
	_rxml="${COREDIR}/src/opnsense/mvc/app/models/OPNsense/Core/repositories/opnsense.xml"
	if [ -f "${_rxml}" ]; then
		# the upstream mirror list (third-party mirrors of the upstream packages) is replaced by
		# the default entry and this product's own repository
		awk -v mirror="https://${PKG_MIRROR_HOST}" '
			/<mirrors>/ { print; print "        <mirror>\n            <url/>\n            <description>(default)</description>\n        </mirror>"
				printf "        <mirror>\n            <url>%s</url>\n            <description>DURG-FW repository</description>\n        </mirror>\n", mirror
				skip = 1; next }
			skip && /<\/mirrors>/ { skip = 0; print; next }
			skip { next }
			{ print }' "${_rxml}" > "${CACHE_DIR}/repo.xml" && cat "${CACHE_DIR}/repo.xml" > "${_rxml}"
		grep -q "<url>https://${PKG_MIRROR_HOST}</url>" "${_rxml}" || die $LINENO "${_rxml#${COREDIR}/}: mirror list not rewritten"
		log "  repositories: mirror list = default + https://${PKG_MIRROR_HOST}"
	fi
	# -- core: the checker keeps its search patterns; set aside, installed as the renamed variant
	_rnv="${COREDIR}/src/opnsense/scripts/durg/durg-verify.sh"
	[ ! -f "${_rnv}" ] || run $LINENO mv "${_rnv}" "${CACHE_DIR}/durg-verify.core"
	: > "${CACHE_DIR}/rename-core.list"
	# shellcheck disable=SC2086
	sh "${RENAME_SCRIPT}" -l "${CACHE_DIR}/rename-core.list" -c "${_notices}" ${_rn_args} "${COREDIR}" \
		|| die $LINENO "the rename of ${COREDIR} failed"
	CORE_TREE="durgfw"
	[ -d "${COREDIR}/src/durgfw" ] || die $LINENO "core tree src/durgfw missing after the rename"
	# upstream repository documents (contribution guides, issue templates): not part of this product
	for _ud in .github AGENTS.md CONTRIBUTING.md SECURITY.md README.md; do
		[ -e "${COREDIR}/${_ud}" ] && run $LINENO rm -rf "${COREDIR}/${_ud}"
	done
	if [ -f "${CACHE_DIR}/durg-verify.core" ]; then
		verify_renamed "${CACHE_DIR}/durg-verify.core" "${COREDIR}/src/durgfw/scripts/durg/durg-verify.sh" \
			|| die $LINENO "could not write the renamed durg-verify.sh"
		sh -n "${COREDIR}/src/durgfw/scripts/durg/durg-verify.sh" || die $LINENO "renamed durg-verify.sh does not parse"
	fi
	# -- the antiphishing rule set: renamed in the signature bundle as in the core's rule list
	_aps="${SIGBUNDLE_DIR:-${CACHE_DIR}/sigbundle}/pack"
	if [ -f "${_aps}/suricata/rules/antiphishing-opnsense.rules" ]; then
		run $LINENO mv "${_aps}/suricata/rules/antiphishing-opnsense.rules" "${_aps}/suricata/rules/antiphishing-durgfw.rules"
		log "  signature bundle: antiphishing-opnsense.rules -> antiphishing-durgfw.rules"
	fi
	if [ -f "${_aps}/SHA256SUMS" ]; then
		# the lists name the renamed file (idempotent: also a pack reused from an earlier run)
		for _apf in "${_aps}/SHA256SUMS" "${_aps}/PACK-INFO" "${_aps}/suricata/extra.list"; do
			[ -f "${_apf}" ] && grep -q 'antiphishing-opnsense' "${_apf}" \
				&& run $LINENO sed -i '' 's/antiphishing-opnsense/antiphishing-durgfw/g' "${_apf}"
		done
		# the edited files get their checksums again (durg-sigload checks every listed file)
		for _apr in PACK-INFO suricata/extra.list; do
			[ -f "${_aps}/${_apr}" ] || continue
			_aph="$(openssl dgst -sha256 -r "${_aps}/${_apr}" | cut -d' ' -f1)"
			awk -v f="${_apr}" -v h="${_aph}" '{ p = $0; sub(/^[^ ]+  /, "", p); if (p == f) $0 = h "  " f; print }' \
				"${_aps}/SHA256SUMS" > "${_aps}/SHA256SUMS.durgtmp" && mv "${_aps}/SHA256SUMS.durgtmp" "${_aps}/SHA256SUMS" \
				|| die $LINENO "could not update ${_aps}/SHA256SUMS"
		done
		# every listed file matches again
		while IFS= read -r _apl; do
			[ -n "${_apl}" ] || continue
			[ "$(openssl dgst -sha256 -r "${_aps}/${_apl#*  }" | cut -d' ' -f1)" = "${_apl%%  *}" ] \
				|| die $LINENO "signature bundle: ${_apl#*  } does not match SHA256SUMS after the rename"
		done < "${_aps}/SHA256SUMS"
	fi
	_apx="${COREDIR}/src/durgfw/scripts/suricata/metadata/rules/julioliraup-antiphing.xml"
	if [ -f "${_apx}" ]; then
		run $LINENO sed -i '' -E "s#url=\"https?://[^\"]*antiphishing-durgfw\\.tar\\.gz\"#url=\"https://${PKG_MIRROR_HOST}/rules/antiphishing-durgfw.tar.gz\"#" "${_apx}"
		log "  antiphishing updates: https://${PKG_MIRROR_HOST}/rules/antiphishing-durgfw.tar.gz (publish it there)"
	fi
	# -- core: nothing may name it any more (the legal folder and LICENSE are the central texts)
	_rnl="$(grep -rnIi 'opnsense' "${COREDIR}" --exclude-dir=.git 2>/dev/null \
		| grep -vE '^[^:]*/(legal/[^:]*|LICENSE[^:]*):' | grep -v '/scripts/durg/durg-verify.sh:' | head -n 10 || true)"
	[ -z "${_rnl}" ] || { printf '%s\n' "${_rnl}"; die $LINENO "the core still names OPNsense (lines above)"; }
	log "Core: $(wc -l < "${CACHE_DIR}/rename-core.list" | tr -d ' ') file(s) and names renamed; nothing names OPNsense"
	NEW_FILES=$((NEW_FILES + 1))
	_pl=""; command -v php >/dev/null 2>&1 && _pl="php"
	[ -x "${CACHE_DIR}/phplint/php" ] && _pl="${CACHE_DIR}/phplint/php"
	if [ -n "${_pl}" ]; then
		_pb=0
		for _pf in $(find "${COREDIR}/src" -name '*.php' -o -name '*.inc'); do
			"${_pl}" -n -l "${_pf}" >/dev/null 2>&1 || { echo "PHP syntax: ${_pf}"; _pb=$((_pb + 1)); }
		done
		[ "${_pb}" = "0" ] || die $LINENO "${_pb} PHP file(s) do not parse after the rename"
		log "Core: every PHP file parses after the rename"
	else
		warn "no php on this host: PHP syntax after the rename not checked here (the image check runs the GUI)"
	fi
	# -- plugins: whole tree (framework + every plugin), committed on the DURG-FW branch
	if [ -d "${PLUGINSDIR}/.git" ]; then
		if [ "$(git -C "${PLUGINSDIR}" rev-parse --abbrev-ref HEAD)" != "${DURG_CORE_BRANCH}" ]; then
			git -C "${PLUGINSDIR}" rev-parse --abbrev-ref HEAD > "${PLUGINS_BRANCH_FILE}"
			run $LINENO git -C "${PLUGINSDIR}" checkout -q -B "${DURG_CORE_BRANCH}"
		fi
		: > "${CACHE_DIR}/rename-plugins.list"
		# shellcheck disable=SC2086
		sh "${RENAME_SCRIPT}" -l "${CACHE_DIR}/rename-plugins.list" -c "${_notices}" ${_rn_args} "${PLUGINSDIR}" \
			|| die $LINENO "the rename of ${PLUGINSDIR} failed"
		for _ud in .github AGENTS.md CONTRIBUTING.md SECURITY.md README.md; do
			[ -e "${PLUGINSDIR}/${_ud}" ] && run $LINENO rm -rf "${PLUGINSDIR}/${_ud}"
		done
		# a maintainer address the rename produced (opnsense@moov.de -> durgfw@moov.de) does not
		# exist: such plugins name the product's own contact
		for _pmf in $(grep -rlE '^PLUGIN_MAINTAINER=.*durgfw' "${PLUGINSDIR}" --include=Makefile --exclude-dir=.git 2>/dev/null); do
			run $LINENO sed -i '' -E "s#^PLUGIN_MAINTAINER=([[:space:]]*).*durgfw.*\$#PLUGIN_MAINTAINER=\1${DURG_EMAIL}#" "${_pmf}"
		done
		_rnl="$(grep -rnIi 'opnsense' "${PLUGINSDIR}" --exclude-dir=.git 2>/dev/null \
			| grep -vE '^[^:]*/(legal/[^:]*|LICENSE[^:]*):' | head -n 10 || true)"
		[ -z "${_rnl}" ] || { printf '%s\n' "${_rnl}"; die $LINENO "the plugins still name OPNsense (lines above)"; }
		run $LINENO git -C "${PLUGINSDIR}" add -A
		if ! git -C "${PLUGINSDIR}" diff --cached --quiet; then
			run $LINENO git -C "${PLUGINSDIR}" -c user.name="DURG-FW Build" -c user.email="${DURG_EMAIL}" \
				commit -q -m "DURG-FW ${DURG_VERSION}: complete rename OPNsense -> DurgFW"
		fi
		PLUGINS_BRANCH_ARG="PLUGINSBRANCH=${DURG_CORE_BRANCH}"
		log "Plugins: $(wc -l < "${CACHE_DIR}/rename-plugins.list" | tr -d ' ') file(s) and names renamed, committed on ${DURG_CORE_BRANCH}"
	fi
	# -- FreeBSD tree: the author lines that the FreeBSD sources step removes (recorded here,
	#    before the core commit, so they are in the central notices of this core)
	git -C "${SRCDIR}" grep -nIiE '(copyright|\(c\) [0-9]|author).*(opnsense|deciso)' -- . ':!.github' 2>/dev/null \
		| sed 's#^#src/#' >> "${_notices}" || true
	# -- ports: the category folder becomes durgfw/ (package origins durgfw/<port>); every port in
	#    it renames its downloaded sources at post-patch; the tools list it under the new name
	if [ -d "${PORTSDIR}/opnsense" ]; then
		run $LINENO mv "${PORTSDIR}/opnsense" "${PORTSDIR}/durgfw"
		printf '%s\n' "renamed-category" > "${CACHE_DIR}/ports-category.renamed"
	fi
	[ -d "${PORTSDIR}/durgfw" ] || die $LINENO "ports category durgfw/ missing"
	# the category the packages record (pkg query %C): durgfw, like their origin
	if grep -qE '^THIS_CATEGORY=[[:space:]]*opnsense[[:space:]]*$' "${PORTSDIR}/durgfw/Makefile.inc" 2>/dev/null; then
		run $LINENO sed -i '' -E 's/^THIS_CATEGORY=([[:space:]]*)opnsense[[:space:]]*$/THIS_CATEGORY=\1durgfw/' "${PORTSDIR}/durgfw/Makefile.inc"
	fi
	grep -qE '^THIS_CATEGORY=[[:space:]]*durgfw[[:space:]]*$' "${PORTSDIR}/durgfw/Makefile.inc" \
		|| die $LINENO "durgfw/Makefile.inc does not set THIS_CATEGORY=durgfw (upstream changed)"
	# ports that take GH_ACCOUNT from the category (installer) still download from the upstream account;
	# done here for all of them, because the installer is extracted before its own rename_port_prepare
	for _gha in $(grep -lE '^GH_ACCOUNT=[[:space:]]*\$\{CATEGORIES:\[1\]\}' "${PORTSDIR}"/durgfw/*/Makefile 2>/dev/null || true); do
		run $LINENO sed -i '' -E 's/^GH_ACCOUNT=([[:space:]]*)\$\{CATEGORIES:\[1\]\}/GH_ACCOUNT=\1opnsense/' "${_gha}"
		printf '%s\n' "${_gha}" >> "${PORTS_MODIFIED}"
	done
	# base.plist lists the files of the previous base set: the version files there are the renamed
	# ones, so the obsolete list of the base set does not name the upstream paths
	for _tf in "${TOOLSDIR}/config/${OPN_SERIES}"/base.plist.* "${TOOLSDIR}/config/${OPN_SERIES}"/base.obsolete.*; do
		[ -f "${_tf}" ] || continue
		if grep -q '/usr/local/opnsense/' "${_tf}"; then
			grep -qxF "${_tf}" "${TOOLS_MODIFIED}" 2>/dev/null || printf '%s\n' "${_tf}" >> "${TOOLS_MODIFIED}"
			run $LINENO sed -i '' 's#/usr/local/opnsense/#/usr/local/durgfw/#g' "${_tf}"
		fi
	done
	for _tf in "${TOOLSDIR}/config/${OPN_SERIES}"/*.conf; do
		if grep -q '^opnsense/' "${_tf}"; then
			grep -qxF "${_tf}" "${TOOLS_MODIFIED}" 2>/dev/null || printf '%s\n' "${_tf}" >> "${TOOLS_MODIFIED}"
			run $LINENO sed -i '' 's#^opnsense/#durgfw/#' "${_tf}"
		fi
	done
	# the build tools write version files into the image (base, kernel, packages)
	for _tf in "${TOOLSDIR}"/build/*.sh; do
		if grep -qE 'usr/local/opnsense/version|PORTSDIR\}/opnsense/' "${_tf}"; then
			grep -qxF "${_tf}" "${TOOLS_MODIFIED}" 2>/dev/null || printf '%s\n' "${_tf}" >> "${TOOLS_MODIFIED}"
			run $LINENO sed -i '' -e 's#usr/local/opnsense/version#usr/local/durgfw/version#g' -e 's#PORTSDIR}/opnsense/#PORTSDIR}/durgfw/#g' "${_tf}"
		fi
	done
	log "Tools: image version files go to /usr/local/durgfw/version; port list uses durgfw/"
	: > "${CACHE_DIR}/rename-ports.list"
	for _rpd in "${PORTSDIR}"/durgfw/*/; do
		_rpd="${_rpd%/}"
		[ -f "${_rpd}/Makefile" ] || continue
		# the installer is prepared in its own step, after its own pkg-plist edits
		case "${_rpd##*/}" in durg-fw|opnsense|opnsense-devel|os-*|installer) continue ;; esac
		rename_port_prepare "${_rpd}"
	done
	# notices of the OPNsense-authored tools whose sources the ports download (recorded from a
	# host-side copy, the post-patch hook removes the same lines inside the build chroot)
	_rn_w='[Oo][Pp][Nn][Ss][Ee][Nn][Ss][Ee]'; _rn_d='[Dd][Ee][Cc][Ii][Ss][Oo]'
	_rn_c='([Cc][Oo][Pp][Yy][Rr][Ii][Gg][Hh][Tt]|\([Cc]\)[[:space:]]*[0-9]|[Aa][Uu][Tt][Hh][Oo][Rr])'
	_rn_copy_re="${_rn_c}.*(${_rn_w}|${_rn_d})|(${_rn_w}|${_rn_d}).*${_rn_c}"
	_rn_n0="$(wc -l < "${_notices}" | tr -d ' ')"
	# own DISTDIR/WRKDIRPREFIX: files left in /usr/ports/distfiles break the tools' unionfs stage
	# later ("rm: ... Operation not supported" in setup_distfiles, build 125)
	_rn_mk="DISTDIR=${CACHE_DIR}/host-distfiles WRKDIRPREFIX=${CACHE_DIR}/notice-work"
	mkdir -p "${CACHE_DIR}/host-distfiles" "${CACHE_DIR}/notice-work"
	for _rpn in update installer lang pam dhcp6c dhcrelay filterlog filterlog-go ifinfo cpustats hostwatch netflector ndp-proxy-go py-haproxy-cli; do
		_rpd="${PORTSDIR}/durgfw/${_rpn}"
		[ -f "${_rpd}/Makefile" ] || continue
		if make -C "${_rpd}" ${_rn_mk} BATCH=yes ${PORTS_VULN_FLAG} extract >/dev/null 2>&1; then
			_rpw="$(make -C "${_rpd}" ${_rn_mk} -V WRKSRC 2>/dev/null)"
			# (the same expression as durg-rename.sh; git grep --no-index refuses paths outside a tree)
			[ -d "${_rpw}" ] || die $LINENO "ports/${_rpn}: WRKSRC ${_rpw} missing after extract"
			grep -rnIE "${_rn_copy_re}" "${_rpw}" 2>/dev/null | grep -v 'MAINTAINER' \
				| sed "s#^${_rpw}/#ports/${_rpn}/#" >> "${_notices}" || true
			make -C "${_rpd}" ${_rn_mk} clean >/dev/null 2>&1 || true
		else
			warn "ports/${_rpn}: sources not extracted on the host - its author lines are not listed"
		fi
	done
	rmdir "${PORTSDIR}/distfiles" 2>/dev/null || true
	log "Notices: $(( $(wc -l < "${_notices}" | tr -d ' ') - _rn_n0 )) copyright/author line(s) from the tool sources"
	# -- the central notices file (licence texts stay in LEGAL-NOTICES.txt and LICENSE)
	_ac="${COREDIR}/src/durgfw/legal/AUTHORS-AND-COPYRIGHTS.txt"
	{
		echo "${NEW_NAME_NOSPACE} ${DURG_VERSION} - authors and copyright notices"
		echo
		echo "These copyright and author lines were part of the individual source files of ${NEW_NAME_NOSPACE}"
		echo "(core, plugins, tools and the FreeBSD tree it is built from). They are kept here, word for"
		echo "word, together with the file each came from. The licence terms (BSD 2-Clause unless the"
		echo "file says otherwise) are in LEGAL-NOTICES.txt in this folder."
		echo
		sed -E "s#^${COREDIR}/#core/#; s#^${PLUGINSDIR}/#plugins/#" "${_notices}" | sort -u
	} > "${_ac}"
	NEW_FILES=$((NEW_FILES + 1))
	log "Notices: $(sort -u "${_notices}" | wc -l | tr -d ' ') copyright/author line(s) moved to legal/AUTHORS-AND-COPYRIGHTS.txt"
fi
if [ "${NEW_FILES}" -gt 0 ]; then
	log "File set changed - regenerating the core package plist"
	run $LINENO make -C "${COREDIR}" plist-fix
fi
run $LINENO git -C "${COREDIR}" add -A
# 'git add -A' skips files that a .gitignore rule matches, but the plist made
# above lists them: tools then build core from the branch without them and
# stop with "Package file lists do not match". Files this run created that
# git ignores are added explicitly.
for _p in $(git -C "${COREDIR}" ls-files --others --ignored --exclude-standard src 2>/dev/null || true); do
	if [ "${COREDIR}/${_p}" -nt "${BUILD_STAMP}" ]; then
		log "Adding ${_p} (matched by a .gitignore rule)"
		run $LINENO git -C "${COREDIR}" add -f "${_p}"
	fi
done
if git -C "${COREDIR}" diff --cached --quiet; then
	warn "Nothing to commit - did the rebranding have no effect?"
else
	run $LINENO dgit commit -q -m "DURG-FW ${DURG_VERSION}: rebrand of OPNsense ${CORE_REF}"
fi
run $LINENO dgit tag -f -a "${DURG_VERSION}" -m "DURG-FW ${DURG_VERSION}"
_pkgver="$(make -C "${COREDIR}" -V CORE_PKGVERSION 2>/dev/null | tail -n 1 || true)"
if [ "${_pkgver}" = "${DURG_VERSION}" ]; then
	log "Core reports package version ${_pkgver}"
else
	warn "Core reports package version '${_pkgver}', expected ${DURG_VERSION} - VERIFY"
fi

# COREBRANCH tells tools that core is expected on the local DURG branch.
# VERIFY: if tools stops with "does not match expected branch", its message
# names the variable to set.
BUILD_ARGS="${MAKE_ARGS} COREBRANCH=${DURG_CORE_BRANCH}${PLUGINS_BRANCH_ARG:+ ${PLUGINS_BRANCH_ARG}}"
if [ -n "${SIGNING_PRIVKEY}" ]; then
	BUILD_ARGS="${BUILD_ARGS} PRIVKEY=${SIGNING_PRIVKEY} PUBKEY=${SIGNING_PUBKEY}"
fi

# =====================================================================
# FREEBSD SOURCES: DURG-FW KERNEL, LOADER BANNER AND KERNEL BANNER
# =====================================================================
if [ "${BUILD_BASE}" = "1" ]; then
	step "FreeBSD sources: kernel ${KERNEL_IDENT} and boot banners"
	[ -d "${SRCDIR}/.git" ] || die $LINENO "${SRCDIR} is not a git checkout"
	git -C "${SRCDIR}" rev-parse HEAD > "${SRC_BASE_FILE}"
	_src_changed=""

	if [ "${CUSTOM_KERNEL}" = "1" ]; then
		# The build tools use the SMP configuration by default (KERNEL=SMP).
		# DURGFW is a copy of it with every driver and option kept, its own
		# ident and the KERNEL_EXTRA lines.
		_kdirs=""
		for _d in "${TOOLSDIR}/config/${OPN_SERIES}" "${SRCDIR}/sys/${ARCH}/conf"; do
			if [ -f "${_d}/SMP" ]; then
				_kdirs="${_kdirs} ${_d}"
			fi
		done
		[ -n "${_kdirs}" ] || die $LINENO "Kernel configuration SMP not found in ${TOOLSDIR}/config/${OPN_SERIES} or ${SRCDIR}/sys/${ARCH}/conf"
		for _d in ${_kdirs}; do
			_k="${_d}/${KERNEL_IDENT}"
			{
				echo "# DURG-FW kernel configuration, generated by build-durg-fw.sh"
				echo "# from ${_d}/SMP with every driver and option kept."
				grep -vE '^[[:space:]]*ident[[:space:]]' "${_d}/SMP"
				echo
				printf 'ident\t\t%s\n' "${KERNEL_IDENT}"
			} > "${_k}"
			printf '%s\n' "${KERNEL_EXTRA}" | tr ';' '\n' | while read -r _kw _kv _krest; do
				[ -n "${_kw}" ] || continue
				if grep -qsE "^[[:space:]]*${_kw}[[:space:]]+${_kv}([[:space:]]|\$)" \
					"${_d}/SMP" "${SRCDIR}/sys/${ARCH}/conf/GENERIC"; then
					echo "# ${_kw} ${_kv}: already set upstream" >> "${_k}"
				else
					printf '%s\t\t%s\n' "${_kw}" "${_kv}" >> "${_k}"
				fi
			done
			log "Wrote ${_k}"
		done
		_kconf="${SRCDIR}/sys/${ARCH}/conf/${KERNEL_IDENT}"
		_kconf_tmp=0
		if [ ! -f "${_kconf}" ]; then
			# The tools install the configuration into the source tree at
			# kernel build time and fill in build-time placeholders such as
			# %%DEBUG%% there. config(8) cannot read those, so it checks a
			# copy without them, which is deleted again afterwards.
			sed -E -e 's/^[[:space:]]*%%[A-Z0-9_]+%%[[:space:]]*$/# (build-time placeholder)/' \
				-e 's/%%[A-Z0-9_]+%%//g' "${_k}" > "${_kconf}"
			_kconf_tmp=1
		fi
		log "Kernel additions: $(grep -E '^(ident|options|nooptions|device|nodevice)[[:space:]]' "${_kconf}" | tail -n 4 | tr '\n\t' '; ')"
		run $LINENO rm -rf "${CACHE_DIR}/kernel-config-check"
		if ! (cd "${SRCDIR}/sys/${ARCH}/conf" && config -d "${CACHE_DIR}/kernel-config-check" "${KERNEL_IDENT}"); then
			cat -n "${_kconf}"
			if [ "${_kconf_tmp}" = "1" ]; then
				rm -f "${_kconf}"
			fi
			die $LINENO "config(8) rejected kernel configuration ${KERNEL_IDENT} (messages and numbered file above)"
		fi
		log "config(8) accepted ${KERNEL_IDENT}"
		if [ "${_kconf_tmp}" = "1" ]; then
			run $LINENO rm -f "${_kconf}"
		else
			_src_changed="${_src_changed} sys/${ARCH}/conf/${KERNEL_IDENT}"
		fi
		BUILD_ARGS="${BUILD_ARGS} KERNEL=${KERNEL_IDENT}"
	fi

	if [ "${KERNEL_BANNER}" != "off" ]; then
		# sys/sys/copyright.h holds the copyright and trademark lines the
		# kernel prints first at boot. The "FreeBSD 15.1-RELEASE" version
		# line after them stays: other software checks that OS name.
		_h="${SRCDIR}/sys/sys/copyright.h"
		[ -f "${_h}" ] || die $LINENO "${_h} not found"
		# FreeBSD 15 declares them "const char copyright[] = ...".
		_nc="$(grep -cE '^(const )?char copyright\[\] = ' "${_h}" || true)"
		_nt="$(grep -cE '^(const )?char trademark\[\] = ' "${_h}" || true)"
		if [ "${_nc}" = "1" ] && [ "${_nt}" = "1" ]; then
			DURG_BANNER="\"${BOOT_TITLE}\\n${BOOT_TAGLINE}\\n\""
			DURG_BANNER_MODE="${KERNEL_BANNER}"
			export DURG_BANNER DURG_BANNER_MODE
			awk '
				match($0, /^(const )?char copyright\[\] = /) {
					pre = substr($0, 1, RLENGTH)
					if (ENVIRON["DURG_BANNER_MODE"] == "replace")
						print pre ENVIRON["DURG_BANNER"] ";"
					else
						print pre ENVIRON["DURG_BANNER"] " " substr($0, RLENGTH + 1)
					next
				}
				match($0, /^(const )?char trademark\[\] = /) && ENVIRON["DURG_BANNER_MODE"] == "replace" {
					print substr($0, 1, RLENGTH) "\"\";"
					next
				}
				{ print }
			' "${_h}" > "${_h}.durg"
			run $LINENO mv "${_h}.durg" "${_h}"
			log "Kernel banner (${KERNEL_BANNER}): $(grep -E '^(const )?char (copyright|trademark)\[\] = ' "${_h}" | tr '\n' ' ')"
			_src_changed="${_src_changed} sys/sys/copyright.h"
		else
			warn "copyright.h layout not recognised (copyright[] x${_nc}, trademark[] x${_nt}) - kernel banner unchanged"
		fi
	fi

	if [ "${LOADER_BANNER}" = "1" ]; then
		# The loader prints bootprog_info ("FreeBSD/amd64 EFI loader, ...").
		_nv="${SRCDIR}/stand/common/newvers.sh"
		if [ -f "${_nv}" ] && [ "$(grep -c 'bootprog_info="FreeBSD/' "${_nv}" || true)" = "1" ]; then
			run $LINENO sed -i '' "s#bootprog_info=\"FreeBSD/#bootprog_info=\"${NEW_NAME_NOSPACE}/#" "${_nv}"
			log "Loader banner: ${NEW_NAME_NOSPACE}/${ARCH} ... loader"
			_src_changed="${_src_changed} stand/common/newvers.sh"
		else
			warn "stand/common/newvers.sh layout not recognised - loader banner unchanged"
		fi
	fi

	if [ "${SINGLE_USER_PASSWORD}" = "1" ]; then
		# init(8) asks for the root password in single-user mode when the
		# "console" entry of /etc/ttys is insecure. Only that entry changes:
		# the ttyv/ttyu lines stay secure, or root could not log in to the
		# console menu. FreeBSD 15 keeps one sbin/init/ttys for all
		# architectures; older trees had sbin/init/ttys.<arch>.
		_tt=""
		for _c in "sbin/init/ttys.${ARCH}" "sbin/init/ttys"; do
			if [ -f "${SRCDIR}/${_c}" ]; then
				_tt="${_c}"
				break
			fi
		done
		if [ -z "${_tt}" ]; then
			warn "sbin/init/ttys not found - single-user mode unchanged"
		elif grep -qE '^console[[:space:]].*[[:space:]]secure[[:space:]]*$' "${SRCDIR}/${_tt}"; then
			run $LINENO sed -i '' -E 's/^(console[[:space:]].*[[:space:]])secure[[:space:]]*$/\1insecure/' "${SRCDIR}/${_tt}"
			grep -qE '^console[[:space:]].*[[:space:]]insecure[[:space:]]*$' "${SRCDIR}/${_tt}" \
				|| die $LINENO "${_tt}: console entry not changed to insecure"
			log "Single-user mode: root password required (console insecure in ${_tt})"
			_src_changed="${_src_changed} ${_tt}"
		elif grep -qE '^console[[:space:]].*[[:space:]]insecure[[:space:]]*$' "${SRCDIR}/${_tt}"; then
			log "Single-user mode: console already insecure in ${_tt}"
		else
			warn "${_tt}: console entry not recognised - single-user mode unchanged"
		fi
	fi

	# kit .48 (complete rename): the OPNsense FreeBSD tree names the product in bsdinstall's scripts
	_osn="usr.sbin/bsdinstall/include/Makefile"
	if [ -f "${SRCDIR}/${_osn}" ] && grep -q '^OSNAME?=[[:space:]]*OPNsense[[:space:]]*$' "${SRCDIR}/${_osn}"; then
		run $LINENO sed -i '' -E "s/^OSNAME\?=([[:space:]]*)OPNsense[[:space:]]*\$/OSNAME?=\1${NEW_NAME_NOSPACE}/" "${SRCDIR}/${_osn}"
		grep -q "^OSNAME?=[[:space:]]*${NEW_NAME_NOSPACE}\$" "${SRCDIR}/${_osn}" || die $LINENO "${_osn}: OSNAME not changed"
		log "bsdinstall: OSNAME ${NEW_NAME_NOSPACE}"
		_src_changed="${_src_changed} ${_osn}"
	fi

	# kit .48 (RENAME_ALL): no reference to the upstream project in the FreeBSD tree either. Author
	# lines naming it go (recorded in the core's legal/AUTHORS-AND-COPYRIGHTS.txt at the rename
	# step); the upstream issue templates go.
	if [ "${RENAME_ALL}" = "1" ]; then
		if [ -d "${SRCDIR}/.github" ]; then
			run $LINENO git -C "${SRCDIR}" rm -rq .github
		fi
		for _sf in $(git -C "${SRCDIR}" grep -Il -iE '(copyright|\(c\) [0-9]|author).*(opnsense|deciso)' -- . 2>/dev/null || true); do
			run $LINENO sed -i '' -E '/([Cc][Oo][Pp][Yy][Rr][Ii][Gg][Hh][Tt]|\([Cc]\) [0-9]|[Aa]uthor).*([Oo][Pp][Nn][Ss][Ee][Nn][Ss][Ee]|[Dd][Ee][Cc][Ii][Ss][Oo])/d' "${SRCDIR}/${_sf}"
			_src_changed="${_src_changed} ${_sf}"
			log "FreeBSD tree: author line(s) moved to the legal notices: ${_sf}"
		done
		_srl="$(git -C "${SRCDIR}" grep -nIi 'opnsense' -- . 2>/dev/null | head -n 10 || true)"
		[ -z "${_srl}" ] || { printf '%s\n' "${_srl}"; die $LINENO "the FreeBSD tree still names the upstream project (lines above)"; }
	fi

	if [ -n "${_src_changed}" ]; then
		run $LINENO git -C "${SRCDIR}" add -f ${_src_changed}
		run $LINENO git -C "${SRCDIR}" -c user.name="DURG-FW Build" -c user.email="${DURG_EMAIL}" \
			commit -q -m "DURG-FW ${DURG_VERSION}: kernel ${KERNEL_IDENT}, boot and kernel banners"
		log "Committed to ${SRCDIR}; the upstream head is kept in ${SRC_BASE_FILE}"
	fi
fi

# =====================================================================
# 5. BUILD
# =====================================================================
cd "${TOOLSDIR}"
SETSDIR="$(tools_print SETSDIR)"
case "${SETSDIR}" in /*) ;; *) SETSDIR="/usr/local/opnsense/build/${OPN_SERIES}/${ARCH}/sets" ;; esac
IMAGESDIR="$(tools_print IMAGESDIR)"
case "${IMAGESDIR}" in /*) ;; *) IMAGESDIR="/usr/local/opnsense/build/${OPN_SERIES}/${ARCH}/images" ;; esac
for _p in "${SETSDIR}" "${IMAGESDIR}"; do
	case "${_p}" in
		*\"*|*"'"*|*" "*) die $LINENO "unexpected path from the tools: ${_p}" ;;
	esac
	# Earlier versions of this script kept a trailing quote and wrote the
	# packages set into "<sets>\"", where the tools never looked.
	if [ -d "${_p}\"" ]; then
		log "Removing ${_p}\" left by an earlier run"
		run $LINENO rm -rf "${_p}\""
	fi
done
log "Sets: ${SETSDIR}"
log "Images: ${IMAGESDIR}"

SETS_INDEX_URL="${SETS_MIRROR%/}/FreeBSD:${FBSD_MAJOR}:${ARCH}/${OPN_SERIES}/sets/"
if [ "${OFFLINE}" = "1" ]; then
	# the sets the bundle holds are the sets there are
	SETS_INDEX="$(ls "${OFFLINE_DIR}/sets" 2>/dev/null || true)"
	offline_stage_sets
else
	SETS_INDEX="$(fetch -q -T 60 -o - "${SETS_INDEX_URL}" 2>/dev/null || true)"
fi
if [ -n "${SETS_INDEX}" ]; then
	log "Published base sets    : $(set_versions base | tr '\n' ' ')"
	log "Published packages sets: $(set_versions packages | tr '\n' ' ')"
else
	warn "Could not read ${SETS_INDEX_URL} - assuming sets named ${OPN_RELEASE}"
fi

# ---- Hardened compiler flags (HARDEN_PORTS)
# The ports framework enables Mk/Features/{pie,relro,bind_now}.mk for every
# port that is not marked PIE_UNSAFE etc. when WITH_<feature> is set; the tools
# generate the build chroot's /etc/make.conf from config/<series>/make.conf.
# The FreeBSD base honours WITH_BIND_NOW from src.conf (PIE and RELRO are
# already the 15.x defaults). Both files are restored on the next run.
if [ "${HARDEN_PORTS}" = "1" ]; then
	step "Hardened compiler flags: PIE, RELRO, BIND_NOW"
	for _hf in make.conf src.conf; do
		_hp="${TOOLSDIR}/config/${OPN_SERIES}/${_hf}"
		[ -f "${_hp}" ] || die $LINENO "${_hp} not found"
		grep -q 'DURG-FW hardened build' "${_hp}" && die $LINENO "${_hp} already has the DURG-FW hardening block - restore it (git checkout) and run again"
		printf '%s\n' "${_hp}" >> "${TOOLS_MODIFIED}"
	done
	cat >> "${TOOLSDIR}/config/${OPN_SERIES}/make.conf" <<'MK'

# DURG-FW hardened build (HARDEN_PORTS=1): position-independent executables,
# read-only relocations and immediate binding for every port compiled here
WITH_PIE=		yes
WITH_RELRO=		yes
WITH_BIND_NOW=		yes
# Ports that drop the flags above (found by the ASLR audit of build 26.7.4_106):
# - CMake ports: CMAKE_POSITION_INDEPENDENT_CODE compiles -fPIE but does not
#   link with -pie (CMake policy CMP0083), so the programs stay non-PIE.
#   With -shared, clang ignores -pie, so the libraries and modules are unaffected.
.if ${.CURDIR:M*/www/lighttpd} || ${.CURDIR:M*/security/clamav}
LDFLAGS+=	-pie
.endif
# - dns/unbound: the PYTHON option passes LDFLAGS= on the configure command
#   line, which replaces -pie and -Wl,-znow. unbound's own --enable-pie and
#   --enable-relro-now are ignored when CFLAGS is set (always, in ports), so
#   the flags go in LIBS, which configure keeps and appends to every link
#   (tested 2026-11-24: unbound, unbound-control, -checkconf, -anchor, -host
#   all PIE + RELRO + BIND_NOW; libunbound.so still builds).
.if ${.CURDIR:M*/dns/unbound}
LIBS+=	-pie -Wl,-znow -Wl,-zrelro
.endif
MK
	cat >> "${TOOLSDIR}/config/${OPN_SERIES}/src.conf" <<'SRC'
# DURG-FW hardened build (HARDEN_PORTS=1)
WITH_PIE=yes
WITH_RELRO=yes
WITH_BIND_NOW=yes
SRC
	log "  ${TOOLSDIR#/usr/}/config/${OPN_SERIES}/make.conf: WITH_PIE WITH_RELRO WITH_BIND_NOW (+ PIE link fixes for lighttpd, clamav, unbound)"
	if [ "${BUILD_BASE}" = "1" ]; then
		log "  ${TOOLSDIR#/usr/}/config/${OPN_SERIES}/src.conf: WITH_PIE WITH_RELRO WITH_BIND_NOW (base is compiled here)"
	else
		warn "BUILD_BASE=0: the prefetched upstream base keeps its own flags (no BIND_NOW for base programs such as tftpd and ftp-proxy)"
	fi
fi

# kit .48: the upstream tools build the base WITHOUT_AUDIT (no auditd, praudit, audit_control), so
# AUDITD=1 had nothing to start. Keep audit in the base; the kernel has options AUDIT via GENERIC.
if [ "${AUDITD}" = "1" ] && [ "${BUILD_BASE}" = "1" ]; then
	_scf="${TOOLSDIR}/config/${OPN_SERIES}/src.conf"
	if grep -q '^WITHOUT_AUDIT=' "${_scf}"; then
		grep -qxF "${_scf}" "${TOOLS_MODIFIED}" 2>/dev/null || printf '%s\n' "${_scf}" >> "${TOOLS_MODIFIED}"
		run $LINENO sed -i '' '/^WITHOUT_AUDIT=/d' "${_scf}"
		log "${_scf#/usr/}: WITHOUT_AUDIT removed - the base gets auditd, praudit and audit_control (AUDITD=1)"
	fi
elif [ "${AUDITD}" = "1" ]; then
	warn "AUDITD=1 needs BUILD_BASE=1: the upstream base is built WITHOUT_AUDIT, so units would have no auditd"
fi

# ---- Base and kernel
if [ "${BUILD_BASE}" = "1" ]; then
	step "Compiling FreeBSD base and kernel"
	# The tools reuse any base and kernel set already present ("Reusing base
	# set"). A set from an earlier run, or a prefetched upstream set, lacks
	# the DURG-FW kernel and banners, so the sets are removed and compiled
	# again unless they were built from exactly this source and kernel. The
	# stamp uses the source tree's content hash: the DURG-FW commit is made
	# again on every run and gets a new commit id even when nothing changed.
	_src_stamp="src $(git -C "${SRCDIR}" rev-parse "HEAD^{tree}" 2>/dev/null || echo none) kernel ${CUSTOM_KERNEL}:${KERNEL_IDENT}:$(cksum < "${TOOLSDIR}/config/${OPN_SERIES}/${KERNEL_IDENT}" 2>/dev/null | tr -d ' \t' || echo none) srcconf $(cksum < "${TOOLSDIR}/config/${OPN_SERIES}/src.conf" 2>/dev/null | tr -d ' \t' || echo none) rename ${RENAME_ALL} baseplist $(cat "${TOOLSDIR}/config/${OPN_SERIES}"/base.plist.* 2>/dev/null | cksum | tr -d ' \t')"
	_stamp_file="${CACHE_DIR}/base-kernel.stamp"
	if [ -f "${_stamp_file}" ] && [ "$(cat "${_stamp_file}")" = "${_src_stamp}" ] \
		&& ls "${SETSDIR}"/base-*-"${ARCH}".txz "${SETSDIR}"/kernel-*-"${ARCH}".txz >/dev/null 2>&1; then
		log "Base and kernel sets were compiled from this exact source - reusing them"
	else
		log "Removing existing base and kernel sets so they are compiled from ${SRCDIR} (several hours)"
		rm -f "${_stamp_file}"
		run $LINENO make clean-base ${BUILD_ARGS}
		run $LINENO make clean-kernel ${BUILD_ARGS}
	fi
	host_distfiles_guard
	run $LINENO make base kernel ${BUILD_ARGS}
	printf '%s\n' "${_src_stamp}" > "${_stamp_file}"
	# Firewalls fetch base-<release>-<arch>.txz and kernel-<release>-<arch>.txz;
	# the build names sets after git tags, so give them the release name.
	for _set in base kernel; do
		if ! ls "${SETSDIR}/${_set}-${OPN_RELEASE}-${ARCH}.txz" >/dev/null 2>&1; then
			log "Naming the ${_set} set ${OPN_RELEASE}"
			run $LINENO make "rename-${_set}" VERSION="${OPN_RELEASE}" ${BUILD_ARGS}
		fi
	done
	ls -l "${SETSDIR}" | sed 's/^/    /' || true
	for _set in base kernel; do
		ls "${SETSDIR}/${_set}-${OPN_RELEASE}-${ARCH}.txz" >/dev/null 2>&1 \
			|| warn "${_set}-${OPN_RELEASE}-${ARCH}.txz missing - firewalls could not fetch this set from your mirror"
	done
else
	for _set in base kernel; do
		step "Prefetching ${_set} set"
		_ver="$(pick_set_version "${_set}" "${OPN_RELEASE}")"
		if [ -z "${_ver}" ]; then
			_ver="${OPN_RELEASE}"
		elif [ "${_ver}" != "${OPN_RELEASE}" ]; then
			log "${OPN_RELEASE} did not change ${_set}; using the ${_ver} set (normal for point releases)"
		fi
		if [ "${OFFLINE}" = "1" ]; then
			ls "${OFFLINE_DIR}/sets/${_set}-${_ver}-${ARCH}.txz" >/dev/null 2>&1 \
				|| die $LINENO "offline: ${_set}-${_ver}-${ARCH}.txz is not in the bundle"
			run $LINENO mkdir -p "${SETSDIR}"
			run $LINENO cp -p "${OFFLINE_DIR}/sets/${_set}-${_ver}-${ARCH}.txz"* "${SETSDIR}/"
		else
			run $LINENO make "prefetch-${_set}" VERSION="${_ver}" ${BUILD_ARGS} "${MIRRORS_ARG}"
		fi
	done
fi

# ---- Packages
# Upstream publishes complete packages sets only for some releases. For
# other releases the MINT snapshot of that release's repository is
# downloaded with rsync and packed into a set.
step "Preparing packages set (PACKAGES_SOURCE=${PACKAGES_SOURCE})"
_mode="${PACKAGES_SOURCE}"
if [ "${_mode}" = "auto" ]; then
	if set_versions packages | grep -qxF "${OPN_RELEASE}"; then
		_mode="prefetch"
	elif mint_available; then
		_mode="mint"
	else
		_mode="prefetch"
		warn "No ${OPN_RELEASE} packages set and no MINT snapshot reachable - using the newest older set"
	fi
	log "auto -> ${_mode}"
fi
case "${_mode}" in
prefetch)
	_ver="$(pick_set_version packages "${OPN_RELEASE}")"
	[ -n "${_ver}" ] || _ver="${OPN_RELEASE}"
	[ "${_ver}" = "${OPN_RELEASE}" ] || warn "Packages set ${_ver} is older than ${OPN_RELEASE} - dependencies may lag behind core"
	# Every run starts from the unmodified upstream set, so packages that an
	# earlier run rebuilt cannot leak into this one. The first download is
	# kept in the cache and reused by later runs.
	_pristine="${CACHE_DIR}/sets/packages-${_ver}-${ARCH}.tar"
	run $LINENO make clean-packages ${BUILD_ARGS}
	if [ -s "${_pristine}" ]; then
		log "Using the cached upstream packages set ${_pristine}"
		run $LINENO mkdir -p "${SETSDIR}"
		run $LINENO cp -p "${_pristine}"* "${SETSDIR}/"
	elif [ "${OFFLINE}" = "1" ]; then
		die $LINENO "offline: packages set ${_pristine##*/} is not in the bundle (sets/)"
	else
		run $LINENO make prefetch-packages VERSION="${_ver}" ${BUILD_ARGS} "${MIRRORS_ARG}"
		_got="$(ls -t "${SETSDIR}"/packages-*-"${ARCH}".tar 2>/dev/null | head -n 1 || true)"
		if [ -n "${_got}" ]; then
			run $LINENO mkdir -p "${CACHE_DIR}/sets"
			run $LINENO cp -p "${_got}" "${_pristine}"
			for _sig in "${_got}".*; do
				if [ -f "${_sig}" ]; then
					run $LINENO cp -p "${_sig}" "${_pristine}${_sig#${_got}}"
				fi
			done
			log "Cached the upstream packages set as ${_pristine}"
		fi
	fi
	;;
mint)
	mint_available || die $LINENO "MINT snapshot $(mint_url) is not reachable"
	_cache="${CACHE_DIR}/mint/${OPN_RELEASE}"
	run $LINENO mkdir -p "${_cache}/latest"
	if [ "${OFFLINE}" = "1" ]; then
		log "Using the ${OPN_RELEASE} package snapshot staged from the bundle"
	else
		log "Downloading the ${OPN_RELEASE} package snapshot (about 1 GB, cached for later runs)"
		run $LINENO rsync -a --delete "$(mint_url)/latest/" "${_cache}/latest/"
	fi
	run $LINENO make clean-packages ${BUILD_ARGS}
	run $LINENO mkdir -p "${SETSDIR}"
	run $LINENO tar -C "${_cache}/latest" -cf "${SETSDIR}/packages-${OPN_RELEASE}-${ARCH}.tar" .
	;;
build)
	log "Compiling all ports - this takes many hours"
	host_distfiles_guard
	run $LINENO make ports ${BUILD_ARGS}
	;;
esac
refresh_pkgset_list
[ -n "${PKGSET}" ] || die $LINENO "No packages set found in ${SETSDIR}"
log "Packages set: ${PKGSET} ($(wc -l < "${PKGSET_LIST}" | tr -d ' ') entries)"

# ---- Trace: upstream identifiers inside the packages set
{
	echo
	echo "== opnsense-update (defines the pkg repository name) =="
	_m="$(pkg_member opnsense-update)"
	if [ -n "${_m}" ] && pkg_extract "${_m}" "${CACHE_DIR}/pkg-ou"; then
		echo "package: ${_m##*/}, origin: $(pkg_origin "${_m}")"
		grep -n '^PRODUCT=' "${CACHE_DIR}/pkg-ou/usr/local/sbin/opnsense-update" 2>/dev/null \
			|| echo "no PRODUCT= line in usr/local/sbin/opnsense-update"
	else
		echo "opnsense-update package not found in ${PKGSET}"
	fi
	echo
	echo "== Build tools naming the repository (image assembly) =="
	grep -rnE 'repos/OPNsense|OPNsense\.conf|-r OPNsense' "${TOOLSDIR}/build" "${TOOLSDIR}/Mk" 2>/dev/null | head -n 20
	echo
	echo "== Installer packages: lines naming OPNsense (for a later rebrand) =="
	for _m in $(grep -E '(^|/)All/[^/]*install[^/]*\.pkg$' "${PKGSET_LIST}" || true); do
		echo "--- ${_m##*/} (origin $(pkg_origin "${_m}"))"
		if pkg_extract "${_m}" "${CACHE_DIR}/pkg-inst"; then
			grep -rIn 'OPNsense' "${CACHE_DIR}/pkg-inst" 2>/dev/null \
				| sed "s#^${CACHE_DIR}/pkg-inst##" | head -n 40
		fi
	done
} >> "${TRACE_FILE}"
log "Packages-set trace appended to ${TRACE_FILE}"

if [ "${RENAME_PKG_REPO}" = "1" ]; then
	step "Rebuilding opnsense-update for repository ${PKG_REPO_ID}"
	_m="$(pkg_member opnsense-update)"
	[ -n "${_m}" ] || die $LINENO "opnsense-update is not in the packages set - cannot rename the repository"
	grep -q '^PRODUCT="OPNsense"$' "${CACHE_DIR}/pkg-ou/usr/local/sbin/opnsense-update" 2>/dev/null \
		|| die $LINENO "Packaged opnsense-update has no PRODUCT=\"OPNsense\" line - not patching blindly (see ${TRACE_FILE})"
	_origin="$(rn "$(pkg_origin "${_m}")")"
	_port="${PORTSDIR}/${_origin}"
	if [ -z "${_origin}" ] || [ ! -f "${_port}/Makefile" ]; then
		die $LINENO "Port of opnsense-update not found (origin '${_origin}')"
	fi
	run $LINENO make -C "${_port}" DISTDIR="${CACHE_DIR}/host-distfiles" BATCH=yes ${PORTS_VULN_FLAG} clean extract
	_wrk="$(make -C "${_port}" DISTDIR="${CACHE_DIR}/host-distfiles" -V WRKSRC)"
	_patch="${_port}/files/patch-durg-repository-id"
	run $LINENO mkdir -p "${_port}/files"
	: > "${_patch}"
	write_brand_awk
	brand_fix_tree "${PORTS_MODIFIED}" "${_port}/Makefile" "${_port}/pkg-descr"
	for _rel in $(cd "${_wrk}" && grep -rl '^PRODUCT="OPNsense"$' . | sed 's#^\./##'); do
		sed 's/^PRODUCT="OPNsense"$/PRODUCT="'"${PKG_REPO_ID}"'"/' "${_wrk}/${_rel}" > "${CACHE_DIR}/durg-patch.new"
		(cd "${_wrk}" && diff -u -L "${_rel}.orig" -L "${_rel}" "${_rel}" "${CACHE_DIR}/durg-patch.new") >> "${_patch}" || true
		log "  patching ${_rel}"
	done
	[ -s "${_patch}" ] || die $LINENO "No source file with PRODUCT=\"OPNsense\" in ${_wrk}"
	sed 's/^/    /' "${_patch}"
	run $LINENO make -C "${_port}" clean
	run $LINENO make "ports-opnsense-update" ${BUILD_ARGS} PORTSLIST="${_origin}" PORTSENV="DEPEND=no MISMATCH=no PRUNE=no"
	refresh_pkgset_list
	_m="$(pkg_member "$(rn opnsense-update)")"
	if [ -z "${_m}" ] || ! pkg_extract "${_m}" "${CACHE_DIR}/pkg-ou" \
		|| ! grep -q "^PRODUCT=\"${PKG_REPO_ID}\"\$" "${CACHE_DIR}/pkg-ou/usr/local/sbin/$(rn opnsense-update)"; then
		die $LINENO "Rebuilt opnsense-update does not use repository ${PKG_REPO_ID}"
	fi
	log "opnsense-update (${_m##*/}) now uses repository ${PKG_REPO_ID}"
fi

if [ "${RENAME_ALL}" = "1" ]; then
	step "Package set: upstream core packages and repository-only upstream tools removed"
	# not part of this product: the upstream core packages, and tools of the upstream category that
	# neither the core nor a pre-installed plugin uses (a missing dependency stops the image build)
	refresh_pkgset_list
	_rn_names=""
	for _rn_old in opnsense opnsense-devel opnsense-business; do
		[ -n "$(pkg_member "${_rn_old}")" ] && _rn_names="${_rn_names} ${_rn_old}"
	done
	for _rn_o in ${RENAME_DROP_REPO_ONLY}; do
		_rn_old="$(tar -xOf "${PKGSET}" ./packagesite.pkg 2>/dev/null | tar -xOf - packagesite.yaml 2>/dev/null \
			| sed -n "s/^{\"name\":\"\([^\"]*\)\",\"origin\":\"opnsense\/${_rn_o}\".*/\1/p" | head -n 1)"
		[ -n "${_rn_old}" ] && _rn_names="${_rn_names} ${_rn_old}"
	done
	if [ -n "${_rn_names}" ]; then
		_hsw="$(mktemp -d "${CACHE_DIR}/pkgset-swap.XXXXXX")"
		run $LINENO tar -C "${_hsw}" -xpf "${PKGSET}"
		for _rn_old in ${_rn_names}; do
			_m="$(pkg_member "${_rn_old}")"; [ -n "${_m}" ] && run $LINENO rm -f "${_hsw}/${_m#./}"
		done
		run $LINENO tar -C "${_hsw}" -cf "${PKGSET}" .
		run $LINENO rm -rf "${_hsw}"
		run $LINENO make clean-core ${BUILD_ARGS}
		refresh_pkgset_list
		log "  removed from the set:${_rn_names}"
	fi
fi

# ---- Core
# Targeted port rebuilds pass PORTSLIST=<origin>: without it the tools walk
# their whole ports list and build every package whose exact version is not
# in the packages set, which is most of them when /usr/ports is not at the
# commit the upstream set was built from.
log "Ports tree: $(git -C "${PORTSDIR}" describe --tags --always 2>/dev/null || echo unknown) (packages set ${PKGSET##*/})"
if [ -n "${SURICATA_MIN_VERSION}" ]; then
	step "Suricata in the packages set (minimum ${SURICATA_MIN_VERSION})"
	_sm="$(grep -E '(^|/)All/suricata-[0-9][^/]*\.pkg$' "${PKGSET_LIST}" | head -n 1 || true)"
	if [ -z "${_sm}" ]; then
		warn "No suricata package in the packages set - Intrusion Detection and application control will not work"
	else
		SURICATA_VERSION="${_sm##*/suricata-}"
		SURICATA_VERSION="${SURICATA_VERSION%.pkg}"
		if version_ge "${SURICATA_VERSION}" "${SURICATA_MIN_VERSION}"; then
			log "Suricata ${SURICATA_VERSION}"
		else
			die $LINENO "Suricata ${SURICATA_VERSION} is older than ${SURICATA_MIN_VERSION}: update security/suricata in ${PORTSDIR} and run make ports-suricata, or set SURICATA_MIN_VERSION=\"\" to accept it"
		fi
	fi
fi

if [ -n "${PHP_MIN_VERSION}" ]; then
	step "PHP in the packages set (minimum ${PHP_MIN_VERSION})"
	# Base php85 package only: php85-<ver>.pkg (a digit right after php85-),
	# never the php85-<extension>-<ver> packages. Guards against shipping a PHP
	# older than the CVE-2026-109618/109619 fix once PHP_MIN_VERSION is set.
	_pm="$(grep -E '(^|/)All/php85-[0-9][^/]*\.pkg$' "${PKGSET_LIST}" | head -n 1 || true)"
	if [ -z "${_pm}" ]; then
		warn "No php85 base package in the packages set - PHP version floor not checked"
	else
		PHP_VERSION="${_pm##*/php85-}"
		PHP_VERSION="${PHP_VERSION%.pkg}"
		if [ "${REBUILD_PHP}" = "1" ] && ! version_ge "${PHP_VERSION}" "${PHP_MIN_VERSION}"; then
			step "Rebuilding PHP: set has ${PHP_VERSION}, need ${PHP_MIN_VERSION} (lang/php85 from ${PHP_PORTS_REF})"
			# The extension packages (php85-xml, php85-session, ...) are slave ports
			# whose MASTERDIR is lang/php85, so taking that one directory moves every
			# one of them to the new version. Mk/Uses/php.mk is NOT taken: its only
			# differences concern other PHP branches, and PHP_EXT_DIR for 8.5 (the
			# extension ABI) is the same, so the old and new builds are compatible.
			run $LINENO git -C "${PORTSDIR}" fetch -q origin
			git -C "${PORTSDIR}" rev-parse -q --verify "${PHP_PORTS_REF}^{commit}" >/dev/null \
				|| die $LINENO "PHP_PORTS_REF '${PHP_PORTS_REF}' does not exist in ${PORTSDIR}"
			_rv="$(git -C "${PORTSDIR}" show "${PHP_PORTS_REF}:lang/php85/Makefile" | sed -n 's/^DISTVERSION=[[:space:]]*//p' | head -n 1)"
			_rr="$(git -C "${PORTSDIR}" show "${PHP_PORTS_REF}:lang/php85/Makefile" | sed -n 's/^PORTREVISION[?]*=[[:space:]]*//p' | head -n 1)"
			printf '%s' "${_rv}" | grep -qE '^[0-9]+(\.[0-9]+)*$' || die $LINENO "cannot read php85 DISTVERSION at ${PHP_PORTS_REF} (got '${_rv}')"
			version_ge "${_rv}" "${PHP_MIN_VERSION}" \
				|| die $LINENO "${PHP_PORTS_REF} holds php85 ${_rv}, older than PHP_MIN_VERSION=${PHP_MIN_VERSION} - nothing to rebuild from yet"
			# start from the release's own copy (this also clears an overlay left by an earlier run)
			run $LINENO git -C "${PORTSDIR}" checkout -q -- lang/php85
			run $LINENO git -C "${PORTSDIR}" clean -fdq -- lang/php85
			run $LINENO git -C "${PORTSDIR}" restore --source="${PHP_PORTS_REF}" --worktree -- lang/php85
			: > "${CACHE_DIR}/php-overlay.marker"
			git -C "${PORTSDIR}" status --porcelain -- lang/php85 | sed 's/^...//' | sed "s|^|${PORTSDIR}/|" >> "${PORTS_MODIFIED}"
			[ "$(make -C "${PORTSDIR}/lang/php85" -V DISTVERSION)" = "${_rv}" ] \
				|| die $LINENO "lang/php85 does not report DISTVERSION ${_rv} after taking it from ${PHP_PORTS_REF}"
			log "lang/php85 is now ${_rv}_${_rr:-0} (from ${PHP_PORTS_REF} = commit $(git -C "${PORTSDIR}" rev-parse "${PHP_PORTS_REF}^{commit}")); the release had ${PHP_VERSION}"
			_pl="lang/php85"
			for _o in $(sed -e 's/#.*//' "${TOOLSDIR}/config/${OPN_SERIES}/ports.conf" | grep -E '/php\$\{PRODUCT_PHP\}-' | sed 's/\${PRODUCT_PHP}/85/g'); do
				_pl="${_pl} ${_o}"
			done
			log "Rebuilding $(printf '%s\n' ${_pl} | wc -l | tr -d ' ') ports: ${_pl}"
			warn "This builds PHP once per extension - expect a long wait"
			# kit 134: cache, like the AI and hardened packages. The key covers everything that decides the PHP
			# packages: every listed port directory as it is now (lang/php85 from PHP_PORTS_REF), the ports
			# make.conf, and the names and versions of the other packages of the set they are built against.
			_phk="$( { for _o in ${_pl}; do find "${PORTSDIR}/${_o}" -type f ! -name '*.orig' | sort | xargs cat; done
				cat "${TOOLSDIR}/config/${OPN_SERIES}/make.conf"
				grep -E '(^|/)All/[^/]+\.pkg$' "${PKGSET_LIST}" | grep -vE '(^|/)All/php85-' | sed 's|^\./||' | sort
			} | openssl dgst -sha256 -r | cut -c1-16)"
			_phc="${CACHE_DIR}/php-pkgs/${_phk}"
			_php_save=0
			if [ "${PHP_PKG_CACHE}" = "1" ] && [ -s "${_phc}/SHA256SUMS" ] && [ -s "${_phc}/VERSION" ] \
				&& ( cd "${_phc}" && while read -r _h _f; do [ "$(sha256 -q "${_f}")" = "${_h}" ] || exit 1; done < SHA256SUMS ); then
				_pcv="$(cat "${_phc}/VERSION")"
				log "PHP packages taken from the cache (key ${_phk}): $(wc -l < "${_phc}/SHA256SUMS" | tr -d ' ') packages at ${_pcv} - not compiled"
				_psw="$(mktemp -d "${CACHE_DIR}/pkgset-swap.XXXXXX")"
				run $LINENO tar -C "${_psw}" -xpf "${PKGSET}"
				while read -r _h _f; do
					_pn="${_f%-${_pcv}.pkg}"
					rm -f "${_psw}/All/${_pn}"-[0-9]*.pkg
					cp -p "${_phc}/${_f}" "${_psw}/All/${_f}" || die $LINENO "could not put ${_f} into the packages set"
					mkdir -p "${_psw}/Latest" && ln -sfn "../All/${_f}" "${_psw}/Latest/${_pn}.pkg"
				done < "${_phc}/SHA256SUMS"
				run $LINENO tar -C "${_psw}" -cf "${PKGSET}" .
				run $LINENO rm -rf "${_psw}"
				run $LINENO make clean-core ${BUILD_ARGS}
			else
				# a name argument (ports-php85) bypasses the tools' "step is up to date"
				# shortcut and removes the old php85 base package; MISMATCH=no makes each
				# listed port replace its older package instead of being skipped
				host_distfiles_guard
				run $LINENO make ports-php85 ${BUILD_ARGS} PORTSLIST="${_pl}" PORTSENV="DEPEND=no MISMATCH=no PRUNE=no"
				_php_save=1
			fi
			refresh_pkgset_list
			_pm="$(grep -E '(^|/)All/php85-[0-9][^/]*\.pkg$' "${PKGSET_LIST}" | head -n 1 || true)"
			[ -n "${_pm}" ] || die $LINENO "the rebuilt php85 package is not in the packages set - read the build log above"
			PHP_VERSION="${_pm##*/php85-}"
			PHP_VERSION="${PHP_VERSION%.pkg}"
			# every php85 extension package must now carry the same version as the base
			_stale=""
			for _e in $(grep -E '(^|/)All/php85-[A-Za-z0-9_]+-[0-9][^/]*\.pkg$' "${PKGSET_LIST}" | sed 's|.*/||; s|\.pkg$||'); do
				case "${_e}" in *-"${PHP_VERSION}") ;; *) _stale="${_stale} ${_e}" ;; esac
			done
			if [ -n "${_stale}" ]; then
				warn "extension packages not at ${PHP_VERSION}:${_stale}"
				for _o in ${_pl}; do
					_on="php85-${_o##*/php85-}"
					case "${_stale} " in *" ${_on}-"*) die $LINENO "a listed PHP extension was not rebuilt:${_stale} - read the build log above" ;; esac
				done
			fi
			if [ "${_php_save}" = "1" ] && [ "${PHP_PKG_CACHE}" = "1" ]; then
				run $LINENO rm -rf "${_phc}"
				run $LINENO mkdir -p "${_phc}"
				for _pmm in $(grep -E '(^|/)All/php85-[^/]+\.pkg$' "${PKGSET_LIST}"); do
					_f="${_pmm##*/}"
					case "${_f}" in php85-"${PHP_VERSION}".pkg|php85-*-"${PHP_VERSION}".pkg) ;; *) continue ;; esac
					tar -xOf "${PKGSET}" "${_pmm}" > "${_phc}/${_f}" || die $LINENO "could not cache ${_f}"
					echo "$(sha256 -q "${_phc}/${_f}")  ${_f}" >> "${_phc}/SHA256SUMS"
				done
				echo "${PHP_VERSION}" > "${_phc}/VERSION"
				log "PHP packages cached (key ${_phk}): $(wc -l < "${_phc}/SHA256SUMS" | tr -d ' ') packages at ${PHP_VERSION}"
				# keep the three newest keys
				ls -dt "${CACHE_DIR}"/php-pkgs/*/ 2>/dev/null | tail -n +4 | while IFS= read -r _old; do rm -rf "${_old}"; done
			fi
			trace ""
			trace "== PHP from ${PHP_PORTS_REF}: ${_pm##*/} ($(printf '%s\n' ${_pl} | wc -l | tr -d ' ') ports, $( [ "${_php_save}" = "1" ] && echo compiled || echo "from the cache ${_phk}")) =="
		fi
		if version_ge "${PHP_VERSION}" "${PHP_MIN_VERSION}"; then
			log "PHP ${PHP_VERSION} (>= ${PHP_MIN_VERSION})"
		else
			die $LINENO "PHP ${PHP_VERSION} is older than PHP_MIN_VERSION=${PHP_MIN_VERSION} (CVE-2026-109618/109619): set REBUILD_PHP=1 to rebuild it from ${PHP_PORTS_REF} (needs php85 >= ${PHP_MIN_VERSION} there), or set PHP_MIN_VERSION=\"\" to accept it"
		fi
	fi
fi

if [ "${DPI_NDPI}" = "1" ]; then
	step "Suricata nDPI plugin (nDPI ${DPI_NDPI_VERSION} by ntop)"
	# Suricata 8.0 ships the plugin source (plugins/ndpi) and builds it with
	# --enable-ndpi --with-ndpi=<nDPI source tree>. The port fetches the
	# nDPI release next to Suricata, builds only libndpi, and links it into
	# the plugin statically; the package gains lib/suricata/ndpi.so.
	_sm="$(pkg_member suricata)"
	[ -n "${_sm}" ] || die $LINENO "No suricata package in the packages set"
	_sorigin="$(rn "$(pkg_origin "${_sm}")")"
	_sur_port="${PORTSDIR}/${_sorigin}"
	if [ -z "${_sorigin}" ] || [ ! -f "${_sur_port}/Makefile" ]; then
		die $LINENO "Port of suricata not found (origin '${_sorigin}')"
	fi
	if grep -q 'DURG-FW: Suricata nDPI plugin' "${_sur_port}/Makefile"; then
		die $LINENO "${_sur_port}/Makefile is already patched - restore it (git checkout) and run again"
	fi
	case " $(make -C "${_sur_port}" -V CONFIGURE_ARGS) " in
		*" --disable-shared "*) die $LINENO "the suricata port builds without shared objects (--disable-shared), so it cannot build plugins" ;;
	esac
	if [ -n "$(make -C "${_sur_port}" -V USE_GITHUB)" ]; then
		die $LINENO "the suricata port already uses USE_GITHUB - add the nDPI tuple by hand"
	fi
	_hook=""
	for _t in pre-configure post-patch post-extract; do
		if ! grep -qE "^${_t}:" "${_sur_port}/Makefile"; then
			_hook="${_t}"
			break
		fi
	done
	[ -n "${_hook}" ] || die $LINENO "the suricata port defines pre-configure, post-patch and post-extract - add the nDPI build by hand"
	printf '%s\n' "${_sur_port}/Makefile" "${_sur_port}/distinfo" >> "${PORTS_MODIFIED}"
	cat > "${CACHE_DIR}/ndpi-port.mk" <<'MK'
# ---- DURG-FW: Suricata nDPI plugin ------------------------------------------
# nDPI by ntop (https://www.ntop.org), LGPLv3, used with written permission
# (see LEGAL-NOTICES.txt). nDPI @NDPI_VERSION@ is built from source and linked
# into the plugin statically; suricata.yaml loads lib/suricata/ndpi.so.
COMMENT+=	(with nDPI by ntop)
USE_GITHUB=	nodefault
GH_TUPLE+=	ntop:nDPI:@NDPI_VERSION@:ndpi/ndpi
BUILD_DEPENDS+=	autoconf>0:devel/autoconf \
		automake>0:devel/automake \
		libtool>0:devel/libtool \
		gmake>0:devel/gmake
CONFIGURE_ARGS+=	--enable-ndpi --with-ndpi=${WRKSRC}/ndpi
PLIST_FILES+=	lib/suricata/ndpi.so

@HOOK@:
	cd ${WRKSRC}/ndpi && ${SETENV} CFLAGS="${CFLAGS} -fPIC" ${SH} ./autogen.sh --with-only-libndpi
	cd ${WRKSRC}/ndpi && ${SETENV} CFLAGS="${CFLAGS} -fPIC" ./configure --with-only-libndpi
	cd ${WRKSRC}/ndpi && ${SETENV} ${MAKE_ENV} gmake -C src/lib
	${RM} ${WRKSRC}/ndpi/src/lib/libndpi.so*
# ---- end DURG-FW ------------------------------------------------------------

MK
	sed -i '' -e "s/@NDPI_VERSION@/${DPI_NDPI_VERSION}/g" -e "s/@HOOK@/${_hook}/" "${CACHE_DIR}/ndpi-port.mk"
	if ! awk -v blk="${CACHE_DIR}/ndpi-port.mk" '
		!done && /^\.include[ \t]+<bsd\.port/ {
			while ((getline l < blk) > 0)
				print l
			done = 1
		}
		{ print }
		END { if (!done) exit 3 }
	' "${_sur_port}/Makefile" > "${_sur_port}/Makefile.durg"; then
		rm -f "${_sur_port}/Makefile.durg"
		die $LINENO "no .include <bsd.port...> line in ${_sur_port}/Makefile"
	fi
	run $LINENO mv "${_sur_port}/Makefile.durg" "${_sur_port}/Makefile"
	log "Port ${_sorigin}: nDPI ${DPI_NDPI_VERSION} added (build hook ${_hook})"
	run $LINENO make -C "${_sur_port}" DISTDIR="${CACHE_DIR}/host-distfiles" makesum
	_ddir="$(make -C "${_sur_port}" DISTDIR="${CACHE_DIR}/host-distfiles" -V DISTDIR)"
	_ndist="$(ls "${_ddir}"/ntop-nDPI-"${DPI_NDPI_VERSION}"*.tar.gz 2>/dev/null | head -n 1)"
	[ -n "${_ndist}" ] || die $LINENO "nDPI ${DPI_NDPI_VERSION} source archive not found in ${_ddir} after makesum"
	_nsum="$(file_sha256 "${_ndist}")"
	if [ -n "${DPI_NDPI_SHA256}" ] && [ "${_nsum}" != "${DPI_NDPI_SHA256}" ]; then
		die $LINENO "nDPI archive ${_ndist##*/} has SHA256 ${_nsum}, expected DPI_NDPI_SHA256=${DPI_NDPI_SHA256}"
	fi
	log "nDPI source ${_ndist##*/}: SHA256 ${_nsum}${DPI_NDPI_SHA256:+ (matches DPI_NDPI_SHA256)}"
	if [ -z "${DPI_NDPI_SHA256}" ]; then
		warn "Pin this nDPI archive for future builds: DPI_NDPI_SHA256=${_nsum}"
	fi
	run $LINENO mkdir -p "${CACHE_DIR}/ndpi"
	run $LINENO cp -f "${_ndist}" "${CACHE_DIR}/ndpi/"
	_ndpi_src="${CACHE_DIR}/ndpi/${_ndist##*/}"
	run $LINENO rm -rf "${CACHE_DIR}/ndpi/src"
	run $LINENO mkdir -p "${CACHE_DIR}/ndpi/src"
	run $LINENO tar -xzf "${_ndist}" -C "${CACHE_DIR}/ndpi/src"
	_ntree="$(find "${CACHE_DIR}/ndpi/src" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
	_nbad="$(ndpi_names_check "${_ntree}" "${LOGO_SOURCE_DIR}/dpi/${DPI_NDPI_RULES_FILE}")"
	if [ -n "${_nbad}" ]; then
		warn "nDPI ${DPI_NDPI_VERSION} does not define these names; their rules will not load: $(printf '%s' "${_nbad}" | tr '\n' ';')"
		trace "== nDPI names not found in ${DPI_NDPI_VERSION}: $(printf '%s' "${_nbad}" | tr '\n' ';') =="
	else
		log "All protocol and risk names in ${DPI_NDPI_RULES_FILE} exist in nDPI ${DPI_NDPI_VERSION}"
	fi
	run $LINENO make -C "${_sur_port}" clean
	host_distfiles_guard
	run $LINENO make ports-suricata ${BUILD_ARGS} PORTSLIST="${_sorigin}" PORTSENV="DEPEND=no MISMATCH=no PRUNE=no"
	refresh_pkgset_list
	_sm="$(pkg_member suricata)"
	[ -n "${_sm}" ] || die $LINENO "the rebuilt suricata package is not in the packages set"
	if ! pkg_files "${_sm}" | grep -qx "${NDPI_PLUGIN#/}"; then
		die $LINENO "the rebuilt ${_sm##*/} has no ${NDPI_PLUGIN} - check the suricata build log for the nDPI configure and build steps"
	fi
	SURICATA_VERSION="${_sm##*/suricata-}"
	SURICATA_VERSION="${SURICATA_VERSION%.pkg}"
	log "Suricata ${SURICATA_VERSION} with ${NDPI_PLUGIN}"
	trace ""
	trace "== Suricata nDPI plugin: ${_sm##*/}, nDPI ${DPI_NDPI_VERSION} (${_ndist##*/}, SHA256 ${_nsum}) =="
fi

# ---- kit .51: the AI assistant's language model runs in llama.cpp (CPU only) - not in the upstream set
if [ "${AI_ASSIST}" = "1" ]; then
	step "AI assistant: llama.cpp (CPU only) in the packages set"
	_lp="${PORTSDIR}/misc/llama-cpp"; _gp="${PORTSDIR}/misc/ggml"
	[ -f "${_lp}/Makefile" ] && [ -f "${_gp}/Makefile" ] || die $LINENO "AI_ASSIST=1 needs misc/llama-cpp and misc/ggml in ${PORTSDIR}"
	# llama.cpp builds its web UI only with LLAMA_BUILD_UI=ON (default OFF); the port builds it anyway with npm
	# (Node.js, not in the set). The AI assistant uses llama-server's API only: the UI steps are removed.
	if grep -q 'npm' "${_lp}/Makefile"; then
		awk '
			/^BUILD_DEPENDS=[[:space:]]*npm:www\/npm[[:space:]]*$/ { next }
			/^FETCH_DEPENDS=/ { skip_cont = 1; next }
			skip_cont { if ($0 !~ /\\$/) skip_cont = 0; next }
			/^DISTFILES\+=[[:space:]]*llama-ui-npm/ { next }
			/^[[:space:]]*# Download npm dependencies for the WebUI/ { skip_ui = 1; next }
			skip_ui { if ($0 ~ /^[[:space:]]*fi[[:space:]]*$/) skip_ui = 0; next }
			/^post-extract:/ { skip_pe = 1; next }
			skip_pe { if ($0 ~ /^[[:space:]]*$/) skip_pe = 0; next }
			/^CMAKE_OFF=/ { print "CMAKE_OFF=\tLLAMA_BUILD_UI \\"; sub(/^CMAKE_OFF=[[:space:]]*/, "\t\t") }
			{ print }' "${_lp}/Makefile" > "${_lp}/Makefile.durg" && cat "${_lp}/Makefile.durg" > "${_lp}/Makefile" && rm -f "${_lp}/Makefile.durg" \
			|| die $LINENO "could not remove the web UI build from misc/llama-cpp"
		echo "${_lp}" >> "${PORTS_MODIFIED}"
	fi
	! grep -q 'npm' "${_lp}/Makefile" || die $LINENO "misc/llama-cpp still refers to npm after the edit (port changed)"
	grep -q 'LLAMA_BUILD_UI' "${_lp}/Makefile" || die $LINENO "misc/llama-cpp: LLAMA_BUILD_UI not set (port changed)"
	# options: ggml without Vulkan (no GPU on a firewall), llama-cpp with llama-server (EXAMPLES is unset globally)
	_mkc="${TOOLSDIR}/config/${OPN_SERIES}/make.conf"
	[ -f "${_mkc}" ] || die $LINENO "${_mkc} not found"
	if ! grep -q '^misc_llama-cpp_SET' "${_mkc}"; then
		printf '\n# DURG-FW kit .51: AI assistant (CPU-only llama.cpp with llama-server)\nmisc_ggml_UNSET+=\tVULKAN\nmisc_llama-cpp_SET+=\tEXAMPLES\n' >> "${_mkc}"
		echo "${_mkc}" >> "${TOOLS_MODIFIED}"
	fi
	# kit .52: the port builds ggml for the generic x86-64 baseline only (AVX, AVX2, FMA, F16C off), so the
	# model runs 10-30x slower than the CPU allows. Instead every CPU variant is built (x64, sse42,
	# sandybridge ... haswell, skylakex, icelake, alderlake, zen4 ...) as a loadable backend in
	# PREFIX/lib/ggml, and ggml loads the best one for the CPU it runs on (an Atom without AVX gets x64).
	if ! grep -q 'DURG-FW kit .52' "${_gp}/Makefile"; then
		awk '
			/^\.include <bsd\.port\.mk>/ {
				print "# DURG-FW kit .52: all CPU variants as runtime-loaded backends (best one chosen at start)"
				print "CMAKE_ON+=\tGGML_BACKEND_DL GGML_CPU_ALL_VARIANTS"
				print "CMAKE_ARGS+=\t-DGGML_BACKEND_DIR=${PREFIX}/lib/ggml"
				print ""
				print "post-install:"
				print "\t@cd ${STAGEDIR}${PREFIX} && ${FIND} lib/ggml -type f -o -type l | ${SORT} >> ${TMPPLIST}"
				print ""
			}
			{ print }' "${_gp}/Makefile" > "${_gp}/Makefile.durg" && cat "${_gp}/Makefile.durg" > "${_gp}/Makefile" && rm -f "${_gp}/Makefile.durg" \
			|| die $LINENO "could not enable the CPU variants in misc/ggml"
		# the single generic CPU library is no longer built; the variants are listed at install time
		grep -v '^lib/libggml-cpu\.so' "${_gp}/pkg-plist" > "${_gp}/pkg-plist.durg" && cat "${_gp}/pkg-plist.durg" > "${_gp}/pkg-plist" && rm -f "${_gp}/pkg-plist.durg" \
			|| die $LINENO "could not update the misc/ggml pkg-plist"
		echo "${_gp}" >> "${PORTS_MODIFIED}"
	fi
	grep -q 'GGML_CPU_ALL_VARIANTS' "${_gp}/Makefile" || die $LINENO "misc/ggml: CPU variants not enabled"
	! grep -q '^lib/libggml-cpu\.so' "${_gp}/pkg-plist" || die $LINENO "misc/ggml: pkg-plist still lists the generic CPU library"
	# with loadable backends llama.cpp does not build three developer tools that link the CPU backend directly
	# (upstream: "cannot be built with dynamic loading"); the firewall uses none of them
	if grep -qE 'bin/llama-(convert-llama2c-to-ggml|cvector-generator|export-lora)$' "${_lp}/pkg-plist"; then
		grep -vE 'bin/llama-(convert-llama2c-to-ggml|cvector-generator|export-lora)$' "${_lp}/pkg-plist" > "${_lp}/pkg-plist.durg" \
			&& cat "${_lp}/pkg-plist.durg" > "${_lp}/pkg-plist" && rm -f "${_lp}/pkg-plist.durg" \
			|| die $LINENO "could not update the misc/llama-cpp pkg-plist"
		echo "${_lp}" >> "${PORTS_MODIFIED}"
	fi
	# cache (like the hardened packages): llama.cpp needs ggml, which needs LLVM 22 as its compiler - hours.
	# The key covers everything that decides the packages: the three ports (Makefile, distinfo, files) and
	# the ports make.conf (options).
	_aik="$(for _ap in graphics/spirv-headers misc/ggml misc/llama-cpp; do find "${PORTSDIR}/${_ap}" -type f ! -name '*.orig' | sort | xargs cat; done | cat - "${_mkc}" | openssl dgst -sha256 -r | cut -c1-16)"
	_aic="${CACHE_DIR}/ai-pkgs/${_aik}"
	if [ -n "$(ls "${_aic}"/llama-cpp-*.pkg 2>/dev/null)" ] && [ -n "$(ls "${_aic}"/ggml-*.pkg 2>/dev/null)" ]; then
		log "AI packages taken from the cache (key ${_aik}): $(ls "${_aic}" | tr '\n' ' ')- not compiled"
		_asw="$(mktemp -d "${CACHE_DIR}/pkgset-swap.XXXXXX")"
		run $LINENO tar -C "${_asw}" -xpf "${PKGSET}"
		run $LINENO cp -p "${_aic}"/*.pkg "${_asw}/All/"
		run $LINENO tar -C "${_asw}" -cf "${PKGSET}" .
		run $LINENO rm -rf "${_asw}"
		run $LINENO make clean-core ${BUILD_ARGS}
	else
		host_distfiles_guard
		run $LINENO make ports-llama-cpp,ggml,spirv-headers ${BUILD_ARGS} PORTSLIST="graphics/spirv-headers misc/ggml misc/llama-cpp" PORTSENV="DEPEND=no MISMATCH=no PRUNE=no"
		refresh_pkgset_list
		run $LINENO mkdir -p "${_aic}"
		for _ap in llama-cpp ggml spirv-headers; do
			_am="$(pkg_member "${_ap}")"
			[ -z "${_am}" ] || tar -xOf "${PKGSET}" "${_am}" > "${_aic}/${_am##*/}" || die $LINENO "could not cache ${_am##*/}"
		done
		log "AI packages cached (key ${_aik})"
	fi
	refresh_pkgset_list
	_lm="$(pkg_member llama-cpp)"
	[ -n "${_lm}" ] || die $LINENO "llama-cpp is not in the packages set after the build"
	pkg_files "${_lm}" | grep -qx 'usr/local/bin/llama-server' || die $LINENO "${_lm##*/} has no usr/local/bin/llama-server (EXAMPLES option)"
	[ -n "$(pkg_member ggml)" ] || die $LINENO "ggml is not in the packages set"
	# kit .52: the CPU variants must be there - the baseline (any x86-64) and the AVX2 one at least
	_gvar="$(pkg_files "$(pkg_member ggml)" | sed -n 's#^usr/local/lib/ggml/libggml-cpu-\([a-z0-9_.]*\)\.so$#\1#p' | sort | tr '\n' ' ')"
	case " ${_gvar}" in *" x64 "*) ;; *) die $LINENO "ggml has no baseline CPU backend (lib/ggml/libggml-cpu-x64.so); variants: ${_gvar:-none}" ;; esac
	case " ${_gvar}" in *" haswell "*) ;; *) die $LINENO "ggml has no AVX2 CPU backend (lib/ggml/libggml-cpu-haswell.so); variants: ${_gvar:-none}" ;; esac
	log "AI: ggml CPU backends (best one loaded at start): ${_gvar}"
	log "AI: ${_lm##*/} and $(pkg_member ggml | sed 's#.*/##') in the packages set (CPU only, no web UI)"
	trace "== AI: ${_lm##*/} (llama-server, no web UI), $(pkg_member ggml | sed 's#.*/##') (no Vulkan) =="
fi

if [ "${HARDEN_PORTS}" = "1" ] && [ -n "${HARDEN_PORTS_LIST}" ]; then
	step "Hardened rebuild of network-facing packages (PIE, RELRO, BIND_NOW)"
	# Packages compiled earlier in this run (PHP, Suricata with nDPI, ...) already
	# carry the flags and pass the check, so they are not compiled twice. The
	# names go to the tools as ports-<a,b,...>: that removes exactly those
	# packages from the set first, so a port at the same version is rebuilt.
	if [ -f "${CACHE_DIR}/harden-overlay.list" ] && [ -d "${PORTSDIR}/.git" ]; then
		while IFS= read -r _od; do
			# a port of the renamed category is restored with the category at the start of the run
			case "${_od}" in opnsense/*) [ -d "${PORTSDIR}/durgfw" ] && continue ;; esac
			git -C "${PORTSDIR}" checkout -q -- "${_od}" 2>/dev/null || true
			git -C "${PORTSDIR}" clean -fdq -- "${_od}" 2>/dev/null || true
		done < "${CACHE_DIR}/harden-overlay.list"
	fi
	: > "${CACHE_DIR}/harden-overlay.list"
	for _r in ${HARDEN_PORTS_REFS} ${SECURITY_PORTS_REFS}; do
		_od="${_r%%=*}"; _oc="${_r#*=}"
		git -C "${PORTSDIR}" rev-parse -q --verify "${_oc}^{commit}" >/dev/null \
			|| die $LINENO "HARDEN_PORTS_REFS: commit ${_oc} is not in ${PORTSDIR} (offline: it must be in the bundle's ports mirror)"
		git -C "${PORTSDIR}" cat-file -e "${_oc}:${_od}/Makefile" 2>/dev/null || die $LINENO "HARDEN_PORTS_REFS: ${_od} does not exist at ${_oc}"
		case "${_od}" in
		opnsense/*)
			if [ "${RENAME_ALL}" = "1" ] && [ -d "${PORTSDIR}/durgfw" ]; then
				# the category is durgfw/ in this run: the port at that commit goes there, renamed
				# like the others (the whole category is restored at the start of the next run)
				_td="${PORTSDIR}/durgfw/${_od#opnsense/}"
				run $LINENO rm -rf "${_td}"
				run $LINENO mkdir -p "${_td}"
				git -C "${PORTSDIR}" archive --format=tar "${_oc}:${_od}" | tar -C "${_td}" -xf - \
					|| die $LINENO "HARDEN_PORTS_REFS: could not take ${_od} from ${_oc}"
				rename_port_prepare "${_td}"
				log "  ${_od} taken from ${_oc} into durgfw/ ($(make -C "${_td}" -V PKGNAME))"
				continue
			fi
			;;
		esac
		run $LINENO git -C "${PORTSDIR}" checkout -q -- "${_od}"
		run $LINENO git -C "${PORTSDIR}" restore --source="${_oc}" --worktree -- "${_od}"
		printf '%s\n' "${_od}" >> "${CACHE_DIR}/harden-overlay.list"
		git -C "${PORTSDIR}" status --porcelain -- "${_od}" | sed 's/^...//' | sed "s|^|${PORTSDIR}/|" >> "${PORTS_MODIFIED}"
		log "  ${_od} taken from ${_oc} ($(make -C "${PORTSDIR}/${_od}" -V PKGNAME))"
	done
	_ssh_force=0
	if [ "${HIDE_SERVICE_VERSIONS}" = "1" ]; then
		# The SSH banner is SSH-2.0-<SSH_RELEASE><HPN tag> <addendum>, all compiled in
		# from version.h. A ports post-patch script (bsd.port.mk runs
		# ${SCRIPTDIR}/post-patch after every patch and the port's own post-patch)
		# empties the version parts, so the banner reads "SSH-2.0-OpenSSH".
		_sod="security/openssh-portable"
		[ -f "${PORTSDIR}/${_sod}/Makefile" ] || die $LINENO "${_sod} not found in ${PORTSDIR}"
		run $LINENO mkdir -p "${PORTSDIR}/${_sod}/scripts"
		cat > "${PORTSDIR}/${_sod}/scripts/post-patch" <<'SSHVER'
#!/bin/sh
# DURG-FW (HIDE_SERVICE_VERSIONS): the SSH protocol banner carries no version.
set -e
f="${WRKSRC}/version.h"
sed -i '' -E \
	-e 's/^#define[[:space:]]+SSH_VERSION[[:space:]]+"OpenSSH_[^"]*"/#define SSH_VERSION	"OpenSSH"/' \
	-e 's/^#define[[:space:]]+SSH_PORTABLE[[:space:]]+"[^"]*"/#define SSH_PORTABLE	""/' \
	-e 's/^#define[[:space:]]+SSH_HPN[[:space:]]+"[^"]*"/#define SSH_HPN	""/' \
	-e 's/^#define[[:space:]]+SSH_VERSION_FREEBSD_PORT[[:space:]]+"[^"]*"/#define SSH_VERSION_FREEBSD_PORT	""/' \
	"${f}"
grep -q '^#define SSH_VERSION	"OpenSSH"$' "${f}" || { echo "DURG-FW: SSH_VERSION not rewritten in ${f}" >&2; exit 1; }
if grep -nE '"OpenSSH_[0-9]|"p[0-9]+"|hpn[0-9]+v[0-9]+|FreeBSD-openssh' "${f}"; then
	echo "DURG-FW: version text left in ${f}" >&2; exit 1
fi
SSHVER
		printf '%s\n' "${_sod}" >> "${CACHE_DIR}/harden-overlay.list"
		printf '%s\n' "${PORTSDIR}/${_sod}/scripts/post-patch" >> "${PORTS_MODIFIED}"
		_ssh_force=1
		log "  ${_sod}: post-patch script empties the SSH version (banner SSH-2.0-OpenSSH)"
		# c-icap: no version in the ICAP Server/Service headers, the Via header it adds
		# to proxied pages (seen by every proxy user) or the info page
		_cid="www/c-icap"
		if [ -f "${PORTSDIR}/${_cid}/Makefile" ] && case " ${HARDEN_PORTS_LIST} " in *" c-icap "*) true ;; *) false ;; esac; then
			run $LINENO mkdir -p "${PORTSDIR}/${_cid}/scripts"
			cat > "${PORTSDIR}/${_cid}/scripts/post-patch" <<'CICAPVER'
#!/bin/sh
# DURG-FW (HIDE_SERVICE_VERSIONS): c-icap announces no version.
set -e
cd "${WRKSRC}"
sed -i '' \
	-e 's#"Server: C-ICAP/" VERSION#"Server: ICAP"#g' \
	-e 's#"Server: C-ICAP"#"Server: ICAP"#g' \
	-e 's#C-ICAP/" VERSION " #ICAP #g' \
	http_server.c request.c info.c
sed -i '' -e '/c-icap version: %s<BR>/{s#c-icap version: %s<BR>\\n#%s#;s#, VERSION)#, "")#;}' info.c
if grep -n 'C-ICAP/" VERSION\|"Server: C-ICAP\|c-icap version: %s<BR>' http_server.c request.c info.c; then
	echo "DURG-FW: c-icap version text left" >&2; exit 1
fi
CICAPVER
			printf '%s\n' "${_cid}" >> "${CACHE_DIR}/harden-overlay.list"
			printf '%s\n' "${PORTSDIR}/${_cid}/scripts/post-patch" >> "${PORTS_MODIFIED}"
			log "  ${_cid}: post-patch script removes the c-icap version (Server, Service, Via, info page)"
		fi
	fi
	refresh_pkgset_list
	_hlist="${HARDEN_PORTS_LIST}"; _hforce=""; _sec_names=""
	if [ "${RENAME_ALL}" = "1" ]; then
		# every package still built from the opnsense/ category (now durgfw/), and packages whose
		# upstream build recorded the upstream build host name: compiled here once, then cached
		_cat_names="$(tar -xOf "${PKGSET}" ./packagesite.pkg 2>/dev/null | tar -xOf - packagesite.yaml 2>/dev/null \
			| sed -n 's/^{"name":"\([^"]*\)","origin":"opnsense\/[^"]*".*/\1/p' | sort -u \
			| grep -vxE "${CORE_PKG_NAME}|opnsense|opnsense-devel|opnsense-business|opnsense-installer|os-.*" || true)"
		# packages of other categories whose record names the upstream project (maintainer address,
		# project page - e.g. sysutils/flock): rebuilt with the product's contact (rename_port_meta)
		_meta_names=""
		for _mr in $(tar -xOf "${PKGSET}" ./packagesite.pkg 2>/dev/null | tar -xOf - packagesite.yaml 2>/dev/null \
			| grep -iE '"(maintainer|www)":"[^"]*opnsense' \
			| sed -n 's/^{"name":"\([^"]*\)","origin":"\([^"]*\)".*/\1=\2/p' \
			| grep -vE '=opnsense/|^(os-[^=]*|opnsense|opnsense-devel|opnsense-business|opnsense-installer|'"${CORE_PKG_NAME}"')=' || true); do
			_mo="${_mr#*=}"
			[ -f "${PORTSDIR}/${_mo}/Makefile" ] || die $LINENO "${_mr%%=*}: port ${_mo} not found (its record names the upstream project)"
			rename_port_meta "${PORTSDIR}/${_mo}"
			_meta_names="${_meta_names} ${_mr%%=*}"
		done
		[ -z "${_meta_names}" ] || log "  rename: package records with upstream maintainer or web page:${_meta_names}"
		_hforce="$(printf '%s\n' ${_cat_names} ${_meta_names} ${RENAME_REBUILD_EXTRA} | sort -u | tr '\n' ' ')"
		for _hf in ${_hforce}; do
			case " ${_hlist} " in *" ${_hf} "*) ;; *) _hlist="${_hlist} ${_hf}" ;; esac
		done
		log "  rename: rebuilt here as well (origin durgfw/ or upstream build host): ${_hforce}"
	fi
	if [ -n "${SECURITY_PORTS_REFS}" ]; then
		# kit 135: the package of each SECURITY_PORTS_REFS origin is always rebuilt (security update)
		_sec_names=""
		for _r in ${SECURITY_PORTS_REFS}; do
			_so="${_r%%=*}"
			_sn="$(tar -xOf "${PKGSET}" ./packagesite.pkg 2>/dev/null | tar -xOf - packagesite.yaml 2>/dev/null \
				| sed -n 's/^{"name":"\([^"]*\)","origin":"\([^"]*\)".*/\1 \2/p' | awk -v o="${_so}" '$2 == o { print $1; exit }')"
			if [ -z "${_sn}" ]; then
				log "  security: ${_so} has no package in the set (master port, overlay only)"
				continue
			fi
			_sec_names="${_sec_names} ${_sn}"
			case " ${_hforce} " in *" ${_sn} "*) ;; *) _hforce="${_hforce} ${_sn}" ;; esac
			case " ${_hlist} " in *" ${_sn} "*) ;; *) _hlist="${_hlist} ${_sn}" ;; esac
		done
		log "  security: rebuilt at the fixed version (SECURITY_PORTS_REFS):${_sec_names}"
		trace "== Security updates (SECURITY_PORTS_REFS): ${SECURITY_PORTS_REFS} =="
	fi
	# kit 142 (release note K3): lighttpd 1.4.85 reports "openssl library version is outdated and has reached
	# end-of-life" for every OpenSSL 3.5 patch release (it compares OPENSSL_VERSION_NUMBER with exactly 0x30500000,
	# 3.5.0). Compare major and minor only; the package is rebuilt here (patch-durg-* go away at the next run).
	_lpd="${PORTSDIR}/www/lighttpd"
	if [ -f "${_lpd}/Makefile" ]; then
		run $LINENO mkdir -p "${_lpd}/files"
		cat > "${_lpd}/files/patch-durg-openssl-eol" <<'LTPATCH'
--- src/mod_openssl.c.orig
+++ src/mod_openssl.c
@@ -4454,7 +4454,7 @@
     }
 
   #if OPENSSL_VERSION_NUMBER < 0x40000000L \
-   && OPENSSL_VERSION_NUMBER != 0x30500000L \
+   && (OPENSSL_VERSION_NUMBER & 0xFFF00000L) != 0x30500000L \
    && !defined(BORINGSSL_API_VERSION) \
    && !defined(LIBRESSL_VERSION_NUMBER)
   if (log_epoch_secs >= 1792728000) /* 23 Oct 2026 */
LTPATCH
		printf '%s\n' "${_lpd}/files/patch-durg-openssl-eol" >> "${PORTS_MODIFIED}"
		case " ${_hforce} " in *" lighttpd "*) ;; *) _hforce="${_hforce} lighttpd" ;; esac
		case " ${_hlist} " in *" lighttpd "*) ;; *) _hlist="${_hlist} lighttpd" ;; esac
		log "  lighttpd: OpenSSL 3.5.x no longer reported as end-of-life (patch-durg-openssl-eol; rebuilt)"
	fi
	_hn=""; _ho=""; _hbad=""; _hc_hits=""; _hn1=""; _ho1=""; _hn2=""; _ho2=""
	_hc_dir="${CACHE_DIR}/harden-pkgs"
	: > "${CACHE_DIR}/harden-keys.txt"
	for _p in ${_hlist}; do
		_m="$(pkg_member "${_p}")"
		if [ -z "${_m}" ]; then
			log "  ${_p}: not in the packages set - skipped"
			continue
		fi
		if [ "${_ssh_force}" = "1" ] && [ "${_p}" = "openssh-portable" ]; then
			:   # always rebuilt: the banner change is compiled in
		elif case " ${_hforce} " in *" ${_p} "*) true ;; *) false ;; esac; then
			:   # always rebuilt: renamed origin / sources (RENAME_ALL)
		elif harden_pkg_ok "${_m}"; then
			log "  ${_p}: already hardened (${_m##*/})"
			continue
		fi
		_o="$(rn "$(pkg_origin "${_m}")")"
		if [ -z "${_o}" ] || [ ! -f "${PORTSDIR}/${_o}/Makefile" ]; then
			die $LINENO "port of ${_p} not found (origin '${_o}')"
		fi
		_pv="$(make -C "${PORTSDIR}/${_o}" -V PKGNAME 2>/dev/null)"
		_sv="${_m##*/}"; _sv="${_sv%.pkg}"
		if [ "${_pv##*-}" != "${_sv##*-}" ] && [ "$(pkg version -t "${_pv##*-}" "${_sv##*-}")" = "<" ]; then
			warn "${_p}: the port is ${_pv}, older than ${_sv} in the set - not rebuilt (no downgrade); add ${_o}=<commit> to HARDEN_PORTS_REFS"
			continue
		fi
		if [ "${HARDEN_PKG_CACHE}" = "1" ]; then
			_hk="$(harden_cache_key "${_o}" "${_pv}")"
			printf '%s %s %s %s\n' "${_p}" "${_o}" "${_pv}" "${_hk}" >> "${CACHE_DIR}/harden-keys.txt"
			_hcf="${_hc_dir}/$(printf '%s' "${_o}" | tr '/' '_')/${_hk}/${_pv}.pkg"
			if [ -f "${_hcf}" ]; then
				if harden_file_ok "${_hcf}"; then
					log "  ${_p}: ${_pv} hardened, taken from the cache (key ${_hk}) - not compiled"
					_hc_hits="${_hc_hits} ${_p}"
					continue
				fi
				warn "  ${_p}: the cached ${_pv}.pkg fails the hardening check - compiling instead"
			fi
		fi
		log "  ${_p}: ${_m##*/} from ${_o} (port ${_pv}) - to rebuild"
		_hn="${_hn:+${_hn},}${_p}"; _ho="${_ho} ${_o}"
		case " ${RENAME_REBUILD_EXTRA} ${_sec_names} " in
		*" ${_p} "*) _hn1="${_hn1:+${_hn1},}${_p}"; _ho1="${_ho1} ${_o}" ;;
		*)           _hn2="${_hn2:+${_hn2},}${_p}"; _ho2="${_ho2} ${_o}" ;;
		esac
	done
	if [ -n "${_hc_hits}" ]; then
		# Swap the cached packages into the set, then let the tools index it again (catalog,
		# Latest links, signatures). No core package exists yet, so clean-core changes nothing else.
		_hsw="$(mktemp -d "${CACHE_DIR}/pkgset-swap.XXXXXX")"
		run $LINENO tar -C "${_hsw}" -xpf "${PKGSET}"
		for _p in ${_hc_hits}; do
			_o="$(awk -v p="${_p}" '$1 == p { print $2; exit }' "${CACHE_DIR}/harden-keys.txt")"
			_pv="$(awk -v p="${_p}" '$1 == p { print $3; exit }' "${CACHE_DIR}/harden-keys.txt")"
			_hk="$(awk -v p="${_p}" '$1 == p { print $4; exit }' "${CACHE_DIR}/harden-keys.txt")"
			_hcf="${_hc_dir}/$(printf '%s' "${_o}" | tr '/' '_')/${_hk}/${_pv}.pkg"
			_m="$(pkg_member "${_p}")"
			run $LINENO rm -f "${_hsw}/${_m#./}"
			run $LINENO cp -p "${_hcf}" "${_hsw}/All/${_pv}.pkg"
			trace "== Hardened package from cache: ${_pv}.pkg (${_o}, key ${_hk}, SHA256 $(file_sha256 "${_hcf}")) =="
		done
		run $LINENO tar -C "${_hsw}" -cf "${PKGSET}" .
		run $LINENO rm -rf "${_hsw}"
		run $LINENO make clean-core ${BUILD_ARGS}
		refresh_pkgset_list
		for _p in ${_hc_hits}; do
			_pv="$(awk -v p="${_p}" '$1 == p { print $3; exit }' "${CACHE_DIR}/harden-keys.txt")"
			_m="$(pkg_member "$(rn "${_p}")")"
			[ "${_m##*/}" = "${_pv}.pkg" ] || die $LINENO "${_p}: the packages set holds ${_m##*/} after the swap, expected ${_pv}.pkg"
			harden_pkg_ok "${_m}" || die $LINENO "${_p}: ${_m##*/} in the set fails the hardening check after the swap"
		done
		log "Hardened packages from the cache:${_hc_hits} (set re-indexed by the tools)"
	fi
	# build-only dependencies (rust for hostwatch and suricata, cmake ...) that an earlier run compiled
	# for this exact ports tree: put back into the set, so they are installed instead of compiled
	# again (rust alone takes about two hours). They were in that run's set as well.
	_bd_dir="${CACHE_DIR}/build-deps/$(git -C "${PORTSDIR}" rev-parse 'HEAD^{tree}' 2>/dev/null || echo none)"
	_bd_pre=""
	if [ -n "${_hn}" ]; then
		_bd_pre="$(grep -E '(^|/)All/[^/]+\.pkg$' "${PKGSET_LIST}" | sed 's#.*/##' | LC_ALL=C sort)"
		_bd_add=""
		for _bdf in "${_bd_dir}"/*.pkg; do
			[ -f "${_bdf}" ] || continue
			printf '%s\n' "${_bd_pre}" | grep -qxF "${_bdf##*/}" || _bd_add="${_bd_add} ${_bdf}"
		done
		if [ -n "${_bd_add}" ]; then
			_hsw="$(mktemp -d "${CACHE_DIR}/pkgset-swap.XXXXXX")"
			run $LINENO tar -C "${_hsw}" -xpf "${PKGSET}"
			for _bdf in ${_bd_add}; do
				run $LINENO cp -p "${_bdf}" "${_hsw}/All/"
				trace "== Build dependency from the cache: ${_bdf##*/} (SHA256 $(file_sha256 "${_bdf}")) =="
			done
			run $LINENO tar -C "${_hsw}" -cf "${PKGSET}" .
			run $LINENO rm -rf "${_hsw}"
			run $LINENO make clean-core ${BUILD_ARGS}
			refresh_pkgset_list
			log "Build dependencies from the cache (not compiled again):$(for _bdf in ${_bd_add}; do printf ' %s' "${_bdf##*/}"; done)"
			_bd_pre="$(grep -E '(^|/)All/[^/]+\.pkg$' "${PKGSET_LIST}" | sed 's#.*/##' | LC_ALL=C sort)"
		fi
	fi
	if [ -n "${_hn}" ]; then
		warn "Compiling$(printf '%s\n' ${_ho} | wc -l | tr -d ' ') ports hardened - expect several hours"
		# a batch first removes all its packages from the set, then builds them: packages that others
		# need to build (perl5, openldap) go in a batch of their own, before the rest
		# one at a time, in the listed order (perl5 first: autoconf, needed to build openldap, needs it).
		# kit 135: the SECURITY_PORTS_REFS packages as well, in their listed order - a batch removed
		# expat before building brotli, whose build tool cmake needs expat ("Missing dependency 'expat'")
		_hxdone=" "
		for _hx in ${RENAME_REBUILD_EXTRA} ${_sec_names}; do
			case ",${_hn1}," in *",${_hx},"*) ;; *) continue ;; esac
			case "${_hxdone}" in *" ${_hx} "*) continue ;; esac
			_hxdone="${_hxdone}${_hx} "
			_hxo="$(rn "$(pkg_origin "$(pkg_member "${_hx}")")")"
			[ -n "${_hxo}" ] || die $LINENO "${_hx}: origin not found in the packages set"
			run $LINENO make "ports-${_hx}" ${BUILD_ARGS} PORTSLIST="${_hxo}" PORTSENV="DEPEND=no MISMATCH=no PRUNE=no"
			refresh_pkgset_list
		done
		if [ -n "${_hn2}" ]; then
			run $LINENO make "ports-${_hn2}" ${BUILD_ARGS} PORTSLIST="${_ho2# }" PORTSENV="DEPEND=no MISMATCH=no PRUNE=no"
		fi
		refresh_pkgset_list
		_hbad=""
		for _p in $(printf '%s' "${_hn}" | tr ',' ' '); do
			_m="$(pkg_member "$(rn "${_p}")")"
			if [ -z "${_m}" ]; then
				die $LINENO "$(rn "${_p}") is missing from the packages set after the hardened rebuild - read the build log above"
			fi
			if harden_pkg_ok "${_m}"; then
				log "  ${_m##*/}: hardened"
			else
				_hbad="${_hbad} ${_p}"
				sed -n '/Exposed and not GOOD/,/^$/p' "${CACHE_DIR}/pkg-harden.txt" | sed "s/^/    ${_p}: /"
			fi
		done
		# keep the build-only dependencies this rebuild compiled (new in the set, not one of the rebuilt packages)
		_bd_new=""
		for _bdn in $(grep -E '(^|/)All/[^/]+\.pkg$' "${PKGSET_LIST}" | sed 's#.*/##' | LC_ALL=C sort); do
			printf '%s\n' "${_bd_pre}" | grep -qxF "${_bdn}" && continue
			_bdb="${_bdn%-*}"
			case ",${_hn}," in *",${_bdb},"*) continue ;; esac
			case ",$(rn "${_hn}")," in *",${_bdb},"*) continue ;; esac
			_bd_new="${_bd_new} ${_bdn}"
		done
		if [ -n "${_bd_new}" ]; then
			run $LINENO mkdir -p "${_bd_dir}"
			_hsw="$(mktemp -d "${CACHE_DIR}/pkgset-bd.XXXXXX")"
			for _bdn in ${_bd_new}; do
				( cd "${_hsw}" && tar -xpf "${PKGSET}" "./All/${_bdn}" ) && run $LINENO cp -p "${_hsw}/All/${_bdn}" "${_bd_dir}/${_bdn}"
			done
			run $LINENO rm -rf "${_hsw}"
			log "Build dependencies kept for the next run:${_bd_new}"
		fi
		trace ""
		trace "== Hardened rebuild (PIE/RELRO/BIND_NOW): $(printf '%s' "${_hn}" | tr ',' ' ') =="
		if [ -n "${_hbad}" ]; then
			[ "${HARDEN_PORTS_STRICT}" = "1" ] && die $LINENO "still not fully hardened after the rebuild:${_hbad}"
			warn "still not fully hardened after the rebuild:${_hbad} (the port may mark itself PIE_UNSAFE; see the lines above)"
		fi
	fi
	if [ "${_ssh_force}" = "1" ]; then
		_m="$(pkg_member openssh-portable)"
		[ -n "${_m}" ] || die $LINENO "openssh-portable is not in the packages set - the SSH banner cannot be checked"
		pkg_extract "${_m}" "${CACHE_DIR}/pkg-sshver" || die $LINENO "cannot extract ${_m##*/}"
		_svb=""
		for _b in usr/local/sbin/sshd usr/local/libexec/sshd-session usr/local/libexec/sshd-auth; do
			[ -f "${CACHE_DIR}/pkg-sshver/${_b}" ] && _svb="${_svb} ${CACHE_DIR}/pkg-sshver/${_b}"
		done
		[ -n "${_svb}" ] || die $LINENO "${_m##*/} has no sshd binaries"
		# shellcheck disable=SC2086
		_svl="$(strings -a ${_svb} | grep -xE 'OpenSSH_[0-9]+\.[0-9]+(p[0-9]+)?' | sort -u; strings -a ${_svb} | grep -oE 'hpn[0-9]+v[0-9]+|FreeBSD-openssh-portable[^ ]*' | sort -u)"
		[ -z "${_svl}" ] || die $LINENO "the rebuilt sshd still carries version text: $(printf '%s ' ${_svl})"
		rm -rf "${CACHE_DIR}/pkg-sshver"
		log "  ${_m##*/}: SSH banner carries no version"
		trace "== SSH banner: no version (${_m##*/}) =="
	fi
	# Keep what was compiled and passed every check for later builds (one key per port; an
	# older key of the same port is dropped)
	if [ "${HARDEN_PKG_CACHE}" = "1" ] && [ -n "${_hn}" ]; then
		for _p in $(printf '%s' "${_hn}" | tr ',' ' '); do
			case " ${_hbad} " in *" ${_p} "*) continue ;; esac
			_o="$(awk -v p="${_p}" '$1 == p { print $2; exit }' "${CACHE_DIR}/harden-keys.txt")"
			_pv="$(awk -v p="${_p}" '$1 == p { print $3; exit }' "${CACHE_DIR}/harden-keys.txt")"
			_hk="$(awk -v p="${_p}" '$1 == p { print $4; exit }' "${CACHE_DIR}/harden-keys.txt")"
			[ -n "${_hk}" ] || continue
			_m="$(pkg_member "$(rn "${_p}")")"
			if [ "${_m##*/}" != "${_pv}.pkg" ]; then
				warn "  ${_p}: built ${_m##*/}, the port names ${_pv} - not cached"
				continue
			fi
			_hcp="${_hc_dir}/$(printf '%s' "${_o}" | tr '/' '_')"
			rm -rf "${_hcp}"
			mkdir -p "${_hcp}/${_hk}"
			if tar -xOf "${PKGSET}" "${_m}" > "${_hcp}/${_hk}/${_pv}.pkg.tmp"; then
				mv -f "${_hcp}/${_hk}/${_pv}.pkg.tmp" "${_hcp}/${_hk}/${_pv}.pkg"
				printf 'origin=%s\npkgname=%s\nkey=%s\nbuilt_by=%s %s\ndate=%s\nsha256=%s\n' "${_o}" "${_pv}" "${_hk}" \
					"${NEW_NAME_NOSPACE}" "${DURG_VERSION}" "$(date '+%Y-%m-%d %H:%M:%S')" \
					"$(file_sha256 "${_hcp}/${_hk}/${_pv}.pkg")" > "${_hcp}/${_hk}/INFO"
			else
				rm -rf "${_hcp}"
				warn "  ${_p}: could not copy ${_m##*/} into the cache"
			fi
		done
		log "Hardened packages kept for later builds in ${_hc_dir}"
	fi
fi

if [ "${INSTALLER_BRANDING}" = "1" ] || [ "${DURG_INSTALL_CLOCK}" = "1" ]; then
	step "Installer: ${NEW_NAME_NOSPACE} texts and date step"
	# The installer is its own package (upstream port opnsense/installer):
	# bsdinstall scripts whose dialogs name the product. Script names such
	# as opnsense-ufs, paths and pool or dataset names are left alone.
	write_brand_awk
	_im=""
	for _m in $(grep -E '(^|/)All/[^/]*install[^/]*\.pkg$' "${PKGSET_LIST}" || true); do
		if pkg_files "${_m}" | grep -q '^usr/libexec/bsdinstall/'; then
			_im="${_m}"
			break
		fi
	done
	if [ -z "${_im}" ]; then
		warn "No installer package with bsdinstall scripts in the packages set - installer unchanged"
	else
		_inst_name="${_im##*/}"
		_inst_name="${_inst_name%.pkg}"
		_inst_name="${_inst_name%-*}"
		_iorigin="$(rn "$(pkg_origin "${_im}")")"
		_inst_port="${PORTSDIR}/${_iorigin}"
		if [ -z "${_iorigin}" ] || [ ! -f "${_inst_port}/Makefile" ]; then
			die $LINENO "Port of ${_inst_name} not found (origin '${_iorigin}')"
		fi
		run $LINENO make -C "${_inst_port}" DISTDIR="${CACHE_DIR}/host-distfiles" BATCH=yes ${PORTS_VULN_FLAG} clean extract
		_iwrk="$(make -C "${_inst_port}" DISTDIR="${CACHE_DIR}/host-distfiles" -V WRKSRC)"
		run $LINENO rm -rf "${CACHE_DIR}/installer-orig"
		run $LINENO cp -Rp "${_iwrk}" "${CACHE_DIR}/installer-orig"
		: > "${CACHE_DIR}/installer-modified.txt"
		log "Installer sources (${_inst_name}, port ${_iorigin}):"
		if [ "${INSTALLER_BRANDING}" = "1" ]; then
			brand_fix_tree "${CACHE_DIR}/installer-modified.txt" "${_iwrk}"
			# kit .49: the bsdinstall screens it calls (keymap, ...) take the product name from OSNAME,
			# which bsdconfig's common.subr sets to "FreeBSD" when it is empty ("FreeBSD Installer" on
			# the keyboard screen of 26.7.4_118). Set it before common.subr is read.
			apply_edit_m "${_iwrk}/src/opnsense.sh" 1 \
				'BSDCFG_SHARE="/usr/share/bsdconfig"' \
				"export OSNAME=\"${NEW_NAME_NOSPACE}\"
BSDCFG_SHARE=\"/usr/share/bsdconfig\"" \
				"export OSNAME=\"${NEW_NAME_NOSPACE}\"" \
				"installer: OSNAME ${NEW_NAME_NOSPACE} for every bsdinstall screen" \
				"installer: BSDCFG_SHARE line not found exactly once in src/opnsense.sh (upstream changed)" \
				|| die $LINENO "could not set OSNAME in the installer"
			sh -n "${_iwrk}/src/opnsense.sh" || die $LINENO "installer src/opnsense.sh no longer parses"
		fi
		installer_rootpass_required "${_iwrk}" || die $LINENO "could not make the installer root password step required"
		if [ "${DURG_INSTALL_CLOCK}" = "1" ]; then
			installer_add_clock "${_iwrk}" || die $LINENO "could not add the date and time step to the installer"
			if [ "${COMPONENTS}" = "1" ]; then
				installer_add_features "${_iwrk}" || die $LINENO "could not add the components step to the installer"
			fi
		fi
		_ipatch="${_inst_port}/files/patch-durg-installer-branding"
		run $LINENO mkdir -p "${_inst_port}/files"
		make_port_patch "${CACHE_DIR}/installer-orig" "${_iwrk}" "${_ipatch}"
		run $LINENO make -C "${_inst_port}" clean
		if [ "${DURG_INSTALL_CLOCK}" = "1" ]; then
			# the port stages a fixed file list (pkg-plist); an unlisted file fails the install as "Orphaned"
			apply_edit_m "${_inst_port}/pkg-plist" 1 \
				'libexec/bsdinstall/opnsense-zfs' \
				'libexec/bsdinstall/opnsense-zfs
libexec/bsdinstall/durg-time' \
				'libexec/bsdinstall/durg-time' \
				"installer pkg-plist lists libexec/bsdinstall/durg-time" \
				"installer pkg-plist has no single opnsense-zfs line (upstream changed)" \
				|| die $LINENO "could not list durg-time in the installer pkg-plist"
			if [ "${COMPONENTS}" = "1" ]; then
				# kit .51: without this line the components script is not in the package and the
				# installer skips the step silently (bsdinstall finds no durg-features)
				apply_edit_m "${_inst_port}/pkg-plist" 1 \
					'libexec/bsdinstall/durg-time' \
					'libexec/bsdinstall/durg-time
libexec/bsdinstall/durg-features' \
					'libexec/bsdinstall/durg-features' \
					"installer pkg-plist lists libexec/bsdinstall/durg-features" \
					"installer pkg-plist has no single durg-time line" \
					|| die $LINENO "could not list durg-features in the installer pkg-plist"
			fi
		fi
		log "Installer package description:"
		if [ "${INSTALLER_BRANDING}" = "1" ]; then
			brand_fix_tree "${PORTS_MODIFIED}" "${_inst_port}/Makefile" "${_inst_port}/pkg-descr"
		fi
		if [ "${RENAME_ALL}" = "1" ]; then
			rename_port_prepare "${_inst_port}"
		fi
		if [ -s "${_ipatch}" ] || [ -s "${PORTS_MODIFIED}" ] || [ "${RENAME_ALL}" = "1" ]; then
			if [ -s "${_ipatch}" ]; then
				log "Patch ${_ipatch#${PORTSDIR}/}: $(grep -c '^+[^+]' "${_ipatch}") changed line(s)"
			else
				run $LINENO rm -f "${_ipatch}"
			fi
			run $LINENO make "ports-${_inst_name}" ${BUILD_ARGS} PORTSLIST="${_iorigin}" PORTSENV="DEPEND=no MISMATCH=no PRUNE=no"
			# the host-side extract above fetched the installer archive into the
			# host ports tree; left there it breaks the next run's first ports step
			# (unionfs: "rm: ... Operation not supported", seen after build 26.7.4_107)
			make -C "${_inst_port}" distclean >/dev/null 2>&1 || true
			rmdir "${PORTSDIR}/distfiles" 2>/dev/null || true
			refresh_pkgset_list
			_im="$(pkg_member "$(rn "${_inst_name}")")"
			if [ -z "${_im}" ] || ! pkg_extract "${_im}" "${CACHE_DIR}/pkg-inst"; then
				die $LINENO "Rebuilt $(rn "${_inst_name}") is not in the packages set"
			fi
			if [ "${DURG_INSTALL_CLOCK}" = "1" ]; then
				pkg_files "${_im}" | grep -qx 'usr/libexec/bsdinstall/durg-time' \
					|| die $LINENO "The rebuilt installer does not contain usr/libexec/bsdinstall/durg-time"
				log "Installer has the date and time step (usr/libexec/bsdinstall/durg-time)"
			fi
			_ileft=""
			[ "${INSTALLER_BRANDING}" != "1" ] || _ileft="$(brand_report "${CACHE_DIR}/pkg-inst" | head -n 10)"
			if [ -n "${_ileft}" ]; then
				printf '%s\n' "${_ileft}"
				die $LINENO "The rebuilt installer still shows OPNsense (lines above)"
			fi
			log "Installer ${_im##*/}: rebuilt"
		else
			run $LINENO rm -f "${_ipatch}"
			log "Installer sources carry no user-visible OPNsense text - nothing to rebuild"
		fi
	fi
fi

# ---- kit .49: packages without the pruned language catalogs
# GUI_PRUNE_LANGUAGES deletes the non-English catalogs from the image tree; the packages that ship
# them still listed the files, so "pkg check -s -a" on a unit reported them missing (59 files of
# durgfw-lang and gettext-runtime on 26.7.4_118). Those packages are repacked here without the
# catalogs (the same files, the same metadata and scripts; the file list and sizes follow), so the
# package database lists exactly what the image installs. Before the core build: clean-core
# re-indexes the set and would drop a core package. The rule is the one of durg_prune_langs().
if [ "${GUI_PRUNE_LANGUAGES}" = "1" ]; then
	step "Language catalogs: packages repacked without the non-English catalogs"
	[ -x /usr/libexec/flua ] || die $LINENO "/usr/libexec/flua not found (FreeBSD base) - needed to edit package manifests"
	_lpl="${CACHE_DIR}/langprune-manifest.lua"
	cat > "${_lpl}" <<'LUA'
-- langprune-manifest.lua <+MANIFEST in> <+MANIFEST out> <removed paths out> (DURG-FW kit .49)
local ucl = require("ucl")
local p = ucl.parser()
local ok, err = p:parse_file(arg[1])
if not ok then io.stderr:write(tostring(err) .. "\n"); os.exit(2) end
local m = p:get_object()
-- the language rule of durg_prune_langs(): [a-z]{2,3}(_[A-Za-z]{2,4})?([@.][A-Za-z0-9_-]+)*, not en*
local function is_lang(n)
	local rest = n:match("^[a-z][a-z][a-z]?(.*)$")
	if not rest then return false end
	local r2 = rest:match("^_[A-Za-z][A-Za-z][A-Za-z]?[A-Za-z]?(.*)$")
	if r2 then rest = r2 end
	while rest ~= "" do
		local r3 = rest:match("^[@.][A-Za-z0-9_%-]+(.*)$")
		if not r3 then return false end
		rest = r3
	end
	return true
end
local function pruned(path)
	local lang = path:match("^/usr/local/share/locale/([^/]+)")
	if not lang then return false end
	if lang == "en" or lang:match("^en[_@]") then return false end
	return is_lang(lang)
end
local out = io.open(arg[3], "w")
local n = 0
for _, sect in ipairs({ "files", "directories" }) do
	if type(m[sect]) == "table" then
		for k in pairs(m[sect]) do
			if pruned(k) then m[sect][k] = nil; out:write(k .. "\n"); n = n + 1 end
		end
	end
end
out:close()
local f = io.open(arg[2], "w")
f:write(ucl.to_format(m, "json-compact"))
f:close()
print(n)
LUA
	_lsw="$(mktemp -d "${CACHE_DIR}/pkgset-swap.XXXXXX")"
	_lwk="$(mktemp -d "${CACHE_DIR}/langrepack.XXXXXX")"
	run $LINENO tar -C "${_lsw}" -xpf "${PKGSET}"
	_lre='^/?usr/local/share/locale/[a-z]{2,3}(_[A-Za-z]{2,4})?([@.][A-Za-z0-9_-]+)*/'
	_lrp=""
	for _lp in "${_lsw}"/All/*.pkg; do
		tar -tf "${_lp}" 2>/dev/null | grep -E "${_lre}" | grep -qvE '^/?usr/local/share/locale/en([_@][^/]*)?/' || continue
		_lb="${_lp##*/}"
		rm -rf "${_lwk}/r" "${_lwk}/meta" "${_lwk}/out"
		mkdir -p "${_lwk}/r" "${_lwk}/meta" "${_lwk}/out"
		tar -xpf "${_lp}" -C "${_lwk}/r" 2>/dev/null || die $LINENO "${_lb}: cannot unpack"
		_ln="$(/usr/libexec/flua "${_lpl}" "${_lwk}/r/+MANIFEST" "${_lwk}/meta/+MANIFEST" "${_lwk}/removed.txt")" \
			|| die $LINENO "${_lb}: cannot edit its manifest"
		[ "${_ln}" -gt 0 ] 2>/dev/null || die $LINENO "${_lb}: lists catalog files but the manifest edit removed none"
		_lbefore="$(tar -tf "${_lp}" | grep -vc '^+')"
		run $LINENO pkg create -m "${_lwk}/meta" -r "${_lwk}/r" -o "${_lwk}/out"
		[ -f "${_lwk}/out/${_lb}" ] || die $LINENO "${_lb}: pkg create wrote $(ls "${_lwk}/out" | tr '\n' ' ') instead"
		! tar -tf "${_lwk}/out/${_lb}" | grep -E "${_lre}" | grep -qvE '^/?usr/local/share/locale/en([_@][^/]*)?/' \
			|| die $LINENO "${_lb}: the repacked package still holds non-English catalogs"
		_lafter="$(tar -tf "${_lwk}/out/${_lb}" | grep -vc '^+')"
		run $LINENO cp -p "${_lwk}/out/${_lb}" "${_lp}"
		trace "== Repacked without non-English catalogs: ${_lb} (${_lbefore} -> ${_lafter} files, SHA256 $(file_sha256 "${_lp}")) =="
		log "  ${_lb}: ${_ln} catalog entries removed (${_lbefore} -> ${_lafter} files)"
		_lrp="${_lrp} ${_lb%.pkg}"
	done
	if [ -n "${_lrp}" ]; then
		run $LINENO tar -C "${_lsw}" -cf "${PKGSET}" .
		run $LINENO make clean-core ${BUILD_ARGS}
		refresh_pkgset_list
		log "Packages repacked without non-English catalogs:${_lrp} (set re-indexed by the tools)"
	else
		log "No package in the set ships a non-English catalog"
	fi
	run $LINENO rm -rf "${_lsw}" "${_lwk}" "${_lpl}"
fi

step "Building core ${DURG_VERSION}"
run $LINENO make clean-core ${BUILD_ARGS}
host_distfiles_guard
run $LINENO make core ${BUILD_ARGS} PORTSLIST="${QUIET_PORTSLIST}" PORTSENV="${QUIET_PORTSENV}"
refresh_pkgset_list
if [ "${RENAME_CORE_PACKAGE}" = "1" ]; then _core_name="${CORE_PKG_NAME}"; else _core_name="opnsense"; fi
if grep -qF "All/${_core_name}-${DURG_VERSION}." "${PKGSET_LIST}"; then
	log "Core package ${_core_name}-${DURG_VERSION} is in the packages set"
	_member="$(grep -E "(^|/)All/${_core_name}-${DURG_VERSION}\.pkg\$" "${PKGSET_LIST}" | head -n 1 || true)"
	if [ -n "${_member}" ] && tar -xOf "${PKGSET}" "${_member}" 2>/dev/null \
		| tar -tf - 2>/dev/null | grep -q "legal/${LEGAL_NAME}\$"; then
		log "Legal notices are inside the core package (${LEGAL_TARGET})"
	else
		warn "Could not confirm ${LEGAL_NAME} inside the core package - check ${LEGAL_TARGET} on a test install"
	fi
else
	warn "${_core_name}-${DURG_VERSION} not found in the packages set - VERIFY the core version"
fi
_member="$(grep -E "(^|/)All/${_core_name}-${DURG_VERSION}\.pkg\$" "${PKGSET_LIST}" | head -n 1 || true)"
if [ -n "${_member}" ]; then
	_corefiles="$(tar -xOf "${PKGSET}" "${_member}" 2>/dev/null | tar -tf - 2>/dev/null || true)"
	_want="boot/lua/gfx-${BOOT_GFX}.lua"
	if [ -n "${_png_target}" ]; then
		_want="${_want} ${_png_target#/}"
	fi
	if [ "${GUI_UPLOAD_GUARDS}" = "1" ]; then
		_want="${_want} usr/local/opnsense/mvc/app/library/OPNsense/Durg/ImageSanitizer.php"
	fi
	if [ "${GUI_LOGIN_CAPTCHA}" = "1" ]; then
		_want="${_want} usr/local/opnsense/mvc/app/library/OPNsense/Durg/LoginCaptcha.php"
	fi
	if [ "${DURG_CLOCK_FLOOR}" = "1" ]; then
		_want="${_want} usr/local/etc/rc.syshook.d/early/01-durg-clockfloor usr/local/etc/durg/clock-floor usr/local/sbin/durg-set-time"
	fi
	if [ "${HARDENING}" = "1" ]; then
		_want="${_want} usr/local/etc/rc.syshook.d/early/05-durg-baseline usr/local/etc/rc.loader.d/25-durg-hardening"
	fi
	if [ "${RENAME_PKG_REPO}" = "1" ]; then
		_want="${_want} usr/local/etc/pkg/repos/${PKG_REPO_ID}.conf.sample"
	fi
	if [ "${GUI_SECURITY_HEADERS}" = "1" ]; then
		_want="${_want} usr/local/etc/php/99-durg-hardening.ini"
	fi
	if [ "${SSH_HARDEN}" = "1" ]; then
		_want="${_want} usr/local/etc/ssh/sshd_config.d/10-durg-hardening.conf"
	fi
	if [ "${AUDITD}" = "1" ]; then
		_want="${_want} usr/local/etc/rc.syshook.d/early/06-durg-audit"
	fi
	if [ "${CIS_HARDENING}" = "1" ]; then
		_want="${_want} usr/local/etc/rc.syshook.d/early/07-durg-cis usr/local/etc/ssh/sshd_config.d/20-durg-cis.conf usr/local/etc/ssh/sshd_config.d/20-durg-banner.txt"
	fi
	if [ "${BUNDLE_SIGNATURES}" = "1" ]; then
		_want="${_want} usr/local/opnsense/scripts/durg/sigload.sh usr/local/opnsense/service/conf/actions.d/actions_durgsig.conf"
	fi
	if [ "${CRYPTO_SELFTEST}" = "1" ]; then
		_want="${_want} usr/local/opnsense/scripts/durg/selftest.php usr/local/etc/rc.syshook.d/early/02-durg-selftest"
	fi
	[ "${RESET_KEYWIPE}" != "1" ] || _want="${_want} usr/local/sbin/durg-keywipe"
	[ "${UNIT_RADIUS_CERTS}" != "1" ] || _want="${_want} usr/local/etc/rc.syshook.d/early/28-durg-unitcerts"
	if [ "${INTEGRITY_BASELINE}" = "1" ]; then
		_want="${_want} usr/local/opnsense/scripts/durg/integrity.sh usr/local/opnsense/service/conf/actions.d/actions_durg.conf usr/local/etc/rc.syshook.d/start/94-durg-integrity"
	fi
	if [ "${ASLR_AUDIT}" = "1" ]; then
		_want="${_want} usr/local/opnsense/scripts/durg/aslr-audit.sh"
	fi
	if [ "${CMS_GROUP}" = "1" ]; then
		_want="${_want} usr/local/sbin/durg-cms-enroll usr/local/opnsense/scripts/durg/cms-enroll.php usr/local/opnsense/scripts/durg/durg-verify.sh usr/local/opnsense/scripts/durg/verify.env usr/local/etc/durg/cms-privileges.txt usr/local/etc/durg/cms-privileges.sha256 usr/local/etc/durg/cms.conf"
		_want="${_want} usr/local/etc/rc.syshook.d/start/93-durg-fwprune"
		_want="${_want} usr/local/opnsense/scripts/durg/safeapply.php usr/local/opnsense/scripts/durg/cmsblock.php usr/local/etc/rc.syshook.d/early/31-durg-safeapply usr/local/etc/rc.syshook.d/start/92-durg-cmsprivs usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/SafeapplyController.php usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/BlockController.php"
		_want="${_want} usr/local/etc/rc.syshook.d/start/96-durg-pfsyncwatch usr/local/opnsense/scripts/durg/pfsync-watch.sh usr/local/sbin/durg-diag"
		[ "${TPM_CHECK}" != "1" ] || _want="${_want} usr/local/etc/rc.syshook.d/early/01-durg-tpm usr/local/opnsense/scripts/durg/tpm-status.py"
		# kit 142: report backend, schedule model and API, shared report sections / widgets
		_want="${_want} usr/local/opnsense/scripts/durg/report-run.php usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/ScheduleController.php usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/forms/reportSchedule.xml usr/local/opnsense/mvc/app/models/OPNsense/DurgCms/ReportSchedule.xml usr/local/opnsense/mvc/app/models/OPNsense/DurgCms/ReportSchedule.php"
		_want="${_want} usr/local/opnsense/www/js/widgets/DurgSections.js usr/local/opnsense/www/js/widgets/DurgSecurity.js usr/local/opnsense/www/js/widgets/DurgChanges.js usr/local/opnsense/www/js/widgets/DurgVpn.js usr/local/opnsense/www/js/widgets/DurgWebFilter.js usr/local/opnsense/www/js/widgets/DurgDns.js"
		_want="${_want} usr/local/etc/durg/cms-privileges-manage.txt usr/local/etc/durg/cms-privileges-monitor.txt usr/local/opnsense/scripts/durg/cms-gui.php usr/local/opnsense/scripts/durg/status-summary.php usr/local/opnsense/service/conf/actions.d/actions_durgcms.conf usr/local/etc/cron.d/durg-cms"
		_want="${_want} usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/IndexController.php usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/EnrollController.php usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/StatusController.php usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/ReportController.php usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/ReportController.php usr/local/opnsense/mvc/app/views/OPNsense/DurgCms/report.volt usr/local/opnsense/mvc/app/models/OPNsense/DurgCms/Menu/Menu.xml usr/local/opnsense/mvc/app/models/OPNsense/DurgCms/ACL/ACL.xml usr/local/opnsense/mvc/app/views/OPNsense/DurgCms/index.volt"
		[ -z "${CMS_ENROLL_CERT}" ] || _want="${_want} usr/local/etc/durg/cms-enroll.crt usr/local/etc/durg/cms-enroll.crt.sha256"
		[ "${MGMT_WG}" != "1" ] || _want="${_want} usr/local/etc/durg/mgmt-wg.conf"
	fi
	if [ "${DURG_AIRGAP}" = "1" ]; then
		_want="${_want} usr/local/etc/durg/airgap.conf"
	fi
	if [ "${COMPONENTS}" = "1" ]; then
		_want="${_want} usr/local/sbin/durg-features usr/local/opnsense/scripts/durg/features.php usr/local/etc/rc.syshook.d/early/30-durg-features usr/local/etc/rc.syshook.d/early/29-durg-firstkeys"
	fi
	if [ "${GUI_MENU_NAMES}" = "1" ]; then
		_want="${_want} usr/local/share/locale/en_US/LC_MESSAGES/OPNsense.mo"
	fi
	if [ "${MGMT_RATE_TOOL}" = "1" ]; then
		_want="${_want} usr/local/opnsense/scripts/durg/ratelimit.php usr/local/sbin/durg-ratelimit usr/local/sbin/durg-captcha usr/local/opnsense/service/conf/actions.d/actions_durg.conf"
	fi
	_want="$(rn "${_want}")"     # the core package carries the renamed paths (RENAME_ALL=1)
	for _w in ${_want}; do
		if printf '%s\n' "${_corefiles}" | grep -q "${_w}\$"; then
			log "  core package contains /${_w}"
		else
			die $LINENO "Core package lacks /${_w} - check the plist step in this log"
		fi
	done
fi

if [ "${RUN_CORE_TESTS}" = "1" ]; then
	step "Running core regression tests (non-fatal)"
	try_run $LINENO make test ${BUILD_ARGS} || warn "Core tests reported problems - review the log before shipping"
fi

# ---- Plugins
step "Plugins"
_plugin_dirs=""
for _p in ${EXTRA_PLUGINS}; do
	_d="$(plugin_dir "${_p}")"
	[ -n "${_d}" ] || die $LINENO "Plugin ${_p} not found in ${PLUGINSDIR} (vendor plugins such as Zenarmor are not part of opnsense/plugins)"
	log "  ${_p} -> ${_d}"
	_plugin_dirs="${_plugin_dirs} ${_d}"
done
_plugin_dirs="${_plugin_dirs# }"

case "${PLUGIN_STRATEGY}" in
A)
	# Your mirror carries only the plugins built here
	run $LINENO make clean-plugins ${BUILD_ARGS}
	if [ "${PLUGINS_SCOPE}" = "all" ]; then
		host_distfiles_guard
		run $LINENO make plugins ${BUILD_ARGS} PORTSLIST="${QUIET_PORTSLIST}" PORTSENV="${QUIET_PORTSENV}"
	elif [ -n "${_plugin_dirs}" ]; then
		host_distfiles_guard
		run $LINENO make plugins ${BUILD_ARGS} PLUGINSLIST="${_plugin_dirs}" PORTSLIST="${QUIET_PORTSLIST}" PORTSENV="${QUIET_PORTSENV}"
	else
		log "No plugins selected - the mirror will carry core only"
	fi
	;;
B)
	# Official plugin packages are used; build only what the set lacks
	_missing=""
	for _p in ${EXTRA_PLUGINS}; do
		if pkgset_has "${_p}"; then
			log "  ${_p}: official package present"
		else
			_missing="${_missing} $(plugin_dir "${_p}")"
		fi
	done
	_missing="${_missing# }"
	if [ -n "${_missing}" ]; then
		host_distfiles_guard
		run $LINENO make plugins ${BUILD_ARGS} PLUGINSLIST="${_missing}" PORTSLIST="${QUIET_PORTSLIST}" PORTSENV="${QUIET_PORTSENV}"
	fi
	;;
esac
refresh_pkgset_list
for _p in ${EXTRA_PLUGINS}; do
	pkgset_has "${_p}" || die $LINENO "Plugin ${_p} is not in the packages set after the plugins step"
done

# ---- File lists for the image verification
: > "${PRODUCT_FILES}"
_plist_pkgs="${_core_name}"
if [ "${PLUGIN_STRATEGY}" = "A" ]; then
	_plist_pkgs="${_plist_pkgs} ${EXTRA_PLUGINS}"
fi
for _pn in ${_plist_pkgs}; do
	_m="$(pkg_member "${_pn}")"
	if [ -n "${_m}" ]; then
		pkg_files "${_m}" >> "${PRODUCT_FILES}"
	fi
done
: > "${INSTALLER_FILES}"
if [ -n "${_inst_name}" ]; then
	_m="$(pkg_member "${_inst_name}")"
	if [ -n "${_m}" ]; then
		pkg_files "${_m}" > "${INSTALLER_FILES}"
	fi
fi

# ---- Signature bundle hook (kit .28)
# The tools call setup_extras (and so the per-image hooks) while the image's
# file tree is assembled, before makefs/mkimg. One line added there runs the
# signature loader against that tree. Undone at the start of the next run.
if [ "${SIGBUNDLE_ON}" = "1" ]; then
	_csh="${TOOLSDIR}/build/common.sh"
	[ -f "${_csh}" ] || die $LINENO "${_csh} not found"
	if grep -q 'durg_sigbundle()' "${_csh}"; then
		log "Signature bundle hook already in ${_csh#${TOOLSDIR}/}"
	else
		[ "$(grep -c 'setup_extras()' "${_csh}")" = "1" ] \
			|| die $LINENO "common.sh: setup_extras() not found exactly once (tools changed) - the signature bundle hook needs updating"
		[ "$(grep -c '^	_setup_extras_device ${@}$' "${_csh}")" = "1" ] \
			|| die $LINENO "common.sh: the _setup_extras_device call in setup_extras() not found exactly once (tools changed)"
		cat > "${CACHE_DIR}/sigbundle-hook.sh" <<HOOK
durg_sigbundle()
{
	# DURG-FW: put the signature bundle (Suricata rules, ClamAV databases) into the image tree
	case "\${2}" in
	dvd|serial|vga) ;;
	*) return 0 ;;
	esac
	echo ">>> Begin DURG-FW signature bundle"
	sh "${COREDIR}/src/${CORE_TREE}/scripts/durg/sigload.sh" -r "\${1}" --no-reload "${SIGBUNDLE_DIR}/pack" || exit 1
	echo ">>> End DURG-FW signature bundle"
}

setup_extras()
HOOK
		_hook="$(cat "${CACHE_DIR}/sigbundle-hook.sh")"
		replace_exact "${_csh}" 1 'setup_extras()' "${_hook}" \
			|| die $LINENO "common.sh: cannot add durg_sigbundle()"
		replace_exact "${_csh}" 1 '	_setup_extras_device ${@}' '	_setup_extras_device ${@}
	durg_sigbundle ${@}' \
			|| die $LINENO "common.sh: cannot call durg_sigbundle from setup_extras()"
		rm -f "${CACHE_DIR}/sigbundle-hook.sh"
		sh -n "${_csh}" || die $LINENO "common.sh no longer parses after the signature bundle hook"
		printf '%s\n' "${_csh}" >> "${TOOLS_MODIFIED}"
		log "Signature bundle hook added to ${_csh#${TOOLSDIR}/} (runs for dvd, serial and vga)"
	fi
fi

# ---- Language prune hook (kit .43)
# Same mechanism as the signature bundle hook: one function added to the tools'
# common.sh and one call in setup_extras(), which runs on the image's file tree
# before the file-system summary (setup_mtree) and before makefs/mkimg, so the
# summary matches the pruned tree. Undone at the start of the next run.
if [ "${GUI_PRUNE_LANGUAGES}" = "1" ]; then
	_csh="${TOOLSDIR}/build/common.sh"
	[ -f "${_csh}" ] || die $LINENO "${_csh} not found"
	if grep -q 'durg_prune_langs()' "${_csh}"; then
		log "Language prune hook already in ${_csh#${TOOLSDIR}/}"
	else
		[ "$(grep -c 'setup_extras()' "${_csh}")" = "1" ] \
			|| die $LINENO "common.sh: setup_extras() not found exactly once (tools changed) - the language prune hook needs updating"
		[ "$(grep -c '^	_setup_extras_device ${@}$' "${_csh}")" = "1" ] \
			|| die $LINENO "common.sh: the _setup_extras_device call in setup_extras() not found exactly once (tools changed)"
		cat > "${CACHE_DIR}/langprune-hook.sh" <<'HOOK'
durg_prune_langs()
{
	# DURG-FW: keep only English; delete every other language catalog from the image tree
	local _ld _d _n
	_ld="${1}/usr/local/share/locale"
	[ -d "${_ld}" ] || return 0
	echo ">>> Begin DURG-FW language prune"
	for _d in "${_ld}"/*; do
		[ -d "${_d}" ] || continue
		_n="${_d##*/}"
		case "${_n}" in
		en|en_*|en@*|C|POSIX) continue ;;
		esac
		if echo "${_n}" | grep -qE '^[a-z]{2,3}(_[A-Za-z]{2,4})?([@.][A-Za-z0-9_-]+)*$'; then
			rm -rf "${_d}"
			echo "removed language ${_n}"
		fi
	done
	echo ">>> End DURG-FW language prune"
}

setup_extras()
HOOK
		_hook="$(cat "${CACHE_DIR}/langprune-hook.sh")"
		replace_exact "${_csh}" 1 'setup_extras()' "${_hook}" \
			|| die $LINENO "common.sh: cannot add durg_prune_langs()"
		replace_exact "${_csh}" 1 '	_setup_extras_device ${@}' '	_setup_extras_device ${@}
	durg_prune_langs ${@}' \
			|| die $LINENO "common.sh: cannot call durg_prune_langs from setup_extras()"
		rm -f "${CACHE_DIR}/langprune-hook.sh"
		sh -n "${_csh}" || die $LINENO "common.sh no longer parses after the language prune hook"
		printf '%s\n' "${_csh}" >> "${TOOLS_MODIFIED}"
		log "Language prune hook added to ${_csh#${TOOLSDIR}/} (runs for every image type)"
	fi
fi

# ---- ASLR audit hook (kit .44)
# Same mechanism as the other two hooks. Runs the audit on the image's file tree
# (after the language prune, which has no bearing on programs) and keeps the full
# report in CACHE_DIR; the build log gets the summary. Report only unless
# ASLR_AUDIT_STRICT=1.
if [ "${ASLR_AUDIT}" = "1" ]; then
	_csh="${TOOLSDIR}/build/common.sh"
	[ -f "${_csh}" ] || die $LINENO "${_csh} not found"
	if grep -q 'durg_aslr_audit()' "${_csh}"; then
		log "ASLR audit hook already in ${_csh#${TOOLSDIR}/}"
	else
		[ "$(grep -c 'setup_extras()' "${_csh}")" = "1" ] \
			|| die $LINENO "common.sh: setup_extras() not found exactly once (tools changed) - the ASLR audit hook needs updating"
		[ "$(grep -c '^	_setup_extras_device ${@}$' "${_csh}")" = "1" ] \
			|| die $LINENO "common.sh: the _setup_extras_device call in setup_extras() not found exactly once (tools changed)"
		_astrict=""; _afail=":"
		if [ "${ASLR_AUDIT_STRICT}" = "1" ]; then _astrict=" -s"; _afail="exit 1"; fi
		cat > "${CACHE_DIR}/aslr-hook.sh" <<HOOK
durg_aslr_audit()
{
	# DURG-FW: audit the exploit mitigations of the programs in the image tree
	local _r
	echo ">>> Begin DURG-FW ASLR audit"
	sh "${COREDIR}/src/${CORE_TREE}/scripts/durg/aslr-audit.sh"${_astrict} -r "\${1}" -o "${CACHE_DIR}/aslr-audit-\${2}.txt" -q > "${CACHE_DIR}/aslr-audit-\${2}.sum" 2>&1
	_r=\$?
	sed -n '/^Programs checked/,\$p' "${CACHE_DIR}/aslr-audit-\${2}.sum"
	case "\${_r}" in
	0) ;;
	1) echo "ASLR audit: a network-facing program is not fully hardened"; ${_afail} ;;
	*) echo "ASLR audit could not run (status \${_r}): see ${CACHE_DIR}/aslr-audit-\${2}.sum"; ${_afail} ;;
	esac
	echo ">>> End DURG-FW ASLR audit (full report: ${CACHE_DIR}/aslr-audit-\${2}.txt)"
}

setup_extras()
HOOK
		_hook="$(cat "${CACHE_DIR}/aslr-hook.sh")"
		replace_exact "${_csh}" 1 'setup_extras()' "${_hook}" \
			|| die $LINENO "common.sh: cannot add durg_aslr_audit()"
		replace_exact "${_csh}" 1 '	_setup_extras_device ${@}' '	_setup_extras_device ${@}
	durg_aslr_audit ${@}' \
			|| die $LINENO "common.sh: cannot call durg_aslr_audit from setup_extras()"
		rm -f "${CACHE_DIR}/aslr-hook.sh"
		sh -n "${_csh}" || die $LINENO "common.sh no longer parses after the ASLR audit hook"
		printf '%s\n' "${_csh}" >> "${TOOLS_MODIFIED}"
		log "ASLR audit hook added to ${_csh#${TOOLSDIR}/} (strict=${ASLR_AUDIT_STRICT})"
	fi
fi

# ---- Vulnerable-package report hook (kit .45)
# Report only. For every image the hook runs 'pkg audit' against the packages
# installed in that image tree and writes CACHE_DIR/vuln-report-<image>.txt; the
# build log gets a one-line count and the critical/high lines. Nothing here can
# stop the build: every command is guarded and the function always returns 0.
if [ "${VULN_REPORT}" = "1" ]; then
	rm -f "${CACHE_DIR}"/sbom-*.cdx.json "${CACHE_DIR}"/pymod-use-*.txt    # kit 143: never ship a previous build's SBOM
	_csh="${TOOLSDIR}/build/common.sh"
	[ -f "${_csh}" ] || die $LINENO "${_csh} not found"
	if grep -q 'durg_vuln_report()' "${_csh}"; then
		grep -q 'durg-sbom.sh' "${_csh}" || warn "the vulnerability report hook in ${_csh#${TOOLSDIR}/} is from an older kit: no SBOM this run"
		log "Vulnerability report hook already in ${_csh#${TOOLSDIR}/}"
	else
		[ "$(grep -c 'setup_extras()' "${_csh}")" = "1" ] \
			|| die $LINENO "common.sh: setup_extras() not found exactly once (tools changed) - the vulnerability report hook needs updating"
		[ "$(grep -c '^	_setup_extras_device ${@}$' "${_csh}")" = "1" ] \
			|| die $LINENO "common.sh: the _setup_extras_device call in setup_extras() not found exactly once (tools changed)"
		cat > "${CACHE_DIR}/vuln-hook.sh" <<HOOK
durg_vuln_report()
{
	# DURG-FW: list known-vulnerable packages in the image tree (report only, never fails)
	local _db _rep _n _age _stale
	_db="${VULN_DB}"
	_rep="${CACHE_DIR}/vuln-report-\${2}.txt"
	echo ">>> Begin DURG-FW vulnerability report"
	{
		echo "DURG-FW vulnerable-package report - image \${2} - \$(date -u '+%Y-%m-%d %H:%M UTC')"
		echo "Database: \${_db}"
	} > "\${_rep}"
	if [ ! -s "\${_db}" ]; then
		echo "RESULT: no vulnerability database - nothing was checked" >> "\${_rep}"
	elif ! command -v pkg > /dev/null 2>&1; then
		echo "RESULT: pkg is not on the build host - nothing was checked" >> "\${_rep}"
	elif [ ! -d "\${1}/var/db/pkg" ]; then
		echo "RESULT: no package database in the image tree - nothing was checked" >> "\${_rep}"
	else
		_stale=""
		if [ "${VULN_DB_MAX_AGE_DAYS}" != "0" ] && [ -n "\$(find "\${_db}" -mtime +${VULN_DB_MAX_AGE_DAYS} 2>/dev/null)" ]; then
			_stale="STALE: the database is older than ${VULN_DB_MAX_AGE_DAYS} days - newer vulnerabilities are not in it"
			echo "\${_stale}" >> "\${_rep}"
		fi
		# pkg audit exits 1 when it finds something: that is the result, not an error
		pkg -r "\${1}" audit -f "\${_db}" >> "\${_rep}" 2>&1 || true
		_n=\$(grep -c ' is vulnerable:' "\${_rep}" 2>/dev/null || true)
		echo "RESULT: \${_n:-0} vulnerable package(s)" >> "\${_rep}"
		[ -z "\${_stale}" ] || echo "\${_stale}"
	fi
	grep '^RESULT' "\${_rep}"
	grep ' is vulnerable:' "\${_rep}" 2>/dev/null | head -n 20 || true
	# kit 143: SBOM of this image and the Python-module evidence for the release advisory (never fails the build)
	if [ "${SBOM}" = "1" ]; then
		sh "${SCRIPT_DIR}/durg-sbom.sh" "\${1}" "${CACHE_DIR}/sbom-\${2}.cdx.json" "${DURG_PRODUCT_VERSION}" "${DURG_VERSION}" 2>/dev/null \\
			|| echo "durg-sbom: no SBOM for image \${2} (the build continues)"
	fi
	: > "${CACHE_DIR}/pymod-use-\${2}.txt"
	for _m in ${VEX_PY_MODULES}; do
		_u="\$(grep -rIlE "^[[:space:]]*(import|from)[[:space:]]+\${_m}([[:space:]]|\$|\.|,)" "\${1}/usr/local" --include='*.py' 2>/dev/null \\
			| grep -vE "/lib/python3\.[0-9]+/(\${_m}\.py|test/)" | sed "s#^\${1}##" || true)"
		echo "     \${_m}: \${_u:-no Python file of the image imports it}" >> "${CACHE_DIR}/pymod-use-\${2}.txt"
	done
	echo ">>> End DURG-FW vulnerability report (full: \${_rep}; report only, the build continues)"
	return 0
}

setup_extras()
HOOK
		_hook="$(cat "${CACHE_DIR}/vuln-hook.sh")"
		replace_exact "${_csh}" 1 'setup_extras()' "${_hook}" \
			|| die $LINENO "common.sh: cannot add durg_vuln_report()"
		replace_exact "${_csh}" 1 '	_setup_extras_device ${@}' '	_setup_extras_device ${@}
	durg_vuln_report ${@}' \
			|| die $LINENO "common.sh: cannot call durg_vuln_report from setup_extras()"
		rm -f "${CACHE_DIR}/vuln-hook.sh"
		sh -n "${_csh}" || die $LINENO "common.sh no longer parses after the vulnerability report hook"
		printf '%s\n' "${_csh}" >> "${TOOLS_MODIFIED}"
		log "Vulnerability report hook added to ${_csh#${TOOLSDIR}/} (report only)"
	fi
fi

# ---- DVD image
# The tools label the DVD "<PRODUCT_NAME>_Install" in upper case. ISO 9660
# labels allow only A-Z, 0-9 and _, so makefs rejects DURG-FW_INSTALL. One
# line after the label is set maps every other character to _; dvd.sh uses
# the same variable for the image's /etc/fstab, so both stay consistent.
# The change is undone at the start of the next run.
_dvdsh="${TOOLSDIR}/build/dvd.sh"
_dvdlabel="$(printf '%s_Install' "${NEW_NAME_NOSPACE}" | tr '[:lower:]' '[:upper:]' | tr -c 'A-Z0-9_' '_')"
if image_wanted dvd && [ -f "${_dvdsh}" ] && ! grep -q 'DURG-FW: ISO 9660' "${_dvdsh}"; then
	if grep -q '^DVDLABEL=' "${_dvdsh}"; then
		cat > "${CACHE_DIR}/dvdlabel.sh" <<'EOF'
DVDLABEL=$(echo "${DVDLABEL}" | tr -c 'A-Z0-9_\n' '_') # DURG-FW: ISO 9660 labels allow A-Z, 0-9 and _ only
EOF
		awk -v f="${CACHE_DIR}/dvdlabel.sh" '
			{ print }
			/^DVDLABEL=/ && !done { while ((getline l < f) > 0) print l; done = 1 }
		' "${_dvdsh}" > "${_dvdsh}.durg" || die $LINENO "cannot patch ${_dvdsh}"
		cat "${_dvdsh}.durg" > "${_dvdsh}"
		rm -f "${_dvdsh}.durg" "${CACHE_DIR}/dvdlabel.sh"
		printf '%s\n' "${_dvdsh}" >> "${TOOLS_MODIFIED}"
		log "DVD label: ${_dvdlabel} (ISO 9660 characters only)"
	else
		warn "No DVDLABEL= line in ${_dvdsh} - makefs may reject the label ${NEW_NAME_NOSPACE}_INSTALL"
	fi
fi

# ---- kit .49: the packages set is final here (core and plugins built)
step "Package set: SSH algorithm names and language catalogs"
refresh_pkgset_list
# every algorithm name the core writes into sshd_config must be one the shipped OpenSSH knows:
# an unknown name stops sshd (26.7.4_118: no SSH at all)
_osi="${COREDIR}/src/etc/inc/plugins.inc.d/openssh.inc"
_sshm="$(pkg_member openssh-portable)"
[ -n "${_sshm}" ] || die $LINENO "openssh-portable is not in the packages set"
pkg_extract "${_sshm}" "${CACHE_DIR}/pkg-ssh" || die $LINENO "cannot unpack ${_sshm##*/}"
_sshb=""
for _b in usr/local/sbin/sshd usr/local/libexec/sshd-session usr/local/libexec/sshd-auth usr/local/bin/ssh; do
	[ -f "${CACHE_DIR}/pkg-ssh/${_b}" ] && _sshb="${_sshb} ${CACHE_DIR}/pkg-ssh/${_b}"
done
[ -n "${_sshb}" ] || die $LINENO "${_sshm##*/} has no sshd program"
strings -a ${_sshb} 2>/dev/null | LC_ALL=C sort -u > "${CACHE_DIR}/pkg-ssh.strings"
_sshbad=""
for _an in $(sed -n -E 's/.*\$sshconf \.= "(PubkeyAcceptedAlgorithms|HostKeyAlgorithms|CASignatureAlgorithms|KexAlgorithms|Ciphers|MACs) ([^"\\]*).*/\2/p' "${_osi}" | sed -E 's/^[+^-]//' | tr ',' ' '); do
	case "${_an}" in *'$'*|*'{'*) continue ;; esac
	grep -qxF -- "${_an}" "${CACHE_DIR}/pkg-ssh.strings" || _sshbad="${_sshbad} ${_an}"
done
rm -rf "${CACHE_DIR}/pkg-ssh" "${CACHE_DIR}/pkg-ssh.strings"
[ -z "${_sshbad}" ] || die $LINENO "openssh.inc names algorithm(s) that ${_sshm##*/} does not know:${_sshbad} - sshd would refuse its configuration"
log "SSH: every algorithm name in openssh.inc is known to ${_sshm##*/}"
if [ "${GUI_PRUNE_LANGUAGES}" = "1" ]; then
	# core and plugins are built after the repack step: none of them may ship a catalog either
	_lbad=""
	for _m in $(grep -E '(^|/)All/(os-[^/]+|'"$(printf '%s' "${CORE_PKG_NAME:-durg-fw}" | sed 's/[.[\*^$]/\\&/g')"'[^/]*)\.pkg$' "${PKGSET_LIST}" || true); do
		pkg_files "${_m}" | grep -E '^usr/local/share/locale/[a-z]{2,3}(_[A-Za-z]{2,4})?([@.][A-Za-z0-9_-]+)*/' \
			| grep -qvE '^usr/local/share/locale/en([_@][^/]*)?/' && _lbad="${_lbad} ${_m##*/}"
	done
	[ -z "${_lbad}" ] || die $LINENO "built package(s) ship non-English catalogs:${_lbad} - extend the repack step to run after them"
	log "Language catalogs: core and plugin packages ship none"
fi

if [ "${RENAME_ALL}" = "1" ]; then
	step "Package set: no package named after or built from the upstream project"
	refresh_pkgset_list
	_rn_bad="$(tar -xOf "${PKGSET}" ./packagesite.pkg 2>/dev/null | tar -xOf - packagesite.yaml 2>/dev/null \
		| sed -n 's/^{"name":"\([^"]*\)","origin":"\([^"]*\)".*/\1 (\2)/p' | grep -i 'opnsense' \
		| head -n 20 || true)"
	if [ -n "${_rn_bad}" ]; then
		printf '%s\n' "${_rn_bad}"
		die $LINENO "packages in the set still named after or built from the upstream category (above)"
	fi
	for _rn_new in durgfw-update durgfw-lang pam_durgfw; do
		[ -n "$(pkg_member "${_rn_new}")" ] || die $LINENO "${_rn_new} is not in the packages set"
	done
	log "Package set: every package of the renamed category is durgfw/*; none is named after the upstream project"
fi

# The opnsense tools look for an existing image of a type in the whole images folder, sub-folders
# included, and skip the build ("Reusing serial image: .../Build103v2/...") when they find one. An older
# build kept in a sub-folder therefore silently suppresses the new image. Stop and name the folder.
_stale_img="$(find "${IMAGESDIR}" -mindepth 2 -type f \( -name '*-dvd-*.iso*' -o -name '*-serial-*.img*' -o -name '*-vga-*.img*' \) 2>/dev/null | head -n 5)"
if [ -n "${_stale_img}" ]; then
	_stale_dirs="$(printf '%s\n' "${_stale_img}" | sed "s#^\(${IMAGESDIR}/[^/]*\)/.*#\1#" | sort -u | tr '\n' ' ')"
	die $LINENO "older images in a sub-folder of ${IMAGESDIR} would make the tools skip building the new ones (${_stale_dirs}). Move them out, e.g.: mv ${_stale_dirs}/usr/durg-releases/"
fi

# They also reuse an image of a type at the top of the images folder, whatever its version
# ("Reusing dvd image: ..."): a re-run then ships the old image under the new build's report.
# Take every such image away first. One that is also held in a release archive (hard link) is
# only unlinked here; any other is moved to ${ARCHIVE_DIR}/unarchived-images, never deleted.
for _ut in dvd serial vga; do
	image_wanted "${_ut}" || continue
	for _old in $(find "${IMAGESDIR}" -maxdepth 1 -type f -name "*-${_ut}-${ARCH}.*" ! -name '*.sig' 2>/dev/null); do
		if [ "$(stat -f %l "${_old}")" -gt 1 ]; then
			log "Earlier ${_ut} image also in a release archive - removing it from ${IMAGESDIR}: $(basename "${_old}")"
			run $LINENO rm -f "${_old}"
		else
			log "Earlier ${_ut} image not archived - moving it to ${ARCHIVE_DIR}/unarchived-images: $(basename "${_old}")"
			run $LINENO mkdir -p "${ARCHIVE_DIR}/unarchived-images"
			run $LINENO mv -f "${_old}" "${ARCHIVE_DIR}/unarchived-images/"
		fi
	done
done

if image_wanted dvd; then
	image_target_ok $LINENO dvd
	step "Building DVD image (ISO)"
	if [ -n "${EXTRA_PLUGINS}" ]; then
		log "Pre-installing: ${EXTRA_PLUGINS}"
		host_distfiles_guard
		run $LINENO make dvd ${BUILD_ARGS} ADDITIONS="${EXTRA_PLUGINS}" COMSPEED="${CONSOLE_SPEED}" PORTSLIST="${QUIET_PORTSLIST}" PORTSENV="${QUIET_PORTSENV}"
	else
		host_distfiles_guard
		run $LINENO make dvd ${BUILD_ARGS} COMSPEED="${CONSOLE_SPEED}" PORTSLIST="${QUIET_PORTSLIST}" PORTSENV="${QUIET_PORTSENV}"
	fi
fi

# ---- USB installer images (serial, vga)
# Each is a GPT .img with an EFI System Partition (the opnsense tools list serial
# and vga under UEFI?=), so it boots from a USB stick on UEFI firmware - unlike a
# raw-written DVD ISO. BARE=1 skips the Makefile's core dependency (guarded by
# .if !defined(BARE)); the kernel/core/package sets built earlier are reused
# (build/kernel.sh "Reusing kernel set", build/core.sh "already built"), so the
# image step only assembles the media and no set is rebuilt. COMSPEED matches the
# installed-system CONSOLE_SPEED. The serial image boots the installer on the
# serial console, the vga image on the monitor (both set by the tools per type).
for _ut in serial vga; do
	image_wanted "${_ut}" || continue
	image_target_ok $LINENO "${_ut}"
	step "Building USB installer image (${_ut}, .img)"
	if [ -n "${EXTRA_PLUGINS}" ]; then
		log "Pre-installing: ${EXTRA_PLUGINS}"
		run $LINENO make "${_ut}" BARE=1 ${BUILD_ARGS} ADDITIONS="${EXTRA_PLUGINS}" COMSPEED="${CONSOLE_SPEED}" PORTSLIST="${QUIET_PORTSLIST}" PORTSENV="${QUIET_PORTSENV}"
	else
		run $LINENO make "${_ut}" BARE=1 ${BUILD_ARGS} COMSPEED="${CONSOLE_SPEED}" PORTSLIST="${QUIET_PORTSLIST}" PORTSENV="${QUIET_PORTSENV}"
	fi
done

if [ "${VERIFY_AFTER_BUILD}" = "1" ]; then
	step "Verifying the image"
	_viso="$(find "${IMAGESDIR}" -type f -name '*dvd*.iso' -newer "${BUILD_STAMP}" 2>/dev/null | sort | tail -n 1 || true)"
	if [ "${RENAME_ALL}" = "1" ] && [ -f "${VERIFY_SCRIPT}" ]; then
		verify_renamed "${VERIFY_SCRIPT}" "${CACHE_DIR}/durg-verify.renamed.sh" || die $LINENO "could not write the renamed checker"
		VERIFY_SCRIPT="${CACHE_DIR}/durg-verify.renamed.sh"
		log "Image check with the renamed checker ${VERIFY_SCRIPT}"
	fi
	if [ ! -f "${VERIFY_SCRIPT}" ]; then
		warn "${VERIFY_SCRIPT} not found - copy durg-verify.sh next to this script"
	elif [ -z "${_viso}" ] && image_wanted dvd; then
		warn "No new DVD image in ${IMAGESDIR} - DVD verification skipped"
	elif [ -z "${_viso}" ]; then
		: # DVD not requested in IMAGE_TYPES - nothing to verify here (USB images verified after rename)
	else
		VERIFY_REPORT="${IMAGESDIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-verify.txt"
		# kit .48: the expected values go into <name>-verify.env (archived with the build), so that
		# 'build-durg-fw.sh -V' can check the same image again with exactly these values
		VERIFY_ENV="${IMAGESDIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-verify.env"
		verify_env_all "${VERIFY_ENV}" \
			|| die $LINENO "could not write ${VERIFY_ENV}"
		log "Expected values: ${VERIFY_ENV}"
		if try_run $LINENO sh -c '. "$1" && shift && exec sh "$@"' durg-verify-env "${VERIFY_ENV}" \
			"${VERIFY_SCRIPT}" --iso "${_viso}" --report "${VERIFY_REPORT}"; then
			VERIFY_STATUS="passed"
		else
			VERIFY_STATUS="FAILED"
			warn "Image verification failed - see ${VERIFY_REPORT}"
		fi
	fi
fi

# Brand audit: list any visible "OPNsense" left in the classes the string engine
# skips (XML labels, .volt text, JS). A report, not a gate - findings such as the
# upstream repo description or the License/About attribution are expected to stay.
if [ "${STRINGS_CLEANUP}" = "1" ]; then
	step "Brand audit (visible OPNsense in engine-skipped files)"
	BRAND_AUDIT_REPORT="${IMAGESDIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-brand-audit.txt"
	_audit_n="$(brand_audit "${BRAND_AUDIT_REPORT}" "${COREDIR}/src" ${_bpd:-} | tail -n 1)"
	if [ "${_audit_n}" = "0" ]; then
		log "Brand audit: no visible OPNsense in label/template/JS files"
		log "  report: ${BRAND_AUDIT_REPORT}"
	else
		log "Brand audit: ${_audit_n} visible OPNsense line(s) in label/template/JS files (review below)"
		log "  report: ${BRAND_AUDIT_REPORT}"
		sed "s#^${COREDIR}/#      #" "${BRAND_AUDIT_REPORT}" | head -n 25
		log "  Rebrand the label/display TEXT only. Identifiers (OPNsense/..., namespaces,"
		log "  element IDs) and License/About attribution are already excluded, so each line"
		log "  above is an actionable visible string - add a targeted edit like the HA labels."
	fi
fi

if [ -n "${SIGNING_PRIVKEY}" ]; then
	step "Signing sets with the DURG key"
	run $LINENO make sign-base,kernel,packages ${BUILD_ARGS}
	run $LINENO make verify ${BUILD_ARGS}
fi

if [ "${COMPRESS_ISO}" = "1" ]; then
	step "Compressing DVD image"
	run $LINENO make compress-dvd ${BUILD_ARGS}
fi

# =====================================================================
# DONE
# =====================================================================
step "Locating image"
if [ -f "${COREDIR}/${LEGAL_REL}" ]; then
	LEGAL_COPY="${IMAGESDIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-${LEGAL_NAME}"
	run $LINENO cp -f "${COREDIR}/${LEGAL_REL}" "${LEGAL_COPY}"
fi
ISO="$(find "${IMAGESDIR}" -type f -name '*dvd*.iso*' ! -name '*.sha256' -newer "${BUILD_STAMP}" 2>/dev/null | sort | tail -n 1 || true)"
if [ -n "${ISO}" ]; then
	# The tools name the image after a build time stamp; it is published
	# under the release version instead, e.g. DURG-FW-26.7.4_104-dvd-amd64.iso
	case "${ISO}" in
	*.iso)
		_iso_named="${IMAGESDIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-dvd-${ARCH}.iso"
		if [ "${ISO}" != "${_iso_named}" ]; then
			run $LINENO mv -f "${ISO}" "${_iso_named}"
			rm -f "${ISO}.sha256"
			ISO="${_iso_named}"
		fi
		;;
	esac
	LAST_CMD="sha256 ${ISO}"
	CHECKSUM="$(sha256 -q "${ISO}")"
	# two spaces: the format sha256sum -c expects on Linux
	printf '%s  %s\n' "${CHECKSUM}" "$(basename "${ISO}")" > "${ISO}.sha256"
	log "Image: ${ISO} (SHA256 ${CHECKSUM})"
fi

# USB installer images (serial, vga): publish under the release name and write a
# .sha256 each (two-space format, same as the ISO). serial and vga are searched
# by their own "-serial-"/"-vga-" infix so one can never match the other's file.
USB_IMAGES=""
for _ut in serial vga; do
	image_wanted "${_ut}" || continue
	_uimg="$(find "${IMAGESDIR}" -type f -name "*-${_ut}-*.img" ! -name '*.sha256' -newer "${BUILD_STAMP}" 2>/dev/null | sort | tail -n 1 || true)"
	if [ -z "${_uimg}" ]; then
		warn "No ${_ut} .img in ${IMAGESDIR} - did 'make ${_ut}' succeed?"
		continue
	fi
	_uimg_named="${IMAGESDIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-${_ut}-${ARCH}.img"
	if [ "${_uimg}" != "${_uimg_named}" ]; then
		run $LINENO mv -f "${_uimg}" "${_uimg_named}"
		rm -f "${_uimg}.sha256"
		_uimg="${_uimg_named}"
	fi
	_usum="$(file_sha256 "${_uimg}")"
	printf '%s  %s\n' "${_usum}" "$(basename "${_uimg}")" > "${_uimg}.sha256"
	log "Image: ${_uimg} (SHA256 ${_usum})"
	USB_IMAGES="${USB_IMAGES}${USB_IMAGES:+ }${_uimg}"
done

# Structural verification of the USB images (after rename + checksum): existence,
# checksum-matches, EFI boot path, and the dual-console loader settings when
# CONSOLE_DUAL=1. Content checks run on the raw image, so no mount/root needed.
if [ "${VERIFY_AFTER_BUILD}" = "1" ] && [ -n "${USB_IMAGES}" ] && [ -f "${VERIFY_SCRIPT}" ]; then
	step "Verifying USB installer images"
	for _uimg in ${USB_IMAGES}; do
		_ureport="${_uimg%.img}-verify.txt"
		if try_run $LINENO env \
			DV_PRODUCT="${NEW_NAME_NOSPACE}" \
			DV_CONSOLE_DUAL="${CONSOLE_DUAL}" DV_CONSOLE_SPEED="${CONSOLE_SPEED}" DV_CONSOLE_MODE="${CONSOLE_MODE}" \
			sh "${VERIFY_SCRIPT}" --img "${_uimg}" --report "${_ureport}"; then
			[ "${VERIFY_STATUS}" = "FAILED" ] || VERIFY_STATUS="passed"
		else
			VERIFY_STATUS="FAILED"
			warn "USB image verification failed: ${_uimg} - see ${_ureport}"
		fi
	done
fi

# Core integrity spec + signed manifest (kit .27). The spec lets a unit be
# checked against THIS build (not just against its own first boot); the manifest
# ties every image, the legal notices and the spec together under one signature.
if [ "${SIGBUNDLE_ON}" = "1" ]; then
	# what was bundled, and the checksum of every bundled file: shipped beside the
	# images and covered by the signed manifest
	SIGBUNDLE_SUMS="${IMAGESDIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-sigbundle-SHA256SUMS"
	SIGBUNDLE_INFO="${IMAGESDIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-sigbundle-info.txt"
	run $LINENO cp -f "${SIGBUNDLE_DIR}/pack/SHA256SUMS" "${SIGBUNDLE_SUMS}"
	run $LINENO cp -f "${SIGBUNDLE_DIR}/pack/PACK-INFO" "${SIGBUNDLE_INFO}"
fi
# kit .48 (RENAME_ALL): the decisive check - no file of the finished image and no package
# record names the upstream project (licence texts excepted: legal/, LICENSE*, share/licenses/)
NAMESCAN_REPORT=""
if [ "${RENAME_ALL}" = "1" ] && [ -n "${ISO}" ] && [ -f "${ISO}" ]; then
	step "Final check: nothing in the image names the upstream project"
	NAMESCAN_REPORT="${IMAGESDIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-name-scan.txt"
	_nsm="$(mktemp -d /tmp/durg-namescan.XXXXXX)"
	_nsd="$(mdconfig -a -t vnode -o readonly -f "${ISO}")" || die $LINENO "cannot attach ${ISO}"
	if ! mount -t cd9660 -o ro "/dev/${_nsd}" "${_nsm}"; then
		mdconfig -d -u "${_nsd}"; die $LINENO "cannot mount ${ISO}"
	fi
	# kit 134: third-party signature data is exempt - threat feeds name malicious domains that imitate the upstream
	# name (abuse.ch ThreatFox: joe-statusbar-opnsense.com) and must stay. Exempt are only the rule files that
	# the image's bundle record lists as downloaded rule sets (ET, abuse.ch, community, extra), in the rules
	# folder and the rule library; they are named in the report as NOTE lines.
	_nsx="$(sed -nE 's/^suricata_(list|abuse_list|community_list|extra_list)=//p' "${_nsm}/usr/local/share/durg/sigbundle.info" 2>/dev/null | tr ' ' '\n' | grep -v '^$' \
		| sed -e 's#^#usr/local/etc/suricata/rules/#p' -e 's#^usr/local/etc/suricata/rules/#usr/local/share/durg/rules-library/#')"
	{
		echo "${NEW_NAME_NOSPACE} ${DURG_VERSION}: files and package records naming the upstream project"
		echo "image: ${ISO##*/}  ($(date))"
		echo "exempt: licence texts (*/legal/*, LICENSE*, usr/local/share/licenses/*, usr/share/licenses/*),"
		echo "        third-party signature data (rule files of downloaded rule sets, listed as NOTE)"
		echo
		(cd "${_nsm}" && grep -rlai 'opnsense' . 2>/dev/null) | sed 's#^\./##' \
			| grep -vE '(^|/)legal/|(^|/)LICENSE[^/]*$|^usr/(local/)?share/licenses/' > "${NAMESCAN_REPORT}.files"
		printf '%s\n' "${_nsx}" | grep -v '^$' | grep -xFf - "${NAMESCAN_REPORT}.files" | sed 's/^/NOTE  third-party signature data: /'
		printf '%s\n' "${_nsx}" | grep -v '^$' | grep -vxFf - "${NAMESCAN_REPORT}.files" | sed 's/^/FILE  /'
		[ -n "${_nsx}" ] || sed 's/^/FILE  /' "${NAMESCAN_REPORT}.files"
		rm -f "${NAMESCAN_REPORT}.files"
		pkg -r "${_nsm}" query '%n %o' 2>/dev/null | grep -i 'opnsense' | sed 's/^/PKG   /'
		# kit 141: the third-party language model is shown by a functional name only - no web GUI, script, configuration
		# or file name of the image names it (the model file and its licence text keep it, inside the signed pack)
		(cd "${_nsm}" && grep -rlaiE 'phi-?3|phi-3\.5' usr/local/opnsense usr/local/www usr/local/etc 2>/dev/null; \
			find . \( -iname '*phi-3*' -o -iname '*phi3*' \) 2>/dev/null) | sed 's#^\./##' \
			| grep -vE '(^|/)legal/|(^|/)LICENSE[^/]*$|^usr/(local/)?share/licenses/' | sed 's/^/MODEL /'
	} > "${NAMESCAN_REPORT}" 2>&1
	umount "${_nsm}"; mdconfig -d -u "${_nsd}"; rmdir "${_nsm}"
	_nsn="$(grep -cE '^(FILE|PKG|MODEL) ' "${NAMESCAN_REPORT}" || true)"
	if [ "${_nsn:-0}" != "0" ]; then
		grep -E '^(FILE|PKG|MODEL) ' "${NAMESCAN_REPORT}" | head -n 25
		warn "${_nsn} file(s)/package record(s) in the image still name the upstream project - see ${NAMESCAN_REPORT}"
		VERIFY_STATUS="FAILED"
	else
		echo "RESULT: nothing found" >> "${NAMESCAN_REPORT}"
		log "Name scan: no file and no package record of the image names the upstream project (${NAMESCAN_REPORT##*/})"
	fi
fi

# kit .48: the source of exactly this image, for source code analysis (STQC / CERT-In):
# core and plugins as committed, the FreeBSD tree at its DURG-FW commit, and the renamed sources
# of the upstream-authored tools as built. The build environment (this kit, the build tools and
# the ports tree) is not product source and travels in the offline bundle.
SOURCE_EXPORT=""
if [ "${RENAME_ALL}" = "1" ] && [ "${SOURCE_EXPORT_ON:-1}" = "1" ]; then
	step "Source export of ${DURG_VERSION}"
	_sx="${CACHE_DIR}/source-export"
	run $LINENO rm -rf "${_sx}"
	run $LINENO mkdir -p "${_sx}/core" "${_sx}/plugins" "${_sx}/src" "${_sx}/tool-sources"
	git -C "${COREDIR}" archive HEAD | tar -xf - -C "${_sx}/core" || die $LINENO "core export failed"
	git -C "${PLUGINSDIR}" archive HEAD | tar -xf - -C "${_sx}/plugins" || die $LINENO "plugins export failed"
	git -C "${SRCDIR}" archive HEAD | tar -xf - -C "${_sx}/src" || die $LINENO "FreeBSD tree export failed"
	for _rpn in update installer lang pam dhcp6c dhcrelay filterlog ifinfo cpustats hostwatch; do
		_rpd="${PORTSDIR}/durgfw/${_rpn}"
		[ -f "${_rpd}/Makefile" ] || continue
		if make -C "${_rpd}" DISTDIR="${CACHE_DIR}/host-distfiles" BATCH=yes ${PORTS_VULN_FLAG} patch >/dev/null 2>&1; then
			_rpw="$(make -C "${_rpd}" DISTDIR="${CACHE_DIR}/host-distfiles" -V WRKSRC 2>/dev/null)"
			run $LINENO mkdir -p "${_sx}/tool-sources/$(make -C "${_rpd}" -V PKGNAME 2>/dev/null)"
			(cd "${_rpw}" && tar -cf - --exclude='*.orig' .) | tar -xf - -C "${_sx}/tool-sources/$(make -C "${_rpd}" -V PKGNAME 2>/dev/null)"
			make -C "${_rpd}" clean >/dev/null 2>&1 || true
		else
			warn "source export: ${_rpn} could not be extracted and patched here"
		fi
	done
	rmdir "${PORTSDIR}/distfiles" 2>/dev/null || true
	{
		echo "${NEW_NAME_NOSPACE} ${DURG_VERSION} - product source"
		echo "created:   $(date -u +%Y-%m-%dT%H:%M:%SZ)"
		echo "core:      commit $(git -C "${COREDIR}" rev-parse HEAD) (branch ${DURG_CORE_BRANCH}, tag ${DURG_VERSION})"
		echo "plugins:   commit $(git -C "${PLUGINSDIR}" rev-parse HEAD)"
		echo "FreeBSD:   commit $(git -C "${SRCDIR}" rev-parse HEAD)"
		echo "image:     ${ISO##*/} sha256 $( [ -f "${ISO}" ] && file_sha256 "${ISO}")"
		for _uimg in ${USB_IMAGES}; do echo "image:     ${_uimg##*/} sha256 $(file_sha256 "${_uimg}")"; done
		echo "tools:     $(ls "${_sx}/tool-sources" | tr '\n' ' ')"
		echo
		echo "core/ and plugins/ are the committed trees the packages were built from; src/ is the FreeBSD"
		echo "tree the base and kernel sets were compiled from; tool-sources/ are the sources of the tools"
		echo "of the product, extracted and patched exactly as in the build. Licence texts: core/LICENSE,"
		echo "core/src/durgfw/legal/ (LEGAL-NOTICES.txt, AUTHORS-AND-COPYRIGHTS.txt)."
	} > "${_sx}/MANIFEST.txt"
	(cd "${_sx}" && find . -type f ! -name SHA256SUMS | sort | xargs sha256 -r > SHA256SUMS)
	_sxl="$(cd "${_sx}" && grep -rlIi 'opnsense' . 2>/dev/null | grep -vE '(^|/)legal/|(^|/)LICENSE[^/]*$|^\./SHA256SUMS$' | head -n 20 || true)"
	SOURCE_EXPORT="${ARCHIVE_DIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-source.tar.xz"
	run $LINENO mkdir -p "${ARCHIVE_DIR}"
	(cd "${CACHE_DIR}" && tar -cf - -s "#^source-export#${NEW_NAME_NOSPACE}-${DURG_VERSION}-source#" source-export | xz -T0 -6 > "${SOURCE_EXPORT}") \
		|| die $LINENO "could not write ${SOURCE_EXPORT}"
	file_sha256 "${SOURCE_EXPORT}" > "${SOURCE_EXPORT}.sha256"
	if [ -n "${_sxl}" ]; then
		printf '%s\n' "${_sxl}"
		warn "source export: files above still name the upstream project"
		VERIFY_STATUS="FAILED"
	fi
	log "Source export: ${SOURCE_EXPORT} ($(du -h "${SOURCE_EXPORT}" | cut -f1)), SHA256 $(cat "${SOURCE_EXPORT}.sha256")"
	run $LINENO rm -rf "${_sx}"
fi

CORE_SPEC=""
MANIFEST=""
MANIFEST_SIG=""
if [ "${INTEGRITY_BASELINE}" = "1" ] || [ "${IMAGE_SIGN}" = "1" ]; then
	step "Core integrity spec and signed manifest"
	if [ "${INTEGRITY_BASELINE}" = "1" ]; then
		CORE_SPEC="${IMAGESDIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-core-integrity.mtree"
		make_core_integrity_spec "${CORE_SPEC}" || CORE_SPEC=""
	fi
	if [ "${IMAGE_SIGN}" = "1" ]; then
		release_sbom_advisory
		# shellcheck disable=SC2086
		write_signed_manifest ${ISO} ${USB_IMAGES} ${LEGAL_COPY} ${CORE_SPEC} ${SIGBUNDLE_SUMS} ${SIGBUNDLE_INFO} ${SBOM_FILE} ${ADVISORY_FILE}
	fi
fi

step "Archiving this build for rollback"
ARCHIVE_PATH="${ARCHIVE_DIR}/${NEW_NAME_NOSPACE}-${DURG_VERSION}-$(date +%Y%m%d-%H%M%S)"
run $LINENO mkdir -p "${ARCHIVE_PATH}"
_archive_list="${ISO} ${ISO:+${ISO}.sha256} ${LEGAL_COPY} ${VERIFY_REPORT} ${VERIFY_ENV} ${TRACE_FILE} ${LOGFILE}"
_archive_list="${_archive_list} ${CORE_SPEC} ${MANIFEST} ${MANIFEST_SIG} ${SIGBUNDLE_SUMS} ${SIGBUNDLE_INFO}"
_archive_list="${_archive_list} ${NAMESCAN_REPORT} ${SBOM_FILE} ${ADVISORY_FILE}"
for _uimg in ${USB_IMAGES}; do
	_archive_list="${_archive_list} ${_uimg} ${_uimg}.sha256 ${_uimg%.img}-verify.txt"
done
for _f in ${_archive_list}; do
	if [ -n "${_f}" ] && [ -f "${_f}" ]; then
		ln -f "${_f}" "${ARCHIVE_PATH}/" 2>/dev/null || cp -p "${_f}" "${ARCHIVE_PATH}/"
	fi
done
if [ "${_conf_loaded}" = "1" ]; then
	cp -p "${DURG_CONF}" "${ARCHIVE_PATH}/durg-fw.conf"
fi
if [ "${SIGBUNDLE_ON}" = "1" ] && [ -f "${SIGPACK_SCRIPT}" ]; then
	cp -p "${SIGPACK_SCRIPT}" "${ARCHIVE_PATH}/"
fi
try_run $LINENO git -C "${COREDIR}" format-patch -q -o "${ARCHIVE_PATH}/core-patches" "refs/tags/${CORE_REF}..HEAD" \
	|| warn "could not export the ${COREDIR} patches"
if [ -f "${SRC_BASE_FILE}" ]; then
	# the patch export is a convenience for rollback; the images are already built, so a failure here must not fail the build
	try_run $LINENO git -C "${SRCDIR}" format-patch -q -o "${ARCHIVE_PATH}/src-patches" "$(cat "${SRC_BASE_FILE}")..HEAD" \
		|| warn "could not export the ${SRCDIR} patches (base $(cat "${SRC_BASE_FILE}")); see: git -C ${SRCDIR} log --oneline -3"
fi
if [ -n "${_port}" ] && [ -f "${_port}/files/patch-durg-repository-id" ]; then
	cp -p "${_port}/files/patch-durg-repository-id" "${ARCHIVE_PATH}/"
fi
if [ -n "${_inst_port}" ] && [ -f "${_inst_port}/files/patch-durg-installer-branding" ]; then
	cp -p "${_inst_port}/files/patch-durg-installer-branding" "${ARCHIVE_PATH}/"
fi
if [ "${CUSTOM_KERNEL}" = "1" ] && [ -f "${TOOLSDIR}/config/${OPN_SERIES}/${KERNEL_IDENT}" ]; then
	cp -p "${TOOLSDIR}/config/${OPN_SERIES}/${KERNEL_IDENT}" "${ARCHIVE_PATH}/kernel-${KERNEL_IDENT}.conf"
fi
if [ -d "${CACHE_DIR}/publish/rules" ]; then
	mkdir -p "${ARCHIVE_PATH}/rules"
	cp -p "${CACHE_DIR}/publish/rules/"*.rules "${ARCHIVE_PATH}/rules/" 2>/dev/null || true
fi
if [ -d "${CACHE_DIR}/publish/rules/dlp" ]; then
	mkdir -p "${ARCHIVE_PATH}/rules/dlp"
	cp -p "${CACHE_DIR}/publish/rules/dlp/"*.rules "${ARCHIVE_PATH}/rules/dlp/" 2>/dev/null || true
	# the shipped (empty) registered-documents list is not published; the archive keeps it for reference
	[ -f "${DLP_STAGE}/${DLP_HASHLIST_FILE}" ] && cp -p "${DLP_STAGE}/${DLP_HASHLIST_FILE}" "${ARCHIVE_PATH}/rules/dlp/" || true
fi
if [ -n "${_ndpi_src}" ] && [ -f "${_ndpi_src}" ]; then
	mkdir -p "${ARCHIVE_PATH}/sources"
	cp -p "${_ndpi_src}" "${ARCHIVE_PATH}/sources/"
	git -C "${PORTSDIR}" diff -- "${_sur_port#${PORTSDIR}/}" > "${ARCHIVE_PATH}/patch-durg-suricata-ndpi.diff" 2>/dev/null || true
fi
for _f in "${CACHE_DIR}/core-modified.txt" "${PLUGINS_MODIFIED}" "${PORTS_MODIFIED}" "${PRODUCT_FILES}" "${INSTALLER_FILES}"; do
	if [ -s "${_f}" ]; then
		cp -p "${_f}" "${ARCHIVE_PATH}/"
	fi
done
if [ "${ARCHIVE_SETS}" = "1" ]; then
	run $LINENO mkdir -p "${ARCHIVE_PATH}/sets"
	for _f in "${SETSDIR}"/*; do
		[ -f "${_f}" ] || continue
		ln -f "${_f}" "${ARCHIVE_PATH}/sets/" 2>/dev/null || cp -p "${_f}" "${ARCHIVE_PATH}/sets/"
	done
fi
cat > "${ARCHIVE_PATH}/ROLLBACK.txt" <<EOF
${NEW_NAME_NOSPACE} ${DURG_VERSION} - build archive, $(date)
Upstream OPNsense ${CORE_REF}; core commit $(git -C "${COREDIR}" rev-parse --short HEAD)

Rebuild exactly this release:
  set OPN_RELEASE="${OPN_RELEASE}", CORE_TAG="${CORE_TAG}", DURG_REVISION="${DURG_REVISION}"
  and run build-durg-fw.sh again. core-patches/ and src-patches/ hold every
  DURG-FW source change of this build.

Roll a firewall back:
  - kernel: opnsense-update keeps the previous kernel in /boot/kernel.old
    (select it in the boot menu), or: opnsense-update -kr <previous release>
  - packages: opnsense-revert -r <previous release> ${_core_name}
  - ZFS installations: restore the snapshot taken before the update
Roll the update mirror back:
  publish the sets of the previous release again (kept with ARCHIVE_SETS=1).
EOF
log "Archive: ${ARCHIVE_PATH}"
if [ "${VERIFY_STATUS}" = "FAILED" ]; then
	_result_title="BUILD FINISHED - IMAGE VERIFICATION FAILED"
else
	_result_title="BUILD COMPLETED SUCCESSFULLY"
fi

if [ "${PLUGIN_STRATEGY}" = "A" ]; then
	_repo="https://${PKG_MIRROR_HOST}/FreeBSD:${FBSD_MAJOR}:${ARCH}/${OPN_SERIES}"
	NEXT_STEPS="1. Unpack the packages set into ${_repo}/latest/
#   2. Copy base/kernel sets (+ .sig) into ${_repo}/sets/
#   3. Mirror upstream sets/changelog.txz and sets/bogons.txz there too
#   4. Sign the repository$( [ -n "${SIGNING_PRIVKEY}" ] && echo " (already signed here)" || echo " with your private key on the signing host" )
#   5. Publish ${LEGAL_NAME} together with the ISO download
#   6. Test-install the ISO in a VM before distributing it
#   7. Publish ${MANIFEST##*/} (+ .sig, ${CORE_SPEC##*/}) with the images; keep the signing key OFFLINE"
else
	NEXT_STEPS="1. Publish ${LEGAL_NAME} together with the ISO download
#   2. Test-install the ISO in a VM; updates come from ${UPSTREAM_PKG_HOST}"
fi

# Build the image list for the summary (DVD ISO + each USB .img with its SHA256).
_images_block="#   Images     : [${IMAGE_TYPES}] in ${IMAGESDIR}"
if image_wanted dvd; then
	_images_block="${_images_block}
#   DVD ISO    : ${ISO:-not found - look in ${IMAGESDIR}}  (SHA256 ${CHECKSUM:-n/a})"
fi
for _uimg in ${USB_IMAGES}; do
	_ut="$(basename "${_uimg}" | sed -n 's/.*-\(serial\|vga\)-.*/\1/p')"
	_usum="$(cut -d' ' -f1 "${_uimg}.sha256" 2>/dev/null || echo n/a)"
	_images_block="${_images_block}
#   USB ${_ut}$( [ "${_ut}" = "vga" ] && printf ' ' || true ) : ${_uimg}  (SHA256 ${_usum})"
done

cat <<EOF

########################################################################
#
#   ${NEW_NAME_NOSPACE} ${_result_title}
#
#   Product    : ${NEW_NAME_NOSPACE} ${DURG_PRODUCT_VERSION:-${DURG_VERSION}}$( [ -n "${DURG_PRODUCT_VERSION}" ] && echo " (display; pkg ${DURG_VERSION})" ); series ${OPN_SERIES}, ABI ${OPN_SERIES}
#   Based on   : OPNsense ${CORE_REF} on FreeBSD ${FREEBSD_EXPECTED}
#   Plugins    : Strategy ${PLUGIN_STRATEGY}; pre-installed: ${EXTRA_PLUGINS:-none}
#   Kernel     : $( [ "${CUSTOM_KERNEL}" = "1" ] && echo "${KERNEL_IDENT} (compiled from source)" || echo "upstream" )
#   Boot menu  : ${BOOT_TITLE}
#   Repository : $( [ "${RENAME_PKG_REPO}" = "1" ] && echo "${PKG_REPO_ID}" || echo "OPNsense (upstream name)" )
#   Installer  : $( [ -n "${_inst_name}" ] && echo "${_inst_name} rebuilt" || echo "unchanged" ); login page ${GUI_LOGIN_BRANDING}; manual ${LOCAL_HELP_URL}
#   Crash sent : ${DURG_CRASH_URL:-nowhere (disabled)}
#   Signatures : $( [ "${SIGBUNDLE_ON}" = "1" ] && echo "bundled: Suricata $( [ "${SIGBUNDLE_SURI}" = "1" ] && sed -n 's/^suricata_rules=//p' "${SIGBUNDLE_INFO}" || echo off ) rules, ClamAV $( [ "${SIGBUNDLE_CLAM}" = "1" ] && sed -n 's/^clamav_main_version=/main v/p' "${SIGBUNDLE_INFO}" || echo off ); update: durg-sigpack.sh --push, or your mirror" || echo "not bundled" )
#   DPI        : $( [ "${DPI_APPCONTROL}" = "1" ] && echo "publish rules/${DPI_RULES_FILE} at ${DPI_RULES_URL}" || echo "application control off" ); Suricata ${SURICATA_VERSION:-not checked}
#   nDPI       : $( [ "${DPI_NDPI}" = "1" ] && echo "plugin built (nDPI ${DPI_NDPI_VERSION} by ntop); also publish rules/${DPI_NDPI_RULES_FILE}" || echo "not built" )
#   DLP        : $( [ "${DLP_RULES}" = "1" ] && echo "Suricata ${DLP_NRULES} rules (alert only, shipped switched off by a policy); publish rules/dlp/${DLP_RULES_FILE} at ${DLP_RULES_URL}${DLP_RULES_FILE}; payload logging forced off" || echo "Suricata rules off" ); ClamAV markings $( [ "${DLP_CLAMAV}" = "1" ] && echo "bundled (${DLP_YARA_FILE})" || echo off ); tests: ${DLP_TEST_RESULT}
#   PHP        : ${PHP_VERSION:-$( [ -n "${PHP_MIN_VERSION}" ] && echo "floor ${PHP_MIN_VERSION}" || echo "no floor set" )}; session.upload_progress disabled (CVE-2026-109618/9 mitigation)$( [ -z "${PHP_MIN_VERSION}" ] && echo " - set PHP_MIN_VERSION=8.5.12 when php.net ships the fix" )
#
${_images_block}
#   Console    : dual ${CONSOLE_DUAL} ($( [ "${CONSOLE_DUAL}" = "1" ] && { [ "${CONSOLE_MODE}" = "bios" ] && echo "comconsole,vidconsole" || echo "comconsole,efi"; } || echo "video only" ) @ ${CONSOLE_SPEED}, ${CONSOLE_MODE}) - installed system
#   Manifest   : ${MANIFEST:-not written}$( [ -n "${MANIFEST}" ] && { [ -n "${MANIFEST_SIG}" ] && echo " (signed: ${MANIFEST_SIG##*/})" || echo " (UNSIGNED - sign it on the offline machine)"; } )
#   Core spec  : ${CORE_SPEC:-not written} (units: integrity.sh verify-release)
#   Pkg pin    : $( [ "${PLUGIN_STRATEGY}" = "A" ] && [ "${PKG_PIN_STRICT}" = "1" ] && echo "enforced - only your repository key is trusted" || echo "not enforced (PKG_PIN_STRICT=${PKG_PIN_STRICT}, Strategy ${PLUGIN_STRATEGY})" )
#   Hardening  : modules +[${MODULE_BLACKLIST_EXTRA:-none}]; sshd drop-in ${SSH_HARDEN}; auditd ${AUDITD}; integrity ${INTEGRITY_BASELINE}; mgmt ifaces ${MGMT_IFACES:-all}; mgmt rate limit ${MGMT_CONN_RATE:-off}$( [ "${MGMT_RATE_TOOL}" = "1" ] && echo " (scan window max ${MGMT_SCAN_MAX_HOURS} h)" || true ); login captcha ${GUI_LOGIN_CAPTCHA}; theme DURGFW ${GUI_THEME_DURGFW} (font ${GUI_THEME_FONT}, layout ${GUI_THEME_LAYOUT}, icons ${GUI_THEME_ICONS}, patterns ${GUI_THEME_PATTERNS}); GUI upload limit ${GUI_MAX_UPLOAD_MB} MB; HTTP redirect ${GUI_HTTP_REDIRECT} (host ${GUI_HTTP_REDIRECT_HOST:-auto}); captive template upload ${GUI_CAPTIVE_TEMPLATE_UPLOAD}; syslog TLS ${SYSLOG_TLS_HOST:-off}
#   Air-gap    : $( [ "${DURG_AIRGAP}" = "1" ] && echo "on - internal ${DURG_INTERNAL_NETS}; DNS ${DURG_DNS_FORWARDERS}; NTP forced to airgap" || echo "off" )
#   DURG-CMS   : $( [ "${CMS_GROUP}" = "1" ] && echo "group durg-cms (${CMS_GROUP_TIER}), API user ${CMS_API_USER}, enrollment certificate ${CMS_ENROLL_CERT_SHA256:-none}, management tunnel ${MGMT_WG}" || echo "not shipped" )
#   Legal file : ${LEGAL_COPY:-n/a}
#                (ship it with the images; also on the firewall: ${LEGAL_TARGET})
#   Verify     : ${VERIFY_STATUS}${VERIFY_REPORT:+ - ${VERIFY_REPORT}}
#   Trace      : ${TRACE_FILE}
#   Archive    : ${ARCHIVE_PATH:-n/a}
#   Sets       : ${SETSDIR}
#   Build log  : ${LOGFILE}
#
#   Next steps :
#   ${NEXT_STEPS}
#
########################################################################
EOF

if [ "${VERIFY_STATUS}" = "FAILED" ]; then
	CURRENT_STEP="Verifying the image"
	LAST_CMD="durg-verify.sh - see ${VERIFY_REPORT}"
	exit 1
fi
exit 0
