#!/bin/sh
#
# durg-verify.sh - automated checks for a DURG-FW image or a running firewall
#
# Read-only: nothing on the checked system is changed.
#
# Usage:
#   sh durg-verify.sh --iso FILE [--report FILE]               build host, as root
#   sh durg-verify.sh --img FILE [--report FILE]               USB .img, any host (raw checks)
#   sh durg-verify.sh --root DIR [--report FILE]               mounted or extracted image
#   sh durg-verify.sh --runtime [--integrity] [--report FILE]  installed firewall, as root
#   sh durg-verify.sh --manifest FILE --pubkey PEM [--report FILE]
#                                                              signed release (SHA256SUMS), any host
#   sh durg-verify.sh --airgap (--runtime | --root DIR | --iso FILE) [--config FILE]   air-gap audit only (kit .46)
#   sh durg-verify.sh --cms    (--runtime | --root DIR | --iso FILE) [--config FILE]   DURG-CMS readiness only (kit .46)
#
# Expected values come from the environment. build-durg-fw.sh sets them;
# the defaults below match its defaults. An empty DV_IDENT, DV_REPO_ID or
# DV_MIRROR skips that group of checks.
#   DV_PRODUCT          product name              (DURG-FW)
#   DV_CORE_NAME        core package name         (durg-fw)
#   DV_GFX              boot menu artwork name    (durgfw)
#   DV_TITLE            boot menu title / banner  (DURG-FW Next-Generation Firewall)
#   DV_IDENT            kernel ident              (DURGFW)
#   DV_BANNER           kernel banner mode        (replace | vendor | off)
#   DV_LOADER_BANNER    1 = loader shows DURG-FW/ (1)
#   DV_REPO_ID          pkg repository name       (DURG-FW)
#   DV_MIRROR           update mirror host        (empty)
#   DV_HARDENING        security baseline         (1)
#   DV_REMOVE_HELP      upstream Help removed     (1)
#   DV_REMOVE_LICENSE   License entry removed     (1)
#   DV_LOGIN            brand login page          (1)
#   DV_LOCAL_HELP       local manual in Help      (1)
#   DV_CRASH_URL        crash collector URL       (empty = sending disabled)
#   DV_STRINGS          no user-visible OPNsense  (1)
#   DV_STRINGS_SCOPE    runtime: core | all       (all = core and os-* plugins)
#   DV_ALLOWLIST        file of grep patterns for accepted lines (empty)
#   DV_PRODUCT_FILES    image: list of core/plugin files (written by the build)
#   DV_INSTALLER_FILES  image: list of installer files   (written by the build)
#   DV_DPI              Application Control ruleset (1)
#   DV_DPI_RULES_URL    expected ruleset directory URL (empty = not compared)
#   DV_NTOPNG           ntopng pre-installed      (0)
#   DV_SURICATA_MIN     oldest acceptable Suricata (8.0.7; empty = no check)
#   DV_SURICATA_VERSION image: Suricata version in the build (written by the build)
#   DV_NDPI             Suricata nDPI plugin built (0)
#   Extended hardening (kit .27; each group is skipped when its value is empty/0):
#   DV_PKG_PIN          only your repository key is trusted (0)
#   DV_MODULE_BLACKLIST_EXTRA  modules the loader must not load (empty)
#   DV_SSH_HARDEN       sshd drop-in shipped (0)
#   DV_DNS_HIDE         Unbound hideidentity/hideversion seeded (0)
#   DV_RATE_TOOL        durg-ratelimit / scan window shipped (0)
#   DV_SCAN_MAX_HOURS   longest scan window the tool accepts (12)
#   DV_RATE_EXEMPT      permanent rate-limit exempt sources seeded (empty)
#   DV_MGMT_IFACES      GUI/sshd bound to these interfaces (empty = not checked)
#   DV_MGMT_CONN_RATE   n/s rate limit on the management ports (empty = not checked)
#   DV_AUDITD           kernel audit enabled (0)
#   DV_SYSLOG_TLS_HOST / _PORT / _FACILITY   TLS syslog destination shipped (empty = not checked)
#   DV_INTEGRITY        integrity tool + daily check shipped (0)
#   DV_SELFTEST         cryptographic self-tests at boot (0)
#   DV_SYSLOG_REVOCATION  TLS log channel with required CRL check (0)
#   DV_LEAST_PRIVILEGE  least-privilege assertions on the shipped config (0)
#   DV_SIGBUNDLE        Suricata rules / ClamAV databases bundled into the image (0)
#   DV_SIGBUNDLE_SURICATA / DV_SIGBUNDLE_CLAMAV   which of the two (0)
#   DV_CLAMAV_MIRROR / DV_SURICATA_MIRROR   your own mirrors (empty = not checked)
#   DV_DLP_RULES        the DLP Suricata ruleset (durg-dlp.xml, rules, hash list, template, policy) is expected (0)
#   DV_DLP_CLAMAV       durg-dlp-markings.yar is expected in the ClamAV database directory (0)
#   DV_DLP_RULES_SHA / DV_DLP_HASHLIST_SHA / DV_DLP_YARA_SHA   expected SHA-256 of the three files (empty = not compared)
#   DV_DLP_URL          expected location of durg-dlp.xml (empty = not checked)
#   Kit .46 (read from /usr/local/etc/durg/airgap.conf and cms.conf, which the build installs):
#   DV_AIRGAP           1 = run the air-gap audit in a full run (--airgap runs it alone)
#   DV_CMS_GROUP        1 = run the DURG-CMS readiness section in a full run (--cms runs it alone)
#   DV_RESOLVE_CMD      test hook: a command called as "CMD DNS-SERVER NAME" that prints IPv4 addresses
#   DV_DLP_SECRET_NET / DV_DLP_RESTRICTED_NET / DV_DLP_UNCLASS_NET   zone lists as written in the template, comma separated (empty = presence only)
#
# Exit status: 0 = nothing failed, 1 = at least one check failed, 2 = usage.

set -u
# Kit version: build-durg-fw.sh and durg-verify.sh must carry the same one.
DURG_KIT_VERSION="2026-11-16.46"
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH

# kit .48: on a unit, use the expected values of its own build (written by build-durg-fw.sh into the
# image next to this script). Values given in the environment (the build itself) take precedence.
DV_ENV_LOADED=""
DV_RUNTIME_ENV="${DV_RUNTIME_ENV:-/usr/local/opnsense/scripts/durg/verify.env}"
if [ -z "${DV_PRODUCT+x}" ] && [ -r "${DV_RUNTIME_ENV}" ]; then
	case " $* " in *" --runtime "*) . "${DV_RUNTIME_ENV}"; DV_ENV_LOADED="${DV_RUNTIME_ENV}" ;; esac
fi
: "${DV_PRODUCT:=DURG-FW}"
: "${DV_CORE_NAME:=durg-fw}"
: "${DV_GFX:=durgfw}"
: "${DV_TITLE:=DURG-FW Next-Generation Firewall}"
: "${DV_IDENT=DURGFW}"
: "${DV_BANNER:=replace}"
: "${DV_LOADER_BANNER:=1}"
: "${DV_REPO_ID=DURG-FW}"
: "${DV_MIRROR=}"
: "${DV_HARDENING:=1}"
: "${DV_REMOVE_HELP:=1}"
: "${DV_REMOVE_LICENSE:=1}"
: "${DV_LOGIN:=1}"
: "${DV_LOCAL_HELP:=1}"
: "${DV_CRASH_URL=}"
: "${DV_STRINGS:=1}"
: "${DV_STRINGS_SCOPE:=all}"
: "${DV_ALLOWLIST=}"
: "${DV_PRODUCT_FILES=}"
: "${DV_INSTALLER_FILES=}"
: "${DV_DPI:=1}"
: "${DV_DPI_RULES_URL=}"
: "${DV_NTOPNG:=0}"
: "${DV_DEFAULT_PASSWORD=drdo}"      # expected default root password (checked with php when available)
: "${DV_PW_HASH_COST=11}"            # expected bcrypt cost in the admin-password hashing code
: "${DV_PW_COMPLIANCE=0}"            # 1 = SHA-512 ($6$) compliance mode expected (default hash $6$ + policy flags)
: "${DV_FORCE_PW_CHANGE=1}"          # 1 = force-password-change policy expected (master switch + complexity/length)
: "${DV_PW_MIN_LENGTH=12}"           # expected minimum password length when force-change is on (empty = not checked)
: "${DV_PW_COMPLEXITY=1}"            # 1 = complexity policy expected when force-change is on
: "${DV_LIST_REPO=}"                 # repository name the Firmware page lists (default: DV_REPO_ID)
: "${DV_SESSION_TIMEOUT=20}"         # web GUI idle timeout in minutes (0 = none)
: "${DV_CONSOLE_TIMEOUT=15}"         # CLI idle timeout in minutes: system.autologout + console menu read -t (0 = none)
: "${DV_HSTS=0}"                     # 1 = HSTS expected in the default configuration
: "${DV_FORCE_HTTPS=1}"              # 1 = web GUI must be forced to HTTPS + HTTP->HTTPS redirect in webgui.inc
: "${DV_TLS_POLICY=}"                # upstream | intermediate | modern | nist (empty = not checked): the profile GUI_TLS_POLICY shipped
: "${DV_TLS_MIN_12=1}"               # 1 = lighttpd TLS floor must never drop below TLS 1.2 (no SSLv3/TLS1.0/1.1)
: "${DV_WPAD=1}"                     # 1 = proxy WPAD/PAC template/file must not disclose "OPNsense"
: "${DV_WPAD_DISABLE=1}"             # 1 = /wpad.dat must be denied by the web GUI (not served)
: "${DV_QUIET_BOOT=1}"               # 1 = boot_mute expected in loader.conf
: "${DV_FW_LABEL=DURG-FW}"           # boot firmware label; empty skips the check
: "${DV_THEME=}"                     # renamed theme name; empty = themes not renamed (skip)
: "${DV_TIMEZONE=Asia/Kolkata}"     # default time zone; empty skips the check
: "${DV_BOOT_LOCKDOWN:=1}"          # 1 = loader.conf must disable the menu and boot interruption
: "${DV_SINGLE_USER_PASSWORD:=1}"   # 1 = /etc/ttys console entry must be insecure
: "${DV_FIRMWARE_PAGE:=plugins}"    # full | plugins | off  (System: Firmware in the GUI)
: "${DV_CERT_SUBJECT=/C=IN/ST=Delhi/L=New Delhi/O=DRDO/}"   # empty skips the check
: "${DV_GUI_HEADERS:=1}"            # 1 = web GUI security headers, no server signature
: "${DV_ENGLISH_ONLY=1}"            # 1 = GUI language list restricted to English (get_locale_list patched)
: "${DV_GUI_NAMES=0}"               # 1 = the GUI shows functional names, not software names (kit .52)
: "${DV_LOGIN_CAPTCHA=0}"           # 1 = web GUI login page has the local alphanumeric image CAPTCHA injected
: "${DV_THEME_DURGFW=1}"           # 1 = light and dark theme carry the DURG-FW colour map (compiled)
: "${DV_THEME_LAYOUT=1}"            # 1 = both themes carry the DURG-FW sidebar/header layout rules
: "${DV_THEME_FONT=1}"              # 1 = Inter font installed and used by both themes
: "${DV_ASLR_AUDIT=0}"             # 1 = durg-aslr-audit.sh shipped; also audits the tree being verified (needs readelf)
: "${DV_PRUNE_LANG=0}"              # 1 = no non-English translation catalog left under /usr/local/share/locale (GUI_PRUNE_LANGUAGES)
: "${DV_MENU_NAMES=0}"             # 1 = left menu renamed through the en_US gettext catalog (GUI_MENU_NAMES)
: "${DV_MENU_PAIRS=}"              # lines "UpstreamName|New name" that the catalog must hold (empty = the 8 DURG-FW defaults)
: "${DV_THEME_ICONS=1}"             # 1 = outline icon set (CSS masks) compiled into both themes
: "${DV_THEME_PATTERNS=1}"          # 1 = breadcrumb, tab, pill, banner and table patterns in both themes
: "${DV_MAX_UPLOAD_MB=25}"           # GUI/captive-portal request size limit in MB (0 = upstream, not checked)
: "${DV_HTTP_REDIRECT=1}"            # 1 = HTTP->HTTPS redirect has a fixed target (not the Host header), 302
: "${DV_REDIRECT_HOST=}"             # the redirect host the build was given (empty = automatic)
: "${DV_CAPTIVE_UPLOAD=0}"           # 0 = captive portal custom template upload is disabled
: "${DV_HARDEN_PICTURE=1}"          # 1 = System>General picture pipeline hardened (magic-byte upload check + safe getpic serving)
: "${DV_HARDEN_CONFIG_RESTORE=1}"   # 1 = config restore (diag_backup.php) has the fail-closed .xml/content validation gate
: "${DV_API_STRICT_BODY=0}"          # 1 = strict request bodies on the user, group, privilege and HA-sync API endpoints (kit .46)
: "${DV_UPLOAD_GUARDS=0}"            # 1 = server-side upload guards: CSV import limits, logo sanitiser (kit .46)
: "${DV_REQUEST_GUARD=0}"            # 1 = one upload/request guard for web pages and API, uniform 401 (kit .48, GUI_REQUEST_GUARD)
: "${DV_API_KEY=}"                   # --runtime: an API key and secret of a test user (optional) - the guard is then also
: "${DV_API_SECRET=}"                #   tested through the API with crafted requests (nothing is saved: every one must be refused)
: "${DV_UPLOAD_CSV_MAX_KB=2048}"     # the CSV size cap the guard was built with
: "${DV_LOGO_MAX_KB=512}"            # the logo size cap the guard was built with
: "${DV_SQUID_TEMPLATE_UPLOAD=1}"    # 0 = Web Proxy custom error-page template is disabled (only checked when os-squid is in the image)
: "${DV_HARDEN_UPLOADS=1}"          # 1 = NTP leap-file (services_ntpd.php) + shared grid import dialog (opnsense_ui.js) hardened
: "${DV_HARDEN_CRON_PARAMS=1}"      # 1 = Cron.xml parameters field rejects markup/control characters
: "${DV_HARDEN_DESC_FIELD=1}"       # 1 = base DescriptionField validator rejects markup/control characters (all models)
: "${DV_HARDEN_PW_SAVEMSG=1}"       # 1 = password page no longer uses a client-controlled printf format string (CWE-134)
: "${DV_HARDEN_LIVELOG_XSS=1}"      # 1 = Dashboard Live Log widget renders log lines as text, not HTML (stored-XSS fix)
: "${DV_BOOTSTRAP_SANITIZE=1}"      # 1 = bundled Bootstrap (EOL 3.4.1) keeps its sanitize/whiteList XSS defense (A06)
: "${DV_CONSOLE_DUAL=0}"            # 1 = USB/ISO image must carry the dual-console loader settings
: "${DV_CONSOLE_SPEED=115200}"      # expected comconsole_speed when DV_CONSOLE_DUAL=1
: "${DV_CONSOLE_MODE=uefi}"         # uefi -> console="comconsole,efi"; bios -> console="comconsole,vidconsole"
: "${DV_PRODUCT_VERSION=}"          # expected DISPLAY product_version (empty = not checked)
: "${DV_SERIES=}"                   # expected product_series / product_abi (stays the OPNsense series, e.g. 26.7)
: "${DV_PHP_UPLOAD_PROGRESS=0}"     # 1 = session.upload_progress must be disabled (CVE-2026-109618/9 mitigation)
: "${DV_PHP_MIN_VERSION=}"          # runtime: php -v must be >= this (empty = not checked)
: "${DV_NTP_SERVERS=}"            # time sources the build was told to use (empty with DV_NTP_MODE=airgap: local clock)
: "${DV_CIS=1}"                     # 1 = CIS-style FreeBSD profile (kit .30) is expected
: "${DV_JA4=}"                      # 1 = JA4 always on in suricata.yaml
: "${DV_ABUSE_CH=}"                # abuse.ch sets that were asked for
: "${DV_COMMUNITY=}"               # opnsense | none
: "${DV_NTP_MODE=}"               # airgap | online; empty skips the time checks
: "${DV_NTP_MINPOLL=6}"
: "${DV_NTP_MAXPOLL=10}"
: "${DV_SURICATA_MIN=8.0.7}"
: "${DV_SURICATA_VERSION=}"
: "${DV_NDPI:=0}"
: "${DV_PKG_PIN:=0}"                # 1 = image trusts exactly one package-signing key (yours), no upstream pkg host
: "${DV_MODULE_BLACKLIST_EXTRA=}"   # space-separated kernel modules that must be in the loader module_blacklist
: "${DV_MGMT_ALLOWLIST:=0}"       # 1 = management allowed-sources feature shipped (durg-ratelimit allow/enforce)
: "${DV_LISTENERS_FILE=}"            # expected-listener list (default /conf/durg-listeners.allow); runtime warns about listeners not in it
: "${DV_PHP_PATHINFO_OFF:=0}"       # 1 = the build added cgi.fix_pathinfo = 0 to the GUI php.ini (a missing line is then a FAIL, otherwise a WARN)
: "${DV_UPLOAD_SURFACE:=0}"          # 1 = run the upload-surface checks (php.ini and lighttpd settings that matter for uploads)
: "${DV_HIDE_LIB_VERSIONS:=0}"      # 1 = served JS/CSS libraries announce no version; jQuery unversioned file name (GUI_HIDE_LIB_VERSIONS)
: "${DV_HIDE_SERVICE_VERSIONS:=0}"  # 1 = SSH banner without version, captive portal without Server name, proxy/SNMP/LLDP defaults (HIDE_SERVICE_VERSIONS)
: "${DV_EXTRA_RULESETS:=}"        # extra rule sets bundled from archives (ptopen antiphishing)
: "${DV_DISPLAY_ERRORS:=1}"        # 0 = PHP display_errors must be off in the GUI php.ini (GUI_DISPLAY_ERRORS)
: "${DV_ASSET_RENAME:=0}"           # 1 = no served file or page identifier is named after OPNsense (GUI_ASSET_RENAME)
: "${DV_PLUGINS_OFF:=0}"            # 1 = no plugin service is enabled in the shipped config.xml.sample (kit .45)
: "${DV_RATE_TOOL:=0}"             # 1 = durg-ratelimit shipped, anti-lockout rate limit read from config.xml
: "${DV_SCAN_MAX_HOURS:=12}"        # longest scan window / captcha switch-off
: "${DV_RATE_EXEMPT=}"              # permanent exempt sources seeded in config.xml.sample
: "${DV_DNS_HIDE:=0}"              # 1 = Unbound hideidentity + hideversion seeded in config.xml.sample
: "${DV_SSH_HARDEN:=0}"             # 1 = sshd_config.d/10-durg-hardening.conf shipped
: "${DV_MGMT_IFACES=}"              # e.g. lan: web GUI and sshd bound to these interfaces in the shipped config
: "${DV_MGMT_BLOCK_MINUTES=}"       # e.g. 10: sshlockout entries expire after this many minutes (empty = not checked)
: "${DV_MGMT_CONN_RATE=}"          # e.g. 120/10: the anti-lockout rule carries max-src-conn-rate n/s with overload to sshlockout
: "${DV_AUDITD:=0}"                 # 1 = kernel audit hook shipped (and, at runtime, auditd running)
: "${DV_SYSLOG_TLS_HOST=}"          # collector host of the shipped TLS syslog destination (empty = not checked)
: "${DV_SYSLOG_TLS_PORT=6514}"
: "${DV_SYSLOG_TLS_FACILITY=auth,authpriv,security}"
: "${DV_KEYWIPE:=0}"              # kit 137: 1 = factory reset destroys the private keys outside /conf (durg-keywipe)
: "${DV_UNITCERTS:=0}"            # kit 137: 1 = FreeRADIUS certificates made per unit (early/28-durg-unitcerts)
: "${DV_RNG_HEALTH:=0}"           # kit 137: 1 = NIST SP 800-90B entropy health tests on (loader tunable)
: "${DV_SELFTEST:=0}"              # kit 136: 1 = cryptographic self-tests at boot (selftest.php, early/02-durg-selftest)
: "${DV_SYSLOG_REVOCATION:=0}"      # kit 136: 1 = TLS log destinations need a server CA and a current CRL (fail closed)
: "${DV_INTEGRITY:=0}"              # 1 = durg-integrity tool, configd action, boot hook and daily cron shipped
: "${DV_LEAST_PRIVILEGE:=0}"        # 1 = shipped config has no API keys / SSH off / lockout rules on; runtime audits API-key users
: "${DV_SIGBUNDLE:=0}"              # 1 = current Suricata rules / ClamAV databases bundled into the image
: "${DV_SIGBUNDLE_SURICATA:=0}"
: "${DV_SIGBUNDLE_CLAMAV:=0}"
: "${DV_CLAMAV_MIRROR=}"
: "${DV_SURICATA_MIRROR=}"
: "${DV_DLP_RULES:=0}"              # 1 = DLP Suricata ruleset shipped (kit .31)
: "${DV_DLP_CLAMAV:=0}"             # 1 = DLP ClamAV markings signatures shipped
: "${DV_DLP_RULES_SHA=}"
: "${DV_DLP_HASHLIST_SHA=}"
: "${DV_DLP_YARA_SHA=}"
: "${DV_DLP_URL=}"
: "${DV_DLP_SECRET_NET=}"
: "${DV_DLP_RESTRICTED_NET=}"
: "${DV_DLP_UNCLASS_NET=}"
: "${DV_AIRGAP:=0}"
: "${DV_CMS_GROUP:=0}"
STATE_FILE="${DURG_CMS_STATE:-/conf/durg-cms-enroll.state}"

WEBDIR="/durg"
HELP_URL="${WEBDIR}/help/index.html"
BRAND_COLOURS="#0B2D5B #1E6FFF #FF8A00 #E5E7EB"

usage() {
	cat <<'EOF'
Usage:
  sh durg-verify.sh --iso FILE [--report FILE]               build host, as root
  sh durg-verify.sh --img FILE [--report FILE]               USB .img, any host (raw checks)
  sh durg-verify.sh --root DIR [--report FILE]               mounted or extracted image
  sh durg-verify.sh --runtime [--integrity] [--report FILE]  installed firewall, as root
  sh durg-verify.sh --manifest FILE --pubkey PEM [--report FILE]  signed release, any host

  --manifest    verify the SHA256SUMS of a release: its detached signature (FILE.sig,
                openssl, against --pubkey) and the checksum of every file listed in it
                (files must sit beside the manifest)
  sh durg-verify.sh --airgap|--cms (--runtime | --root DIR | --iso FILE) [--config FILE]
  sh durg-verify.sh --save-listeners FILE                    commissioned firewall: record the open ports (kit .45)

  --airgap      only the air-gap audit (kit .46): one line per outbound destination, marked
                INTERNAL, EXTERNAL (FAIL) or UNRESOLVED (WARN), then a record for the compliance file.
                Host names are resolved through the internal DNS servers in airgap.conf.
  --cms         only the DURG-CMS readiness checks (kit .46)
  --config FILE audit this config.xml instead of /conf/config.xml (--runtime) or the image's config.xml.sample

  --save-listeners  write the programs listening on a non-loopback address as
                "program proto port" lines. Run it once on a commissioned unit, review
                it, and install it as /conf/durg-listeners.allow; --runtime then warns
                about any listener not in that file. Edit a line's port to * to allow
                a program on any port (for example a DNS resolver's random UDP ports).
  --integrity   also run "pkg check -s -a" (checksums of all installed files; slow)
  --report FILE copy the results to FILE
Expected values are read from DV_* environment variables (see the script header).
EOF
}

need_arg() {
	if [ -z "${2:-}" ]; then
		echo "$1 needs a value" >&2
		exit 2
	fi
}

MODE=""
ISO=""
IMG=""
ROOT=""
REPORT=""
LISTENERS_OUT=""
INTEGRITY=0
MANIFEST_FILE=""
MANIFEST_PUBKEY=""
SCOPE_AIRGAP=0
SCOPE_CMS=0
CONFIG_OVERRIDE=""
while [ $# -gt 0 ]; do
	case "$1" in
	--iso)       need_arg "$1" "${2:-}"; MODE=iso; ISO="$2"; shift 2 ;;
	--img)       need_arg "$1" "${2:-}"; MODE=img; IMG="$2"; shift 2 ;;
	--root)      need_arg "$1" "${2:-}"; MODE=root; ROOT="$2"; shift 2 ;;
	--runtime)   MODE=runtime; shift ;;
	--manifest)  need_arg "$1" "${2:-}"; MODE=manifest; MANIFEST_FILE="$2"; shift 2 ;;
	--pubkey)    need_arg "$1" "${2:-}"; MANIFEST_PUBKEY="$2"; shift 2 ;;
	--integrity) INTEGRITY=1; shift ;;
	--airgap)    SCOPE_AIRGAP=1; shift ;;
	--cms)       SCOPE_CMS=1; shift ;;
	--config)    need_arg "$1" "${2:-}"; CONFIG_OVERRIDE="$2"; shift 2 ;;
	--save-listeners) need_arg "$1" "${2:-}"; MODE=savelisteners; LISTENERS_OUT="$2"; shift 2 ;;
	--report)    need_arg "$1" "${2:-}"; REPORT="$2"; shift 2 ;;
	-h|--help)   usage; exit 0 ;;
	*)           echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
	esac
done
if [ -z "${MODE}" ]; then
	usage >&2
	exit 2
fi
case "${MODE}" in
iso|root|runtime) ;;
*) if [ "${SCOPE_AIRGAP}" = "1" ] || [ "${SCOPE_CMS}" = "1" ]; then echo "--airgap and --cms go with --runtime, --root or --iso" >&2; exit 2; fi ;;
esac
if [ -n "${CONFIG_OVERRIDE}" ] && [ ! -r "${CONFIG_OVERRIDE}" ]; then echo "cannot read --config ${CONFIG_OVERRIDE}" >&2; exit 2; fi

# kit .45: record the listening sockets of a commissioned unit (no other output, no root-only work)
durg_listeners_now()
{
	sockstat -46l 2>/dev/null | awk 'NR > 1 {
		loc = $6
		if (loc ~ /^127\./ || loc ~ /^::1[:%]/ || loc ~ /^\[::1\]/) next
		n = split(loc, a, ":"); port = a[n]
		proto = tolower($5); gsub(/[0-9]+$/, "", proto)
		if (port ~ /^[0-9]+$/ || port == "*") print $2, proto, port
	}' | sort -u
}
if [ "${MODE}" = "savelisteners" ]; then
	command -v sockstat >/dev/null 2>&1 || { echo "sockstat not found (run this on the firewall)" >&2; exit 2; }
	{
		echo "# DURG-FW expected listeners: program proto port (port * = any). Saved $(date -u '+%Y-%m-%d %H:%M UTC') on $(hostname)"
		echo "# Review every line. Anything not listed here is reported as a WARN by durg-verify.sh --runtime."
		durg_listeners_now
	} > "${LISTENERS_OUT}" || { echo "cannot write ${LISTENERS_OUT}" >&2; exit 2; }
	echo "Wrote $(grep -vc '^#' "${LISTENERS_OUT}") listeners to ${LISTENERS_OUT}. Review it, then: cp ${LISTENERS_OUT} /conf/durg-listeners.allow"
	exit 0
fi

# kit .45: names of plugin sections whose <enabled> is 1 in a config.xml(.sample)
durg_plugins_enabled()
{
	awk 'BEGIN { RS = "<"; n = split("quagga proxy freeradius ClamAV cicap zerotier crowdsec lldpd IDS ntopng WazuhAgent", t, " "); for (i = 1; i <= n; i++) want[t[i]] = 1 }
	{
		name = $0; sub(/[ >\/\n\t].*$/, "", name)
		if (cur == "" && (name in want)) { cur = name; ing = 0 }
		else if (cur != "" && substr($0, 1, 1) == "/" && substr($0, 2, length(cur)) == cur) { cur = ""; next }
		if (cur != "" && name == "general") { ing = 1 } else if (cur != "" && substr($0, 1, 8) == "/general") { ing = 0 }
			if (cur != "" && $0 ~ /^enabled>1/ && (cur != "IDS" || ing)) on[cur] = 1
	}
	END { for (k in on) printf "%s ", k; printf "\n" }' "$1" | tr -s ' ' | sed 's/ $//'
}

PASS=0
FAIL=0
WARN=0
MD_UNIT=""
MNT=""
WORK="$(mktemp -d /tmp/durg-verify.XXXXXX)" || exit 2
OUT="${WORK}/results"
AWKF="${WORK}/durg-brand.awk"
: > "${OUT}"

cleanup() {
	if [ -n "${MNT}" ]; then
		umount "${MNT}" 2>/dev/null
		rmdir "${MNT}" 2>/dev/null
	fi
	if [ -n "${MD_UNIT}" ]; then
		mdconfig -d -u "${MD_UNIT}" 2>/dev/null
	fi
	rm -rf "${WORK}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# the string engine; build-durg-fw.sh carries the same code
cat > "${AWKF}" <<'AWK'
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

say() { printf '%s\n' "$*" | tee -a "${OUT}"; }
section() { say ""; say "== $1 =="; }
result() {
	say "$(printf '%-5s %s' "$1" "$2")"
	case "$1" in
	PASS) PASS=$((PASS + 1)) ;;
	FAIL) FAIL=$((FAIL + 1)) ;;
	WARN) WARN=$((WARN + 1)) ;;
	esac
}
# check <description> <command...>: PASS when the command succeeds, else FAIL
check() {
	_desc="$1"
	shift
	if "$@" >/dev/null 2>&1; then
		result PASS "${_desc}"
	else
		result FAIL "${_desc}"
	fi
}
# check_warn: like check, but a failure only warns
check_warn() {
	_desc="$1"
	shift
	if "$@" >/dev/null 2>&1; then
		result PASS "${_desc}"
	else
		result WARN "${_desc}"
	fi
}
dv_sha256() {
	if command -v sha256 >/dev/null 2>&1; then
		sha256 -q "$1"
	else
		sha256sum "$1" | cut -d ' ' -f 1
	fi
}
has_str() { strings -a "$1" 2>/dev/null | grep -qF -- "$2"; }
has_line() { strings -a "$1" 2>/dev/null | grep -qxF -- "$2"; }
lacks_str() { ! has_str "$1" "$2"; }
lacks() { ! grep -qE -- "$1" "$2"; }
is_png() { [ -f "$1" ] && [ "$(od -An -tx1 -N8 "$1" | tr -d ' \n')" = "89504e470d0a1a0a" ]; }
has_all_colours() {
	for _c in ${BRAND_COLOURS}; do
		grep -qi -- "${_c}" "$1" || return 1
	done
}
# the same exclusions as the build: data, assets, templates, legal texts, third-party code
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
# brand_scan <file-with-paths> - user-visible OPNsense lines in those files
brand_scan() {
	while IFS= read -r _bf; do
		[ -f "${_bf}" ] || continue
		if brand_skip_path "${_bf}"; then
			continue
		fi
		grep -qI 'OPNsense' "${_bf}" 2>/dev/null || continue
		LC_ALL=C awk -v mode=report -f "${AWKF}" "${_bf}"
	done < "$1"
}
# filtered <file> - drop lines accepted by DV_ALLOWLIST
filtered() {
	if [ -n "${DV_ALLOWLIST}" ] && [ -f "${DV_ALLOWLIST}" ]; then
		grep -v -f "${DV_ALLOWLIST}" "$1" || true
	else
		cat "$1"
	fi
}
# version_ge <a> <b> - true when version a >= b (package suffixes ignored)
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
# fetch_local <path> <file> - GET https://127.0.0.1<path>; fails on HTTP errors
fetch_local() {
	fetch -q -T 10 -o "$2" --no-verify-peer "https://127.0.0.1$1"
}

case "${MODE}" in
manifest)
	# Signed release: verify the detached signature, then every listed file.
	# No mount, no root, any host with openssl. An UNSIGNED manifest fails: it
	# proves nothing about who produced the files.
	if [ ! -f "${MANIFEST_FILE}" ]; then
		echo "No such file: ${MANIFEST_FILE}" >&2
		exit 2
	fi
	section "Release manifest: $(basename "${MANIFEST_FILE}")"
	_mdir="$(dirname "${MANIFEST_FILE}")"
	if [ ! -f "${MANIFEST_FILE}.sig" ]; then
		result FAIL "no $(basename "${MANIFEST_FILE}").sig - the manifest is UNSIGNED and proves nothing about who built the files"
	elif [ -z "${MANIFEST_PUBKEY}" ] || [ ! -f "${MANIFEST_PUBKEY}" ]; then
		result FAIL "signature present but no usable --pubkey: cannot tell who signed it"
	elif ! command -v openssl >/dev/null 2>&1; then
		result FAIL "openssl not found - cannot verify the signature"
	else
		check "signature verifies with $(basename "${MANIFEST_PUBKEY}")" 			openssl dgst -sha256 -verify "${MANIFEST_PUBKEY}" -signature "${MANIFEST_FILE}.sig" "${MANIFEST_FILE}"
	fi
	_mn=0
	while read -r _mh _mf; do
		[ -n "${_mh}" ] || continue
		_mn=$((_mn + 1))
		case "${_mf}" in
		*/*|..*|"")
			result FAIL "manifest entry '${_mf}' is not a plain file name"
			continue
			;;
		esac
		if [ -f "${_mdir}/${_mf}" ]; then
			check "${_mf} matches the manifest" test "$(dv_sha256 "${_mdir}/${_mf}")" = "${_mh}"
		else
			result FAIL "${_mf} is listed in the manifest but missing here"
		fi
	done < "${MANIFEST_FILE}"
	if [ "${_mn}" -eq 0 ]; then
		result FAIL "the manifest lists no files"
	fi
	say ""
	say "Summary: ${PASS} passed, ${FAIL} failed, ${WARN} warnings"
	if [ -n "${REPORT}" ] && cp "${OUT}" "${REPORT}"; then
		echo "Report written to ${REPORT}"
	fi
	[ "${FAIL}" -eq 0 ] && exit 0 || exit 1
	;;
img)
	# USB installer image (.img): structural checks on the raw image - no mount,
	# no root. Confirms the image exists, its checksum matches the sibling
	# .sha256, it carries a GPT EFI System Partition with an EFI boot loader
	# (so it boots from USB on UEFI), and - when DV_CONSOLE_DUAL=1 - that the
	# dual-console loader settings are present in the image.
	if [ ! -f "${IMG}" ]; then
		echo "No such file: ${IMG}" >&2
		exit 2
	fi
	case "${IMG}" in
	*.bz2|*.gz|*.xz|*.zst)
		echo "Decompress the image first: ${IMG}" >&2
		exit 2
		;;
	esac
	section "USB installer image: $(basename "${IMG}")"
	result PASS "image exists (${IMG})"
	if [ -f "${IMG}.sha256" ]; then
		_dv_want="$(cut -d ' ' -f 1 "${IMG}.sha256")"
		_dv_got="$(dv_sha256 "${IMG}")"
		check "SHA256 matches $(basename "${IMG}").sha256" test "${_dv_want}" = "${_dv_got}"
	else
		result WARN "no $(basename "${IMG}").sha256 beside the image - checksum not verified"
	fi
	check "image carries an EFI System Partition (EFISYS FAT label)" has_str "${IMG}" "EFISYS"
	check "ESP contains an EFI boot loader (BOOTX64.EFI)" has_str "${IMG}" "BOOTX64"
	if [ "${DV_CONSOLE_DUAL}" = "1" ]; then
		if [ "${DV_CONSOLE_MODE}" = "bios" ]; then
			_dv_con='console="comconsole,vidconsole"'
		else
			_dv_con='console="comconsole,efi"'
		fi
		check "loader has the dual console (${_dv_con})" has_str "${IMG}" "${_dv_con}"
		check "loader sets boot_multicons=\"YES\"" has_str "${IMG}" 'boot_multicons="YES"'
		check "loader sets boot_serial=\"YES\"" has_str "${IMG}" 'boot_serial="YES"'
		check "loader sets comconsole_speed=\"${DV_CONSOLE_SPEED}\"" has_str "${IMG}" "comconsole_speed=\"${DV_CONSOLE_SPEED}\""
	fi
	say ""
	say "Summary: ${PASS} passed, ${FAIL} failed, ${WARN} warnings"
	if [ -n "${REPORT}" ] && cp "${OUT}" "${REPORT}"; then
		echo "Report written to ${REPORT}"
	fi
	[ "${FAIL}" -eq 0 ] && exit 0 || exit 1
	;;
iso)
	if [ "$(id -u)" != "0" ]; then
		echo "--iso needs root (mdconfig and mount)" >&2
		exit 2
	fi
	if [ ! -f "${ISO}" ]; then
		echo "No such file: ${ISO}" >&2
		exit 2
	fi
	case "${ISO}" in
	*.bz2|*.gz|*.xz|*.zst)
		echo "Decompress the image first: ${ISO}" >&2
		exit 2
		;;
	esac
	MNT="$(mktemp -d /tmp/durg-verify-mnt.XXXXXX)" || exit 2
	if ! MD_UNIT="$(mdconfig -a -t vnode -o readonly -f "${ISO}")"; then
		MD_UNIT=""
		echo "mdconfig could not attach ${ISO}" >&2
		exit 2
	fi
	if ! mount_cd9660 -o ro "/dev/${MD_UNIT}" "${MNT}" 2>/dev/null; then
		echo "Cannot mount ${ISO} as ISO 9660" >&2
		exit 2
	fi
	R="${MNT}"
	TARGET="${ISO}"
	;;
root)
	if [ ! -d "${ROOT}" ]; then
		echo "No such directory: ${ROOT}" >&2
		exit 2
	fi
	R="${ROOT%/}"
	TARGET="${ROOT}"
	;;
runtime)
	if [ "$(id -u)" != "0" ]; then
		echo "--runtime needs root" >&2
		exit 2
	fi
	R=""
	TARGET="$(hostname) (running system)"
	;;
esac

# ---------------------------------------------------------------- kit .46: air-gap audit and DURG-CMS readiness
# Settings come from the files the build installed under /usr/local/etc/durg/ (airgap.conf, cms.conf,
# mgmt-wg.conf); nothing is executed from them, they are only read line by line.
DE="${R}/usr/local/etc/durg"
de_get() { sed -n "s/^$2=//p" "$1" 2>/dev/null | head -n 1; }

# xv FILE XPATH: one text value per line (empty node-sets give nothing)
xv() {
	xmllint --xpath "$2" "$1" 2>/dev/null | sed 's/<[^>]*>/\n/g' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$'
}

# the configuration the audits read: --config FILE, else the live config or the shipped sample
ag_cfg_path() {
	if [ -n "${CONFIG_OVERRIDE}" ]; then printf '%s' "${CONFIG_OVERRIDE}"; return; fi
	if [ "${MODE}" = "runtime" ]; then printf '/conf/config.xml'; return; fi
	if [ -f "${R}/usr/local/etc/config.xml" ]; then printf '%s' "${R}/usr/local/etc/config.xml"; return; fi
	printf '%s' "${R}/usr/local/etc/config.xml.sample"
}

ag_in_nets() {	# 0 when IPv4 $1 is inside one of AG_NETS (127.0.0.0/8 always counts as internal)
	printf '%s\n' "${AG_NETS}" | tr ', \t' '\n\n\n' | awk -v ip="$1" '
		function n(s,  a) { split(s, a, "."); return ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4] }
		BEGIN { x = n(ip); if (ip ~ /^127\./) ok = 1 }
		$0 == "" { next }
		{ split($0, c, "/"); b = n(c[1]); p = (c[2] == "" ? 32 : c[2] + 0); sz = 2 ^ (32 - p)
		  if (int(x / sz) == int(b / sz)) ok = 1 }
		END { exit ok ? 0 : 1 }'
}
ag_host_listed() {	# 0 when name $1 is in AG_HOSTS (exact name, or a ".suffix" entry)
	for _l in $(printf '%s' "${AG_HOSTS}" | tr ',' ' '); do
		case "${_l}" in
		.*) case "$1" in *"${_l}"|"${_l#.}") return 0 ;; esac ;;
		*)  [ "$1" = "${_l}" ] && return 0 ;;
		esac
	done
	return 1
}
ag_host_of() {	# host part of a URL, host:port, user@host or pkg+https://... string
	printf '%s' "$1" | sed -e 's#^[A-Za-z+]*://##' -e 's#^[^@/]*@##' -e 's#[/?].*$##' -e 's#^\[\(.*\)\]\(:[0-9]*\)\{0,1\}$#\1#' -e 's#:[0-9]\{1,5\}$##'
}
ag_resolve() {	# IPv4 addresses of name $1 as answered by the configured internal DNS servers
	for _s in $(printf '%s' "${AG_DNS}" | tr ',' ' '); do
		if [ -n "${DV_RESOLVE_CMD:-}" ]; then
			_o="$("${DV_RESOLVE_CMD}" "${_s}" "$1" 2>/dev/null)"
		elif command -v host >/dev/null 2>&1; then
			_o="$(host -W 3 -t A "$1" "${_s}" 2>/dev/null | sed -n 's/.* has address //p')"
		elif command -v drill >/dev/null 2>&1; then
			_o="$(drill @"${_s}" "$1" A 2>/dev/null | awk '$1 !~ /^;/ && $3 == "IN" && $4 == "A" { print $5 }')"
		else
			_o=""
		fi
		_o="$(printf '%s\n' "${_o}" | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | tr '\n' ' ')"
		if [ -n "${_o}" ]; then printf '%s' "${_o}"; return; fi
	done
}
# ag_class DEST -> "NONE" | "INTERNAL detail" | "EXTERNAL detail" | "UNRESOLVED detail"
ag_class() {
	_h="$(ag_host_of "$1")"
	if [ -z "${_h}" ]; then echo "NONE"; return; fi
	if printf '%s' "${_h}" | grep -qE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
		if ag_in_nets "${_h}"; then echo "INTERNAL"; else echo "EXTERNAL not inside DURG_INTERNAL_NETS"; fi
		return
	fi
	case "${_h}" in
	*:*) [ "${_h}" = "::1" ] && echo "INTERNAL" || echo "UNRESOLVED IPv6 address, not evaluated by this audit"; return ;;
	esac
	_listed=0; ag_host_listed "${_h}" && _listed=1
	_ips="$(ag_resolve "${_h}")"
	if [ -z "${_ips}" ]; then
		echo "UNRESOLVED ${_h} does not resolve through the internal DNS${DV_RESOLVE_CMD:+ (test resolver)}$([ "${_listed}" = 1 ] && echo ", listed in DURG_INTERNAL_HOSTS" || echo ", and is not in DURG_INTERNAL_HOSTS")"
		return
	fi
	_ext=0
	for _i in ${_ips}; do ag_in_nets "${_i}" || _ext=1; done
	if [ "${_ext}" = 1 ]; then
		echo "EXTERNAL ${_h} resolves to ${_ips% }, outside DURG_INTERNAL_NETS"
	elif [ "${_listed}" = 1 ]; then
		echo "INTERNAL ${_h} -> ${_ips% }"
	else
		echo "INTERNAL ${_h} -> ${_ips% } (name is not in DURG_INTERNAL_HOSTS)"
	fi
}
# ag_report ID SOURCE DEST
ag_report() {
	_cl="$(ag_class "$3")"
	_k="${_cl%% *}"; _d=""; [ "${_cl}" != "${_k}" ] && _d=" - ${_cl#* }"
	_line="$(printf '%-10s %-18s %s  [%s]%s' "${_k}" "$1" "${3:-(empty)}" "$2" "${_d}")"
	AG_N=$((AG_N + 1))
	case "${_k}" in
	NONE)       AG_NONE=$((AG_NONE + 1)); result PASS "$(printf '%-10s %-18s %s  [%s]' DISABLED "$1" "no destination" "$2")" ;;
	INTERNAL)   AG_INT=$((AG_INT + 1)); result PASS "${_line}" ;;
	UNRESOLVED) AG_UNR=$((AG_UNR + 1)); result WARN "${_line}" ;;
	EXTERNAL)
		if printf ' %s ' "${AG_ACCEPT}" | grep -qF " $1 "; then
			AG_ACC=$((AG_ACC + 1)); result WARN "ACCEPTED   ${_line#EXTERNAL }  (named in DURG_AIRGAP_ACCEPT)"
		else
			AG_EXT=$((AG_EXT + 1)); result FAIL "${_line}"
		fi ;;
	esac
}
# a finding that has no host to classify (for example Unbound recursing from the root servers)
ag_fixed() {	# ag_fixed EXTERNAL|INTERNAL ID SOURCE TEXT
	AG_N=$((AG_N + 1))
	if [ "$1" = "INTERNAL" ]; then
		AG_INT=$((AG_INT + 1)); result PASS "$(printf '%-10s %-18s %s  [%s]' INTERNAL "$2" "$4" "$3")"
	elif printf ' %s ' "${AG_ACCEPT}" | grep -qF " $2 "; then
		AG_ACC=$((AG_ACC + 1)); result WARN "$(printf '%-10s %-18s %s  [%s]' ACCEPTED "$2" "$4" "$3")"
	else
		AG_EXT=$((AG_EXT + 1)); result FAIL "$(printf '%-10s %-18s %s  [%s]' EXTERNAL "$2" "$4" "$3")"
	fi
}

verify_airgap() {
	section "Air-gap audit (kit .46)"
	AG_N=0; AG_INT=0; AG_EXT=0; AG_UNR=0; AG_NONE=0; AG_ACC=0
	_agf="${DE}/airgap.conf"
	if [ ! -f "${_agf}" ]; then
		if [ "${MODE}" = "iso" ]; then
			result WARN "airgap.conf is inside base.txz on a DVD: run --airgap --root DIR on the extracted image, or --runtime on a unit"
		else
			result FAIL "no ${_agf}: this image was not built with DURG_AIRGAP=1"
		fi
		return
	fi
	AG_NETS="$(de_get "${_agf}" DURG_INTERNAL_NETS)"
	AG_HOSTS="$(de_get "${_agf}" DURG_INTERNAL_HOSTS)"
	AG_DNS="$(de_get "${_agf}" DURG_DNS_FORWARDERS)"
	AG_ACCEPT="$(de_get "${_agf}" DURG_AIRGAP_ACCEPT | tr ',' ' ')"
	[ "$(de_get "${_agf}" DURG_AIRGAP)" = "1" ] && result PASS "air-gap profile is on (DURG_AIRGAP=1)" || result FAIL "airgap.conf does not say DURG_AIRGAP=1"
	result INFO "internal networks: ${AG_NETS:-(none)}; internal names: ${AG_HOSTS:-(none)}; internal DNS: ${AG_DNS:-(none)}"
	[ -n "${AG_NETS}" ] || result FAIL "no internal networks are defined: every destination is external"
	[ -n "${AG_DNS}" ] || result WARN "no internal DNS forwarder is defined: host names cannot be resolved here"
	[ -z "${AG_ACCEPT}" ] || result WARN "accepted external items (DURG_AIRGAP_ACCEPT): ${AG_ACCEPT}"

	# destinations the build seeded (empty = disabled)
	sed -n 's/^dest\.\([^=]*\)=\(.*\)$/\1 \2/p' "${_agf}" > "${WORK}/ag.dest"
	while read -r _id _val; do
		[ -n "${_id}" ] || continue
		ag_report "${_id}" "airgap.conf (build setting)" "${_val}"
	done < "${WORK}/ag.dest"

	# the configuration
	_cfg="$(ag_cfg_path)"
	if [ ! -r "${_cfg}" ]; then
		result FAIL "configuration ${_cfg} not found: the settings it holds cannot be audited"
	elif ! command -v xmllint >/dev/null 2>&1; then
		result FAIL "xmllint not found: the configuration cannot be read"
	elif ! xmllint --noout "${_cfg}" 2>/dev/null; then
		result FAIL "${_cfg} is not well-formed XML"
	else
		result INFO "configuration audited: ${_cfg} (sha256 $(dv_sha256 "${_cfg}"))"
		_n0="${AG_N}"
		for _v in $(xv "${_cfg}" '/opnsense/system/dnsserver'); do ag_report dns-system "${_cfg##*/}: system/dnsserver" "${_v}"; done
		for _v in $(xv "${_cfg}" '/opnsense/OPNsense/unboundplus/dots/dot[enabled=1]/server'); do ag_report dns-forwarder "${_cfg##*/}: unboundplus/dots/dot/server" "${_v}"; done
		_ub="$(xv "${_cfg}" '/opnsense/OPNsense/unboundplus/general/enabled')"
		if [ "${_ub}" = "1" ]; then
			_catch="$(xv "${_cfg}" "/opnsense/OPNsense/unboundplus/dots/dot[enabled=1][not(domain) or domain='']/server")"
			_fwd="$(xv "${_cfg}" '/opnsense/OPNsense/unboundplus/forwarding/enabled')"
			if [ -n "${_catch}" ] || [ "${_fwd}" = "1" ]; then
				ag_fixed INTERNAL dns-recursion "${_cfg##*/}: unboundplus" "Unbound forwards every query; it does not recurse from the root servers"
			else
				ag_fixed EXTERNAL dns-recursion "${_cfg##*/}: unboundplus" "Unbound has no catch-all forwarder, so it recurses from the root servers"
			fi
		fi
		_ts="$(xv "${_cfg}" '/opnsense/system/timeservers')"
		if [ -z "${_ts}" ]; then ag_report ntp "${_cfg##*/}: system/timeservers" ""; fi
		for _v in ${_ts}; do ag_report ntp "${_cfg##*/}: system/timeservers" "${_v}"; done
		for _v in $(xv "${_cfg}" '/opnsense/system/firmware/mirror'); do ag_report firmware-mirror "${_cfg##*/}: system/firmware/mirror" "${_v}"; done
		for _v in $(xv "${_cfg}" '/opnsense/OPNsense/Syslog/destinations/destination[enabled=1]/hostname'); do ag_report syslog "${_cfg##*/}: Syslog destination" "${_v}"; done
		for _v in $(xv "${_cfg}" '/opnsense/OPNsense/clamav/general/fc_databasemirror'); do ag_report clamav-db "${_cfg##*/}: clamav/general/fc_databasemirror" "${_v}"; done
		for _v in $(xv "${_cfg}" '/opnsense/OPNsense/clamav/url/lists/list[enabled=1]/link'); do ag_report clamav-list "${_cfg##*/}: clamav/url/list/link" "${_v}"; done
		[ "${AG_N}" -gt "${_n0}" ] || result WARN "the configuration names no destination at all - check that it is the right file"
	fi

	# package repositories on the unit
	for _rf in "${R}"/usr/local/etc/pkg/repos/*.conf; do
		[ -f "${_rf}" ] || continue
		awk '/^[[:space:]]*enabled:[[:space:]]*"?(no|false)"?/ { off = 1 } /^[[:space:]]*url:/ { u = $0 } END { if (!off && u != "") print u }' "${_rf}" > "${WORK}/ag.repo"
		[ -s "${WORK}/ag.repo" ] || continue
		_u="$(sed -n 's/^[[:space:]]*url:[[:space:]]*"\{0,1\}\([^"]*\)"\{0,1\}.*$/\1/p' "${WORK}/ag.repo" | head -n 1)"
		ag_report pkg-repo "${_rf##*/}" "${_u}"
	done

	# rule-set download locations shipped with the IDS rule updater
	for _mx in "${R}"/usr/local/opnsense/scripts/suricata/metadata/rules/*.xml; do
		[ -f "${_mx}" ] || continue
		for _u in $(sed -n 's/^[[:space:]]*<\(location\|version\) url="\(https\{0,1\}:[^"]*\)".*$/\2/p' "${_mx}"); do
			ag_report ids-ruleset "${_mx##*/}" "${_u}"
		done
	done

	# defaults of model fields that hold a URL or host name (plugins, and core) unless the configuration overrides them
	for _md in "${R}"/usr/local/opnsense/mvc/app/models/OPNsense/*/*.xml; do
		[ -f "${_md}" ] || continue
		awk '
			/<!--/ { next }
			/^[[:space:]]*<\/[A-Za-z0-9_]+>/ { if (depth > 0) depth--; next }
			/^[[:space:]]*<Default>[^<]+<\/Default>/ {
				v = $0; sub(/^[[:space:]]*<Default>/, "", v); sub(/<\/Default>.*$/, "", v)
				if (v ~ /^https?:\/\// || v ~ /^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.(com|net|org|io|info|in|co|eu|us|uk)(\/.*)?$/) print stack[depth] "|" v
				next
			}
			/^[[:space:]]*<[A-Za-z0-9_]+([ >]|$)/ && !/\/>[[:space:]]*$/ && !/<\/[A-Za-z0-9_]+>[[:space:]]*$/ {
				t = $0; sub(/^[[:space:]]*</, "", t); sub(/[ >\/].*$/, "", t); depth++; stack[depth] = t
			}' "${_md}" > "${WORK}/ag.def"
		while IFS='|' read -r _fld _dv; do
			[ -n "${_fld}" ] || continue
			_ov=""
			[ -r "${_cfg}" ] && _ov="$(xv "${_cfg}" "//${_fld}" 2>/dev/null | head -n 1)"
			if [ -n "${_ov}" ]; then
				ag_report "default:${_fld}" "${_md##*/} (overridden in the configuration)" "${_ov}"
			else
				ag_report "default:${_fld}" "${_md##*/} model default" "${_dv}"
			fi
		done < "${WORK}/ag.def"
	done

	_res="PASS"; [ "${AG_EXT}" -gt 0 ] && _res="FAIL"
	say ""
	say "Air-gap audit record"
	say "  date            $(date -u '+%Y-%m-%d %H:%M UTC')"
	say "  unit            $(hostname 2>/dev/null) (${TARGET})"
	say "  destinations    ${AG_N}: ${AG_INT} internal, ${AG_NONE} disabled, ${AG_EXT} external, ${AG_UNR} unresolved, ${AG_ACC} accepted"
	say "  internal nets   ${AG_NETS:-(none)}"
	say "  RESULT          ${_res}$([ "${AG_UNR}" -gt 0 ] && echo " (with ${AG_UNR} unresolved: confirm them against the internal DNS before signing off)")"
}

# ---------------------------------------------------------------- DURG-CMS readiness
verify_cms() {
	section "DURG-CMS readiness (kit .46)"
	_cf="${DE}/cms.conf"
	if [ ! -f "${_cf}" ]; then
		if [ "${MODE}" = "iso" ]; then
			result WARN "cms.conf is inside base.txz on a DVD: run --cms --root DIR on the extracted image, or --runtime on a unit"
		else
			result FAIL "no ${_cf}: this image was built without CMS_GROUP=1"
		fi
		return
	fi
	_tier="$(de_get "${_cf}" CMS_GROUP_TIER)"; _api="$(de_get "${_cf}" CMS_API_USER)"; _np="$(de_get "${_cf}" privileges)"
	_pt="${DE}/cms-privileges.txt"
	result PASS "default tier ${_tier}, API user ${_api}, ${_np} privileges recorded by the build"
	# kit .47: both tiers ship; the enrollment picks one
	for _t in manage monitor; do
		_tl="${DE}/cms-privileges-${_t}.txt"
		if [ -f "${_tl}" ]; then
			check "${_t} tier list matches its recorded SHA-256" test "$(dv_sha256 "${_tl}")" = "$(awk '{ print $1; exit }' "${DE}/cms-privileges-${_t}.sha256" 2>/dev/null)"
			check "${_t} tier list never contains page-all" lacks '^page-all$' "${_tl}"
		else
			result FAIL "${_tl} is missing (the tier is chosen per enrollment)"
		fi
	done
	# the tier this unit was enrolled with (runtime), else the build default
	_etier=""
	[ "${MODE}" = "runtime" ] && [ -r "${STATE_FILE}" ] && _etier="$(de_get "${STATE_FILE}" tier)"
	[ -n "${_etier}" ] && [ -f "${DE}/cms-privileges-${_etier}.txt" ] && _gl="${DE}/cms-privileges-${_etier}.txt" || _gl="${_pt}"
	if [ -f "${_pt}" ]; then
		_sum="$(awk '{ print $1; exit }' "${DE}/cms-privileges.sha256" 2>/dev/null)"
		check "privilege list matches its recorded SHA-256" test -n "${_sum}" -a "$(dv_sha256 "${_pt}")" = "${_sum}"
		check "privilege list holds ${_np} entries" test "$(grep -c '^[a-z0-9-][a-z0-9-]*$' "${_pt}")" = "${_np}"
		check "privilege list never contains page-all" lacks '^page-all$' "${_pt}"
	else
		result FAIL "${_pt} is missing"
	fi
	_cfg="$(ag_cfg_path)"
	if [ -r "${_cfg}" ] && command -v xmllint >/dev/null 2>&1; then
		_gp="$(xv "${_cfg}" "/opnsense/system/group[name='durg-cms']/priv" | tr ',' '\n' | sort | grep -v '^$')"
		if [ -z "${_gp}" ]; then
			result FAIL "group durg-cms is not in ${_cfg##*/}"
		else
			check "group durg-cms holds exactly the ${_etier:-${_tier}} privilege list" test "${_gp}" = "$(sort "${_gl}" 2>/dev/null)"
			check "group durg-cms has no page-all" test -z "$(printf '%s\n' "${_gp}" | grep -x 'page-all')"
			check "group durg-cms scope is user (not a system group)" test "$(xv "${_cfg}" "/opnsense/system/group[name='durg-cms']/scope")" = "user"
		fi
		_ct="$(xmllint --xpath "count(/opnsense/system/group[name='durg-cms'])" "${_cfg}" 2>/dev/null)"
		check "exactly one group named durg-cms" test "${_ct}" = "1"
		# who is in it
		_uid="$(xv "${_cfg}" "/opnsense/system/user[name='${_api}']/uid" | head -n 1)"
		_mem="$(xv "${_cfg}" "/opnsense/system/group[name='durg-cms']/member" | tr ',' '\n' | grep -v '^$')"
		if [ -z "${_uid}" ]; then
			if [ -n "${_mem}" ]; then result FAIL "group durg-cms has members but user ${_api} does not exist"; else
				result PASS "user ${_api} not created yet and the group has no members (shipped state; run durg-cms-enroll)"; fi
		else
			check "durg-cms group members are exactly user ${_api}" test "${_mem}" = "${_uid}"
			_grps="$(xmllint --xpath "/opnsense/system/group/member" "${_cfg}" 2>/dev/null | sed 's/<[^>]*>/\n/g' | tr ',' '\n' | grep -cx "${_uid}")"
			check "user ${_api} is in one group only" test "${_grps}" = "1"
			check "user ${_api} has no shell" sh -c '[ -z "$1" ] || [ "$1" = /usr/sbin/nologin ]' sh "$(xv "${_cfg}" "/opnsense/system/user[name='${_api}']/shell" | head -n 1)"
			check "user ${_api} has no direct privileges" test -z "$(xv "${_cfg}" "/opnsense/system/user[name='${_api}']/priv")"
			# after a revoke the user must be disabled and keyless; before it, enabled with one key
			_urv=""; [ "${MODE}" = "runtime" ] && [ -r "${STATE_FILE}" ] && case "$(de_get "${STATE_FILE}" enrolled)" in REVOKED*) _urv=1 ;; esac
			_udis="$(xv "${_cfg}" "/opnsense/system/user[name='${_api}']/disabled" | head -n 1)"
			if [ -n "${_urv}" ]; then
				check "revoked: user ${_api} is disabled" test "${_udis}" = "1"
			else
				check "user ${_api} is not disabled" test "${_udis}" != "1"
			fi
			_ex="$(xv "${_cfg}" "/opnsense/system/user[name='${_api}']/expires" | head -n 1)"
			if [ -z "${_ex}" ]; then
				result FAIL "user ${_api} has no account expiry"
			else
				_exy="$(printf '%s' "${_ex}" | awk -F/ 'NF == 3 { printf "%04d-%02d-%02d", $3, $1, $2 }')"
				if [ -z "${_exy}" ]; then result FAIL "user ${_api} expiry '${_ex}' is not MM/DD/YYYY"
				elif [ "${_exy}" \< "$(date -u +%Y-%m-%d)" ]; then result FAIL "user ${_api} expired on ${_exy}"
				elif [ "${_exy}" \< "$(date -u -v+30d +%Y-%m-%d 2>/dev/null || date -u -d '+30 days' +%Y-%m-%d)" ]; then result WARN "user ${_api} expires ${_exy}, within 30 days: durg-cms-enroll --renew"
				else result PASS "user ${_api} expires ${_exy}"; fi
			fi
			# 26.x keeps the keys as text lines "key|secret-hash" in <apikeys>; older releases as <item> elements
			_nk="$(xmllint --xpath "count(/opnsense/system/user[name='${_api}']/apikeys/item)" "${_cfg}" 2>/dev/null)"
			if [ "${_nk:-0}" = "0" ]; then
				_nk="$(xv "${_cfg}" "/opnsense/system/user[name='${_api}']/apikeys" | grep -c '|' || true)"
			fi
			if [ -n "${_urv}" ]; then
				check "revoked: user ${_api} has no API key" test "${_nk:-0}" = "0"
			else
				[ "${_nk}" = "1" ] && result PASS "user ${_api} has one API key" || result WARN "user ${_api} has ${_nk:-0} API keys (one is expected after enrollment)"
			fi
		fi
		# kit .47: the DURG-CMS access (alias durg_cms, rule settings, guard token) is set at enrollment
		_ena=""; [ "${MODE}" = "runtime" ] && [ -r "${STATE_FILE}" ] && _ena="$(de_get "${STATE_FILE}" enrolled)"
		_scad=""; [ -n "${_ena}" ] && _scad="$(de_get "${STATE_FILE}" cms_address)"
		_nal="$(xmllint --xpath "count(/opnsense/OPNsense/Firewall/Alias/aliases/alias[name='durg_cms'])" "${_cfg}" 2>/dev/null)"
		_cms_on="$(xv "${_cfg}" '/opnsense/system/durg/cms/enabled')"
		case "${_ena}" in
		"")
			if [ "${_nal:-0}" = "0" ] && [ -z "${_cms_on}" ]; then
				result PASS "not enrolled: no DURG-CMS alias and no DURG-CMS access rule (set on System: DURG-CMS at enrollment)"
			else
				result WARN "a DURG-CMS alias or access rule exists but this unit has no enrollment record"
			fi ;;
		REVOKED*)
			check "revoked: the alias durg_cms is gone" test "${_nal:-0}" = "0"
			check "revoked: the DURG-CMS access rule is off" test -z "${_cms_on}"
			_exm="$(xv "${_cfg}" '/opnsense/system/durg/ratelimit/exempt' | tr ', ' '\n\n')"
			check "revoked: durg_cms is no longer rate-limit exempt" test -z "$(printf '%s\n' "${_exm}" | grep -Fx durg_cms)" ;;
		*)
			if [ -n "${_scad}" ]; then
				check "alias durg_cms exists (DURG-CMS: ${_scad})" test "${_nal:-0}" = "1"
				check "DURG-CMS access rule is on ($(xv "${_cfg}" '/opnsense/system/durg/cms/interfaces'), $(xv "${_cfg}" '/opnsense/system/durg/cms/ports'))" test "${_cms_on}" = "1"
				_exm="$(xv "${_cfg}" '/opnsense/system/durg/ratelimit/exempt' | tr ', ' '\n\n')"
				_alw="$(xv "${_cfg}" '/opnsense/system/durg/ratelimit/allow' | tr ', ' '\n\n')"
				check "durg_cms is exempt from the management rate limit" test -n "$(printf '%s\n' "${_exm}" | grep -Fx durg_cms)"
				if [ "$(de_get "${_cf}" MGMT_ALLOWLIST)" = "1" ]; then
					check "durg_cms is in the management allowed sources" test -n "$(printf '%s\n' "${_alw}" | grep -Fx durg_cms)"
				fi
				if command -v pfctl >/dev/null 2>&1; then
					check_warn "pf table durg_cms is loaded and not empty" sh -c 'pfctl -t durg_cms -T show 2>/dev/null | grep -q .'
				fi
				# the rule set must still build while enrolled (26.7.4_117: the access rule crashed every filter reload)
				_lnm=/usr/local/opnsense/scripts/filter/list_non_mvc_rules.php
				if [ -r "${_lnm}" ] && command -v php >/dev/null 2>&1; then
					check "firewall rules build while enrolled, with the DURG-CMS access rule" \
						sh -c "php '${_lnm}' 2>/dev/null | grep -q 'DURG-CMS access'"
				fi
			else
				result WARN "enrolled without a DURG-CMS address: DURG-CMS reaches this unit only through your own rules"
			fi ;;
		esac
	else
		result FAIL "cannot read the configuration ${_cfg} (xmllint needed)"
	fi
	# no private key material in the durg directory
	check "no private key anywhere under ${DE}" test -z "$(grep -rl 'PRIVATE KEY' "${DE}" 2>/dev/null)"
	# tools
	for _t in usr/local/sbin/durg-cms-enroll usr/local/opnsense/scripts/durg/cms-enroll.php usr/local/opnsense/scripts/durg/durg-verify.sh \
		usr/local/opnsense/scripts/durg/cms-gui.php usr/local/opnsense/service/conf/actions.d/actions_durgcms.conf usr/local/etc/cron.d/durg-cms \
		usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/EnrollController.php usr/local/opnsense/mvc/app/views/OPNsense/DurgCms/index.volt \
		usr/local/opnsense/mvc/app/models/OPNsense/DurgCms/ACL/ACL.xml usr/local/opnsense/mvc/app/models/OPNsense/DurgCms/Menu/Menu.xml \
		usr/local/opnsense/scripts/durg/status-summary.php usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/StatusController.php; do
		check "installed: /${_t}" test -f "${R}/${_t}"
	done
	check "durg-cms-enroll is executable and root-only" sh -c '[ -x "$1" ] && [ -z "$(find "$1" -perm -o+w 2>/dev/null)" ]' sh "${R}/usr/local/sbin/durg-cms-enroll"
	if command -v php >/dev/null 2>&1 && [ -f "${R}/usr/local/opnsense/scripts/durg/cms-enroll.php" ]; then
		check "cms-enroll.php passes php -l" php -l "${R}/usr/local/opnsense/scripts/durg/cms-enroll.php"
	fi
	_acl="${R}/usr/local/opnsense/mvc/app/models/OPNsense/DurgCms/ACL/ACL.xml"
	if [ -f "${_acl}" ]; then
		check "System: DURG-CMS page has its own privilege (page-system-durgcms)" grep -q '<page-system-durgcms>' "${_acl}"
		check "the durg-cms API group cannot open the System: DURG-CMS page" sh -c '! grep -qx page-system-durgcms "$1" "$2" 2>/dev/null' sh "${DE}/cms-privileges-manage.txt" "${DE}/cms-privileges-monitor.txt"
		# kit .50: the dashboard summary has its own read-only privilege, held by both tiers
		check "status summary has its own privilege (api-durgcms-status), limited to api/durgcms/status/summary" \
			sh -c 'sed -n "/<api-durgcms-status>/,/<\/api-durgcms-status>/p" "$1" | grep "<pattern>" | grep -qvx "[[:space:]]*<pattern>api/durgcms/status/summary</pattern>" && exit 1; grep -q "<api-durgcms-status>" "$1"' sh "${_acl}"
		check "both DURG-CMS tiers (manage, monitor) hold api-durgcms-status" sh -c 'grep -qx api-durgcms-status "$1" && grep -qx api-durgcms-status "$2"' sh "${DE}/cms-privileges-manage.txt" "${DE}/cms-privileges-monitor.txt"
	fi
	_ssp="${R}/usr/local/opnsense/scripts/durg/status-summary.php"
	if [ -f "${_ssp}" ]; then
		check "status-summary.php is executable and not writable by group or others" sh -c '[ -x "$1" ] && [ -z "$(find "$1" -perm -g+w -o -perm -o+w 2>/dev/null)" ]' sh "${_ssp}"
		check "configd action [status.summary] runs status-summary.php" sh -c 'sed -n "/^\[status.summary\]/,/^\[/p" "$1" | grep -q "^command:.*/scripts/durg/status-summary.php$"' sh "${R}/usr/local/opnsense/service/conf/actions.d/actions_durgcms.conf"
		if command -v php >/dev/null 2>&1; then
			check "status-summary.php passes php -l" php -l "${_ssp}"
		fi
		if [ "${MODE}" = "runtime" ]; then
			_sso="$(configctl durgcms status summary 2>/dev/null)"
			check "configctl durgcms status summary returns the JSON summary (schema 2)" sh -c 'printf "%s" "$1" | grep -qE "^\{\"schema\":[2-9],"' sh "${_sso}"
			check "the status summary holds no key, password or certificate material" sh -c '! printf "%s" "$1" | grep -qiE "PRIVATE KEY|BEGIN CERT|apikey|apisecret|password\"|\"secret"' sh "${_sso}"
			check "the status summary cache is root-only" sh -c '[ ! -f /var/run/durg-status-summary.json ] || [ "$(stat -f %Lp /var/run/durg-status-summary.json)" = 600 ]'
		fi
	fi
	# kit .56: the fleet update channel - signature packs and offline firmware update packs pushed by DURG-CMS
	if [ -f "${R}/usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/SigpackController.php" ] || [ -f "${R}/usr/local/opnsense/scripts/durg/fwupdate-apply.sh" ]; then
		for _t in usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/SigpackController.php usr/local/opnsense/scripts/durg/sigpack-apply.sh \
			usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/FwupdateController.php usr/local/opnsense/scripts/durg/fwupdate-apply.sh; do
			check "installed: /${_t}" test -f "${R}/${_t}"
		done
		for _a in sigpack.apply fwupdate.apply fwupdate.apply-local fwupdate.clean; do
			check "configd action [${_a}] is defined" grep -q "^\[${_a}\]$" "${R}/usr/local/opnsense/service/conf/actions.d/actions_durgcms.conf"
		done
		# configd names an action "<service> <section words>" with SPACES ([fwupdate.apply] is "durgcms fwupdate apply");
		# a dotted name is refused at run time ("Action not allowed or missing" - build 129 shipped that)
		check "every configd call of the DURG-CMS API names a defined action (spaces, not dots)" sh -c '
			f="$1"; shift
			sed -nE "s/.*configdp?Run\(.durgcms ([a-z0-9. -]+).,.*/\1/p" "$@" | sort -u | while read -r a; do
				case "${a}" in *.*) echo "dotted action name: durgcms ${a}"; exit 1 ;; esac
				grep -q "^\[$(echo "${a}" | tr " " .)\]$" "${f}" || { echo "no such action: durgcms ${a}"; exit 1; }
			done' sh "${R}/usr/local/opnsense/service/conf/actions.d/actions_durgcms.conf" "${R}"/usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/*.php
		for _sc in sigpack-apply.sh fwupdate-apply.sh; do
			check "${_sc} is executable and not writable by group or others" sh -c '[ -x "$1" ] && [ -z "$(find "$1" -perm -g+w -o -perm -o+w 2>/dev/null)" ]' sh "${R}/usr/local/opnsense/scripts/durg/${_sc}"
			check "${_sc} parses" sh -n "${R}/usr/local/opnsense/scripts/durg/${_sc}"
		done
		if [ -f "${_acl}" ]; then
			check "signature and firmware pushes have their own privileges (api-durgcms-sigpack, api-durgcms-fwupdate)" \
				sh -c 'grep -q "<api-durgcms-sigpack>" "$1" && grep -q "<api-durgcms-fwupdate>" "$1"' sh "${_acl}"
			check "the monitor tier cannot push signatures or firmware" \
				sh -c '! grep -qxE "api-durgcms-(sigpack|fwupdate)" "$1" 2>/dev/null' sh "${DE}/cms-privileges-monitor.txt"
		fi
		if [ -f "${R}/usr/local/etc/durg/update-signing.pub" ]; then
			check "update-signing.pub is a public key, owned by root, not writable by others" sh -c 'grep -q "PUBLIC KEY" "$1" && ! grep -q "PRIVATE" "$1" && [ "$(stat -f %u "$1")" = 0 ] && [ -z "$(find "$1" -perm -g+w -o -perm -o+w 2>/dev/null)" ]' sh "${R}/usr/local/etc/durg/update-signing.pub"
		else
			result WARN "no update-signing.pub: firmware update packs are checked by their set signatures only (UPDATE_SIGN_PUBKEY)"
		fi
		if [ "${MODE}" = "runtime" ] && [ -d /var/db/durg-fwupdate ]; then
			check "firmware update directory is root-only (0700)" sh -c '[ "$(stat -f %Lp /var/db/durg-fwupdate)" = 700 ]'
		fi
	fi
	# kit 144: changes that go back unless DURG-CMS confirms them, and time-limited blocks
	if [ -f "${R}/usr/local/opnsense/scripts/durg/safeapply.php" ]; then
		for _t in usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/SafeapplyController.php usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/BlockController.php \
			usr/local/etc/rc.syshook.d/early/31-durg-safeapply usr/local/etc/rc.syshook.d/start/92-durg-cmsprivs; do
			check "installed: /${_t}" test -f "${R}/${_t}"
		done
		for _sc in safeapply.php cmsblock.php; do
			check "${_sc} is executable and not writable by group or others" sh -c '[ -x "$1" ] && [ -z "$(find "$1" -perm -g+w -o -perm -o+w 2>/dev/null)" ]' sh "${R}/usr/local/opnsense/scripts/durg/${_sc}"
			! command -v php >/dev/null 2>&1 || check "${_sc} passes php -l" php -l "${R}/usr/local/opnsense/scripts/durg/${_sc}"
			check "cron runs ${_sc} every minute, without configd" grep -qE "^\*[[:space:]].*/scripts/durg/${_sc} tick" "${R}/usr/local/etc/cron.d/durg-cms"
		done
		for _a in safeapply.begin safeapply.confirm safeapply.cancel safeapply.status block.add block.remove block.list; do
			check "configd action [${_a}] is defined" grep -q "^\[${_a}\]$" "${R}/usr/local/opnsense/service/conf/actions.d/actions_durgcms.conf"
		done
		check "nothing is synchronised to the HA partner while a DURG-CMS change waits" grep -q 'durg-safeapply/pending.json' "${R}/usr/local/etc/rc.filter_synchronize"
		check "the rule for blocked addresses comes after the DURG-CMS access rule" \
			sh -c 'grep -A1 "^    durg_cms_register_access(" "$1" | grep -q "^    durg_cms_register_deny("' sh "${R}/usr/local/etc/inc/filter.lib.inc"
		if [ -f "${_acl}" ]; then
			check "safe apply and blocks have their own privileges (api-durgcms-safeapply, api-durgcms-block)" \
				sh -c 'grep -q "<api-durgcms-safeapply>" "$1" && grep -q "<api-durgcms-block>" "$1"' sh "${_acl}"
			check "the monitor tier cannot change rules or block addresses" \
				sh -c '! grep -qxE "api-durgcms-(safeapply|block)" "$1" 2>/dev/null' sh "${DE}/cms-privileges-monitor.txt"
		fi
		if [ "${MODE}" = "runtime" ]; then
			for _d in /var/db/durg-safeapply /var/db/durg-cmsblock; do
				[ ! -d "${_d}" ] || check "${_d} is root-only (0700)" sh -c '[ "$(stat -f %Lp "$1")" = 700 ]' sh "${_d}"
			done
			check_warn "no DURG-CMS change waits longer than 20 minutes" sh -c '[ -z "$(find /var/db/durg-safeapply/pending.json -mmin +20 2>/dev/null)" ]'
			if grep -q '<cms>' /conf/config.xml 2>/dev/null; then
				check "the rule for addresses blocked by DURG-CMS is loaded" sh -c 'pfctl -sr 2>/dev/null | grep -q "<durg_cms_deny>"'
			fi
		fi
	fi
	if [ "${MODE}" = "runtime" ] && [ -d /var/db/durg-cms/outbox ]; then
		check "enrollment outbox is root-only (0700)" sh -c '[ "$(stat -f %Lp /var/db/durg-cms/outbox)" = 700 ]'
		check_warn "no enrollment file older than 24 hours waits in the outbox" sh -c '[ -z "$(find /var/db/durg-cms/outbox -type f -mtime +1 2>/dev/null)" ]'
	fi
	# the enrollment certificate (built in, or installed at run time on System: DURG-CMS)
	if [ "$(de_get "${_cf}" CMS_ENROLL_CERT)" = "1" ] || [ -f "${DE}/cms-enroll.crt" ]; then
		_ec="${DE}/cms-enroll.crt"
		if [ ! -f "${_ec}" ]; then
			result FAIL "the build recorded an enrollment certificate but ${_ec} is missing"
		else
			_efp="$(awk '{ print $1; exit }' "${DE}/cms-enroll.crt.sha256" 2>/dev/null)"
			_eo="$(sh "${R}/usr/local/sbin/durg-cms-enroll" --check-cert "${_ec}" --fingerprint "${_efp}" $([ "$(de_get "${_cf}" DURG_AIRGAP)" = 1 ] && echo --airgap) 2>&1)"; _erc=$?
			printf '%s\n' "${_eo}" | sed -n 's/^cert: \(FAIL\|WARN\): /\1 /p' > "${WORK}/cert.lines"
			while read -r _lv _tx; do result "${_lv}" "enrollment certificate: ${_tx}"; done < "${WORK}/cert.lines"
			[ "${_erc}" = 0 ] && result PASS "enrollment certificate passes its checks (fingerprint ${_efp})"
			check "enrollment certificate is read-only" sh -c '[ -z "$(find "$1" -perm -u+w -o -perm -g+w -o -perm -o+w 2>/dev/null)" ]' sh "${_ec}"
		fi
	else
		if [ "$(de_get "${_cf}" DURG_AIRGAP)" = "1" ]; then result FAIL "air-gap profile without an enrollment certificate"
		elif [ "$(de_get "${_cf}" CMS_ENROLL_PLAINTEXT)" = "1" ]; then result WARN "no enrollment certificate: enrollment files will be PLAINTEXT (lab use only)"
		else result WARN "no enrollment certificate installed: enrollment is refused until one is (durg-cms-enroll --enroll-cert)"; fi
	fi
	if [ "$(de_get "${_cf}" DURG_AIRGAP)" = "1" ]; then
		check "plaintext enrollment files are not allowed under the air-gap profile" test "$(de_get "${_cf}" CMS_ENROLL_PLAINTEXT)" = "0"
	fi
	# management tunnel
	_wf="${DE}/mgmt-wg.conf"
	if [ "$(de_get "${_cf}" MGMT_WG)" = "1" ]; then
		if [ -f "${_wf}" ]; then
			check "hub public key is 44 base64 characters" sh -c 'printf "%s" "$1" | grep -qE "^[A-Za-z0-9+/]{43}=$"' sh "$(de_get "${_wf}" hub_pubkey)"
			check "hub endpoint is host:port" sh -c 'printf "%s" "$1" | grep -qE "^[A-Za-z0-9.-]+:[0-9]{1,5}$"' sh "$(de_get "${_wf}" hub_endpoint)"
			check "tunnel network is a CIDR" sh -c 'printf "%s" "$1" | grep -qE "^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$"' sh "$(de_get "${_wf}" tunnel_net)"
			check "no unit private key is part of the image" lacks 'privkey|PrivateKey' "${_wf}"
		else
			result FAIL "MGMT_WG=1 but ${_wf} is missing"
		fi
		if [ "${MODE}" = "runtime" ] && [ -r "${STATE_FILE}" ]; then
			if command -v wg >/dev/null 2>&1; then
				check_warn "a WireGuard interface is up" sh -c 'wg show interfaces 2>/dev/null | grep -q .'
			else
				result WARN "wg(8) not found: the tunnel was not checked"
			fi
		fi
	fi
	# runtime: the web GUI certificate covers the tunnel address
	if [ "${MODE}" = "runtime" ] && [ -r "${STATE_FILE}" ]; then
		_tip="$(de_get "${STATE_FILE}" tunnel_ip)"
		_gcert=/usr/local/etc/lighttpd_webgui/cert.pem; [ -r "${_gcert}" ] || _gcert=/var/etc/cert.pem
		if [ -n "${_tip}" ] && [ -r "${_gcert}" ]; then
			check_warn "the web GUI certificate names the tunnel address ${_tip}" sh -c 'openssl x509 -in "$2" -noout -text 2>/dev/null | grep -q "IP Address:$1\(,\|$\)" || openssl x509 -in "$2" -noout -subject 2>/dev/null | grep -q "CN *= *$1$"' sh "${_tip}" "${_gcert}"
		fi
		result INFO "enrollment record: site $(de_get "${STATE_FILE}" site_id), $(de_get "${STATE_FILE}" site_type), tunnel ${_tip}, $(de_get "${STATE_FILE}" enrolled)"
	elif [ "${MODE}" = "runtime" ]; then
		result WARN "this unit has not been enrolled yet (no ${STATE_FILE})"
	fi
}

if [ "${SCOPE_AIRGAP}" = "1" ] || [ "${SCOPE_CMS}" = "1" ]; then
	say "DURG-FW verification (kit ${DURG_KIT_VERSION}) - $(date)"
	say "Target : ${TARGET}"
[ -z "${DV_ENV_LOADED}" ] || say "Values : ${DV_ENV_LOADED} (expected values of this unit's build)"
	[ "${SCOPE_AIRGAP}" = "1" ] && verify_airgap
	[ "${SCOPE_CMS}" = "1" ] && verify_cms
	say ""
	say "Summary: ${PASS} passed, ${FAIL} failed, ${WARN} warnings"
	if [ -n "${REPORT}" ] && cp "${OUT}" "${REPORT}"; then
		echo "Report written to ${REPORT}"
	fi
	[ "${FAIL}" -eq 0 ] && exit 0 || exit 1
fi

say "DURG-FW verification - $(date)"
say "Target : ${TARGET}"
[ -z "${DV_ENV_LOADED}" ] || say "Values : ${DV_ENV_LOADED} (expected values of this unit's build)"
say "Expect : product ${DV_PRODUCT}, core ${DV_CORE_NAME}, kernel ${DV_IDENT:-(not checked)}, repository ${DV_REPO_ID:-(not checked)}"

# ---------------------------------------------------------------- boot menu
section "Boot menu (BIOS and UEFI share it)"
LC="${R}/boot/loader.conf"
if [ -f "${LC}" ]; then
	check "loader.conf selects brand ${DV_GFX}" grep -q "^loader_brand=\"${DV_GFX}\"" "${LC}"
	check "loader.conf selects logo ${DV_GFX}" grep -q "^loader_logo=\"${DV_GFX}\"" "${LC}"
	check "boot menu title \"${DV_TITLE}\"" grep -qF "loader_menu_title=\"${DV_TITLE}\"" "${LC}"
else
	result FAIL "/boot/loader.conf is missing"
fi
GFX="${R}/boot/lua/gfx-${DV_GFX}.lua"
if [ -f "${GFX}" ]; then
	result PASS "artwork /boot/lua/gfx-${DV_GFX}.lua"
	_img="$(sed -n 's/^[[:space:]]*image = "\(.*\)",[[:space:]]*$/\1/p' "${GFX}" | head -n 1)"
	if [ -z "${_img}" ]; then
		result INFO "no boot image: graphical consoles show the text artwork"
	elif is_png "${R}${_img}"; then
		result PASS "boot image ${_img} is a PNG"
	else
		result FAIL "boot image ${_img} is missing or not a PNG"
	fi
else
	result FAIL "artwork /boot/lua/gfx-${DV_GFX}.lua is missing"
fi
for _old in brand-opnsense.lua logo-hourglass.lua gfx-opnsense.lua; do
	if [ -f "${R}/boot/lua/${_old}" ]; then
		result WARN "upstream artwork still installed: /boot/lua/${_old}"
	fi
done

# ---------------------------------------------------------------- kit 142
section "Kit 142: GUI libraries and agentic-attack signatures"
check "GUI: Bootstrap 3.4.1 carries the CVE-2024-6484/6485 and CVE-2025-1647 backports" grep -q "Could not sanitize CVE-2025-1647" "${R}/usr/local/opnsense/www/js/bootstrap.min.js"
check "GUI: moment is 2.30 or later (CVE-2022-24785, CVE-2022-31129)" sh -c '! grep -qE "\.version=\"2\.(2[0-9])\." "$1"' sh "${R}/usr/local/opnsense/www/js/moment-with-locales.min.js"
_ag="${R}/usr/local/share/durg/rules-library/agentic-attack-detections.rules"
if [ -f "${_ag}" ] || [ -f "${R}/usr/local/etc/suricata/rules/agentic-attack-detections.rules" ]; then
	[ -f "${_ag}" ] || _ag="${R}/usr/local/etc/suricata/rules/agentic-attack-detections.rules"
	check "IDS: agentic-attack rules (ThreatDefence v2.16.0): alert rules only, Low-confidence rules off" sh -c '
		[ "$(grep -cE "^alert[[:space:]]" "$1")" -ge 800 ] && grep -q "^#alert" "$1" \
		&& ! grep -E "^alert[[:space:]]" "$1" | grep -q "confidence Low[,;]" && ! grep -qE "^[[:space:]]*(drop|reject|pass)[[:space:]]" "$1"' sh "${_ag}"
	check "IDS: the agentic-attack rule set is listed in the rule manager (threatdefence-agentic.xml)" sh -c 'ls "$1"/usr/local/opnsense/scripts/suricata/metadata/rules/threatdefence-agentic.xml >/dev/null 2>&1' sh "${R}"
else
	result WARN "IDS: agentic-attack rules not in this image (BUNDLE_EXTRA_RULESETS without agentic)"
fi

# ---------------------------------------------------------------- kernel and loader
section "Kernel and loader"
KF="${R}/boot/kernel/kernel"
if [ -n "${DV_IDENT}" ]; then
	if [ "${MODE}" = "runtime" ]; then
		check "running kernel ident is ${DV_IDENT}" test "$(sysctl -n kern.ident 2>/dev/null)" = "${DV_IDENT}"
	fi
	if [ -f "${KF}" ]; then
		check "/boot/kernel/kernel has ident ${DV_IDENT}" has_line "${KF}" "${DV_IDENT}"
	else
		result FAIL "/boot/kernel/kernel is missing"
	fi
fi
if [ "${DV_BANNER}" != "off" ] && [ -f "${KF}" ]; then
	check "kernel banner shows \"${DV_TITLE}\"" has_str "${KF}" "${DV_TITLE}"
	if [ "${DV_BANNER}" = "replace" ]; then
		check "kernel banner has no FreeBSD trademark line" \
			lacks_str "${KF}" "registered trademark of The FreeBSD Foundation"
	fi
fi
if [ "${DV_LOADER_BANNER}" = "1" ]; then
	_seen=0
	for _l in loader.efi loader; do
		_lf="${R}/boot/${_l}"
		if [ ! -f "${_lf}" ]; then
			continue
		fi
		_seen=1
		check "/boot/${_l} identifies itself as ${DV_PRODUCT}/<arch>" has_str "${_lf}" "${DV_PRODUCT}/"
		if has_str "${_lf}" "FreeBSD/"; then
			result WARN "/boot/${_l} still contains the text FreeBSD/"
		fi
	done
	if [ "${_seen}" = "0" ]; then
		result FAIL "neither /boot/loader.efi nor /boot/loader found"
	fi
fi

# ---------------------------------------------------------------- firmware identity
section "Firmware identity"
VF="${R}/usr/local/opnsense/version/core"
if [ -f "${VF}" ]; then
	check "product name ${DV_PRODUCT}" \
		grep -qE "\"product_name\"[[:space:]]*:[[:space:]]*\"${DV_PRODUCT}\"" "${VF}"
	check "core package ${DV_CORE_NAME}" \
		grep -qE "\"product_id\"[[:space:]]*:[[:space:]]*\"${DV_CORE_NAME}\"" "${VF}"
	_rest="$(grep -oiE '"[a-z_]+"[[:space:]]*:[[:space:]]*"[^"]*opnsense[^"]*"' "${VF}" | tr '\n' ' ')"
	if [ -n "${_rest}" ]; then
		result WARN "version file still names OPNsense: ${_rest}"
	fi
else
	result FAIL "/usr/local/opnsense/version/core is missing"
fi
check "legal notices /usr/local/opnsense/legal/LEGAL-NOTICES.txt" \
	test -s "${R}/usr/local/opnsense/legal/LEGAL-NOTICES.txt"

if [ -n "${DV_REPO_ID}" ]; then
	section "Package repository (boot line \"Writing firmware settings\")"
	RD="${R}/usr/local/etc/pkg/repos"
	check "repository definition ${DV_REPO_ID}.conf.sample" test -f "${RD}/${DV_REPO_ID}.conf.sample"
	check "upstream OPNsense.conf.sample is gone" test ! -e "${RD}/OPNsense.conf.sample"
	check "no OPNsense.conf repository file" test ! -e "${RD}/OPNsense.conf"
	check "fingerprints directory ${DV_REPO_ID}" test -d "${R}/usr/local/etc/pkg/fingerprints/${DV_REPO_ID}"
	OU="${R}/usr/local/sbin/opnsense-update"
	if [ -f "${OU}" ]; then
		check "opnsense-update uses repository ${DV_REPO_ID}" grep -qxF "PRODUCT=\"${DV_REPO_ID}\"" "${OU}"
	else
		result FAIL "/usr/local/sbin/opnsense-update is missing"
	fi
	if [ "${MODE}" = "runtime" ]; then
		check "active repository file ${DV_REPO_ID}.conf" test -f "${RD}/${DV_REPO_ID}.conf"
		check "pkg lists repository ${DV_REPO_ID}" \
			sh -c 'pkg -vv 2>/dev/null | grep -qE "^[[:space:]]*$1:"' sh "${DV_REPO_ID}"
	fi
fi
if [ -n "${DV_MIRROR}" ]; then
	_rf="${R}/usr/local/etc/pkg/repos/${DV_REPO_ID:-OPNsense}.conf.sample"
	_rx="${R}/usr/local/opnsense/mvc/app/models/OPNsense/Core/repositories/opnsense.xml"
	if [ -f "${_rf}" ]; then
		check "repository URL points to ${DV_MIRROR}" grep -qF "${DV_MIRROR}" "${_rf}"
	elif [ -f "${_rx}" ]; then
		# 26.x defines the repositories in this model file instead of a .conf.sample
		check "repository URL points to ${DV_MIRROR} (repositories/opnsense.xml)" grep -qF "${DV_MIRROR}" "${_rx}"
		check "no upstream pkg.opnsense.org URL left in repositories/opnsense.xml" \
			sh -c '! grep -q "pkg\.opnsense\.org" "$1"' sh "${_rx}"
	else
		result WARN "no repository definition found (neither ${_rf#${R}} nor ${_rx#${R}}) - mirror not checked"
	fi
fi

# ---------------------------------------------------------------- web GUI
section "Console banner"
_motd_ok=0
for _m in "${R}/usr/local/opnsense/service/templates/OPNsense/Auth/motd" "${R}/usr/local/opnsense/service/templates/OPNsense/Auth/motd.in"; do
	if [ -f "${_m}" ]; then
		_motd_ok=1
		check "console banner ${_m#${R}} has no upstream links" \
			lacks 'opnsense\.org|github\.com/opnsense|reddit\.com/r/opnsense' "${_m}"
		if grep -vE '\{[%{#]' "${_m}" | grep -q 'OPNsense'; then
			result FAIL "console banner ${_m#${R}} still names OPNsense:"
			grep -vE '\{[%{#]' "${_m}" | grep 'OPNsense' | sed 's/^/      /' | tee -a "${OUT}"
		else
			result PASS "console banner ${_m#${R}} does not name OPNsense"
		fi
		if grep -q 'Hello, this is' "${_m}"; then
			check "console banner greets with \"Hello, this is ${DV_PRODUCT}\" (no version)" \
				grep -qE "Hello, this is ${DV_PRODUCT}[[:space:]]*[|]?[[:space:]]*\$" "${_m}"
		fi
	fi
done
if [ "${MODE}" = "runtime" ]; then
	for _m in /var/run/motd /etc/motd /etc/motd.template; do
		if [ -f "${_m}" ]; then
			check "${_m} does not name OPNsense" lacks 'OPNsense' "${_m}"
		fi
	done
fi
if [ "${_motd_ok}" = "0" ]; then
	result WARN "console banner template not found"
fi

section "Web GUI menu and links"
MX="${R}/usr/local/opnsense/mvc/app/models/OPNsense/Core/Menu/Menu.xml"
if [ -f "${MX}" ]; then
	if [ "${DV_LOCAL_HELP}" = "1" ]; then
		check "Help menu opens the local manual ${HELP_URL}" grep -qF "url=\"${HELP_URL}\"" "${MX}"
		check "no Help entry points to an external web site" lacks 'IsExternal="Y"[^>]*url="https?://|url="https?://[^"]*"[^>]*IsExternal="Y"' "${MX}"
	elif [ "${DV_REMOVE_HELP}" = "1" ]; then
		check "no Help menu (Documentation / User Forum / Commercial Support)" lacks '<Help[[:space:]/>]' "${MX}"
	fi
	if [ "${DV_REMOVE_LICENSE}" = "1" ]; then
		check "no License menu entry" lacks '/ui/core/license' "${MX}"
	fi
else
	result FAIL "core Menu.xml is missing"
fi
_dn="durg.inter""nal"   # written in two parts so this file does not match its own check
_int="$(grep -rIli 'durg\.inter[n]al' "${R}/usr/local/opnsense" "${R}/usr/local/www" "${R}/usr/local/etc" 2>/dev/null \
	| head -n 5 | tr '\n' ' ')"
if [ -z "${_int}" ]; then
	result PASS "no ${_dn} link in the product files"
else
	result FAIL "${_dn} referenced in: ${_int}"
fi
if [ "${MODE}" = "runtime" ] && [ -f /conf/config.xml ] && grep -qi 'durg\.inter[n]al' /conf/config.xml; then
	result WARN "${_dn} appears in /conf/config.xml (a setting made on this firewall)"
fi
if [ "${DV_LOCAL_HELP}" = "1" ]; then
	check "local manual ${HELP_URL} is installed" grep -q 'name="durg-help"' "${R}/usr/local/www${HELP_URL}"
	_doc="$(grep -rlE 'https?://(docs\.|forum\.|www\.)?opnsense\.org' --include='*.volt' --include='*.xml' --include='*.php' \
		"${R}/usr/local/opnsense/mvc/app/views" "${R}/usr/local/opnsense/mvc/app/controllers" "${R}/usr/local/www" 2>/dev/null \
		| head -n 5 | tr '\n' ' ')"
	if [ -z "${_doc}" ]; then
		result PASS "pages and forms link no upstream documentation, forum or website"
	else
		result FAIL "upstream documentation links remain in: ${_doc}"
	fi
fi

# ---------------------------------------------------------------- login page
if [ "${DV_LOGIN}" = "1" ]; then
	section "Login page (brand board)"
	CSS="${R}/usr/local/www${WEBDIR}/login.css"
	AG="${R}/usr/local/www/authgui.inc"
	if [ ! -f "${AG}" ]; then
		AG="${R}/usr/local/etc/inc/authgui.inc"
	fi
	if [ -f "${CSS}" ]; then
		check "login.css uses the brand colours ${BRAND_COLOURS}" has_all_colours "${CSS}"
		check "login.css styles the brand panel" grep -q '\.durg-login-brand' "${CSS}"
	else
		result FAIL "${WEBDIR}/login.css is missing"
	fi
	if [ -f "${AG}" ]; then
		check "login page loads ${WEBDIR}/login.css" grep -qF "${WEBDIR}/login.css" "${AG}"
		check "login page carries the brand panel" grep -q 'class="durg-login-brand"' "${AG}"
		_logo="$(sed -n 's#.*class="durg-login-brand__logo" src="\([^"]*\)".*#\1#p' "${AG}" | head -n 1)"
		if [ -z "${_logo}" ]; then
			result INFO "brand panel without logo image"
		elif is_png "${R}/usr/local/www${_logo}" || grep -qs '<svg' "${R}/usr/local/www${_logo}"; then
			result PASS "brand panel logo ${_logo}"
		else
			result FAIL "brand panel logo ${_logo} is missing or not a PNG/SVG"
		fi
	else
		result FAIL "authgui.inc is missing (/usr/local/www or /usr/local/etc/inc)"
	fi
fi

# ---------------------------------------------------------------- crash reporter
section "Crash reporter"
CR="${R}/usr/local/www/crash_reporter.php"
if [ -f "${CR}" ]; then
	check "collector set to ${DV_CRASH_URL:-(empty: sending disabled)}" \
		grep -qF "define('DURG_CRASH_COLLECTOR', '${DV_CRASH_URL}')" "${CR}"
	check "crash reporter posts to DURG_CRASH_COLLECTOR" grep -qF 'curl_setopt($ch, CURLOPT_URL, DURG_CRASH_COLLECTOR);' "${CR}"
else
	result FAIL "/usr/local/www/crash_reporter.php is missing"
fi
_up="$(grep -rl 'crash\.opnsense\.org' "${R}/usr/local/www" "${R}/usr/local/opnsense" "${R}/usr/local/etc" 2>/dev/null \
	| head -n 5 | tr '\n' ' ')"
if [ -z "${_up}" ]; then
	result PASS "no reference to the upstream crash server"
else
	result FAIL "upstream crash server referenced in: ${_up}"
fi
if [ "${MODE}" = "runtime" ] && [ -n "${DV_CRASH_URL}" ]; then
	_ch="$(printf '%s' "${DV_CRASH_URL}" | sed -E 's#^https://([^/:]+).*#\1#')"
	check_warn "collector host ${_ch} resolves" getent hosts "${_ch}"
fi

# ---------------------------------------------------------------- installer
section "Installer"
_ilist="${WORK}/installer-files"
: > "${_ilist}"
if [ -n "${DV_INSTALLER_FILES}" ] && [ -s "${DV_INSTALLER_FILES}" ]; then
	sed -e '/\/$/d' -e "s#^#${R}/#" "${DV_INSTALLER_FILES}" > "${_ilist}"
elif [ -d "${R}/usr/libexec/bsdinstall" ]; then
	find "${R}/usr/libexec/bsdinstall" -type f > "${_ilist}"
fi
if [ -s "${_ilist}" ]; then
	brand_scan "${_ilist}" > "${WORK}/installer-hits"
	filtered "${WORK}/installer-hits" > "${WORK}/installer-left"
	if [ -s "${WORK}/installer-left" ]; then
		result FAIL "installer still shows OPNsense ($(wc -l < "${WORK}/installer-left" | tr -d ' ') line(s)):"
		head -n 10 "${WORK}/installer-left" | sed "s#^${R}##; s#^#      #" | tee -a "${OUT}"
	else
		result PASS "installer files contain no user-visible OPNsense text ($(wc -l < "${_ilist}" | tr -d ' ') file(s))"
	fi
else
	result WARN "no installer files found to check"
fi
# kit .49: the installer sets OSNAME, so bsdinstall's own screens (keymap ...) do not say "FreeBSD Installer"
# the product installer's main script (the only one that sets BSDINSTALL_KEYMAP_DONE), not FreeBSD's own "auto"
_imain="$(xargs grep -l 'BSDINSTALL_KEYMAP_DONE=1' < "${_ilist}" 2>/dev/null | head -n 1)"
if [ -n "${_imain}" ]; then
	check "installer sets the product name for every bsdinstall screen (${_imain#${R}})" grep -q '^export OSNAME="' "${_imain}"
fi

# ---------------------------------------------------------------- remaining strings
if [ "${DV_STRINGS}" = "1" ]; then
	section "User-visible OPNsense words in product files"
	_plist="${WORK}/product-files"
	: > "${_plist}"
	if [ "${MODE}" = "runtime" ]; then
		pkg query '%Fp' "${DV_CORE_NAME}" > "${_plist}" 2>/dev/null
		if [ "${DV_STRINGS_SCOPE}" = "all" ]; then
			pkg query -g '%Fp' 'os-*' >> "${_plist}" 2>/dev/null
		fi
	elif [ -n "${DV_PRODUCT_FILES}" ] && [ -s "${DV_PRODUCT_FILES}" ]; then
		sed -e '/\/$/d' -e "s#^#${R}/#" "${DV_PRODUCT_FILES}" > "${_plist}"
	else
		find "${R}/usr/local/opnsense/mvc" "${R}/usr/local/opnsense/scripts" "${R}/usr/local/www" \
			"${R}/usr/local/etc/inc" "${R}/usr/local/sbin" -type f 2>/dev/null > "${_plist}"
		result INFO "no package file list: scanning the core directories instead"
	fi
	_dmg="$(tr '\n' '\0' < "${_plist}" | xargs -0 grep -nHE -e "->${DV_PRODUCT}" -e "${DV_PRODUCT}\?->" \
		-e "::${DV_PRODUCT}" -e "${DV_PRODUCT}::" 2>/dev/null | head -n 5)"
	if [ -n "${_dmg}" ]; then
		result FAIL "program code was changed by the string replacement:"
		printf '%s\n' "${_dmg}" | sed "s#^${R}##; s#^#      #" | tee -a "${OUT}"
	else
		result PASS "no program code changed by the string replacement"
	fi
	brand_scan "${_plist}" > "${WORK}/strings-hits"
	filtered "${WORK}/strings-hits" > "${WORK}/strings-left"
	if [ -s "${WORK}/strings-left" ]; then
		result FAIL "user-visible OPNsense words remain ($(wc -l < "${WORK}/strings-left" | tr -d ' ') line(s)):"
		head -n 15 "${WORK}/strings-left" | sed "s#^${R}##; s#^#      #" | tee -a "${OUT}"
	else
		result PASS "no user-visible OPNsense words in $(wc -l < "${_plist}" | tr -d ' ') product file(s)"
	fi
	# Model XMLs are excluded from the brand scan above (they hold config keys and
	# namespaces), but the HA "Sync compatibility" dropdown labels are visible text.
	_hasync="${R}/usr/local/opnsense/mvc/app/models/OPNsense/Core/Hasync.xml"
	if [ -f "${_hasync}" ]; then
		check "HA sync compatibility labels do not show OPNsense" lacks '>OPNsense ' "${_hasync}"
		check "HA sync compatibility labels rebranded to ${DV_PRODUCT}" grep -qF ">${DV_PRODUCT} 26.7 or above<" "${_hasync}"
	fi
	_deflt="${R}/usr/local/opnsense/mvc/app/views/layouts/default.volt"
	if [ -f "${_deflt}" ]; then
		check "window-title fallback does not default to OPNsense" lacks 'default\("OPNsense"\)' "${_deflt}"
	fi
fi

# ---------------------------------------------------------------- deep packet inspection
if [ "${DV_DPI}" = "1" ] || [ -n "${DV_SURICATA_MIN}" ] || [ "${DV_NTOPNG}" = "1" ] || [ "${DV_NDPI}" = "1" ]; then
	section "Deep packet inspection (Suricata)"
	DX="${R}/usr/local/opnsense/scripts/suricata/metadata/rules/durg-appcontrol.xml"
	if [ "${DV_DPI}" = "1" ]; then
		if [ -f "${DX}" ]; then
			_durl="$(sed -n 's#.*<location url="\([^"]*\)".*#\1#p' "${DX}" | head -n 1)"
			result PASS "ruleset durg/app-control registered (${_durl}durg-appcontrol.rules)"
			if [ -n "${DV_DPI_RULES_URL}" ]; then
				check "ruleset URL is ${DV_DPI_RULES_URL}" test "${_durl}" = "${DV_DPI_RULES_URL}"
			fi
			if [ "${MODE}" = "runtime" ] && [ -n "${_durl}" ]; then
				check_warn "ruleset can be downloaded from ${_durl}durg-appcontrol.rules" \
					sh -c 'fetch -q -T 15 -o "$1" "$2" && grep -q "sid:196" "$1"' sh "${WORK}/dpi.rules" "${_durl}durg-appcontrol.rules"
			fi
		else
			result FAIL "ruleset durg/app-control is not registered (durg-appcontrol.xml missing)"
		fi
	fi
	if [ -n "${DV_SURICATA_MIN}" ]; then
		if [ "${MODE}" = "runtime" ]; then
			_sv="$(suricata -V 2>/dev/null | sed -n 's/.*version \([0-9][0-9.]*\).*/\1/p' | head -n 1)"
		else
			_sv="${DV_SURICATA_VERSION}"
		fi
		if [ -z "${_sv}" ]; then
			result WARN "Suricata version unknown (minimum ${DV_SURICATA_MIN})"
		elif version_ge "${_sv}" "${DV_SURICATA_MIN}"; then
			result PASS "Suricata ${_sv} (minimum ${DV_SURICATA_MIN})"
		else
			result FAIL "Suricata ${_sv} is older than ${DV_SURICATA_MIN}"
		fi
	fi
	if [ "${DV_NDPI}" = "1" ]; then
		check "nDPI plugin /usr/local/lib/suricata/ndpi.so installed" test -f "${R}/usr/local/lib/suricata/ndpi.so"
		check "suricata.yaml template loads the nDPI plugin" \
			grep -qF '/usr/local/lib/suricata/ndpi.so' "${R}/usr/local/opnsense/service/templates/OPNsense/IDS/suricata.yaml"
		if [ -f "${DX}" ]; then
			check "ruleset durg/ndpi-apps registered" grep -qF 'durg-ndpi.rules' "${DX}"
		fi
		check "legal notices credit nDPI and ntop" \
			grep -q 'nDPI(R) - Copyright (C) ntop' "${R}/usr/local/opnsense/legal/LEGAL-NOTICES.txt"
		if [ "${MODE}" = "runtime" ]; then
			if [ -f /usr/local/etc/suricata/suricata.yaml ]; then
				check_warn "active suricata.yaml loads the nDPI plugin" grep -qF 'ndpi.so' /usr/local/etc/suricata/suricata.yaml
				check_warn "Suricata knows the ndpi-protocol keyword" \
					sh -c 'suricata -c /usr/local/etc/suricata/suricata.yaml --list-keywords=ndpi-protocol 2>&1 | grep -qi "ndpi-protocol"'
			fi
			_nfail="$(cat /var/log/suricata/*.log 2>/dev/null | grep -c 'failure parsing nDPI' || true)"
			if [ "${_nfail:-0}" -gt 0 ]; then
				result WARN "Suricata log: ${_nfail} nDPI rule(s) with unknown protocol names"
			fi
		fi
	fi
	if [ "${MODE}" = "runtime" ]; then
		check_warn "netmap is available for inline IPS mode" sysctl -n dev.netmap.admode
	fi
	if [ "${DV_NTOPNG}" = "1" ]; then
		if [ "${MODE}" = "runtime" ]; then
			check "ntopng plugin installed" pkg info -e os-ntopng
		else
			check "ntopng is in the image" test -x "${R}/usr/local/bin/ntopng"
		fi
	fi
fi

# ---------------------------------------------------------------- firmware page, IDS, dashboard
section "Firmware page, IDS rulesets and dashboard"
_fw="${R}/usr/local/opnsense/scripts/firmware/query.sh"
_lr="${DV_LIST_REPO:-${DV_REPO_ID}}"
if [ -n "${_lr}" ] && [ -f "${_fw}" ]; then
	check "base and kernel sets listed in repository ${_lr}" grep -qx "REPO=\"${_lr}\"" "${_fw}"
	check "plugins from ${_lr} get their support tier" \
		grep -qF "'${_lr}', 'SunnyValley'" "${R}/usr/local/opnsense/mvc/app/controllers/OPNsense/Core/Api/FirmwareController.php"
	if [ "${DV_FIRMWARE_PAGE}" != "off" ]; then
		check "no third-party warning for ${_lr} plugins" \
			grep -qF "data('repository') !== '${_lr}'" "${R}/usr/local/opnsense/mvc/app/views/OPNsense/Core/firmware.volt"
	fi
fi
_mn="${R}/usr/local/opnsense/mvc/app/models/OPNsense/Core/Menu/Menu.xml"
_vw="${R}/usr/local/opnsense/mvc/app/views/OPNsense/Core/firmware.volt"
if [ "${DV_FIRMWARE_PAGE}" != "off" ]; then
	check "package names and comments shown with the product name" grep -q 'durg_display_name(row' "${_vw}"
fi
case "${DV_FIRMWARE_PAGE}" in
plugins)
	check "Firmware menu lists only Plugins and Packages" \
		test "$(grep -c 'ui/core/firmware#' "${_mn}")" = "2" -a "$(grep -cE 'firmware#(plugins|packages)"' "${_mn}")" = "2"
	check "Firmware page has no Status, Settings or Changelog tab" lacks '<li id="(statustab|settingstab|changelogtab)"' "${_vw}"
	check "Firmware page opens on Plugins" grep -qF '<li id="plugintab" class="active">' "${_vw}"
	_fa="${R}/usr/local/opnsense/mvc/app/controllers/OPNsense/Core/Api/FirmwareController.php"
	check "firmware settings (mirror) cannot be changed through the API" grep -q 'fixed in this edition' "${_fa}"
	check "firmware API refuses update check, update and upgrade" \
		test "$(grep -c 'installed from the console in this edition' "${_fa}")" = "3"
	check "Firmware page has no Update/Upgrade buttons" lacks 'id="upgrade(_maj)?">' "${_vw}"
	check "Firmware page starts no update check from #checkupdate" lacks "hash == '#checkupdate'" "${_vw}"
	;;
off)
	check "System: Firmware is not in the menu" lacks 'ui/core/firmware' "${_mn}"
	check "System: Firmware page removed" \
		test ! -e "${R}/usr/local/opnsense/mvc/app/controllers/OPNsense/Core/FirmwareController.php"
	;;
esac
if [ "${DV_FIRMWARE_PAGE}" != "full" ]; then
	check "dashboard System Information has no Updates link" \
		lacks 'firmware#checkupdate' "${R}/usr/local/opnsense/www/js/widgets/SystemInformation.js"
fi
if [ -n "${DV_CERT_SUBJECT}" ]; then
	_wgi="${R}/usr/local/etc/inc/plugins.inc.d/webgui.inc"
	check "web GUI certificate subject ${DV_CERT_SUBJECT}" grep -qF -- "${DV_CERT_SUBJECT}OU=" "${_wgi}"
	check "web GUI certificate no longer names Middelharnis (NL)" lacks 'Middelharnis' "${_wgi}"
	_cc="$(printf '%s' "${DV_CERT_SUBJECT}" | sed -n 's#^/C=\([A-Z][A-Z]\)/.*#\1#p')"
	check "System: Trust certificates default to country ${_cc}" \
		grep -q "<Default>${_cc}</Default>" "${R}/usr/local/opnsense/mvc/app/models/OPNsense/Trust/Cert.xml"
fi
_ids="${R}/usr/local/opnsense/scripts/suricata/metadata/rules/opnsense.xml"
if [ -f "${_ids}" ]; then
	check "IDS App-detect rulesets listed as ${DV_PRODUCT}-App-detect" grep -qF "prefix=\"${DV_PRODUCT}-App-detect\"" "${_ids}"
fi
if [ -n "${DV_FW_LABEL}" ]; then
	check "boot firmware label is ${DV_FW_LABEL}" \
		test -f "${R}/usr/local/opnsense/scripts/firmware/repos/${DV_FW_LABEL}.php"
	check "boot firmware label no longer OPNsense" \
		test ! -f "${R}/usr/local/opnsense/scripts/firmware/repos/OPNsense.php"
fi
if [ -n "${DV_THEME}" ]; then
	_tr="${R}/usr/local/opnsense/www/themes"
	for _suf in "" "-dark" "-auto"; do
		check "theme ${DV_THEME}${_suf} present" test -d "${_tr}/${DV_THEME}${_suf}"
		check "theme opnsense${_suf} removed" test ! -d "${_tr}/opnsense${_suf}"
	done
	if [ -f "${_tr}/${DV_THEME}/build/css/main.css" ]; then
		check "theme CSS no longer points at themes/opnsense" lacks 'themes/opnsense/' "${_tr}/${DV_THEME}/build/css/main.css"
	fi
fi
check "dashboard fetches no feed from opnsense.org" \
	lacks 'forum\.opnsense\.org' "${R}/usr/local/opnsense/mvc/app/controllers/OPNsense/Core/Api/DashboardController.php"
_repos="$(ls "${R}"/usr/local/etc/pkg/repos/* 2>/dev/null || true)"
if [ -n "${_repos}" ]; then
	if grep -lE 'pkg\.opnsense\.org|mirror[s]?\.opnsense\.org' ${_repos} > "${WORK}/repo-hits" 2>/dev/null; then
		result FAIL "package repositories point to an opnsense.org mirror: $(sed "s#${R}##" "${WORK}/repo-hits" | tr '\n' ' ')"
	else
		result PASS "package repositories name no opnsense.org mirror"
	fi
fi

# ---------------------------------------------------------------- physical access
section "Physical access (boot and console)"
if [ "${DV_CONSOLE_TIMEOUT}" != "0" ] && [ -n "${DV_CONSOLE_TIMEOUT}" ]; then
	_osh="${R}/usr/local/sbin/opnsense-shell"
	if [ -f "${_osh}" ]; then
		_cto_sec=$((DV_CONSOLE_TIMEOUT * 60))
		check "console menu prompt has an idle timeout (read -t ${_cto_sec}s)" \
			grep -qF "read -t ${_cto_sec} -p \"Enter an option: \" OPCODE" "${_osh}"
	else
		result WARN "${_osh#${R}} not found - console menu timeout not checked"
	fi
fi
if [ "${DV_BOOT_LOCKDOWN}" = "1" ]; then
	if [ -f "${LC}" ]; then
		# loader.conf: the last assignment wins
		_ad="$(grep -E '^autoboot_delay=' "${LC}" | tail -n 1 | cut -d'"' -f2)"
		if [ "${_ad}" = "-1" ]; then
			result PASS "boot cannot be interrupted (autoboot_delay=\"-1\")"
		else
			result FAIL "autoboot_delay is \"${_ad:-unset}\" in /boot/loader.conf (expected -1)"
		fi
		check "boot menu disabled (beastie_disable=\"YES\")" grep -qE '^beastie_disable="?YES"?' "${LC}"
		if [ "${DV_QUIET_BOOT}" = "1" ]; then
			check "kernel boot output muted (boot_mute=\"YES\")" grep -qE '^boot_mute="?YES"?' "${LC}"
		fi
	else
		result WARN "/boot/loader.conf not found"
	fi
fi
if [ "${DV_SINGLE_USER_PASSWORD}" = "1" ]; then
	if [ -f "${R}/etc/ttys" ]; then
		check "single-user mode asks for the root password (console insecure in /etc/ttys)" \
			grep -qE '^console[[:space:]].*[[:space:]]insecure[[:space:]]*$' "${R}/etc/ttys"
		check "root can still log in to the console menu (ttyv0 secure)" \
			grep -qE '^ttyv0[[:space:]].*[[:space:]]secure[[:space:]]*$' "${R}/etc/ttys"
		# kit .48: OPNsense rewrites /etc/ttys from this template at every boot
		_rcv="${R}/usr/local/etc/rc.subr.d/recover"
		if [ -f "${_rcv}" ]; then
			check "boot-time /etc/ttys template (rc.subr.d/recover) keeps the console insecure" \
				grep -qE '^console[[:space:]].*[[:space:]]insecure[[:space:]]*$' "${_rcv}"
			if [ "${DV_CIS}" = "1" ]; then check "boot-time master.passwd template (rc.subr.d/recover) has no toor" lacks '^toor:' "${_rcv}"; fi
		fi
	else
		result WARN "/etc/ttys not found"
	fi
fi

# ---------------------------------------------------------------- web GUI hardening
if [ "${DV_GUI_HEADERS}" = "1" ]; then
	section "Web GUI hardening"
	WG="${R}/usr/local/etc/inc/plugins.inc.d/webgui.inc"
	if [ -f "${WG}" ]; then
		check "lighttpd sends no server signature (server.tag empty)" grep -qE '^[[:space:]]*server\.tag = ""' "${WG}"
		for _h in X-Content-Type-Options X-Frame-Options Content-Security-Policy Referrer-Policy Permissions-Policy; do
			check "lighttpd configuration sets ${_h}" grep -qE "setenv\.set-response-header.*\"${_h}\"" "${WG}"
		done
		if [ "${DV_FORCE_HTTPS}" = "1" ]; then
			check "lighttpd forces the web GUI onto HTTPS (ignores a stored http protocol)" \
				grep -qF "DURG-FW: force the web GUI onto HTTPS" "${WG}"
			check "lighttpd sets the web GUI protocol to https" \
				grep -qE "protocol.\] = .https." "${WG}"
			check "lighttpd keeps the HTTP->HTTPS redirect (disablehttpredirect unset)" \
				grep -qE "unset\(.*disablehttpredirect" "${WG}"
		fi
		if [ "${DV_TLS_MIN_12}" = "1" ]; then
			check "lighttpd TLS floor pinned to >= TLS 1.2 for custom cipher lists" \
				grep -qF "'TLSv1.3' : 'TLSv1.2'" "${WG}"
			check "lighttpd no longer sets a TLS 1.0 floor (weak tlsminproto removed)" \
				lacks "'TLSv1\.3' : 'TLSv1';" "${WG}"
			if [ "${DV_TLS_POLICY}" = "modern" ]; then
				check "lighttpd default TLS branch is TLS 1.3 only (policy modern)" \
					grep -qF '"MinProtocol" => "TLSv1.3"' "${WG}"
			else
				check "lighttpd default TLS branch keeps MinProtocol TLSv1.2" \
					grep -qF '"MinProtocol" => "TLSv1.2"' "${WG}"
			fi
			check "lighttpd never sets MinProtocol below TLS 1.2" \
				lacks '"MinProtocol" => "TLSv1"' "${WG}"
		fi
		if [ -n "${DV_TLS_POLICY}" ] && [ "${DV_TLS_POLICY}" != "upstream" ]; then
			check "TLS policy ${DV_TLS_POLICY} is marked in the lighttpd configuration" \
				grep -qF "DURG-FW: TLS policy ${DV_TLS_POLICY}" "${WG}"
			check "TLS policy: the server chooses the cipher (ServerPreference)" \
				grep -qF '"Options" => "ServerPreference,-KTLS"' "${WG}"
			check "TLS policy: a curve list is set (Groups)" grep -qF '"Groups" => ' "${WG}"
			check "TLS policy: no CBC, 3DES, RC4 or SHA-1 suites are offered by the default branch" \
				sh -c '! sed -n "/DURG-FW: TLS policy/,/^)/p" "$1" | grep -qiE "[:\"](CBC|3DES|RC4|SHA1|AES256\+EECDH)"' sh "${WG}"
		fi
		if [ "${DV_WPAD_DISABLE}" = "1" ]; then
			check "lighttpd denies the WPAD/PAC file (/wpad.dat not served)" \
				grep -qF "DURG-FW: deny WPAD/PAC proxy auto-config" "${WG}"
			check "lighttpd url.access-deny lists wpad.dat" \
				grep -qE 'url\.access-deny.*wpad\.dat' "${WG}"
			check "lighttpd url.access-deny still denies .inc / .core (list extended, not overridden)" \
				grep -qE 'url\.access-deny.*"\.inc"' "${WG}"
		fi
	else
		result FAIL "${WG#${R}} not found"
	fi
	PI="${R}/usr/local/etc/php/99-durg-hardening.ini"
	check "PHP hides its version (expose_php = Off)" grep -qE '^expose_php = Off' "${PI}"
	check "PHP session cookies are HttpOnly" grep -qE '^session\.cookie_httponly = 1' "${PI}"
	if [ "${MODE}" = "runtime" ]; then
		if command -v curl >/dev/null 2>&1 && curl -skI --max-time 10 https://127.0.0.1/ > "${WORK}/headers" 2>/dev/null; then
			tr -d '\r' < "${WORK}/headers" > "${WORK}/headers.txt"
			check "web GUI response has no Server header" lacks '^[Ss]erver:' "${WORK}/headers.txt"
			check "web GUI response has no X-Powered-By header" lacks '^[Xx]-[Pp]owered-[Bb]y:' "${WORK}/headers.txt"
			for _h in X-Content-Type-Options X-Frame-Options Content-Security-Policy; do
				check "web GUI response carries ${_h}" grep -qi "^${_h}:" "${WORK}/headers.txt"
			done
		else
			result WARN "could not fetch https://127.0.0.1/ to check the response headers"
		fi
			# WPAD/PAC must not be served when WPAD_DISABLE is on
			if [ "${DV_WPAD_DISABLE}" = "1" ] && command -v curl >/dev/null 2>&1; then
				_wc="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 https://127.0.0.1/wpad.dat 2>/dev/null || echo 000)"
				if [ "${_wc}" = "000" ]; then
					result WARN "could not reach https://127.0.0.1/wpad.dat to confirm it is denied"
				else
					check "web GUI does not serve /wpad.dat (HTTP ${_wc}; expect 403/404)" test "${_wc}" != "200"
				fi
			fi
			# live protocol negotiation: weak versions must be refused, strong accepted
			if [ "${DV_TLS_MIN_12}" = "1" ] && command -v openssl >/dev/null 2>&1; then
				_oshelp="$(openssl s_client -help 2>&1)"
				_osup() { printf '%s' "${_oshelp}" | grep -q -- "-$1"; }
				_oconn() { echo | openssl s_client -connect 127.0.0.1:443 "-$1" >/dev/null 2>&1; }
				for _wp in ssl3 tls1 tls1_1; do
					if _osup "${_wp}"; then
						check "web GUI refuses ${_wp} (weak protocol rejected)" \
							sh -c "! { echo | openssl s_client -connect 127.0.0.1:443 -${_wp} >/dev/null 2>&1; }"
					fi
				done
				for _sp in tls1_2 tls1_3; do
					if _osup "${_sp}"; then
						if [ "${_sp}" = "tls1_2" ] && [ "${DV_TLS_POLICY}" = "modern" ]; then
							check "web GUI refuses tls1_2 (policy modern is TLS 1.3 only)" \
								sh -c "! { echo | openssl s_client -connect 127.0.0.1:443 -tls1_2 >/dev/null 2>&1; }"
						else
							check "web GUI accepts ${_sp} (strong protocol)" _oconn "${_sp}"
						fi
					fi
				done
				if [ -n "${DV_TLS_POLICY}" ] && [ "${DV_TLS_POLICY}" != "upstream" ] && _osup "tls1_2" && [ "${DV_TLS_POLICY}" != "modern" ]; then
					check "web GUI refuses a CBC-only TLS 1.2 client (AES128-SHA)" \
						sh -c "! { echo | openssl s_client -connect 127.0.0.1:443 -tls1_2 -cipher AES128-SHA >/dev/null 2>&1; }"
				fi
				if [ "${DV_TLS_POLICY}" = "nist" ] && _osup "groups"; then
					check "web GUI refuses an X25519-only client (policy nist)" \
						sh -c "! { echo | openssl s_client -connect 127.0.0.1:443 -groups X25519 >/dev/null 2>&1; }"
				fi
			fi
	fi
fi

# ---------------------------------------------------------------- proxy WPAD / PAC branding
if [ "${DV_WPAD}" = "1" ]; then
	section "Proxy WPAD / PAC branding"
	# Served unauthenticated at /wpad.dat when the Web Proxy + WPAD are enabled.
	# The installed template keeps the OPNsense.proxy.* Jinja namespace (that is
	# internal, not a brand leak); only the human-readable comment must be clean.
	_wpad_found=0
	for _p in \
		"${R}/usr/local/opnsense/service/templates/OPNsense/Proxy/wpad.dat" \
		"${R}/usr/local/www/wpad.dat"; do
		[ -f "${_p}" ] || continue
		_wpad_found=1
		check "${_p#${R}} PAC comment does not disclose OPNsense" \
			lacks 'created via OPNsense' "${_p}"
		check "${_p#${R}} PAC comment rebranded to ${DV_PRODUCT}" \
			grep -qF "created via ${DV_PRODUCT}" "${_p}"
	done
	[ "${_wpad_found}" = "1" ] || result WARN "no wpad.dat template/file present (proxy plugin not installed) - WPAD check skipped"
fi

# ---------------------------------------------------------------- admin password hashing
if [ "${DV_PW_HASH_COST}" != "11" ] && [ "${DV_PW_COMPLIANCE}" != "1" ]; then
	section "Admin password hashing (bcrypt cost)"
	_pw_found=0
	for _pf in \
		"${R}/usr/local/opnsense/mvc/app/models/OPNsense/Auth/User.php" \
		"${R}/usr/local/etc/inc/auth.inc"; do
		[ -f "${_pf}" ] || continue
		_pw_found=1
		check "${_pf#${R}} hashes at bcrypt cost ${DV_PW_HASH_COST}" \
			grep -qF "PASSWORD_BCRYPT, [ 'cost' => ${DV_PW_HASH_COST} ]" "${_pf}"
		check "${_pf#${R}} no longer hashes at the default cost 11" \
			lacks "PASSWORD_BCRYPT, \[ 'cost' => 11 \]" "${_pf}"
	done
	[ "${_pw_found}" = "1" ] || result WARN "admin password hashing files not found - cost check skipped"
fi

# ---------------------------------------------------------------- GUI language (English only)
if [ "${DV_ENGLISH_ONLY}" = "1" ]; then
	section "GUI language (English only)"
	_sinc="${R}/usr/local/etc/inc/system.inc"
	if [ -f "${_sinc}" ]; then
		check "get_locale_list() restricted to English (DURG-FW)" \
			grep -qF "DURG-FW: English is the only GUI language" "${_sinc}"
	else
		result WARN "${_sinc#${R}} not found - GUI language restriction not checked"
	fi
fi

# ---------------------------------------------------------------- ASLR / exploit mitigations (kit .44)
if [ "${DV_HARDENING}" = "1" ] || [ "${DV_ASLR_AUDIT}" = "1" ]; then
	section "ASLR and exploit mitigations"
	if [ "${DV_HARDENING}" = "1" ]; then
		_bh="${R}/usr/local/etc/rc.syshook.d/early/05-durg-baseline"
		if [ -f "${_bh}" ]; then
			check "boot baseline sets kern.elf64.aslr.enable 1" grep -qx 'kern.elf64.aslr.enable 1' "${_bh}"
			check "boot baseline sets kern.elf64.aslr.pie_enable 1" grep -qx 'kern.elf64.aslr.pie_enable 1' "${_bh}"
			check "boot baseline sets security.bsd.stack_guard_page 1" grep -qx 'security.bsd.stack_guard_page 1' "${_bh}"
			check "boot baseline sets security.bsd.map_at_zero 0" grep -qx 'security.bsd.map_at_zero 0' "${_bh}"
		else
			result WARN "${_bh#${R}} not found - ASLR settings not checked"
		fi
		if [ "${MODE}" = "runtime" ] && command -v sysctl >/dev/null 2>&1; then
			check "kernel: kern.elf64.aslr.enable is 1" test "$(sysctl -n kern.elf64.aslr.enable 2>/dev/null)" = 1
			check "kernel: kern.elf64.aslr.pie_enable is 1" test "$(sysctl -n kern.elf64.aslr.pie_enable 2>/dev/null)" = 1
			if command -v procstat >/dev/null 2>&1; then
				# the shell is PIE; a new shell process must start at a new address now and then
				_p1="$(/bin/sh -c 'procstat -v $$ 2>/dev/null | sed -n 2p | awk "{print \$2}"')"
				_p2="$(/bin/sh -c 'procstat -v $$ 2>/dev/null | sed -n 2p | awk "{print \$2}"')"
				_p3="$(/bin/sh -c 'procstat -v $$ 2>/dev/null | sed -n 2p | awk "{print \$2}"')"
				if [ -z "${_p1}" ] || [ -z "${_p2}" ] || [ -z "${_p3}" ]; then
					result WARN "could not read process maps with procstat - randomisation not observed"
				else
					check_warn "a new /bin/sh starts at a different address on repeated runs (ASLR effective)" \
						sh -c '[ "$0" != "$1" ] || [ "$1" != "$2" ] || [ "$0" != "$2" ]' "${_p1}" "${_p2}" "${_p3}"
				fi
			fi
		fi
	fi
	if [ "${DV_ASLR_AUDIT}" = "1" ]; then
		_atool="${R}/usr/local/opnsense/scripts/durg/aslr-audit.sh"
		check "ASLR audit tool is shipped" test -x "${_atool}"
		if [ -x "${_atool}" ]; then
			if command -v readelf >/dev/null 2>&1; then
				_arep="${WORK}/aslr-audit.txt"
				sh "${_atool}" -r "${R:-/}" -q > "${_arep}" 2>&1; _arc=$?
				if [ "${_arc}" = 2 ]; then
					result WARN "ASLR audit could not run: $(tail -n 1 "${_arep}")"
				else
					result INFO "$(sed -n 's/^Programs checked : /programs: /p' "${_arep}")"
					_abad="$(sed -n 's/^Exposed programs : .* found, \([0-9]*\) not GOOD.*/\1/p' "${_arep}")"
					check_warn "network-facing programs are all PIE + RELRO + BIND_NOW + NX (${_abad:-?} are not; run the tool for the list)" test "${_abad}" = 0
				fi
			else
				result WARN "readelf not found - programs not audited"
			fi
		fi
	fi
fi

# ---------------------------------------------------------------- language catalogs (kit .43)
if [ "${DV_PRUNE_LANG}" = "1" ]; then
	section "Language catalogs (English only)"
	_ld="${R}/usr/local/share/locale"
	if [ -d "${_ld}" ]; then
		_left="$(ls -1 "${_ld}" 2>/dev/null | grep -E '^[a-z]{2,3}(_[A-Za-z]{2,4})?([@.][A-Za-z0-9_-]+)*$' | grep -vE '^(en|en_.*|en@.*)$' | tr '\n' ' ')"
		check "no non-English translation catalog is installed" test -z "${_left}"
		[ -z "${_left}" ] || result INFO "still present: ${_left}"
	else
		result WARN "${_ld#${R}} not found here - language catalogs not checked"
	fi
fi

# ---------------------------------------------------------------- menu names (kit .42)
if [ "${DV_MENU_NAMES}" = "1" ]; then
	section "Menu names (en_US gettext catalog)"
	_mo="${R}/usr/local/share/locale/en_US/LC_MESSAGES/OPNsense.mo"
	if [ -z "${DV_MENU_PAIRS}" ]; then
		DV_MENU_PAIRS="Lobby|Command Center
Reporting|Telemetry and Reports
System|Appliance Management
Interfaces|Network Interfaces
Firewall|Security Policies
Services|Infrastructure Services
VPN|Secure Tunnels (VPN)
Power|Power Control"
	fi
	check "en_US catalog is installed" test -s "${_mo}"
	if [ -s "${_mo}" ]; then
		check "catalog is a gettext .mo file (magic number)" \
			sh -c '[ "$(head -c 4 "$0" | od -An -tx1 | tr -d " \n")" = "de120495" ] || [ "$(head -c 4 "$0" | od -An -tx1 | tr -d " \n")" = "950412de" ]' "${_mo}"
		_pf="${WORK}/menu-pairs"; printf '%s\n' "${DV_MENU_PAIRS}" > "${_pf}"
		while IFS='|' read -r _mi _ms; do
			[ -n "${_mi}" ] || continue
			check "menu '${_mi}' is shown as '${_ms}'" \
				sh -c 'grep -aqF -- "$1" "$0" && grep -aqF -- "$2" "$0"' "${_mo}" "${_mi}" "${_ms}"
		done < "${_pf}"
		if [ "${MODE}" = "runtime" ] && command -v php >/dev/null 2>&1; then
			_mi="${DV_MENU_PAIRS%%|*}"; _ms="$(printf '%s\n' "${DV_MENU_PAIRS}" | sed -n '1s/^[^|]*|//p')"
			_got="$(php -r 'putenv("LANG=en_US.UTF-8"); putenv("LANGUAGE=en_US.UTF-8"); putenv("LC_ALL=en_US.UTF-8"); setlocale(LC_ALL, "en_US.UTF-8"); textdomain("OPNsense"); bindtextdomain("OPNsense", "/usr/local/share/locale"); bind_textdomain_codeset("OPNsense", "en_US.UTF-8"); echo gettext($argv[1]);' "${_mi}" 2>/dev/null)"
			check_warn "PHP gettext (GUI locale calls) returns '${_ms}' for '${_mi}'" test "${_got}" = "${_ms}"
		fi
	fi
fi

# ---------------------------------------------------------------- DURG-FW theme (kit .37)
if [ "${DV_THEME_DURGFW}" = "1" ]; then
	section "DURG-FW theme (colours, font)"
	_tn="${DV_THEME:-opnsense}"
	_tr="${R}/usr/local/opnsense/www/themes"
	for _variant in light dark; do
		if [ "${_variant}" = "light" ]; then _vd="${_tr}/${_tn}"; _pc='1A5FE0'; _sb='0B2D5B'; else _vd="${_tr}/${_tn}-dark"; _pc='5B9BFF'; _sb='07101D'; fi
		_sd="${_vd}/assets/stylesheets"
		if [ -d "${_vd}" ]; then
			check "${_vd##*/}: colour map holds the DURG-FW primary #${_pc}" \
				grep -qE "^  brand-primary: #${_pc}," "${_sd}/config/colors.scss"
			check "${_vd##*/}: main.scss imports the DURG-FW overlay once" \
				sh -c '[ "$(grep -cxF "@import \"durgfw\";" "$0")" = 1 ]' "${_sd}/main.scss"
			check "${_vd##*/}: overlay file present" test -f "${_sd}/_durgfw.scss"
			for _css in main dashboard bootstrap-dialog opnsense-bootgrid durgfw-bootgrid; do
				[ -f "${_vd}/build/css/${_css}.css" ] || continue
				check "${_vd##*/}: ${_css}.css has no upstream brand colour (rebuilt)" \
					sh -c '! grep -qi c03e14 "$0"' "${_vd}/build/css/${_css}.css"
			done
			check "${_vd##*/}: main.css was compiled with the DURG-FW primary colour" \
				grep -qi "${_pc}" "${_vd}/build/css/main.css"
			if [ "${DV_THEME_LAYOUT}" = "1" ]; then
				check "${_vd##*/}: main.css carries the sidebar layout rules" \
					grep -qF '#navigation:not(.col-sidebar-left).page-side' "${_vd}/build/css/main.css"
				check "${_vd##*/}: sidebar colour is ${_sb}" grep -qi "${_sb}" "${_vd}/build/css/main.css"
			fi
			if [ "${DV_THEME_ICONS}" = "1" ]; then
				check "${_vd##*/}: main.css carries at least 100 icon masks" \
					sh -c '[ "$(grep -o "mask-image" "$0" | wc -l)" -ge 100 ]' "${_vd}/build/css/main.css"
				check "${_vd##*/}: icons are inline data (no network fetch)" \
					sh -c '! grep -qE "url\(\"?https?:" "$0"' "${_vd}/build/css/main.css"
				[ "${_variant}" = "light" ] && check_warn "icon licence installed" test -s "${_vd}/build/fonts/Icons/LICENSE.MaterialDesignIcons.txt"
			fi
			if [ "${DV_THEME_PATTERNS}" = "1" ]; then
				check "${_vd##*/}: main.css carries the breadcrumb and tab patterns" \
					grep -qF '.durg-breadcrumb' "${_vd}/build/css/main.css"
			fi
			if [ "${DV_THEME_FONT}" = "1" ]; then
				check "${_vd##*/}: main.css carries the Inter font rules" grep -q 'DURGInter' "${_vd}/build/css/main.css"
				check "${_vd##*/}: Inter font path points at themes/${_tn}" \
					grep -qF "/ui/themes/${_tn}/build/fonts/Inter/Inter-Regular.woff" "${_vd}/build/css/main.css"
			fi
		else
			result FAIL "theme folder ${_vd#${R}} not found"
		fi
	done
	if [ "${DV_THEME_PATTERNS}" = "1" ]; then
		_vol="${R}/usr/local/opnsense/mvc/app/views/layouts/default.volt"
		check "breadcrumb block is in default.volt (once)" \
			sh -c '[ "$(grep -c "durg-breadcrumb" "$0")" = 1 ]' "${_vol}"
		check "default.volt: Volt if/endif and for/endfor are balanced" \
			sh -c '[ "$(grep -o "{% *if " "$0" | wc -l)" = "$(grep -o "{% *endif *%}" "$0" | wc -l)" ] && [ "$(grep -o "{% *for " "$0" | wc -l)" = "$(grep -o "{% *endfor *%}" "$0" | wc -l)" ]' "${_vol}"
	fi
	if [ "${DV_THEME_FONT}" = "1" ]; then
		_fd="${_tr}/${_tn}/build/fonts/Inter"
		for _ff in Inter-Regular.woff Inter-SemiBold.woff Inter-Bold.woff LICENSE.Inter.txt; do
			check "font file ${_ff} installed" test -s "${_fd}/${_ff}"
		done
		check "font files are WOFF (magic wOFF)" sh -c '[ "$(head -c 4 "$0")" = "wOFF" ]' "${_fd}/Inter-Regular.woff"
		check_warn "Inter credit is in LEGAL-NOTICES.txt" \
			grep -qF "Inter - Copyright (c) 2016 The Inter Project Authors" "${R}/usr/local/opnsense/legal/LEGAL-NOTICES.txt"
		if [ "${MODE}" = "runtime" ] && command -v curl >/dev/null 2>&1; then
			_fc="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "https://127.0.0.1/ui/themes/${_tn}/build/fonts/Inter/Inter-Regular.woff" 2>/dev/null || echo 000)"
			if [ "${_fc}" = "000" ]; then
				result WARN "could not fetch the Inter font from the web GUI"
			else
				check "web GUI serves the Inter font (HTTP ${_fc})" test "${_fc}" = "200"
			fi
		fi
	fi
fi

# ---------------------------------------------------------------- upload surface (kit .45)
if [ "${DV_UPLOAD_SURFACE}" = "1" ]; then
	section "Upload surface: PHP and lighttpd settings"
	_upi="${R}/usr/local/opnsense/service/templates/OPNsense/WebGui/php.ini"
	_upw="${R}/usr/local/etc/inc/plugins.inc.d/webgui.inc"
	if [ -f "${_upi}" ]; then
		if grep -qE '^[[:space:]]*cgi\.fix_pathinfo[[:space:]]*=[[:space:]]*0' "${_upi}"; then
			result PASS "PHP cgi.fix_pathinfo = 0 (php-cgi does not guess the script from a longer path)"
		elif [ "${DV_PHP_PATHINFO_OFF}" = "1" ]; then
			result FAIL "PHP cgi.fix_pathinfo = 0 is missing from the GUI php.ini (GUI_PHP_PATHINFO_OFF=1)"
		else
			result WARN "PHP cgi.fix_pathinfo is not set (PHP default 1); set GUI_PHP_PATHINFO_OFF=1"
		fi
		check "PHP file_uploads is On only with a small max_file_uploads (<= 10)" \
			sh -c 'grep -qx "file_uploads = On" "$1" && n=$(sed -n "s/^max_file_uploads = //p" "$1") && [ "${n:-99}" -le 10 ]' sh "${_upi}"
		check "PHP allow_url_fopen is off" grep -qE '^allow_url_fopen = "?0"?' "${_upi}"
		check "PHP expose_php is off" grep -qiE '^expose_php = Off' "${_upi}"
		if grep -qiE '^display_errors[[:space:]]*=[[:space:]]*on' "${_upi}"; then
			if [ "${DV_DISPLAY_ERRORS}" = "0" ]; then
				result FAIL "PHP display_errors is on in the GUI php.ini (GUI_DISPLAY_ERRORS=0 wants it off)"
			else
				result WARN "PHP display_errors is on in the GUI php.ini (upstream default): an error page can show file paths; consider Off for production"
			fi
		elif grep -qiE '^display_errors[[:space:]]*=[[:space:]]*off' "${_upi}"; then
			result PASS "PHP display_errors is off in the GUI php.ini (errors go to the PHP error log)"
		fi
	else
		result FAIL "${_upi#${R}} not found"
	fi
	if [ -f "${_upw}" ]; then
		check "lighttpd runs PHP only for .php files (fastcgi.server maps \".php\" alone)" \
			sh -c 'grep -A3 "^fastcgi.server" "$1" | grep -q "\".php\"" && [ "$(grep -c "^fastcgi.server" "$1")" = "1" ]' sh "${_upw}"
		check "lighttpd directory listing is not enabled" \
			sh -c '! grep -qE "dir-listing\.activate[[:space:]]*=[[:space:]]*\"enable\"" "$1"' sh "${_upw}"
		check "lighttpd denies .inc and .core files (url.access-deny)" \
			sh -c 'grep "^url.access-deny" "$1" | grep -q "\.inc" && grep "^url.access-deny" "$1" | grep -q "\.core"' sh "${_upw}"
	else
		result FAIL "${_upw#${R}} not found"
	fi
	if [ "${MODE}" = "runtime" ] && command -v curl >/dev/null 2>&1; then
		_ls="$(curl -sk --max-time 10 https://127.0.0.1/ui/themes/ 2>/dev/null)"
		check "a directory under the web root is not listed (/ui/themes/)" sh -c '! printf "%s" "$1" | grep -qi "index of"' sh "${_ls}"
	fi
fi

# ---------------------------------------------------------------- web GUI input and redirect hardening (kit .36)
if [ "${DV_MAX_UPLOAD_MB}" != "0" ] || [ "${DV_HTTP_REDIRECT}" = "1" ] || [ "${DV_CAPTIVE_UPLOAD}" = "0" ]; then
	section "Web GUI input and redirect hardening"
	_wgi="${R}/usr/local/etc/inc/plugins.inc.d/webgui.inc"
	_pit="${R}/usr/local/opnsense/service/templates/OPNsense/WebGui/php.ini"
	_dsp="${R}/usr/local/opnsense/service/templates/OPNsense/Captiveportal/lighttpd-api-dispatcher.conf"
	_ctl="${R}/usr/local/opnsense/mvc/app/controllers/OPNsense/CaptivePortal/Api/TemplateController.php"
	if [ "${DV_MAX_UPLOAD_MB}" != "0" ]; then
		_kb=$((DV_MAX_UPLOAD_MB * 1024))
		if [ -f "${_wgi}" ]; then
			check "GUI lighttpd request size limit is ${DV_MAX_UPLOAD_MB} MB (${_kb} kB)" \
				grep -qE "^server\.max-request-size    = ${_kb}( |\$)" "${_wgi}"
		else
			result FAIL "${_wgi#${R}} not found"
		fi
		if [ -f "${_pit}" ]; then
			check "PHP upload_max_filesize is ${DV_MAX_UPLOAD_MB}M" grep -qx "upload_max_filesize = ${DV_MAX_UPLOAD_MB}M" "${_pit}"
			check "PHP post_max_size is ${DV_MAX_UPLOAD_MB}M" grep -qx "post_max_size = ${DV_MAX_UPLOAD_MB}M" "${_pit}"
		else
			result FAIL "${_pit#${R}} not found"
		fi
		if [ -f "${_dsp}" ]; then
			check "captive portal API dispatcher request size limit is ${_kb} kB" \
				grep -qE "^server\.max-request-size    = ${_kb}( |\$)" "${_dsp}"
		else
			result WARN "${_dsp#${R}} not found here - dispatcher limit not checked"
		fi
	fi
	if [ "${DV_HTTP_REDIRECT}" = "1" ] && [ -f "${_wgi}" ]; then
		check "HTTP redirect target comes from durg_gui_redirect_host()" \
			grep -qF '$durg_redirect_host = durg_gui_redirect_host($listener, ' "${_wgi}"
		check "HTTP redirect uses the fixed target" \
			grep -qF 'https://{$durg_redirect_host}{$redirectport}/$1' "${_wgi}"
		check "HTTP redirect no longer builds the target from the Host header (%1)" \
			lacks 'https://%1' "${_wgi}"
		check "HTTP redirect no longer depends on a Host header being present" \
			lacks '\$HTTP\["host"\] =~ "\(\.\*\)"' "${_wgi}"
		check "HTTP redirect is temporary (302), not a cacheable 301" \
			grep -qF 'url.redirect-code = 302' "${_wgi}"
		if [ -n "${DV_REDIRECT_HOST}" ]; then
			check "HTTP redirect host is ${DV_REDIRECT_HOST}" \
				grep -qF "durg_gui_redirect_host(\$listener, '${DV_REDIRECT_HOST}');" "${_wgi}"
		fi
		if command -v php >/dev/null 2>&1; then
			check "webgui.inc parses (php -l)" php -l "${_wgi}"
		fi
	fi
	if [ "${DV_CAPTIVE_UPLOAD}" = "0" ]; then
		if [ -f "${_ctl}" ]; then
			check "captive portal custom template upload is disabled" \
				grep -qF "DURG-FW: custom captive portal templates (ZIP upload) are disabled" "${_ctl}"
			if command -v php >/dev/null 2>&1; then
				check "captive portal TemplateController parses (php -l)" php -l "${_ctl}"
			fi
		else
			result WARN "${_ctl#${R}} not found here - captive portal template upload not checked"
		fi
	fi
	if [ "${MODE}" = "runtime" ] && command -v curl >/dev/null 2>&1; then
		if [ "${DV_HTTP_REDIRECT}" = "1" ]; then
			# a forged Host header must not reach the Location header, and a request without Host must still be redirected
			if curl -s -o /dev/null -D "${WORK}/redir1" --max-time 10 -H 'Host: durg-forged.invalid' http://127.0.0.1/ 2>/dev/null; then
				tr -d '\r' < "${WORK}/redir1" > "${WORK}/redir1.txt"
				check "HTTP request is redirected with 302" grep -qE '^HTTP/[0-9.]+ 302' "${WORK}/redir1.txt"
				check "HTTP redirect ignores a forged Host header" lacks 'durg-forged' "${WORK}/redir1.txt"
				check "HTTP redirect points to https" grep -qiE '^location: https://' "${WORK}/redir1.txt"
			else
				result WARN "could not fetch http://127.0.0.1/ to check the redirect (is port 80 bound to this address?)"
			fi
			if curl -s -0 -o /dev/null -D "${WORK}/redir2" --max-time 10 -H 'Host:' http://127.0.0.1/ 2>/dev/null; then
				tr -d '\r' < "${WORK}/redir2" > "${WORK}/redir2.txt"
				check "HTTP request without a Host header is redirected too" grep -qiE '^location: https://' "${WORK}/redir2.txt"
			fi
		fi
		if [ "${DV_MAX_UPLOAD_MB}" != "0" ]; then
			# an oversized unauthenticated body must be refused by the web server before PHP sees it
			_big=$((DV_MAX_UPLOAD_MB * 1024 * 1024 + 4096))
			head -c "${_big}" /dev/zero > "${WORK}/big.bin" 2>/dev/null
			_bc="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 30 --data-binary @"${WORK}/big.bin" https://127.0.0.1/ 2>/dev/null || echo 000)"
			rm -f "${WORK}/big.bin"
			if [ "${_bc}" = "000" ]; then
				result WARN "could not post a ${DV_MAX_UPLOAD_MB} MB body to https://127.0.0.1/ to test the size limit"
			else
				check "a body over ${DV_MAX_UPLOAD_MB} MB is refused (HTTP ${_bc}; expect 413)" test "${_bc}" = "413"
			fi
		fi
	fi
fi

# ---------------------------------------------------------------- login page CAPTCHA
if [ "${DV_LOGIN_CAPTCHA}" = "1" ]; then
	section "Login page CAPTCHA"
	_ag="${R}/usr/local/www/authgui.inc"
	if [ -f "${_ag}" ]; then
		check "login CAPTCHA validation injected (guards authenticate())" \
			grep -qF "durg_captcha_v3: local alphanumeric CAPTCHA, checked before the credentials" "${_ag}"
		check "login CAPTCHA field injected (challenge rendered)" \
			grep -qF "durg_captcha_v3: local alphanumeric CAPTCHA, answer kept server-side" "${_ag}"
		check "login CAPTCHA answer is single use (unset per attempt)" \
			grep -qF "unset(\$_SESSION['durg_captcha_code'], \$_SESSION['durg_captcha_ts']);" "${_ag}"
		check "login CAPTCHA compares with LoginCaptcha::check (hash_equals)" \
			grep -qF "LoginCaptcha::check(\$_POST['captchafld'], (string)\$_SESSION['durg_captcha_code'])" "${_ag}"
		check "login CAPTCHA image class is installed" \
			test -f "${R}/usr/local/opnsense/mvc/app/library/OPNsense/Durg/LoginCaptcha.php"
		if command -v php >/dev/null 2>&1 && [ -f "${R}/usr/local/opnsense/mvc/app/library/OPNsense/Durg/LoginCaptcha.php" ]; then
			check "login CAPTCHA image is drawn as paths: no text element, answer not in the page" \
				php -r 'require $argv[1]; [$c,$s]=\OPNsense\Durg\LoginCaptcha::generate(); exit((stripos($s,"<text")===false && strpos($s,$c)===false && strlen($c)===6) ? 0 : 1);' "${R}/usr/local/opnsense/mvc/app/library/OPNsense/Durg/LoginCaptcha.php"
		fi
		check "login CAPTCHA expires after 5 minutes" \
			grep -qF "(time() - (int)\$_SESSION['durg_captcha_ts']) <= 300" "${_ag}"
		check "login CAPTCHA break-glass file is read (durg-captcha off)" \
			grep -qF "/conf/durg-captcha-off" "${_ag}"
		check "login CAPTCHA does not send the username to the log unfiltered" \
			grep -qF "durg_cap_user = substr(preg_replace(" "${_ag}"
		if command -v php >/dev/null 2>&1; then
			check "authgui.inc parses (php -l)" php -l "${_ag}"
		fi
		check "durg-captcha command is shipped (break-glass)" test -x "${R}/usr/local/sbin/durg-captcha"
	else
		result FAIL "${_ag#${R}} not found - login CAPTCHA cannot be verified"
	fi
fi

# ---------------------------------------------------------------- strict API bodies (kit .46)
if [ "${DV_API_STRICT_BODY}" = "1" ]; then
	section "Strict API request bodies (mass assignment)"
	_ac="${R}/usr/local/opnsense/mvc/app/controllers/OPNsense/Base/ApiMutableModelControllerBase.php"
	_cd="${R}/usr/local/opnsense/mvc/app/controllers/OPNsense"
	if [ -f "${_ac}" ]; then
		check "base controller has the strict body check" grep -qF "DURG-FW strict body: unknown request fields are an error" "${_ac}"
		check "strict body is checked on add" grep -qF "DURG-FW strict body: add" "${_ac}"
		check "strict body is checked on set" grep -qF "DURG-FW strict body: set" "${_ac}"
		check "strict body is checked on the generic set action" grep -qF "DURG-FW strict body: setAction" "${_ac}"
		check "strict body covers uid, gid, scope and pwd_changed_at" grep -qF "['uid', 'gid', 'scope', 'pwd_changed_at']" "${_ac}"
		check "strict body is off by default for other controllers" grep -qF 'protected static $durgStrictBody = false;' "${_ac}"
		for _c in Auth/Api/UserController.php Auth/Api/GroupController.php Auth/Api/PrivController.php Core/Api/HasyncController.php; do
			check "${_c} opts in to the strict body" grep -qF 'protected static $durgStrictBody = true;' "${_cd}/${_c}"
		done
		if command -v php >/dev/null 2>&1; then
			check "base controller parses (php -l)" php -l "${_ac}"
		fi
	else
		result FAIL "${_ac#${R}} not found - strict API bodies cannot be verified"
	fi
fi

# ---------------------------------------------------------------- upload guards (kit .46)
if [ "${DV_UPLOAD_GUARDS}" = "1" ]; then
	section "Upload guards (CSV import, logo sanitiser)"
	_ac="${R}/usr/local/opnsense/mvc/app/controllers/OPNsense/Base/ApiMutableModelControllerBase.php"
	if [ -f "${_ac}" ]; then
		check "CSV import checks size, encoding and program code" \
			grep -qF "DURG-FW upload guard: size and encoding" "${_ac}"
		check "CSV import size cap is ${DV_UPLOAD_CSV_MAX_KB} kB" \
			grep -qF "strlen(\$payload) > ${DV_UPLOAD_CSV_MAX_KB} * 1024" "${_ac}"
		check "CSV import checks rows and header columns" \
			grep -qF "DURG-FW upload guard: rows and columns" "${_ac}"
	else
		result FAIL "${_ac#${R}} not found - CSV import guard cannot be verified"
	fi
	_sx="${R}/usr/local/opnsense/mvc/app/library/OPNsense/Durg/ImageSanitizer.php"
	check "logo sanitiser is installed" test -s "${_sx}"
	_sgq="${R}/usr/local/www/system_general.php"
	if [ -f "${_sgq}" ]; then
		check "logo upload is rebuilt by the sanitiser" \
			grep -qF "DURG-FW upload guard: logo rebuilt" "${_sgq}"
		check "logo size cap is ${DV_LOGO_MAX_KB} kB" \
			grep -qF "\$_FILES['pictfile']['size'] > (${DV_LOGO_MAX_KB} * 1024)" "${_sgq}"
	else
		result FAIL "${_sgq#${R}} not found - logo guard cannot be verified"
	fi
	_ujq="${R}/usr/local/opnsense/www/js/durgfw_ui.js"
	[ -f "${_ujq}" ] || _ujq="${R}/usr/local/opnsense/www/js/opnsense_ui.js"
	[ -f "${_ujq}" ] || _ujq="${R}/usr/local/www/js/opnsense_ui.js"
	if [ -f "${_ujq}" ]; then
		check "import dialog has the ${DV_UPLOAD_CSV_MAX_KB} kB size cap" \
			grep -qF "durg_f.size > ${DV_UPLOAD_CSV_MAX_KB} * 1024" "${_ujq}"
	else
		result FAIL "${_ujq#${R}} not found - import dialog size cap cannot be verified"
	fi
fi
if [ "${DV_REQUEST_GUARD}" = "1" ]; then
	section "Request guard: uploads and API bodies (web pages and API)"
	_ugq="${R}/usr/local/opnsense/mvc/app/library/OPNsense/Durg/UploadGuard.php"
	check "upload guard class is installed" test -s "${_ugq}"
	_acq="${R}/usr/local/opnsense/mvc/app/controllers/OPNsense/Base/ApiControllerBase.php"
	if [ -f "${_acq}" ]; then
		check "API key calls pass the request guard" grep -qF "DURG-FW request guard: body, upload and field rules" "${_acq}"
		check "GUI session calls pass the request guard" grep -qF "DURG-FW request guard (GUI session)" "${_acq}"
		check "unauthenticated GUI-session API calls get the uniform 401" grep -qF "DURG-FW: one answer for every unauthenticated API call" "${_acq}"
	else
		result FAIL "${_acq#${R}} not found - the request guard cannot be verified"
	fi
	check "unknown API endpoints answer 401 without a login" \
		grep -qF "DURG-FW: without a login a missing endpoint looks like a protected one" "${R}/usr/local/opnsense/www/api.php"
	check "configuration restore uses the upload guard" \
		grep -qF "DURG-FW upload guard: name, NUL, UTF-8, no DOCTYPE/ENTITY" "${R}/usr/local/www/diag_backup.php"
	check "NTP leap file upload uses the upload guard" \
		grep -qF "DURG-FW upload guard: name (no executable or double extension)" "${R}/usr/local/www/services_ntpd.php"
	check "logo upload checks the file name" grep -qF "UploadGuard::nameError" "${R}/usr/local/www/system_general.php"
	# the rules themselves: run the installed class against crafted input
	_ugphp=""
	for _p in "${R}/usr/local/bin/php" /usr/local/bin/php /var/cache/durg-fw/phplint/php; do
		[ -x "${_p}" ] && { _ugphp="${_p}"; break; }
	done
	[ "${MODE}" = "runtime" ] || [ "${_ugphp}" != "${R}/usr/local/bin/php" ] || _ugphp=""
	if [ -n "${_ugphp}" ] && [ -s "${_ugq}" ]; then
		cat > "${WORK}/ugtest.php" <<'UGT'
<?php
if (!function_exists('gettext')) { function gettext($s) { return $s; } }
require $argv[1];
$G = null;
foreach (get_declared_classes() as $c) { if (substr($c, -strlen('\Durg\UploadGuard')) === '\Durg\UploadGuard') { $G = $c; } }
if ($G === null) { echo "FAIL class not found\n"; exit(1); }
function zipof(array $files, $mutate = null) {
    $out = ''; $cd = ''; $n = 0;
    foreach ($files as $name => $data) {
        $crc = crc32($data); $len = strlen($data); $off = strlen($out);
        $out .= pack('VvvvvvVVVvv', 0x04034b50, 20, 0, 0, 0, 0, $crc, $len, $len, strlen($name), 0) . $name . $data;
        $attr = is_int($mutate) && $mutate === $n ? (0120777 << 16) : 0;
        $made = is_int($mutate) && $mutate === $n ? 0x031e : 20;
        $cd .= pack('VvvvvvvVVVvvvvvVV', 0x02014b50, $made, 20, 0, 0, 0, 0, $crc, $len, $len, strlen($name), 0, 0, 0, 0, $attr, $off) . $name;
        $n++;
    }
    return $out . $cd . pack('VvvvvVVv', 0x06054b50, 0, 0, $n, $n, strlen($cd), strlen($out), 0);
}
$web = $G::WEB_EXT;
$t = [
  ['good template accepted', $G::zipBase64Error(base64_encode(zipof(['index.html' => '<html></html>', 'css/a.min.css' => 'a{}'])), $web), false],
  ['zip-slip refused', $G::zipBase64Error(base64_encode(zipof(['index.html' => 'x', '../x.html' => 'x'])), $web), true],
  ['PHP in template refused', $G::zipBase64Error(base64_encode(zipof(['index.html' => 'x', 'a.php' => '<?php'])), $web), true],
  ['double extension x.php.png refused', $G::zipBase64Error(base64_encode(zipof(['index.html' => 'x', 'x.php.png' => 'x'])), $web), true],
  ['symlink in template refused', $G::zipBase64Error(base64_encode(zipof(['index.html' => 'x', 'l.html' => '/etc/passwd'], 1)), $web), true],
  ['data after the archive refused', $G::zipBase64Error(base64_encode(zipof(['index.html' => 'x']) . '<?php'), $web), true],
  ['empty archive refused', $G::zipBase64Error('', $web), true],
  ['backup.xml accepted', $G::nameError('backup.xml', ['xml'], true), false],
  ['config.php.xml refused', $G::nameError('config.php.xml', ['xml'], true), true],
  ['config.xml.php refused', $G::nameError('config.xml.php', ['xml'], true), true],
  ['NUL in file name refused', $G::nameError("a\0.xml", ['xml'], true), true],
  ['right-to-left override refused', $G::nameError("a\u{202E}lmx.php", null), true],
  ['XML with ENTITY refused (XXE)', $G::xmlError('<!DOCTYPE a [<!ENTITY e SYSTEM "file:///etc/passwd">]><a>&e;</a>', 65536), true],
  ['empty upload refused', $G::uploadError('a.xml', '', ['xml'], 65536, 'xml', true), true],
  ['PHP after a PEM certificate refused', $G::pemError("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n<?php", ['CERTIFICATE']), true],
];
$bad = 0;
foreach ($t as $x) { $ok = ($x[1] !== null) === $x[2]; $bad += $ok ? 0 : 1; echo ($ok ? 'PASS ' : 'FAIL ') . $x[0] . "\n"; }
exit($bad ? 1 : 0);
UGT
		"${_ugphp}" "${WORK}/ugtest.php" "${_ugq}" > "${WORK}/ugtest.out" 2>&1 || true
		while IFS= read -r _ul; do
			case "${_ul}" in
			PASS\ *) result PASS "upload guard: ${_ul#PASS }" ;;
			FAIL\ *) result FAIL "upload guard: ${_ul#FAIL }" ;;
			*) result FAIL "upload guard self-test: ${_ul}" ;;
			esac
		done < "${WORK}/ugtest.out"
	else
		result INFO "no PHP to run the upload guard self-test here (it runs with --runtime on a unit)"
	fi
	if [ "${MODE}" = "runtime" ] && command -v curl >/dev/null 2>&1; then
		_u1="$(curl -sk --max-time 10 -w ' %{http_code}' https://127.0.0.1/api/core/firmware/status 2>/dev/null || true)"
		_u2="$(curl -sk --max-time 10 -w ' %{http_code}' https://127.0.0.1/api/durgprobe/nothing/here 2>/dev/null || true)"
		if [ -n "${_u1}" ] && [ "${_u1}" = "${_u2}" ] && [ "${_u1##* }" = "401" ]; then
			result PASS "without a login an existing and a missing endpoint give the same answer (401)"
		else
			result FAIL "without a login the API tells endpoints apart: existing '${_u1}', missing '${_u2}'"
		fi
		if [ -n "${DV_API_KEY}" ] && [ -n "${DV_API_SECRET}" ]; then
			_ua="${DV_API_KEY}:${DV_API_SECRET}"
			api_refused() { # <description> <path> <content-type> <body>
				_ac="$(curl -sk --max-time 20 -o "${WORK}/api.out" -w '%{http_code}' -u "${_ua}" -H "Content-Type: $3" --data-binary "$4" "https://127.0.0.1$2" 2>/dev/null || echo 000)"
				if [ "${_ac}" = "400" ]; then result PASS "API refuses $1 (400)"; else result FAIL "API answered ${_ac} to $1 (400 expected)"; fi
			}
			api_refused "an empty set call" /api/unbound/settings/set application/json ''
			api_refused "a null JSON body" /api/unbound/settings/set application/json 'null'
			api_refused "a JSON string body" /api/unbound/settings/set application/json '"x"'
			api_refused "a \\u0000 in a field" /api/unbound/settings/set application/json '{"unbound":{"general":{"port":"53\u0000"}}}'
			api_refused "invalid UTF-8" /api/unbound/settings/set application/json "$(printf '{"unbound":{"x":"\377"}}')"
			api_refused "script code in an alias import" /api/firewall/alias/import application/json '{"data":{"aliases":{"alias":{"x":{"name":"durgprobe","type":"host","content":"<script>alert(1)</script>"}}}}}'
			api_refused "a private key in a certificate field" /api/trust/cert/add application/json '{"cert":{"action":"import","descr":"durgprobe","crt_payload":"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"}}'
			api_refused "a damaged captive portal template archive" /api/captiveportal/service/save_template application/json "{\"name\":\"durgprobe\",\"content\":\"$(printf 'PK\003\004' | base64)AAAAAAAAAAAAAAAAAAAAAAAAAA\"}"
		else
			result INFO "set DV_API_KEY and DV_API_SECRET (a test user's key) to also test the guard through the API"
		fi
	fi
fi
if [ "${DV_SQUID_TEMPLATE_UPLOAD}" = "0" ]; then
	_pt="${R}/usr/local/opnsense/mvc/app/controllers/OPNsense/Proxy/Api/TemplateController.php"
	if [ -f "${_pt}" ]; then
		section "Web Proxy custom error-page template"
		check "template upload is refused" \
			grep -qF "DURG-FW: custom proxy error-page templates are disabled" "${_pt}"
		check "a stored template is never installed" \
			grep -qF "self._install_overlay = False" "${R}/usr/local/opnsense/scripts/proxy/lib/__init__.py"
	else
		say "  (Web Proxy plugin is not in this image: custom error-page template check skipped)"
	fi
fi

# ---------------------------------------------------------------- picture pipeline hardening
if [ "${DV_HARDEN_PICTURE}" = "1" ]; then
	section "Picture pipeline hardening (System > General)"
	_sg="${R}/usr/local/www/system_general.php"
	if [ -f "${_sg}" ]; then
		check "getpic Content-Type derived from real image bytes" \
			grep -qF "DURG-FW: derive the content type from the real image bytes" "${_sg}"
		check "getpic served as attachment + nosniff" \
			grep -qF "DURG-FW: force attachment + nosniff" "${_sg}"
		check "getpic no longer trusts the stored filename extension" \
			lacks 'explode\("\."\, \$config\['"'"'system'"'"'\]\['"'"'picture_filename'"'"'\]\)\[1\]' "${_sg}"
		check "getpic no longer serves an inline disposition" \
			lacks 'Content-Disposition: inline; filename' "${_sg}"
		check "upload validates genuine PNG/JPEG/GIF (magic bytes)" \
			grep -qF "DURG-FW: accept only genuine PNG/JPEG/GIF" "${_sg}"
		check "upload uses getimagesizefromstring() for validation" \
			grep -qF "@getimagesizefromstring(\$data)" "${_sg}"
	else
		result FAIL "${_sg#${R}} not found - picture pipeline hardening cannot be verified"
	fi
fi

# ---------------------------------------------------------------- config restore upload hardening
if [ "${DV_HARDEN_CONFIG_RESTORE}" = "1" ]; then
	section "Config restore upload hardening (System > Configuration > Backups)"
	_db="${R}/usr/local/www/diag_backup.php"
	if [ -f "${_db}" ]; then
		check "restore has the fail-closed validation gate" \
			grep -qF "DURG-FW: fail-closed validation before any config is applied" "${_db}"
		check "restore enforces a single .xml extension" \
			grep -qF "substr_count(\$durg_base, '.') !== 1" "${_db}"
		check "restore rejects empty payloads" \
			grep -qF "the uploaded backup is empty" "${_db}"
		check "restore enforces a size cap" \
			grep -qF "exceeds the 16 MB limit" "${_db}"
		check "restore requires a well-formed <opnsense> root" \
			grep -qF "expected an <opnsense> root" "${_db}"
		check "restore parses with LIBXML_NONET (no XXE)" \
			grep -qF "simplexml_load_string((string)\$data, 'SimpleXMLElement', LIBXML_NONET)" "${_db}"
		check "config-parse exception is logged, not swallowed" \
			grep -qF "DURG-FW: do not swallow the parse exception" "${_db}"
	else
		result FAIL "${_db#${R}} not found - config restore hardening cannot be verified"
	fi
fi

# ---------------------------------------------------------------- remaining upload surfaces
if [ "${DV_HARDEN_UPLOADS}" = "1" ]; then
	section "NTP leap-second upload hardening"
	_nf="${R}/usr/local/www/services_ntpd.php"
	if [ -f "${_nf}" ]; then
		check "leap-file upload is validated before storage" \
			grep -qF "DURG-FW: fail-closed validation of the leap-second upload" "${_nf}"
		check "leap-file requires the NIST #@ expiry directive" \
			grep -qF "expected the NIST #\$ and #@ directives" "${_nf}"
	else
		result FAIL "${_nf#${R}} not found - NTP leap-file hardening cannot be verified"
	fi

	section "Grid import dialog hardening (shared SimpleFileUploadDlg)"
	# /ui/ is aliased to /usr/local/opnsense/www/ (webgui.inc), which is where core installs the js tree
	_uj="${R}/usr/local/opnsense/www/js/durgfw_ui.js"
	[ -f "${_uj}" ] || _uj="${R}/usr/local/opnsense/www/js/opnsense_ui.js"
	[ -f "${_uj}" ] || _uj="${R}/usr/local/www/js/opnsense_ui.js"
	if [ -f "${_uj}" ]; then
		check "import dialog rejects empty files / bad extensions" \
			grep -qF "DURG-FW: reject empty files and disallowed extensions before reading" "${_uj}"
		check "import dialog enforces an extension allow-list" \
			grep -qF "durg_allow.indexOf(durg_ext) === -1" "${_uj}"
	else
		result FAIL "${_uj#${R}} not found - grid import dialog hardening cannot be verified"
	fi
fi

# ---------------------------------------------------------------- cron parameter validation
if [ "${DV_HARDEN_CRON_PARAMS}" = "1" ]; then
	section "Cron job parameter validation"
	_cx="${R}/usr/local/opnsense/mvc/app/models/OPNsense/Cron/Cron.xml"
	if [ -f "${_cx}" ]; then
		check "cron parameters reject < > and control characters" \
			grep -qF '[^&lt;&gt;\x00-\x1f\x7f]{1,1023}' "${_cx}"
		check "upstream permissive cron parameters mask is gone" \
			lacks '<Mask>/\^\(\.\)\{1,1023\}\$/s</Mask>' "${_cx}"
	else
		result FAIL "${_cx#${R}} not found - cron parameter validation cannot be verified"
	fi
fi

# ---------------------------------------------------------------- description field validation (central)
if [ "${DV_HARDEN_DESC_FIELD}" = "1" ]; then
	section "Description field validation (base DescriptionField)"
	_df="${R}/usr/local/opnsense/mvc/app/models/OPNsense/Base/FieldTypes/DescriptionField.php"
	if [ -f "${_df}" ]; then
		check "DescriptionField rejects < > and control characters" \
			grep -qF "preg_match('/^[^<>\\x00-\\x1f\\x7f]{1,255}\$/', \$data)" "${_df}"
		check "upstream permissive description regex is gone" \
			lacks "preg_match\('/\^\(\.\)\{1,255\}\\\$/', \\\$data\)" "${_df}"
	else
		result FAIL "${_df#${R}} not found - description field validation cannot be verified"
	fi
fi

# ---------------------------------------------------------------- password page format string (CWE-134)
if [ "${DV_HARDEN_PW_SAVEMSG}" = "1" ]; then
	section "Password page banner format string (CWE-134)"
	_pm="${R}/usr/local/www/system_usermanager_passwordmg.php"
	if [ -f "${_pm}" ]; then
		check "banner uses a fixed format string" \
			grep -qF "sprintf(gettext('Saved settings for user \"%s\"'), \$username)" "${_pm}"
		check "client-controlled savemsg is no longer a printf format" \
			lacks "sprintf\(gettext\(\\\$_GET\['savemsg'\]\)" "${_pm}"
	else
		result FAIL "${_pm#${R}} not found - password page format-string fix cannot be verified"
	fi
fi

# ---------------------------------------------------------------- Dashboard Live Log widget XSS
if [ "${DV_HARDEN_LIVELOG_XSS}" = "1" ]; then
	section "Dashboard Live Log widget (stored XSS)"
	_ll="${R}/usr/local/opnsense/www/js/widgets/LiveLog.js"
	if [ -f "${_ll}" ]; then
		check "log lines rendered as text, not HTML" \
			grep -qF ".text(entry.line)); /* DURG-FW" "${_ll}"
		check "raw .html(entry.line) sink is gone" \
			lacks "\.html\(entry\.line\)" "${_ll}"
	else
		result WARN "${_ll#${R}} not found here (base.txz on a DVD) - check with --runtime or --root"
	fi
fi

# ---------------------------------------------------------------- A06 bundled Bootstrap XSS defense
if [ "${DV_BOOTSTRAP_SANITIZE}" = "1" ]; then
	section "Bundled Bootstrap XSS defense (OWASP A06)"
	_bsjs="${R}/usr/local/opnsense/www/js/bootstrap.min.js"
	[ -f "${_bsjs}" ] || _bsjs="${R}/usr/local/www/js/bootstrap.min.js"
	if [ -f "${_bsjs}" ]; then
		check "bundled Bootstrap keeps the sanitize XSS defense (3.4.x EOL, no unpatched CVE)" \
			grep -q 'sanitize' "${_bsjs}"
	else
		result WARN "${_bsjs#${R}} not found here (base.txz on a DVD) - check with --runtime or --root"
	fi
fi

# ---------------------------------------------------------------- Suricata JA4 (kit .30)
if [ "${DV_JA4}" = "1" ]; then
	section "Suricata JA4 fingerprints"
	_jt="${R}/usr/local/opnsense/service/templates/OPNsense/IDS/suricata.yaml"
	if [ -f "${_jt}" ]; then
		check "suricata.yaml template: eve tls event always logs ja4" grep -qE '^[[:space:]]+ja4: on[[:space:]]*$' "${_jt}"
		check "suricata.yaml template: JA4 computed for every TLS flow (ja4-fingerprints: yes)" grep -qE '^[[:space:]]+ja4-fingerprints: yes[[:space:]]*$' "${_jt}"
		check "suricata.yaml template: no conditional ja4 line left" lacks "ja4: \\{\\{" "${_jt}"
	else
		result WARN "${_jt#${R}} not found here (core package) - JA4 not checked in the template"
	fi
	if [ "${MODE}" = "runtime" ] && [ -f /usr/local/etc/suricata/suricata.yaml ] \
		&& ! grep -q 'auto-generated' /usr/local/etc/suricata/suricata.yaml; then
		result INFO "Intrusion Detection not configured yet: the running suricata.yaml is the package sample (written from the template when it is enabled)"
	elif [ "${MODE}" = "runtime" ] && [ -f /usr/local/etc/suricata/suricata.yaml ]; then
		check "running configuration: ja4-fingerprints: yes" grep -qE '^[[:space:]]+ja4-fingerprints: yes' /usr/local/etc/suricata/suricata.yaml
		if grep -qE '^[[:space:]]+- tls:' /usr/local/etc/suricata/suricata.yaml; then
			check "running configuration: eve tls event has ja4: on" grep -qE '^[[:space:]]+ja4: on' /usr/local/etc/suricata/suricata.yaml
		else
			result INFO "TLS events are not switched on in Services: Intrusion Detection: Settings (Enable TLS log); JA4 is still computed for rules and alerts"
		fi
	fi
fi

# ---------------------------------------------------------------- default time servers
if [ -n "${DV_NTP_SERVERS}" ] || [ "${DV_NTP_MODE}" = "airgap" ]; then
	section "Default time servers (${DV_NTP_MODE:-online})"
	_cfgs=""
	for _c in "${R}/usr/local/etc/config.xml" "${R}/usr/local/etc/config.xml.sample"; do
		[ -f "${_c}" ] && _cfgs="${_cfgs} ${_c}"
	done
	if [ -z "${_cfgs}" ]; then
		result WARN "default configuration (usr/local/etc/config.xml) not found"
	fi
	for _c in ${_cfgs}; do
		check "${_c#${R}} names no upstream pool servers" lacks 'pool\.ntp\.org' "${_c}"
		check "${_c#${R}} marks no time server as pool (<ispool>)" lacks '<ispool>' "${_c}"
		check "${_c#${R}} prefers no time server by default (<prefer>)" lacks '<prefer>' "${_c}"
		check "${_c#${R}} sets no iburst on a time server" lacks '<iburst>' "${_c}"
		if [ -z "${DV_NTP_SERVERS}" ] && [ "${DV_NTP_MODE}" = "airgap" ]; then
			check "${_c#${R}} time source is the local clock (127.127.1.0, stratum 10)" \
				sh -c 'grep -q "<timeservers>127\.127\.1\.0</timeservers>" "$1" && grep -qF "fudge 127.127.1.0 stratum 10" "$1"' _ "${_c}"
		fi
		if [ -n "${DV_NTP_SERVERS}" ] && ! grep -q '<chrony>' "${_c}"; then
			result WARN "${_c#${R}} does not seed the os-chrony plugin peers (its default peer is the public pool)"
		fi
		check "${_c#${R}} console menu requires a login" grep -q '<disableconsolemenu/>' "${_c}"
		if [ "${DV_SESSION_TIMEOUT:-30}" != "0" ]; then
			check "${_c#${R}} web GUI idle timeout ${DV_SESSION_TIMEOUT:-30} min" \
				grep -qF "<session_timeout>${DV_SESSION_TIMEOUT:-30}</session_timeout>" "${_c}"
		fi
		if [ "${DV_CONSOLE_TIMEOUT}" != "0" ] && [ -n "${DV_CONSOLE_TIMEOUT}" ]; then
			check "${_c#${R}} CLI idle timeout ${DV_CONSOLE_TIMEOUT} min (system.autologout)" \
				grep -qF "<autologout>${DV_CONSOLE_TIMEOUT}</autologout>" "${_c}"
		fi
		if [ "${DV_ENGLISH_ONLY}" = "1" ]; then
			check "${_c#${R}} default GUI language is en_US" grep -qF "<language>en_US</language>" "${_c}"
		fi
		if [ "${DV_HSTS:-0}" = "1" ]; then
			check "${_c#${R}} HSTS enabled" grep -q '<ssl-hsts>1</ssl-hsts>' "${_c}"
		fi
		check "${_c#${R}} default root password is not upstream's" \
			lacks 'YRVoF4SgskIsrXOvOQjGieB9XqHPRra9R7d80B3BZdbY' "${_c}"
		if [ -n "${DV_DEFAULT_PASSWORD}" ] && command -v php >/dev/null 2>&1; then
			_h="$(sed -n 's#^[[:space:]]*<password>\([^<]*\)</password>.*#\1#p' "${_c}" | head -n 1)"
			if DURG_PW="${DV_DEFAULT_PASSWORD}" DURG_H="${_h}" php -r 'exit(password_verify(getenv("DURG_PW"), getenv("DURG_H")) ? 0 : 1);'; then
				result PASS "${_c#${R}} default root password is DURG_DEFAULT_PASSWORD"
			else
				result FAIL "${_c#${R}} default root password does not match DURG_DEFAULT_PASSWORD"
			fi
		fi
			_ph="$(sed -n 's#^[[:space:]]*<password>\([^<]*\)</password>.*#\1#p' "${_c}" | head -n 1)"
			case "${_ph}" in
				\$6\$*) _sch="SHA-512" ;;
				\$2y\$*|\$2b\$*) _sch="bcrypt" ;;
				*) _sch="other" ;;
			esac
			if [ "${DV_PW_COMPLIANCE}" = "1" ]; then
				if [ "${_sch}" = "SHA-512" ]; then
					result PASS "${_c#${R}} default root hash is SHA-512 crypt (\$6\$)"
				else
					result FAIL "${_c#${R}} default root hash is ${_sch}, expected SHA-512 (\$6\$) in compliance mode"
				fi
				check "${_c#${R}} password-policy master switch set" grep -q '<enable_password_policy_constraints>1</enable_password_policy_constraints>' "${_c}"
				check "${_c#${R}} SHA-512 password compliance flag set" grep -q '<password_policy_compliance>1</password_policy_compliance>' "${_c}"
			else
				if [ "${_sch}" = "bcrypt" ]; then
					result PASS "${_c#${R}} default root hash is bcrypt"
				else
					result FAIL "${_c#${R}} default root hash is ${_sch}, expected bcrypt (\$2y\$/\$2b\$)"
				fi
			fi
			if [ "${DV_FORCE_PW_CHANGE}" = "1" ]; then
				check "${_c#${R}} force-password-change: policy master switch set" grep -q '<enable_password_policy_constraints>1</enable_password_policy_constraints>' "${_c}"
				if [ "${DV_PW_COMPLEXITY}" = "1" ]; then
					check "${_c#${R}} password complexity policy set" grep -q '<password_policy_complexity>1</password_policy_complexity>' "${_c}"
				fi
				if [ -n "${DV_PW_MIN_LENGTH}" ]; then
					check "${_c#${R}} password minimum length ${DV_PW_MIN_LENGTH}" grep -q "<password_policy_length>${DV_PW_MIN_LENGTH}</password_policy_length>" "${_c}"
				fi
				# at least one enforced constraint, else the default would not be forced
				if ! grep -q '<password_policy_complexity>1' "${_c}" && ! grep -q '<password_policy_length>' "${_c}"; then
					result FAIL "${_c#${R}} force-password-change on but no complexity/length constraint - default would not be forced"
				fi
			fi
		if [ -n "${DV_TIMEZONE}" ]; then
			check "${_c#${R}} default time zone ${DV_TIMEZONE}" grep -qF "<timezone>${DV_TIMEZONE}</timezone>" "${_c}"
		fi
		for _n in ${DV_NTP_SERVERS}; do
			check "${_c#${R}} uses time server ${_n}" grep -qF "${_n}" "${_c}"
		done
	done
	_ni="${R}/usr/local/etc/inc/plugins.inc.d/ntpd.inc"
	if [ -f "${_ni}" ]; then
		check "ntpd poll limits ${DV_NTP_MINPOLL}..${DV_NTP_MAXPOLL} (2^N s)" grep -qF "' minpoll ${DV_NTP_MINPOLL} maxpoll ${DV_NTP_MAXPOLL}'" "${_ni}"
	else
		result WARN "${_ni#${R}} not found here (base/core package) - poll limits not checked"
	fi
fi

# ---------------------------------------------------------------- security baseline
if [ "${DV_HARDENING}" = "1" ]; then
	section "Security baseline"
	HK="${R}/usr/local/etc/rc.syshook.d/early/05-durg-baseline"
	check "baseline hook installed and executable" test -x "${HK}"
	check "boot tunable security.bsd.allow_destructive_dtrace=0" \
		grep -q '^security.bsd.allow_destructive_dtrace="0"' "${LC}"
	if [ "${MODE}" = "runtime" ] && [ -f "${HK}" ]; then
		grep -E '^[a-z][a-z0-9_.]+ [0-9-]+$' "${HK}" > "${WORK}/baseline"
		while read -r _n _v; do
			_cur="$(sysctl -n "${_n}" 2>/dev/null)"
			if [ -z "${_cur}" ]; then
				result INFO "${_n}: not provided by this kernel"
			elif [ "${_cur}" = "${_v}" ]; then
				result PASS "${_n} = ${_v}"
			else
				result WARN "${_n} = ${_cur} (baseline ${_v}; set under System: Settings: Tunables?)"
			fi
		done < "${WORK}/baseline"
	fi
fi

# ---------------------------------------------------------------- installed package vulnerabilities (kit .32)
# Runtime only. pkg audit needs the vulnerability database ('pkg audit -F' or a
# copy delivered into /var/db/pkg/vuln.xml on an air-gapped unit). Without it the
# check is INFO, never a pass.
if [ "${MODE}" = "runtime" ] && command -v pkg >/dev/null 2>&1; then
	section "Installed package vulnerabilities"
	if [ -s /var/db/pkg/vuln.xml ]; then
		_pa="$(pkg audit -q 2>/dev/null)"
		if [ -z "${_pa}" ]; then
			result PASS "pkg audit: no known-vulnerable package installed"
		else
			result WARN "pkg audit: known-vulnerable packages installed (rebuild the repository with current upstream packages):"
			printf '%s\n' "${_pa}" | while IFS= read -r _l; do printf '        %s\n' "${_l}"; done
		fi
	else
		result INFO "pkg audit not run: no vulnerability database (/var/db/pkg/vuln.xml); on an air-gapped unit deliver it with the signature bundle or audit on the build host"
	fi
fi

# ---------------------------------------------------------------- extended hardening (kit .27)
_xh_any=0
for _xv in "${DV_PLUGINS_OFF}" "${DV_PKG_PIN}" "${DV_SSH_HARDEN}" "${DV_AUDITD}" "${DV_INTEGRITY}" "${DV_LEAST_PRIVILEGE}" "${DV_SELFTEST}" "${DV_SYSLOG_REVOCATION}" "${DV_KEYWIPE}" "${DV_UNITCERTS}" "${DV_RNG_HEALTH}"; do
	[ "${_xv}" = "1" ] && _xh_any=1
done
if [ "${_xh_any}" = "1" ] || [ -n "${DV_MGMT_CONN_RATE}" ] || [ "${DV_RATE_TOOL}" = "1" ] || [ -n "${DV_MODULE_BLACKLIST_EXTRA}" ] || [ -n "${DV_MGMT_IFACES}" ] || [ -n "${DV_SYSLOG_TLS_HOST}" ]; then
	section "Extended security hardening (kit .27)"
	_xs="${R}/usr/local/etc/config.xml.sample"

	# ---- package pin: only your own repository key is trusted
	if [ "${DV_PKG_PIN}" = "1" ] && [ -n "${DV_REPO_ID}" ]; then
		_fpd="${R}/usr/local/etc/pkg/fingerprints/${DV_REPO_ID}"
		if [ -d "${_fpd}/trusted" ]; then
			_nfp="$(grep -h '^fingerprint:' "${_fpd}"/trusted/* 2>/dev/null | sort -u | wc -l | tr -d ' ')"
			check "package pin: exactly one trusted package-signing key (found ${_nfp})" test "${_nfp}" = "1"
			check "package pin: upstream keys moved to revoked/" test -d "${_fpd}/revoked"
		else
			result WARN "package pin: ${_fpd#${R}}/trusted not found here (base.txz on a DVD) - check with --root or --runtime"
		fi
		if [ -d "${R}/usr/local/etc/pkg" ]; then
			check "package pin: no pkg.opnsense.org in the pkg configuration" \
				sh -c '! grep -rqs "pkg\.opnsense\.org" "$1"' sh "${R}/usr/local/etc/pkg"
		fi
		if [ "${MODE}" = "runtime" ]; then
			check "package pin: pkg -vv names no pkg.opnsense.org" \
				sh -c '! pkg -vv 2>/dev/null | grep -q "pkg\.opnsense\.org"'
		fi
	fi

	# ---- loader module blacklist
	if [ -n "${DV_MODULE_BLACKLIST_EXTRA}" ]; then
		if [ -f "${LC}" ]; then
			_bl="$(grep -E '^module_blacklist=' "${LC}" | tail -n 1)"
			check "loader module_blacklist keeps FreeBSD's default list (drm ... amdgpu)" \
				sh -c 'printf "%s" "$1" | grep -qw drm && printf "%s" "$1" | grep -qw amdgpu' sh "${_bl}"
			for _m in ${DV_MODULE_BLACKLIST_EXTRA}; do
				check "loader never loads module ${_m}" sh -c 'printf "%s" "$1" | grep -qw -- "$2"' sh "${_bl}" "${_m}"
			done
		else
			result WARN "module blacklist: ${LC#${R}} not found"
		fi
	fi

	# ---- management-port rate limit
	if [ -n "${DV_MGMT_CONN_RATE}" ] || [ "${DV_RATE_TOOL}" = "1" ]; then
		_fl="${R}/usr/local/etc/inc/filter.lib.inc"
		if [ -f "${_fl}" ]; then
			check "anti-lockout rule reads the rate limit from the configuration (durg_mgmt_rate_params)" \
				grep -qF '...durg_mgmt_rate_params(),' "${_fl}"
			check "anti-lockout rule registers the exempt sources (durg_mgmt_register_exempt)" \
				grep -qF 'durg_mgmt_register_exempt($fw, $lockoutif, $to_port, $defaults' "${_fl}"
			check "build default rate is ${DV_MGMT_CONN_RATE:-none}" \
				grep -qF "\$state = ['rate' => '${DV_MGMT_CONN_RATE}'," "${_fl}"
			check "a source over the limit goes to sshlockout (overload)" \
				grep -qF "'overload' => 'sshlockout'" "${_fl}"
			if command -v php >/dev/null 2>&1; then
				check "filter.lib.inc parses (php -l)" php -l "${_fl}"
			fi
		else
			result WARN "filter.lib.inc not found here (base.txz on a DVD) - check with --root or --runtime"
		fi
		if [ "${MODE}" = "runtime" ] && [ -n "${DV_MGMT_CONN_RATE}" ]; then
			check_warn "pf ruleset carries max-src-conn-rate on the management ports" \
				sh -c 'pfctl -sr 2>/dev/null | grep "anti-lockout" | grep -q "max-src-conn-rate"'
		fi
	fi

	# ---- management allowed sources (kit .45)
	if [ "${DV_MGMT_ALLOWLIST}" = "1" ]; then
		_fl="${R}/usr/local/etc/inc/filter.lib.inc"
		_rp="${R}/usr/local/opnsense/scripts/durg/ratelimit.php"
		if [ -f "${_fl}" ]; then
			check "filter rules for the allowed sources are generated (durg_mgmt_register_allowlist)" \
				grep -qF 'durg_mgmt_register_allowlist($fw, $defaults' "${_fl}"
			check "the LAN (anti-lockout) interface is never restricted by the allow-list" \
				grep -qF '$ifkey === $lockoutif' "${_fl}"
			check "an empty allow-list never blocks anybody" \
				grep -qF 'an empty list means no restriction' "${_fl}"
			check "a scan window open for all sources suspends the allow-list" \
				grep -qF 'scan window open for everyone: no restriction' "${_fl}"
		fi
		if [ -f "${_rp}" ]; then
			check "durg-ratelimit enforce refuses an empty allow-list" grep -qF 'enforcement would block everybody' "${_rp}"
			check "durg-ratelimit enforce refuses to lock out the administrator running it" grep -qF 'this would lock you out' "${_rp}"
			check "unconfirmed enforcement switches itself off (enforce confirm)" grep -qF 'enforcement was not confirmed in time' "${_rp}"
		fi
		if [ "${MODE}" = "runtime" ]; then
			check_warn "allow-list rules present in pf when enforcement is on (info: off by default)" \
				sh -c 'pfctl -sr 2>/dev/null | grep -q "DURG-FW management allow" || ! grep -q "<enforce>1</enforce>" /conf/config.xml'
		fi
	fi

	# ---- block time (kit .41)
	if [ -n "${DV_MGMT_BLOCK_MINUTES}" ]; then
		_cj="${R}/usr/local/opnsense/mvc/app/models/OPNsense/Firewall/static_aliases/core.json"
		if [ -f "${_cj}" ]; then
			check "sshlockout entries expire after ${DV_MGMT_BLOCK_MINUTES} min" \
				sh -c '[ "$(awk "/\"name\": \"sshlockout\"/{f=1} f&&/\"expire\":/{print; exit}" "$0" | tr -cd 0-9)" = "$1" ]' "${_cj}" "$((DV_MGMT_BLOCK_MINUTES * 60))"
		else
			result WARN "static_aliases/core.json not found here - block time not checked"
		fi
	fi

	# ---- scan window tool (kit .35)
	if [ "${DV_RATE_TOOL}" = "1" ]; then
		_rp="${R}/usr/local/opnsense/scripts/durg/ratelimit.php"
		check "durg-ratelimit tool is shipped" test -f "${_rp}"
		check "durg-ratelimit command is executable" test -x "${R}/usr/local/sbin/durg-ratelimit"
		check "durg-captcha command is executable" test -x "${R}/usr/local/sbin/durg-captcha"
		if [ -f "${_rp}" ]; then
			check "durg-ratelimit has no unreplaced placeholders" sh -c '! grep -q "@@" "$1"' sh "${_rp}"
			check "scan window maximum is ${DV_SCAN_MAX_HOURS} h" grep -qF "define('DURG_RL_MAX_HOURS', ${DV_SCAN_MAX_HOURS});" "${_rp}"
			check "scan windows must have an end (--for required)" grep -qF "a scan window must always have an end" "${_rp}"
			if command -v php >/dev/null 2>&1; then
				check "durg-ratelimit parses (php -l)" php -l "${_rp}"
			fi
		fi
		# kit .49: configd names an action <file topic> + <section>: [ratelimit.expire] in actions_durg.conf
		# is "durg ratelimit expire", the cron command
		check "scan-window expiry is registered with configd as \"durg ratelimit expire\" (the cron command)" \
			grep -qx '\[ratelimit.expire\]' "${R}/usr/local/opnsense/service/conf/actions.d/actions_durg.conf"
		_xr="${R}/usr/local/etc/config.xml.sample"
		if [ -f "${_xr}" ]; then
			check "scan-window expiry runs every minute (cron)" grep -qF '<command>durg ratelimit expire</command>' "${_xr}"
			[ -z "${DV_RATE_EXEMPT}" ] || check "permanent exempt sources seeded (${DV_RATE_EXEMPT})" \
				grep -qF "<ratelimit><exempt>${DV_RATE_EXEMPT}</exempt>" "${_xr}"
		fi
		if [ "${MODE}" = "runtime" ]; then
			if _rs="$(/usr/local/sbin/durg-ratelimit status 2>&1)"; then
				result PASS "durg-ratelimit status runs"
				if printf '%s\n' "${_rs}" | grep -q 'Scan window *: OPEN'; then
					result WARN "a scan window is open: $(printf '%s\n' "${_rs}" | grep 'Scan window *: OPEN')"
				fi
			else
				result FAIL "durg-ratelimit status failed: ${_rs}"
			fi
		fi
	fi

	# ---- sshd drop-in
	if [ "${DV_SSH_HARDEN}" = "1" ]; then
		_sd="${R}/usr/local/etc/ssh/sshd_config.d/10-durg-hardening.conf"
		if [ -f "${_sd}" ]; then
			for _o in "MaxAuthTries 3" "LoginGraceTime 30" "AllowAgentForwarding no" "AllowTcpForwarding local" "PermitEmptyPasswords no" "LogLevel VERBOSE"; do
				check "sshd drop-in sets: ${_o}" grep -qx "${_o}" "${_sd}"
			done
			check "sshd drop-in MACs list names no SHA-1 / MD5 / umac-64 MAC (Nessus 153588)" sh -c 'l=$(grep "^MACs " "$1"); [ -n "$l" ] && ! printf "%s\n" "$l" | grep -Eq "sha1|md5|umac-64"' sh "${_sd}"
		else
			result WARN "sshd drop-in not found here (base.txz on a DVD) - check with --root or --runtime"
		fi
		if [ "${MODE}" = "runtime" ] && [ -f /usr/local/etc/ssh/sshd_config ] && command -v sshd >/dev/null 2>&1; then
			_sshT="$(sshd -T -f /usr/local/etc/ssh/sshd_config 2>/dev/null)"
			if [ -n "${_sshT}" ]; then
				check "sshd effective: maxauthtries 3" sh -c 'printf "%s\n" "$1" | grep -qix "maxauthtries 3"' sh "${_sshT}"
				check "sshd effective: no remote forwarding (allowtcpforwarding local)" sh -c 'printf "%s\n" "$1" | grep -qix "allowtcpforwarding local"' sh "${_sshT}"
				check "sshd effective: no SHA-1 / MD5 MAC offered" sh -c '! printf "%s\n" "$1" | grep -i "^macs " | grep -Eq "sha1|md5|umac-64"' sh "${_sshT}"
				check_warn "sshd effective: password login off" sh -c 'printf "%s\n" "$1" | grep -qix "passwordauthentication no"' sh "${_sshT}"
				check_warn "sshd effective: root login off" sh -c 'printf "%s\n" "$1" | grep -qix "permitrootlogin no"' sh "${_sshT}"
			else
				result INFO "sshd -T gave no output (SSH never enabled on this unit, or host keys not generated yet)"
			fi
		fi
	fi

	# ---- shipped configuration: management binding, TLS syslog, scheduled check, least privilege
	if [ -f "${_xs}" ]; then
		if command -v xmllint >/dev/null 2>&1; then
			check "config.xml.sample is well-formed XML after all seeds" xmllint --noout "${_xs}"
		fi
		if [ "${DV_DNS_HIDE}" = "1" ]; then
			check "Unbound hideidentity + hideversion seeded (Nessus 35371/72779)" grep -qF "<hideidentity>1</hideidentity><hideversion>1</hideversion>" "${_xs}"
		fi
		if [ -n "${DV_MGMT_IFACES}" ]; then
			check "web GUI bound to ${DV_MGMT_IFACES} only" grep -qF "<protocol>https</protocol><interfaces>${DV_MGMT_IFACES}</interfaces>" "${_xs}"
			check "sshd bound to ${DV_MGMT_IFACES} only" grep -qF "<group>admins</group><interfaces>${DV_MGMT_IFACES}</interfaces>" "${_xs}"
		fi
		if [ -n "${DV_SYSLOG_TLS_HOST}" ]; then
			check "TLS syslog destination ${DV_SYSLOG_TLS_HOST}:${DV_SYSLOG_TLS_PORT} shipped" \
				sh -c 'grep -qF "<transport>tls4</transport>" "$1" && grep -qF "<hostname>$2</hostname>" "$1" && grep -qF "<port>$3</port>" "$1"' sh "${_xs}" "${DV_SYSLOG_TLS_HOST}" "${DV_SYSLOG_TLS_PORT}"
			check "TLS syslog forwards ${DV_SYSLOG_TLS_FACILITY}" grep -qF "<facility>${DV_SYSLOG_TLS_FACILITY}</facility>" "${_xs}"
			_st="${R}/usr/local/opnsense/service/templates/OPNsense/Syslog/syslog-ng-destinations.conf"
			if [ -f "${_st}" ]; then
				check "syslog template: client key/certificate only when a certificate is selected" grep -qF '{% if destination.certificate %}' "${_st}"
			fi
		fi
		if [ "${DV_INTEGRITY}" = "1" ]; then
			check "daily integrity check is scheduled (cron)" grep -qF '<command>durg integrity check</command>' "${_xs}"
		fi
		if [ "${DV_PLUGINS_OFF}" = "1" ]; then
			_pe="$(durg_plugins_enabled "${_xs}")"
			check "no plugin service is enabled in the shipped configuration${_pe:+ (enabled: ${_pe})}" test -z "${_pe}"
		fi
		if [ "${DV_LEAST_PRIVILEGE}" = "1" ]; then
			check "least privilege: no API keys in the shipped configuration" lacks '<apikeys>' "${_xs}"
			check "least privilege: SSH is not enabled by default" \
				sh -c '! awk "/<ssh>/{s=1} s&&/<enabled>/{f=1} /<\/ssh>/{s=0} END{exit !f}" "$1"' sh "${_xs}"
			check "least privilege: no SSH password or root login by default" lacks '<(passwordauth|permitrootlogin)[ />]' "${_xs}"
			check "least privilege: SSH lockout, rate-limit and anti-lockout rules not disabled" lacks '<(no_sshlockout|no_virusprot|noantilockout)[ />]' "${_xs}"
			check "least privilege: no SNMP daemon configured" lacks '<snmpd>' "${_xs}"
		fi
	else
		result WARN "config.xml.sample not found here (base.txz on a DVD) - seeds checked with --root or --runtime"
	fi

	# ---- kernel audit
	if [ "${DV_AUDITD}" = "1" ]; then
		_ah="${R}/usr/local/etc/rc.syshook.d/early/06-durg-audit"
		if [ -f "${_ah}" ]; then
			check "audit hook installed and executable" test -x "${_ah}"
			check "audit hook never halts the machine (policy cnt)" grep -qF 'setkey policy cnt,argv' "${_ah}"
		else
			result WARN "audit hook not found here (base.txz on a DVD) - check with --root or --runtime"
		fi
		# kit .48: the upstream base is built WITHOUT_AUDIT unless the build removes it
		if [ -d "${R}/usr/sbin" ]; then
			check "the base system has the audit tools (auditd, audit_control)" \
				sh -c '[ -x "$1/usr/sbin/auditd" ] && [ -f "$1/etc/security/audit_control" ]' sh "${R}"
		fi
		if [ "${MODE}" = "runtime" ]; then
			check "auditd is running" /usr/sbin/service auditd onestatus
			check "audit_control records login, authentication and administrative events" \
				grep -qx 'flags:lo,aa,ad' /etc/security/audit_control
			check "audit trail directory /var/audit exists and is private" \
				sh -c '[ -d /var/audit ] && [ "$(stat -f %Lp /var/audit)" = "700" ]'
		fi
	fi

	# ---- file integrity
	if [ "${DV_INTEGRITY}" = "1" ]; then
		_it="${R}/usr/local/opnsense/scripts/durg/integrity.sh"
		if [ -f "${_it}" ]; then
			check "integrity tool installed and executable" test -x "${_it}"
			check "integrity tool is registered with configd as \"durg integrity check\" (the cron command)" \
				grep -qx '\[integrity.check\]' "${R}/usr/local/opnsense/service/conf/actions.d/actions_durg.conf"
			check "integrity check runs at boot" test -x "${R}/usr/local/etc/rc.syshook.d/start/94-durg-integrity"
		else
			result WARN "integrity tool not found here (base.txz on a DVD) - check with --root or --runtime"
		fi
		if [ "${MODE}" = "runtime" ]; then
			if [ -f /conf/durg-integrity/created ]; then
				result PASS "integrity baseline recorded ($(date -r "$(cat /conf/durg-integrity/created)" '+%Y-%m-%d %H:%M'))"
				if [ -s /conf/durg-integrity/last-check ]; then
					result WARN "the last integrity check reported differences - see /conf/durg-integrity/last-check"
				fi
			else
				result WARN "no integrity baseline yet (it is recorded at first boot, in the background)"
			fi
		fi
	fi

	# ---- kit 136: cryptographic self-tests (FPT_TST_EXT.1)
	if [ "${DV_SELFTEST}" = "1" ]; then
		_st="${R}/usr/local/opnsense/scripts/durg/selftest.php"
		if [ -f "${_st}" ]; then
			check "cryptographic self-test program installed" test -x "${_st}"
			check "self-tests run at boot before any service (rc.syshook.d/early/02-durg-selftest)" test -x "${R}/usr/local/etc/rc.syshook.d/early/02-durg-selftest"
			check "self-test boot hook powers the unit off on a failure" grep -q '/sbin/shutdown -p now' "${R}/usr/local/etc/rc.syshook.d/early/02-durg-selftest"
			check "self-tests can be run on demand (configd \"durg selftest\")" grep -qx '\[selftest\]' "${R}/usr/local/opnsense/service/conf/actions.d/actions_durg.conf"
			check "self-test program ships no private key" lacks 'PRIVATE KEY' "${_st}"
		else
			result WARN "self-test program not found here (base.txz on a DVD) - check with --root or --runtime"
		fi
		if [ "${MODE}" = "runtime" ]; then
			if [ -s /var/run/durg-selftest.ok ]; then
				result PASS "cryptographic self-tests passed at this boot ($(cat /var/run/durg-selftest.ok))"
			else
				result FAIL "no record of passed self-tests at this boot (/var/run/durg-selftest.ok)"
			fi
			if _sto="$(/usr/local/bin/php "${_st}" 2>&1)"; then
				result PASS "cryptographic self-tests on demand: $(printf '%s\n' "${_sto}" | tail -n 1 | sed 's/^.*: //')"
			else
				result FAIL "cryptographic self-tests on demand failed: $(printf '%s\n' "${_sto}" | grep '^FAIL' | head -n 3 | tr '\n' ' ')"
			fi
		fi
	fi

	# ---- kit 136: revocation check of the TLS log channel (FIA_X509_EXT.1)
	if [ "${DV_SYSLOG_REVOCATION}" = "1" ]; then
		_sg="${R}/usr/local/opnsense/scripts/syslog/generate_certs.php"
		_stt="${R}/usr/local/opnsense/service/templates/OPNsense/Syslog/syslog-ng-destinations.conf"
		if [ -f "${_sg}" ]; then
			check "TLS log destinations get a per-destination trust directory (server CA + CRL)" grep -q 'DURG-FW: per-destination trust directory' "${_sg}"
			check "syslog-ng uses the per-destination trust directory for CA and CRL" grep -q 'syslog-ng/ca.d/{{dest_key}}' "${_stt}"
			check "revocation check is required by default for TLS log destinations" sh -c "grep -A3 '<require_crl ' '${R}/usr/local/opnsense/mvc/app/models/OPNsense/Syslog/Syslog.xml' | grep -q '<Default>1</Default>'"
			check "a CRL change reconfigures syslog" grep -q "'crl' => \['core_trust_crl', 'system_syslog_start'\]" "${R}/usr/local/etc/inc/plugins.inc.d/core.inc"
		else
			result WARN "syslog certificate generator not found here (base.txz on a DVD) - check with --root or --runtime"
		fi
		if [ "${MODE}" = "runtime" ]; then
			for _ss in /usr/local/etc/syslog-ng/ca.d/*.status; do
				[ -f "${_ss}" ] || continue
				case "$(cat "${_ss}")" in
				ok:*)     result PASS "TLS log destination $(basename "${_ss}" .status): $(cat "${_ss}")" ;;
				refused*) result WARN "TLS log destination $(basename "${_ss}" .status): $(cat "${_ss}") - import the server CA and its CRL (System > Trust)" ;;
				*)        result WARN "TLS log destination $(basename "${_ss}" .status): $(cat "${_ss}")" ;;
				esac
			done
		fi
	fi

	# ---- kit 138: firmware pack store pruned after completed updates
	if [ -f "${R}/usr/local/opnsense/scripts/durg/fwupdate-apply.sh" ]; then
		check "firmware pack store: sets of completed updates are pruned (fwupdate-apply.sh --prune)" grep -q '^prune_done()' "${R}/usr/local/opnsense/scripts/durg/fwupdate-apply.sh"
		check "firmware pack store is pruned at every boot (rc.syshook.d/start/93-durg-fwprune)" test -x "${R}/usr/local/etc/rc.syshook.d/start/93-durg-fwprune"
		check "HA: pfsync bulk update is completed after boot (K13; 96-durg-pfsyncwatch, pfsync-watch.sh)" sh -c 'test -x "$1/usr/local/etc/rc.syshook.d/start/96-durg-pfsyncwatch" && grep -q "syncdev" "$1/usr/local/opnsense/scripts/durg/pfsync-watch.sh" && grep -q "syncok" "$1/usr/local/opnsense/scripts/durg/pfsync-watch.sh"' sh "${R}"
		check "support: diagnostics bundle without secrets (durg-diag: redacted configuration, leak check)" sh -c 'test -x "$1/usr/local/sbin/durg-diag" && grep -q "REDACTED" "$1/usr/local/sbin/durg-diag" && grep -q "leak check" "$1/usr/local/sbin/durg-diag"' sh "${R}"
		if [ -f "${R}/usr/local/opnsense/scripts/durg/tpm-status.py" ]; then
			check "TPM 2.0 check at boot (01-durg-tpm, tpm-status.py; kit 143)" sh -c 'test -x "$1/usr/local/etc/rc.syshook.d/early/01-durg-tpm" && grep -q "TPM2_SelfTest" "$1/usr/local/opnsense/scripts/durg/tpm-status.py"' sh "${R}"
			if [ "${MODE}" = "runtime" ]; then
				if [ -s /var/run/durg-tpm.status ]; then
					if grep -q '^present=yes' /var/run/durg-tpm.status; then
						result INFO "TPM: $(sed -n 's/^version=//p' /var/run/durg-tpm.status) $(sed -n 's/^manufacturer=//p' /var/run/durg-tpm.status), self-test $(sed -n 's/^selftest=//p' /var/run/durg-tpm.status | sed 's/^$/not run/'), $(sed -n 's/^entropy=//p' /var/run/durg-tpm.status | sed 's/^$/no entropy at boot/')"
					else
						result INFO "TPM: none in this unit (TPM 2.0 is used when present)"
					fi
				else
					result INFO "TPM: not checked at this boot (/var/run/durg-tpm.status missing)"
				fi
			fi
		fi
	fi
	if [ "${MODE}" = "runtime" ] && [ -d /var/db/durg-fwupdate ]; then
		result INFO "firmware pack store: $(du -sh /var/db/durg-fwupdate 2>/dev/null | cut -f1) in /var/db/durg-fwupdate"
	fi

	# ---- kit 137: key destruction on factory reset, per-unit RADIUS certificates, entropy health tests
	if [ "${DV_KEYWIPE}" = "1" ]; then
		_sysi="${R}/usr/local/etc/inc/system.inc"
		if [ -f "${_sysi}" ]; then
			check "factory reset key destruction program installed (durg-keywipe)" test -x "${R}/usr/local/sbin/durg-keywipe"
			check "factory reset runs durg-keywipe before /conf is wiped" sh -c "grep -B1 \"/bin/rm -fr /conf/\" '${_sysi}' | grep -q 'durg-keywipe --reset'"
		else
			result WARN "system.inc not found here (base.txz on a DVD) - check with --root or --runtime"
		fi
		if [ "${MODE}" = "runtime" ] && [ -x /usr/local/sbin/durg-keywipe ]; then
			result INFO "factory reset would destroy: $(/usr/local/sbin/durg-keywipe --dry-run | tail -n 1 | sed 's/^durg-keywipe: //')"
		fi
	fi
	if [ "${DV_UNITCERTS}" = "1" ]; then
		if [ -d "${R}/usr/local/etc/rc.syshook.d/early" ]; then
			check "FreeRADIUS certificates are made per unit (rc.syshook.d/early/28-durg-unitcerts)" test -x "${R}/usr/local/etc/rc.syshook.d/early/28-durg-unitcerts"
		fi
		if [ "${MODE}" = "runtime" ] && [ -d /usr/local/etc/raddb/certs ]; then
			if [ -f /conf/.durg-unit-raddb-certs ]; then
				result PASS "FreeRADIUS certificates were made on this unit"
			else
				result WARN "FreeRADIUS certificates not yet made on this unit (they are made in the background at boot; see /var/log/durg-unit-raddb-certs.log)"
			fi
		fi
	fi
	if [ "${DV_RNG_HEALTH}" = "1" ]; then
		_lm="${R}/usr/local/etc/rc.loader.d/20-misc"
		[ -f "${_lm}" ] && check "entropy source health tests switched on at boot (kern.random.nist_healthtest_enabled)" grep -q '^kern.random.nist_healthtest_enabled="1"' "${_lm}"
		if [ "${MODE}" = "runtime" ]; then
			if [ "$(sysctl -n kern.random.nist_healthtest_enabled 2>/dev/null)" = "1" ]; then
				result PASS "entropy source health tests active (NIST SP 800-90B)"
			else
				result FAIL "entropy source health tests not active (kern.random.nist_healthtest_enabled)"
			fi
		fi
	fi

	# ---- runtime: API-key users must sit in a named ACL group and expire; syslog-ng must parse
	if [ "${MODE}" = "runtime" ] && [ "${DV_LEAST_PRIVILEGE}" = "1" ] && [ -f /conf/config.xml ] && command -v php >/dev/null 2>&1; then
		php -r '
			$x = @simplexml_load_file("/conf/config.xml");
			if (!$x) { exit(3); }
			$full = [];
			foreach ($x->system->group as $g) {
				foreach ($g->priv as $p) { if ((string)$p === "page-all") { $full[(string)$g->name] = $g; } }
			}
			foreach ($x->system->user as $u) {
				$n = isset($u->apikeys) ? count($u->apikeys->children()) : 0;
				if ($n == 0) { continue; }
				$admin = 0;
				foreach (explode(",", (string)$u->groupname) as $gn) { if (isset($full[$gn])) { $admin = 1; } }
				foreach ($full as $g) { foreach ($g->member as $m) { if ((string)$m === (string)$u->uid) { $admin = 1; } } }
				printf("%s|%d|%s|%d\n", (string)$u->name, $n, (string)$u->expires, $admin);
			}
		' > "${WORK}/apiusers" 2>/dev/null
		if [ $? -eq 0 ]; then
			if [ ! -s "${WORK}/apiusers" ]; then
				result PASS "least privilege: no user holds an API key"
			else
				while IFS='|' read -r _un _nk _ex _adm; do
					if [ "${_adm}" = "1" ]; then
						result FAIL "API key user '${_un}' is in a full-admin group (page-all): give it a group limited to the endpoints it needs"
					else
						result PASS "API key user '${_un}' is not a full administrator"
					fi
					if [ -z "${_ex}" ]; then
						result FAIL "API key user '${_un}' has no account expiry: set one (API authentication refuses an expired account)"
					else
						result PASS "API key user '${_un}' expires ${_ex}"
					fi
				done < "${WORK}/apiusers"
			fi
		else
			result WARN "could not read /conf/config.xml to audit API-key users"
		fi
		if command -v syslog-ng >/dev/null 2>&1 && [ -f /usr/local/etc/syslog-ng.conf ]; then
			check_warn "syslog-ng configuration parses (destinations, TLS)" syslog-ng --syntax-only -f /usr/local/etc/syslog-ng.conf
		fi
		sockstat -46l 2>/dev/null | awk 'NR>1 {print $1, $2, $5, $6}' | sort -u > "${WORK}/listeners"
		result INFO "listening sockets (review for services you did not intend): $(wc -l < "${WORK}/listeners" | tr -d ' ')"
		sed 's/^/        /' "${WORK}/listeners" | tee -a "${OUT}"
		# expected-listener list from a commissioned unit (kit .45): warn only
		_lf=""
		for _c in "${DV_LISTENERS_FILE}" /conf/durg-listeners.allow /usr/local/etc/durg-listeners.allow; do
			[ -n "${_c}" ] && [ -f "${_c}" ] && { _lf="${_c}"; break; }
		done
		if [ -z "${_lf}" ]; then
			result INFO "no expected-listener list: on the commissioned unit run 'sh durg-verify.sh --save-listeners /tmp/l.allow', review it and copy it to /conf/durg-listeners.allow"
		else
			durg_listeners_now > "${WORK}/now"
			_unexp=0
			while read -r _lp _lpr _lpo; do
				if ! awk -v p="${_lp}" -v r="${_lpr}" -v o="${_lpo}" '$1 !~ /^#/ && $1 == p && $2 == r && ($3 == o || $3 == "*") {f=1} END{exit !f}' "${_lf}"; then
					result WARN "unexpected listener: ${_lp} ${_lpr} port ${_lpo} is not in ${_lf}"
					_unexp=$((_unexp + 1))
				fi
			done < "${WORK}/now"
			[ "${_unexp}" -gt 0 ] || result PASS "every listening program is in the expected-listener list (${_lf})"
		fi
	fi
fi

# ---------------------------------------------------------------- web asset names (GUI_ASSET_RENAME)
if [ "${DV_ASSET_RENAME}" = "1" ]; then
	section "Web asset names: nothing the browser receives is named after OPNsense"
	_wad=""
	for _d in "${R}/usr/local/opnsense/www" "${R}/usr/local/www" "${R}/usr/local/opnsense/mvc/app/views" \
		"${R}/usr/local/opnsense/mvc/app/controllers"; do
		[ -d "${_d}" ] && _wad="${_wad} ${_d}"
	done
	if [ -z "${_wad}" ]; then
		result FAIL "no GUI directories found under ${R:-/}usr/local - web asset names cannot be verified"
	else
		# shellcheck disable=SC2086
		_waf="$(find ${_wad} -type f \( -name 'opnsense.js' -o -name 'opnsense[_-]*' \) 2>/dev/null | head -n 5)"
		if [ -z "${_waf}" ]; then
			result PASS "no served script or stylesheet is named after OPNsense"
		else
			result FAIL "served files still named after OPNsense:"
			printf '%s\n' "${_waf}" | sed "s#^${R}##; s#^#      #" | tee -a "${OUT}"
		fi
		# shellcheck disable=SC2086
		# (written o[p]nsense: the renamed copy of this checker must still look for the upstream names)
		_wal="$(grep -rnIE 'o[p]nsense-treeview|o[p]nsense_bootgrid|o[p]nsense-bootgrid|o[p]nsense_favorites|o[p]nsense-favorites|o[p]nsense_health|o[p]nsense_menusystem|o[p]nsense_status|o[p]nsense_theme|o[p]nsense_ui|o[p]nsense_widget_manager|o[p]nsense_legacy|o[p]nsense_sidebar_toggle|o[p]nsense_standard_table_form|o[p]nsense-generic-error-dialog|o[p]nsense-table-mobile-header|o[p]nsense-rules|label-o[p]nsense|O[P]NsenseStdWaitDialog|o[p]nsenseGlobalOpenToggles|(^|[^A-Za-z0-9_.@-])o[p]nsense\.js([^A-Za-z0-9_]|$)' ${_wad} 2>/dev/null | head -n 5)"
		if [ -z "${_wal}" ]; then
			result PASS "no page, script or stylesheet uses the upstream asset names, ids or classes"
		else
			result FAIL "upstream asset names, ids or classes still used:"
			printf '%s\n' "${_wal}" | cut -c1-200 | sed "s#^${R}##; s#^#      #" | tee -a "${OUT}"
		fi
		for _f in js/durgfw.js js/durgfw_ui.js js/durgfw_bootgrid.js js/durgfw_theme.js css/durgfw-bootgrid.css; do
			check "renamed asset present: /ui/${_f}" test -f "${R}/usr/local/opnsense/www/${_f}"
		done
		check "renamed asset present: /javascript/durgfw_legacy.js" test -f "${R}/usr/local/www/javascript/durgfw_legacy.js"
	fi
fi

# ---------------------------------------------------------------- library versions (GUI_HIDE_LIB_VERSIONS)
if [ "${DV_HIDE_LIB_VERSIONS}" = "1" ]; then
	section "Library versions: the served JavaScript and CSS libraries do not announce their version"
	_lvd=""
	for _d in "${R}/usr/local/opnsense/www" "${R}/usr/local/www" "${R}/usr/local/opnsense/scripts/captiveportal"; do
		[ -d "${_d}" ] && _lvd="${_lvd} ${_d}"
	done
	if [ -z "${_lvd}" ]; then
		result FAIL "no GUI directories found under ${R:-/}usr/local - library versions cannot be verified"
	else
		# shellcheck disable=SC2086
		_lvl="$(find ${_lvd} -type f \( -name '*.js' -o -name '*.css' \) -exec grep -nHE "[A-Za-z@][A-Za-z0-9@/._-]* v[0-9]+\.[0-9]+\.[0-9]+|Font Awesome (Free|Pro) [0-9]|[A-Za-z0-9] version:? [0-9]+\.[0-9]+\.[0-9]+|JqTree [0-9]|(version|VERSION|GDRev)[[:space:]]*[:=][[:space:]]*.[0-9]+\.[0-9]+\.[0-9]+|datepicker\.version=.[0-9]|var f=.[0-9]+\.[0-9]+\.[0-9]+|value:function\(\)\{return.[0-9]+\.[0-9]+\.[0-9]+|sourceMappingURL=" {} + 2>/dev/null | grep -vE 'svg version=|xml version=' | head -n 5)"
		if [ -z "${_lvl}" ]; then
			result PASS "no served script or stylesheet announces a library version (banner or VERSION constant)"
		else
			result FAIL "library version strings still served:"
			printf '%s\n' "${_lvl}" | cut -c1-200 | sed "s#^${R}##; s#^#      #" | tee -a "${OUT}"
		fi
		# shellcheck disable=SC2086
		_lvn="$(find ${_lvd} -type f -name 'jquery-[0-9]*.js' 2>/dev/null | head -n 3)"
		if [ -z "${_lvn}" ]; then
			result PASS "no jQuery file name carries a version"
		else
			result FAIL "versioned jQuery files still served: $(printf '%s ' ${_lvn} | sed "s#${R}##g")"
		fi
		# shellcheck disable=SC2086
		_lvm="$(find ${_lvd} -type f -name '*.map' 2>/dev/null | head -n 3)"
		if [ -z "${_lvm}" ]; then
			result PASS "no source map is served"
		else
			result FAIL "source maps still served: $(printf '%s ' ${_lvm} | sed "s#${R}##g")"
		fi
		check "jQuery served as /ui/js/jquery.min.js" test -f "${R}/usr/local/opnsense/www/js/jquery.min.js"
		check "bootstrap.min.js keeps its copyright line" grep -q 'Copyright' "${R}/usr/local/opnsense/www/js/bootstrap.min.js"
	fi
fi

# ---------------------------------------------------------------- service versions (HIDE_SERVICE_VERSIONS)
if [ "${DV_HIDE_SERVICE_VERSIONS}" = "1" ]; then
	section "Service versions: network services do not announce their software version"
	_svb=""
	for _b in usr/local/sbin/sshd usr/local/libexec/sshd-session usr/local/libexec/sshd-auth; do
		[ -f "${R}/${_b}" ] && _svb="${_svb} ${R}/${_b}"
	done
	if [ -z "${_svb}" ]; then
		result FAIL "no OpenSSH server binaries under ${R:-/}usr/local"
	else
		# shellcheck disable=SC2086
		_svl="$(strings -a ${_svb} 2>/dev/null | grep -xE 'OpenSSH_[0-9]+\.[0-9]+(p[0-9]+)?' | sort -u; strings -a ${_svb} 2>/dev/null | grep -oE 'hpn[0-9]+v[0-9]+|FreeBSD-openssh-portable[^ ]*' | sort -u)"
		if [ -z "${_svl}" ]; then
			result PASS "SSH banner carries no version (no OpenSSH_x.y, HPN tag or FreeBSD-openssh-portable addendum)"
		else
			result FAIL "SSH binaries still carry version text: $(printf '%s ' ${_svl})"
		fi
	fi
	check "sshd drop-in sets VersionAddendum none" grep -qx 'VersionAddendum none' "${R}/usr/local/etc/ssh/sshd_config.d/10-durg-hardening.conf"
	_cpz="${R}/usr/local/opnsense/service/templates/OPNsense/Captiveportal/lighttpd-zone.conf"
	if [ -f "${_cpz}" ]; then
		check "captive portal web server sends no Server name" grep -qE '^server\.tag[[:space:]]+= ""' "${_cpz}"
	else
		result WARN "captive portal template not in the image - not checked"
	fi
	_px="${R}/usr/local/opnsense/mvc/app/models/OPNsense/Proxy/Proxy.xml"
	if [ -f "${_px}" ]; then
		check "proxy: version string suppressed by default" grep -qF '<suppressVersion type="BooleanField"><Default>1</Default></suppressVersion>' "${_px}"
		check "proxy: no Via header by default" grep -qF '<useViaHeader type="BooleanField"><Default>0</Default></useViaHeader>' "${_px}"
	else
		result INFO "web proxy plugin not in the image - not checked"
	fi
	_sn="${R}/usr/local/opnsense/service/templates/OPNsense/Netsnmp/snmpd.conf"
	if [ -f "${_sn}" ]; then
		check "SNMP: sysDescr set (no OS version)" grep -qE '^sysDescr ' "${_sn}"
	else
		result INFO "SNMP plugin not in the image - not checked"
	fi
	_ll="${R}/usr/local/opnsense/service/templates/OPNsense/Lldpd/lldpd.conf"
	if [ -f "${_ll}" ]; then
		check "LLDP: system description set (no OS version)" grep -q '^configure system description ' "${_ll}"
	else
		result INFO "LLDP plugin not in the image - not checked"
	fi
	# kit .48 (build 115): DNS, NTP, c-icap and the GUI asset tags
	check "Unbound: hide-version always (version.bind)" grep -qx 'hide-version: yes' "${R}/usr/local/opnsense/service/templates/OPNsense/Unbound/core/advanced.conf"
	check "Unbound: hide-identity always (id.server)" grep -qx 'hide-identity: yes' "${R}/usr/local/opnsense/service/templates/OPNsense/Unbound/core/advanced.conf"
	check "Dnsmasq: no-ident always" grep -qF 'DURG-FW: no-ident always' "${R}/usr/local/opnsense/service/templates/OPNsense/Dnsmasq/dnsmasq.conf"
	check "ntpd: noquery always (no ntpd version over ntpq)" grep -qF 'DURG-FW: noquery always' "${R}/usr/local/etc/inc/plugins.inc.d/ntpd.inc"
	check "GUI asset tags differ per unit (login page does not name the release)" grep -qF "file_get_contents('/etc/hostid')" "${R}/usr/local/www/guiconfig.inc"
	_cil="${R}/usr/local/bin/c-icap"
	if [ -f "${_cil}" ]; then
		check "c-icap: no version in the Server/Service/Via headers" lacks_str "${_cil}" 'C-ICAP/'
		_civ="$(ls "${R}"/usr/local/etc/c-icap/templates/virus_scan/en/VIRUS_FOUND "${R}"/usr/local/opnsense/service/templates/OPNsense/CICAP/VIRUS_FOUND 2>/dev/null | head -n 1)"
		[ -z "${_civ}" ] || check "c-icap: virus page names no engine version" lacks '%VVV' "${_civ}"
	else
		result INFO "c-icap not in the image - not checked"
	fi
	if [ "${MODE}" = "runtime" ]; then
		_ntc="/var/etc/ntpd.conf"
		[ -f "${_ntc}" ] && check "ntpd running config: restrict default has noquery" grep -qE '^restrict default .*noquery' "${_ntc}"
		if command -v drill >/dev/null 2>&1; then
			_vb="$(drill -Q -c CH -t TXT version.bind @127.0.0.1 2>/dev/null; drill -Q CH TXT version.bind @127.0.0.1 2>/dev/null)"
			if printf '%s' "${_vb}" | grep -qiE 'unbound|dnsmasq|[0-9]+\.[0-9]+\.[0-9]+'; then
				result FAIL "the DNS server answers version.bind: ${_vb}"
			else
				result PASS "the DNS server does not answer version.bind"
			fi
		fi
		if command -v curl >/dev/null 2>&1; then
			curl -sk --max-time 10 -D "${WORK}/e404.h" -o "${WORK}/e404.b" https://127.0.0.1/durgprobe-missing.php >/dev/null 2>&1 || true
			curl -sk --max-time 10 -D "${WORK}/e401.h" -o "${WORK}/e401.b" https://127.0.0.1/api/durgprobe/a/b >/dev/null 2>&1 || true
			if cat "${WORK}/e404.h" "${WORK}/e404.b" "${WORK}/e401.h" "${WORK}/e401.b" 2>/dev/null \
				| grep -qiE 'lighttpd/|php/[0-9]|x-powered-by|phalcon|/usr/local/|stack trace|[0-9]+\.[0-9]+\.[0-9]+_[0-9]+'; then
				result FAIL "an error page or API error names software, a version or a path"
			else
				result PASS "error pages and API errors name no software, version or path"
			fi
		fi
	fi
fi

# ---------------------------------------------------------------- signature bundle (kit .28)
if [ "${DV_SIGBUNDLE}" = "1" ]; then
	section "Signature bundle: Suricata rules and ClamAV databases (kit .28)"
	_sbi="${R}/usr/local/share/durg/sigbundle.info"
	_sbx="${R}/usr/local/etc/config.xml.sample"
	if [ ! -f "${_sbi}" ]; then
		result FAIL "bundle record ${_sbi#${R}} is missing - the signatures did not reach the image (the tools hook did not run, or the installer does not carry /usr/local/share)"
	else
		result PASS "bundle record present: $(sed -n 's/^created=//p' "${_sbi}" | head -n 1)"
		if [ "${DV_SIGBUNDLE_SURICATA}" = "1" ]; then
			_sbl="$(sed -n 's/^suricata_list=//p' "${_sbi}" | head -n 1)"
			_sbloc="$(sed -n 's/^suricata_local_list=//p' "${_sbi}" | head -n 1)"
			_sbab="$(sed -n 's/^suricata_abuse_list=//p' "${_sbi}" | head -n 1)"
			_sbco="$(sed -n 's/^suricata_community_list=//p' "${_sbi}" | head -n 1)"
			_sbxl="$(sed -n 's/^suricata_extra_list=//p' "${_sbi}" | head -n 1)"
			_sbxd="$(sed -n 's/^suricata_extra_data=//p' "${_sbi}" | head -n 1)"
			check "the record names the bundled Suricata rule files" test -n "${_sbl}"
			_sbn=0
			for _rf in ${_sbl} ${_sbloc} ${_sbab} ${_sbco} ${_sbxl}; do
				_rp="${R}/usr/local/etc/suricata/rules/${_rf}"
				if [ ! -s "${_rp}" ]; then
					result FAIL "rule file ${_rf} is missing or empty"
					continue
				fi
				_sbn=$((_sbn + 1))
				case " ${_sbl} " in
				*" ${_rf} "*)
					check "${_rf}: first line is the download hash OPNsense compares (so it does not re-download needlessly)" \
						sh -c 'head -n 1 "$1" | grep -qE "^#@opnsense_download_hash:[0-9a-f]{32}$"' sh "${_rp}"
					;;
				esac
				case "${_rf}" in
				botcc.portgrouped.rules|emerging-deleted.rules)
					# ET ships these without active rules (portgrouped: header only; deleted: retired rules, all commented out)
					if grep -qE '^[[:space:]]*(alert|drop|reject|pass) ' "${_rp}"; then
						result PASS "${_rf}: holds at least one rule"
					else
						result INFO "${_rf}: no active rules (upstream ships it so; retired or empty ET file)"
					fi
					;;
				*)
					check "${_rf}: holds at least one rule" grep -qE '^[[:space:]]*(alert|drop|reject|pass) ' "${_rp}"
					;;
				esac
				if [ -f "${_sbx}" ]; then
					check "${_rf}: enabled in the shipped Suricata rule-set selection" \
						grep -qF "<filename>${_rf}</filename><enabled>1</enabled>" "${_sbx}"
				fi
			done
			result INFO "Suricata: ${_sbn} rule files, $(sed -n 's/^suricata_rules=//p' "${_sbi}" | head -n 1) ET rules, ET version $(sed -n 's/^suricata_version=//p' "${_sbi}" | head -n 1); abuse.ch: ${_sbab:-none}; community: ${_sbco:-none} ($(sed -n 's/^suricata_extra_rules=//p' "${_sbi}" | head -n 1) rules)"
			for _rf in ${_sbab} ${_sbco}; do
				check "${_rf}: plain rules, no OPNsense download hash (only ET carries one)" \
					sh -c '! head -n 1 "$1" | grep -q "^#@opnsense_download_hash"' sh "${R}/usr/local/etc/suricata/rules/${_rf}"
			done
			if [ -n "${DV_ABUSE_CH}" ] && [ "${DV_ABUSE_CH}" != "none" ]; then
				for _a in ${DV_ABUSE_CH}; do
					case "${_a}" in sslbl) _af=abuse.ch.sslblacklist.rules ;; feodo) _af=abuse.ch.feodotracker.rules ;; urlhaus) _af=abuse.ch.urlhaus.rules ;; threatfox) _af=abuse.ch.threatfox.rules ;; *) continue ;; esac
					check "abuse.ch ${_a}: ${_af} is in the bundle" sh -c 'case " $1 " in *" $2 "*) exit 0 ;; esac; exit 1' sh "${_sbab}" "${_af}"
				done
			fi
			if [ -n "${DV_EXTRA_RULESETS}" ] && [ "${DV_EXTRA_RULESETS}" != "none" ]; then
				check "extra rule sets (${DV_EXTRA_RULESETS}): rule files are in the bundle" test -n "${_sbxl}"
				for _xd in ${_sbxd}; do
					check "dataset ${_xd} is installed next to the rules" test -s "${R}/usr/local/etc/suricata/rules/${_xd}"
				done
				for _xm in pt-open.xml julioliraup-antiphing.xml; do
					case "${_xm}:${DV_EXTRA_RULESETS}" in pt-open.xml:*ptopen*|julioliraup-antiphing.xml:*antiphishing*)
						check "rule-set metadata ${_xm} is in the core (the rule manager keeps the files)" test -f "${R}/usr/local/opnsense/scripts/suricata/metadata/rules/${_xm}" ;;
					esac
				done
			fi
			if [ "${DV_COMMUNITY}" = "opnsense" ]; then
				check "community (OPNsense application detection) rules are in the bundle" test -n "${_sbco}"
			fi
			if [ -f "${_sbx}" ]; then
				check "intrusion detection is not switched on by the shipped configuration (an operator decides)" \
					sh -c 'test "$(xmllint --xpath "string(//IDS/general/enabled)" "$1" 2>/dev/null)" != "1"' sh "${_sbx}"
			fi
		fi
		if [ "${DV_SIGBUNDLE_CLAMAV}" = "1" ]; then
			for _d in main daily bytecode; do
				_cf="${R}/var/db/clamav/${_d}.cvd"
				if [ ! -f "${_cf}" ]; then
					result FAIL "ClamAV ${_d}.cvd is missing"
					continue
				fi
				check "ClamAV ${_d}.cvd has the ClamAV-VDB header" sh -c 'head -c 10 "$1" | grep -q "^ClamAV-VDB"' sh "${_cf}"
				_cm="$(head -c 512 "${_cf}" | tr -d '\000' | cut -d: -f6)"
				_cs="$(tail -c +513 "${_cf}" | openssl md5 -r 2>/dev/null | cut -d' ' -f1)"
				check "ClamAV ${_d}.cvd: header md5 matches the file (not damaged by the image build)" test -n "${_cm}" -a "${_cm}" = "${_cs}"
			done
			result INFO "ClamAV: main $(sed -n 's/^clamav_main_version=//p' "${_sbi}" | head -n 1), daily $(sed -n 's/^clamav_daily_version=//p' "${_sbi}" | head -n 1), bytecode $(sed -n 's/^clamav_bytecode_version=//p' "${_sbi}" | head -n 1) (clamd checks each database's digital signature when it loads it)"
		fi
		if [ -n "${DV_SURICATA_MIRROR}" ]; then
			if [ -f "${R}/usr/local/opnsense/scripts/suricata/metadata/rules/et-open.xml" ]; then
				check "Suricata updates come from ${DV_SURICATA_MIRROR}" \
					grep -qF "<location url=\"${DV_SURICATA_MIRROR}emerging.rules.tar.gz\"" "${R}/usr/local/opnsense/scripts/suricata/metadata/rules/et-open.xml"
			else
				result WARN "et-open.xml not found here (base.txz on a DVD) - check with --root or --runtime"
			fi
		fi
		if [ -n "${DV_CLAMAV_MIRROR}" ] && [ -f "${_sbx}" ]; then
			check "ClamAV updates come from ${DV_CLAMAV_MIRROR}" grep -qF "<fc_databasemirror>${DV_CLAMAV_MIRROR}</fc_databasemirror>" "${_sbx}"
		fi
		check "signature loader and its configd action are shipped" \
			sh -c 'test -x "$1/usr/local/opnsense/scripts/durg/sigload.sh" && test -f "$1/usr/local/opnsense/service/conf/actions.d/actions_durgsig.conf"' sh "${R}"
		if [ "${MODE}" = "runtime" ]; then
			check_warn "ClamAV: clamd can load the bundled databases (clamscan sees a database)" \
				sh -c 'command -v clamscan >/dev/null && clamscan --quiet -d /var/db/clamav /dev/null'
			check_warn "Suricata: the installed rule files are in opnsense.rules (open Services: Intrusion Detection, Apply)" \
				sh -c 'ls /usr/local/etc/suricata/opnsense.rules/*.rules >/dev/null 2>&1'
		fi
	fi
fi

# ---------------------------------------------------------------- data loss prevention (kit .31)
if [ "${DV_DLP_RULES}" = "1" ] || [ "${DV_DLP_CLAMAV}" = "1" ]; then
	section "Data loss prevention (DLP kit)"
	_sx="${R}/usr/local/etc/config.xml.sample"
	if [ "${DV_DLP_RULES}" = "1" ]; then
		_dxm="${R}/usr/local/opnsense/scripts/suricata/metadata/rules/durg-dlp.xml"
		if [ -f "${_dxm}" ]; then
			check "durg-dlp.xml is well-formed XML" xmllint --noout "${_dxm}"
			check "durg-dlp.xml names the ruleset file durg-dlp.rules (description dlp, prefix durg)" \
				sh -c 'grep -q "<file description=\"dlp\">durg-dlp.rules</file>" "$1" && grep -q "prefix=\"durg\"" "$1"' sh "${_dxm}"
			if [ -n "${DV_DLP_URL}" ]; then
				check "durg-dlp.xml location is ${DV_DLP_URL}" grep -qF "<location url=\"${DV_DLP_URL}\"" "${_dxm}"
			fi
		else
			result WARN "durg-dlp.xml not found here (core package) - check with --root or --runtime"
		fi
		# the rules and the hash list in the image (the signature bundle puts them there)
		_dr="${R}/usr/local/etc/suricata/rules/durg-dlp.rules"
		_dh="${R}/usr/local/etc/suricata/rules/durg-registered-docs.sha256"
		if [ "${DV_SIGBUNDLE}" = "1" ] || [ -f "${_dr}" ]; then
			if [ -f "${_dr}" ]; then
				if [ -n "${DV_DLP_RULES_SHA}" ]; then
					check "durg-dlp.rules has the SHA-256 of the kit's file (${DV_DLP_RULES_SHA})" test "$(dv_sha256 "${_dr}")" = "${DV_DLP_RULES_SHA}"
				fi
				check "every shipped DLP rule has the action alert (no drop, reject or pass)" \
					sh -c '! LC_ALL=C grep -vE "^(alert |#|[[:space:]]*$)" "$1" | grep -q .' sh "${_dr}"
				check "durg-dlp.rules holds rules" sh -c 'LC_ALL=C grep -qE "^alert " "$1"' sh "${_dr}"
				check "every DLP rule sid is in 1900001-1900999" \
					sh -c 'LC_ALL=C grep -E "^alert " "$1" | LC_ALL=C grep -o "sid:[0-9]*" | cut -d: -f2 | awk "BEGIN{n=0} {n++; if (\$1 < 1900001 || \$1 > 1900999) bad=1} END{if (bad || n==0) exit 1; exit 0}"' sh "${_dr}"
				check "the rules name only the hash list durg-registered-docs.sha256" \
					sh -c '[ "$(LC_ALL=C grep -E "^alert " "$1" | LC_ALL=C grep -o "filesha256:[^;]*" | sort -u)" = "filesha256:durg-registered-docs.sha256" ]' sh "${_dr}"
			else
				result FAIL "durg-dlp.rules is missing from usr/local/etc/suricata/rules (the signature bundle did not carry it)"
			fi
			if [ -f "${_dh}" ]; then
				if [ -n "${DV_DLP_HASHLIST_SHA}" ]; then
					check "durg-registered-docs.sha256 has the SHA-256 of the list as built (${DV_DLP_HASHLIST_SHA})" test "$(dv_sha256 "${_dh}")" = "${DV_DLP_HASHLIST_SHA}"
				fi
				check "the shipped hash list holds no hashes (comment header only)" lacks '^[0-9A-Fa-f]{64}' "${_dh}"
				check "the hash list is not a rules file (name does not end in .rules)" sh -c 'case "$1" in *.rules) exit 1 ;; esac' sh "${_dh}"
			else
				result FAIL "durg-registered-docs.sha256 is missing from usr/local/etc/suricata/rules"
			fi
		fi
		# the shipped IDS configuration: rules selectable (ticked) but switched off by a policy; intrusion detection stays off
		if [ -f "${_sx}" ]; then
			_dfu="$(sed -n 's|.*<file uuid="\([^"]*\)"><filename>durg-dlp.rules</filename><enabled>1</enabled>.*|\1|p' "${_sx}" | head -n 1)"
			_dpu="$(sed -n 's|.*<policy uuid="[^"]*"><enabled>1</enabled><prio>900</prio><rulesets>\([^<]*\)</rulesets><new_action>disable</new_action>.*|\1|p' "${_sx}" | head -n 1)"
			check "config.xml.sample lists durg-dlp.rules as an (enabled) rule file, so the next download keeps it" test -n "${_dfu}"
			check "config.xml.sample: a policy switches the whole durg-dlp.rules ruleset off (shipped selectable, not enabled)" test -n "${_dfu}" -a "${_dpu}" = "${_dfu}"
		else
			result WARN "config.xml.sample not found here - the DLP policy was not checked"
		fi
		# the IDS template
		_dt="${R}/usr/local/opnsense/service/templates/OPNsense/IDS/suricata.yaml"
		if [ -f "${_dt}" ]; then
			if [ -n "${DV_DLP_SECRET_NET}" ]; then
				check "suricata.yaml template: SECRET_NET is [${DV_DLP_SECRET_NET}]" grep -qxF "    SECRET_NET: \"[${DV_DLP_SECRET_NET}]\"" "${_dt}"
				check "suricata.yaml template: RESTRICTED_NET is [${DV_DLP_RESTRICTED_NET}]" grep -qxF "    RESTRICTED_NET: \"[${DV_DLP_RESTRICTED_NET}]\"" "${_dt}"
				check "suricata.yaml template: UNCLASS_NET is [${DV_DLP_UNCLASS_NET}]" grep -qxF "    UNCLASS_NET: \"[${DV_DLP_UNCLASS_NET}]\"" "${_dt}"
			else
				check "suricata.yaml template defines SECRET_NET, RESTRICTED_NET and UNCLASS_NET" \
					sh -c 'grep -q "^    SECRET_NET: " "$1" && grep -q "^    RESTRICTED_NET: " "$1" && grep -q "^    UNCLASS_NET: " "$1"' sh "${_dt}"
			fi
			check "suricata.yaml template: eve alert payload logging is forced off (both eve outputs)" \
				sh -c '[ "$(grep -c "if false and not helpers.empty(.OPNsense.IDS.general.LogPayload.)" "$1")" = "2" ] && ! grep -qE "\{%[[:space:]]+if not helpers.empty\(.OPNsense.IDS.general.LogPayload.\)" "$1"' sh "${_dt}"
			check "suricata.yaml template: payload, payload-printable and packet are set to no" \
				sh -c '[ "$(grep -cE "^[[:space:]]+payload: no[[:space:]]*$" "$1")" -ge 2 ] && [ "$(grep -cE "^[[:space:]]+payload-printable: no[[:space:]]*$" "$1")" -ge 2 ] && [ "$(grep -cE "^[[:space:]]+packet: no[[:space:]]*$" "$1")" -ge 2 ]' sh "${_dt}"
			check "suricata.yaml template: HTTP request body limit is above the upstream 100kb" lacks 'request-body-limit: 100kb' "${_dt}"
			check "suricata.yaml template: SMTP MIME decoding on" \
				sh -c 'grep -qE "decode-mime: yes" "$1" && grep -qE "decode-base64: yes" "$1" && grep -qE "decode-quoted-printable: yes" "$1"' sh "${_dt}"
			check "suricata.yaml template: stream reassembly depth is above the upstream 1mb" lacks '^    depth: 1mb' "${_dt}"
		else
			result WARN "${_dt#${R}} not found here (core package) - the IDS template was not checked"
		fi
		_dir="${R}/usr/local/opnsense/scripts/suricata/installRules.py"
		if [ -f "${_dir}" ]; then
			check "installRules.py copies *.sha256 hash lists next to the installed rules" grep -q 'DURG-FW DLP: hash lists' "${_dir}"
			check "installRules.py never treats a hash list as a rules file (rules are listed with *.rules only)" grep -q "glob.glob('%s\\*.rules' % rule_source_directory)" "${R}/usr/local/opnsense/scripts/suricata/lib/rulecache.py"
		else
			result WARN "installRules.py not found here (core package) - not checked"
		fi
		if [ "${MODE}" = "runtime" ]; then
			_gen="/usr/local/etc/suricata/suricata.yaml"
			if [ -f "${_gen}" ]; then
				check "running configuration defines the three zone variables" \
					sh -c 'grep -q "^    SECRET_NET: " "$1" && grep -q "^    RESTRICTED_NET: " "$1" && grep -q "^    UNCLASS_NET: " "$1"' sh "${_gen}"
				check "running configuration: no payload, printable payload or packet logging" \
					sh -c '! grep -qE "^[[:space:]]+(payload|payload-printable|packet): yes" "$1"' sh "${_gen}"
			else
				result INFO "no generated suricata.yaml yet (intrusion detection never applied)"
			fi
		fi
	fi
	if [ "${DV_DLP_CLAMAV}" = "1" ]; then
		_dy="${R}/var/db/clamav/durg-dlp-markings.yar"
		if [ -f "${_dy}" ]; then
			if [ -n "${DV_DLP_YARA_SHA}" ]; then
				check "ClamAV database directory holds durg-dlp-markings.yar with the SHA-256 of the kit's file (${DV_DLP_YARA_SHA})" test "$(dv_sha256 "${_dy}")" = "${DV_DLP_YARA_SHA}"
			else
				result PASS "ClamAV database directory holds durg-dlp-markings.yar"
			fi
		else
			result FAIL "durg-dlp-markings.yar is missing from var/db/clamav (the signature bundle did not carry it)"
		fi
		_dcl="${R}/usr/local/opnsense/service/templates/OPNsense/ClamAV/clamd.conf"
		if [ -f "${_dcl}" ]; then
			if grep -q 'AlertEncryptedDoc' "${_dcl}"; then
				result INFO "clamd.conf template can alert on encrypted documents"
			else
				result INFO "clamd.conf template has no AlertEncryptedDoc option: ClamAV does not alert on encrypted Office/PDF documents ('block encrypted archives' covers archives only, and only when ticked)"
			fi
		fi
		if [ "${MODE}" = "runtime" ]; then
			check_warn "ClamAV loads durg-dlp-markings.yar (clamscan accepts the signature file)" \
				sh -c 'command -v clamscan >/dev/null && clamscan --quiet -d /var/db/clamav/durg-dlp-markings.yar /dev/null'
		fi
	fi
fi

# ---------------------------------------------------------------- CIS-style FreeBSD profile
if [ "${DV_CIS}" = "1" ]; then
	section "CIS-style FreeBSD profile (files)"
	_ch="${R}/usr/local/etc/rc.syshook.d/early/07-durg-cis"
	_cs="${R}/usr/local/etc/ssh/sshd_config.d"
	check "CIS hook installed and executable" test -x "${_ch}"
	check "CIS hook sets kern.sugid_coredump=0" grep -q '^kern.sugid_coredump 0' "${_ch}"
	check "CIS hook never touches securelevel (comments ignored)" \
		sh -c '! grep -v "^[[:space:]]*#" "$1" | grep -q securelevel' sh "${_ch}"
	check "sshd CIS drop-in: no X11 forwarding" grep -qx 'X11Forwarding no' "${_cs}/20-durg-cis.conf"
	check "sshd CIS drop-in: no host-based authentication" grep -qx 'HostbasedAuthentication no' "${_cs}/20-durg-cis.conf"
	check "sshd CIS drop-in: rhosts ignored" grep -qx 'IgnoreRhosts yes' "${_cs}/20-durg-cis.conf"
	check "sshd pre-login banner present and not empty" test -s "${_cs}/20-durg-banner.txt"
fi

# ---------------------------------------------------------------- running system
if [ "${MODE}" = "runtime" ]; then
	section "Running system"
	if [ "${DV_CIS}" = "1" ]; then
		section "CIS-style FreeBSD profile (running system)"
		_sc() { # name expected
			_v="$(sysctl -n "$1" 2>/dev/null || echo missing)"
			if [ "$1" = "kern.randompid" ] && [ "${_v}" != "missing" ] && [ "${_v}" -gt 0 ] 2>/dev/null; then
				# FreeBSD replaces the configured 1 by a random modulus (100-1123): any value above 0 means on
				result PASS "sysctl kern.randompid = ${_v} (random PIDs on)"
			elif [ "${_v}" = "$2" ]; then result PASS "sysctl $1 = $2"
			elif [ "${_v}" = "missing" ]; then result WARN "sysctl $1 not present in this kernel"
			else result FAIL "sysctl $1 = ${_v} (expected $2)"; fi
		}
		for _p in "kern.sugid_coredump 0" "vfs.usermount 0" "net.inet.tcp.restrict_rst 1" "net.inet6.icmp6.nodeinfo 0" \
			"kern.coredump 0" "security.bsd.see_other_uids 0" "net.inet.ip.sourceroute 0" "net.inet.ip.accept_sourceroute 0" \
			"net.inet.icmp.bmcastecho 0" "net.inet.icmp.tstamprepl 0" "net.inet.tcp.drop_synfin 1" "kern.randompid 1" "net.inet.tcp.blackhole 2"; do
			_sc ${_p}
		done
		_pm() { # file mode
			[ -e "$1" ] || return 0
			_m="$(stat -f '%Lp' "$1" 2>/dev/null)"
			check "$1 mode ${_m} is no looser than $2" sh -c '[ $(( 0$1 & ~0$2 )) -eq 0 ]' _ "${_m}" "$2"
		}
		_pm /etc/master.passwd 600
		_pm /etc/crontab 644
		_pm /boot/loader.conf 644
		_pm /etc/ssh/ssh_host_ed25519_key 600
		_pm /etc/ssh/ssh_host_rsa_key 600
		_pm /etc/ssh/ssh_host_ecdsa_key 600
		# live media (root file system on the DVD/USB image) has the installer account with UID 0
		_live=""; [ "$(mount -p 2>/dev/null | awk '$2 == "/" { print $3; exit }')" = "cd9660" ] && _live=1
		if [ -n "${_live}" ]; then
			result INFO "live system (running from the installation medium): the installer account with UID 0 is part of it"
			check "only root (and the live installer) have UID 0" sh -c '[ -z "$(awk -F: "\$3==0 && \$1!=\"root\" && \$1!=\"installer\"{print \$1}" /etc/passwd)" ]'
		else
			check "only root has UID 0" sh -c '[ "$(awk -F: "\$3==0{print \$1}" /etc/passwd | tr "\n" " ")" = "root " ]'
		fi
		check "no account has an empty password" sh -c '! awk -F: "\$2==\"\"{f=1} END{exit !f}" /etc/master.passwd'
		if [ -n "${_live}" ]; then
			check "no duplicate UIDs (UID 0 of the live installer excepted)" sh -c '[ -z "$(awk -F: "\$1!=\"installer\"{print \$3}" /etc/passwd | sort | uniq -d)" ]'
		else
			check "no duplicate UIDs" sh -c '[ -z "$(cut -d: -f3 /etc/passwd | sort | uniq -d)" ]'
		fi
		check "no duplicate user names" sh -c '[ -z "$(cut -d: -f1 /etc/passwd | sort | uniq -d)" ]'
		check "no .rhosts, .shosts or .netrc in a home directory" sh -c '! find /root /home /usr/home -maxdepth 2 \( -name .rhosts -o -name .shosts -o -name .netrc \) 2>/dev/null | grep -q .'
		check "su to root needs the wheel group (pam_group)" sh -c 'grep -qE "^auth[[:space:]]+requisite[[:space:]]+pam_group" /etc/pam.d/su'
		check "no world-writable file without sticky directory in /etc, /usr/local/etc, /boot" sh -c '! find /etc /usr/local/etc /boot -xdev -type f -perm -0002 2>/dev/null | grep -q .'
		for _d in inetd telnetd ftpd rshd rlogind rpcbind nfsd mountd sendmail tftpd; do
			if pgrep -x "${_d}" >/dev/null 2>&1; then result FAIL "legacy service ${_d} is running"; fi
		done
		_open="$(sockstat -4 -6 -l 2>/dev/null | awk 'NR>1 {print $2 ":" $NF}' | sort -u | tr '\n' ' ')"
		result INFO "listening sockets (review): ${_open}"
		result INFO "set-uid/set-gid programs: $(find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | wc -l | tr -d ' ') (list: find / -xdev -perm -4000 -o -perm -2000)"
	fi
	if [ -f /var/etc/ntpd.conf ]; then
		check "ntpd.conf has no 'pool' directive (a pool re-resolves DNS and re-probes without end)" lacks '^[[:space:]]*pool[[:space:]]' /var/etc/ntpd.conf
		check "ntpd.conf names no public pool" lacks 'pool\.ntp\.org' /var/etc/ntpd.conf
		check "ntpd.conf has no iburst" lacks 'iburst' /var/etc/ntpd.conf
	fi
	for _cc in /usr/local/etc/chrony.conf /usr/local/etc/chrony/chrony.conf; do
		[ -f "${_cc}" ] || continue
		check "${_cc} names no public pool" lacks 'pool\.ntp\.org' "${_cc}"
		if pgrep -x ntpd >/dev/null 2>&1 && pgrep -x chronyd >/dev/null 2>&1; then
			result WARN "ntpd and chronyd both run - use one time daemon (two clients double the requests)"
		fi
	done
	for _m in pf pflog pfsync carp if_vlan if_lagg if_bridge if_gre if_gif if_enc; do
		check "kernel module ${_m} loaded or built in" kldstat -q -m "${_m}"
	done
	check "pf is enabled" sh -c 'pfctl -s info 2>/dev/null | grep -q "Status: Enabled"'
	if kldstat -q -m ipsec || sysctl -N net.inet.ipsec.def_policy >/dev/null 2>&1; then
		result PASS "IPsec support available"
	else
		result WARN "IPsec module not loaded (normal until an IPsec tunnel is configured)"
	fi
	_gui_local=""
	if fetch_local / "${WORK}/login.html"; then
		_gui_local=1
		result PASS "web GUI answers on https://127.0.0.1/"
		if [ "${DV_LOGIN}" = "1" ]; then
			check "served login page carries the brand panel" grep -q 'durg-login-brand' "${WORK}/login.html"
			LC_ALL=C awk -v mode=report -f "${AWKF}" "${WORK}/login.html" > "${WORK}/login-hits"
			check "served login page shows no OPNsense text" test ! -s "${WORK}/login-hits"
		fi
	else
		result WARN "web GUI does not answer on https://127.0.0.1/ (listen address restricted?)"
	fi
	if [ "${DV_LOCAL_HELP}" = "1" ] && [ -z "${_gui_local}" ]; then
		result INFO "local manual not fetched: the web GUI does not listen on 127.0.0.1 (see the warning above)"
	elif [ "${DV_LOCAL_HELP}" = "1" ]; then
		check "local manual answers with HTTP 200 on https://127.0.0.1${HELP_URL}" \
			sh -c 'fetch -q -T 10 -o "$1" --no-verify-peer "$2" && grep -q "name=\"durg-help\"" "$1"' \
			sh "${WORK}/help.html" "https://127.0.0.1${HELP_URL}"
	fi
	_mode="$(stat -f %Lp /conf/config.xml 2>/dev/null)"
	case "${_mode}" in
	*0) result PASS "/conf/config.xml is not world-readable (mode ${_mode})" ;;
	*)  result FAIL "/conf/config.xml mode is ${_mode:-unknown}" ;;
	esac
	if [ -f /var/run/dmesg.boot ] && [ "${DV_BANNER}" != "off" ]; then
		check "boot messages show \"${DV_TITLE}\"" grep -qF "${DV_TITLE}" /var/run/dmesg.boot
	fi
	_rep="$(pkg query '%R' "${DV_CORE_NAME}" 2>/dev/null)"
	result INFO "core package ${DV_CORE_NAME} is recorded as installed from: ${_rep:-unknown}"
	if [ "${INTEGRITY}" = "1" ]; then
		check "pkg check -s -a (checksums of all installed files)" pkg check -s -a
		# kit .53: name the changed or missing files, so a failure says what was modified
		_pkc="$(pkg check -s -a 2>&1 | grep -E 'checksum mismatch|missing' | sed 's/^[^:]*: //')"
		if [ -n "${_pkc}" ]; then
			result INFO "files that differ from their package ($(printf '%s\n' "${_pkc}" | wc -l | tr -d ' ')): $(printf '%s\n' "${_pkc}" | head -n 12 | sed 's/checksum mismatch for //' | tr '\n' ' ')"
		fi
	fi
fi

# ---------------------------------------------------------------- boot and services (kit .49)
# Faults found on the installed 26.7.4_118: sshd refused its configuration, the Unbound templates
# failed (Unbound did not start), openssl could not make a certificate on read-only media, c-icap
# was restarted at every boot while switched off.
section "Boot and services"
_osi="${R}/usr/local/etc/inc/plugins.inc.d/openssh.inc"
if [ -f "${_osi}" ]; then
	check "openssh.inc names the ML-DSA key type as the shipped OpenSSH does (no ...@openssh.com)" lacks 'ssh-mldsa44-ed25519@openssh\.com' "${_osi}"
fi
for _c in "${R}/usr/local/etc/ssl/opnsense.cnf"; do
	[ -f "${_c}" ] && check "${_c#${R}} keeps no RANDFILE in \$HOME" lacks '^RANDFILE[[:space:]]*=[[:space:]]*\$ENV::HOME' "${_c}"
done
for _tg in "${R}/usr/local/opnsense/service/templates/OPNsense/IDS/suricata.yaml" "${R}/usr/local/opnsense/service/templates/OPNsense/WazuhAgent/ossec.conf"; do
	[ -f "${_tg}" ] && check "template ${_tg##*/templates/} writes nothing until its service has settings" sh -c 'head -n 1 "$1" | grep -q "^{% if helpers.exists("' sh "${_tg}"
done
_ci="${R}/usr/local/etc/rc.syshook.d/start/50-c-icap"
[ -f "${_ci}" ] && check "c-icap start hook restarts only an enabled service" grep -q 'c-icap enabled || exit 0' "${_ci}"
_osh="${R}/usr/local/sbin/opnsense-shell"
[ -f "${_osh}" ] && check "console menu option 9 is \"Firewall live view\"" grep -q '9) Firewall live view' "${_osh}"
# kit .50: the firmware remote/tiers queries do not log a pkg fetch error when no mirror is reachable
_fq="${R}/usr/local/opnsense/scripts/firmware/query.sh"
[ -f "${_fq}" ] && check "firmware remote query refreshes the catalogue quietly (no configd log error without a mirror)" lacks 'update -q && ' "${_fq}"
_cxs="${R}/usr/local/etc/config.xml"
if [ -f "${_cxs}" ] && grep -q '<unboundplus' "${_cxs}"; then
	# an unversioned section is completed by the boot migration with every model default
	check "shipped Unbound section is unversioned (the boot migration writes its defaults)" lacks '<unboundplus version=' "${_cxs}"
fi
if [ "${MODE}" = "runtime" ]; then
	if [ -f /usr/local/etc/ssh/sshd_config ]; then
		check "sshd accepts its configuration (sshd -t)" /usr/local/sbin/sshd -t -f /usr/local/etc/ssh/sshd_config
	fi
	check "configd wrote every template without error (configd log)" sh -c '! grep -q "error generating template" /var/log/configd/latest.log'
	# kit .49 (build 120): the boot step "Generating configuration" renders every template without configd
	check "boot template step succeeds (template_ctl.py: templates...done)" sh -c '/usr/local/opnsense/service/template_ctl.py "*" 2>/dev/null | grep -q "templates...done"'
	_cda="$(configctl configd actions 2>/dev/null)"
	for _cc in "durg ratelimit expire" "durg integrity check"; do
		if grep -qF "<command>${_cc}</command>" /conf/config.xml 2>/dev/null; then
			check "cron command \"${_cc}\" is a configd action" sh -c 'printf "%s\n" "$1" | grep -q "^$2 \["' sh "${_cda}" "${_cc}"
		fi
	done
	if sed -n '/<unboundplus/,/<\/general>/p' /conf/config.xml 2>/dev/null | grep -q '<enabled>1</enabled>'; then
		check "Unbound is enabled and running" pgrep -x unbound
	fi
	if [ "${DV_PRUNE_LANG}" = "1" ]; then
		check "no installed package lists a non-English catalog" sh -c '! pkg query -a "%Fp" 2>/dev/null | grep -E "^/usr/local/share/locale/[a-z]{2,3}(_[A-Za-z]{2,4})?([@.][A-Za-z0-9_-]+)*/" | grep -qvE "^/usr/local/share/locale/en([_@][^/]*)?/"'
	fi
fi

# ---------------------------------------------------------------- functional names in the GUI (kit .52)
# Menus, titles, labels, help texts and privilege names show what a service does, not the software
# behind it. Code, paths, packages and logs keep the names, so only displayed XML text is checked.
if [ "${DV_GUI_NAMES}" = "1" ]; then
	section "Functional names in the web GUI (kit .52)"
	_gn_re='(Suricata|ClamAV|C-ICAP|c-icap|Squid|FreeRADIUS|FreeRadius|Unbound|Dnsmasq|Kea|Chrony|Monit|LLDPd|Lldpd|Wazuh|Syslog-ng|Configd|QEMU|Hostwatch|llama\.cpp|FRR|OpenSSH)'
	_gn_left=0
	for _gn_d in "${R}/usr/local/opnsense/mvc/app" "${R}/usr/local/durgfw/mvc/app"; do
		[ -d "${_gn_d}" ] || continue
		_gn_n="$(find "${_gn_d}" -name '*.xml' -exec grep -hoE "(VisibleName=\"[^\"]*|<(label|help|title|VisibleName)>[^<]*)" {} + 2>/dev/null \
			| grep -cE "(^|[^A-Za-z0-9/._-])${_gn_re}([^A-Za-z0-9/_-]|$)")"
		_gn_left=$((_gn_left + _gn_n))
		# menu entries named only by their XML tag (no VisibleName): the tag is what the menu shows
		_gn_n="$(find "${_gn_d}" -path '*/Menu/Menu.xml' -exec grep -hE '^[[:space:]]*<[A-Za-z]' {} + 2>/dev/null | grep -v 'VisibleName=' \
			| sed -E 's/^[[:space:]]*<([A-Za-z][A-Za-z0-9_-]*).*/\1/' | grep -cE "^(${_gn_re}|Net-SNMP|DHCRelay)")"
		_gn_left=$((_gn_left + _gn_n))
		# outside services keep their name only after the function: "DNS Filtering (OpenDNS)"
		_gn_n="$(find "${_gn_d}" -path '*/Menu/Menu.xml' -exec grep -hc '<OpenDNS VisibleName="OpenDNS"' {} + 2>/dev/null | awk '{s+=$1} END {print s+0}')"
		_gn_left=$((_gn_left + _gn_n))
	done
	check "menus, page titles, labels and help texts show functional names (${_gn_left} software names left)" test "${_gn_left}" -eq 0
fi

# ---------------------------------------------------------------- root password and setup wizard (kit .53)
# One root password, asked once, checked by the policy everywhere; setup wizard texts.
section "Root password and setup wizard (kit .53)"
_pwl="${R}/usr/local/opnsense/mvc/app/library/OPNsense/Auth/Local.php"
if [ -f "${_pwl}" ]; then
	check "password policy: every non-alphanumeric character counts as special" grep -qF "preg_match_all('/[^A-Za-z0-9]/', \$new_password" "${_pwl}"
	check "user manager enforces the password policy when an administrator sets a password" grep -qF "the password policy also applies when an administrator sets a password" "${R}/usr/local/opnsense/mvc/app/controllers/OPNsense/Auth/Api/UserController.php"
	check "console password reset enforces the password policy (3 paths)" sh -c '[ "$(grep -c "checkPolicy(\$admin_user" "$1")" = 3 ]' sh "${R}/usr/local/opnsense/scripts/shell/password.php"
	_wzc="${R}/usr/local/opnsense/mvc/app/controllers/OPNsense/Core/InitialSetupController.php"
	check "setup wizard: no root password step" grep -qF "DURG-FW: no root password step" "${_wzc}"
	check "setup wizard: the model never writes the root password" grep -qF "DURG-FW: the wizard never sets the root password" "${R}/usr/local/opnsense/mvc/app/models/OPNsense/Core/InitialSetup.php"
	check "setup wizard: texts name the Skip wizard button (not the logo)" sh -c 'grep -qF "Skip wizard" "$1" && ! grep -q "clicking the logo" "$1" && grep -qF "Skip wizard" "$2" && ! grep -q "click on the logo" "$2" && grep -qF "Skip wizard" "$3"' sh "${_wzc}" "${R}/usr/local/www/index.php" "${R}/usr/local/opnsense/mvc/app/views/OPNsense/Core/initial_setup.volt"
	_dw="${R}/usr/local/opnsense/www/js/widgets"
	if [ -f "${_dw}/DurgStatus.js" ]; then
		check "dashboard: security widgets installed with their metadata" sh -c 'for f in DurgDash DurgStatus DurgThreats DurgAttackers DurgFirewall DurgApps; do test -f "$1/$f.js" || exit 1; done; grep -q "<durgstatus>" "$1/Metadata/DurgDashboard.xml"' sh "${_dw}"
		check "dashboard: security overview is the default layout" grep -q "getDefaultDashboardUpstream" "${R}/usr/local/opnsense/mvc/app/controllers/OPNsense/Core/Api/DashboardController.php"
		check "dashboard: widgets insert traffic-derived text escaped only" sh -c '! grep -l "\.html(d\.\|innerHTML" "$1"/Durg*.js' sh "${_dw}"
	fi
	check "IPsec page: hint for the WAN firewall rules" grep -q "durg_ipsec_hint" "${R}/usr/local/opnsense/mvc/app/views/OPNsense/IPsec/connections.volt"
	_pxv="${R}/usr/local/opnsense/mvc/app/views/OPNsense/Proxy/index.volt"
	[ -f "${_pxv}" ] && check "proxy page: hint for the transparent-mode port-forward rule" grep -q "durg_proxy_hint" "${_pxv}"
	check "setup wizard: finish page without donation text" lacks 'donating to the project' "${R}/usr/local/www/index.php"
fi
_irp="$(ls "${R}"/usr/libexec/bsdinstall/opnsense-rootpass "${R}"/usr/libexec/bsdinstall/durgfw-rootpass 2>/dev/null | head -n 1)"
if [ -n "${_irp}" ] && [ -f "${R}/usr/libexec/bsdinstall/durg-time" ]; then
	check "installer: root password step is the required, policy-checked DURG step" sh -c 'grep -q "Set root password (required)" "$1" && ! grep -q "@@RULES@@" "$1" && sh -n "$1"' sh "${_irp}"
	check "installer: runs the root password step unconditionally" sh -c 'grep -q "the root password is required" "$1"' sh "$(ls "${R}"/usr/libexec/bsdinstall/opnsense "${R}"/usr/libexec/bsdinstall/durgfw 2>/dev/null | head -n 1)"
fi

# ---------------------------------------------------------------- components, rule library, AI (kit .51)
# The operator chooses the components (installer, console option 15, durg-features); everything stays
# installed. Suricata loads only the enabled rule sets; the others stay in the rule library.
if [ -f "${R}/usr/local/sbin/durg-features" ] || [ -d "${R}/usr/local/share/durg/rules-library" ]; then
	section "Components, rule library, AI assistant (kit .51)"
	_df="${R}/usr/local/sbin/durg-features"
	if [ -f "${_df}" ]; then
		check "durg-features is installed and executable" test -x "${_df}"
		check "durg-features parses" sh -n "${_df}"
		check "features.php is installed" test -f "${R}/usr/local/opnsense/scripts/durg/features.php"
		check "first-boot hook early/30-durg-features applies the installer choice" grep -q 'durg-features apply --boot' "${R}/usr/local/etc/rc.syshook.d/early/30-durg-features"
		_osh="${R}/usr/local/sbin/opnsense-shell"
		[ -f "${_osh}" ] && check "console menu option 15 is \"Change components\"" grep -q '15) Change components' "${_osh}"
		# the installer step: bsdinstall skips it silently when the script is not installed
		if [ -f "${R}/usr/libexec/bsdinstall/durg-time" ]; then
			check "installer has the components step (bsdinstall durg-features)" test -x "${R}/usr/libexec/bsdinstall/durg-features"
		fi
	fi
	_idsx="${R}/usr/local/opnsense/mvc/app/models/OPNsense/IDS/IDS.xml"
	[ -f "${_idsx}" ] && check "IDS pattern matcher default is ac-ks (memory)" sh -c 'sed -n "/<MPMAlgo /,/<\/MPMAlgo>/p" "$1" | grep -q "<Default>ac-ks</Default>"' sh "${_idsx}"
	_ir="${R}/usr/local/opnsense/scripts/suricata/installRules.py"
	[ -f "${_ir}" ] && check "installRules.py installs only the enabled rule sets" grep -q 'DURG-FW kit .51: install only the rule sets enabled' "${_ir}"
	_ru="${R}/usr/local/opnsense/scripts/suricata/rule-updater.py"
	[ -f "${_ru}" ] && check "rule-updater.py never deletes a file of the rule library" grep -q 'rules-library' "${_ru}"
	if [ "${MODE}" = "runtime" ]; then
		check "rule library holds the shipped rule files" sh -c '[ "$(ls /usr/local/share/durg/rules-library/*.rules 2>/dev/null | wc -l)" -gt 0 ]'
		check "rule library files are read-only" sh -c '[ -z "$(find /usr/local/share/durg/rules-library -type f -perm -u+w 2>/dev/null)" ]'
		_fs="$(/usr/local/sbin/durg-features show 2>/dev/null)"
		check "durg-features reports the components" sh -c 'printf "%s\n" "$1" | grep -qE "^ids=(off|standard|full)$"' sh "${_fs}"
		if printf '%s\n' "${_fs}" | grep -qE '^ids=(standard|full)$'; then
			check "IDS enabled: Suricata is running" pgrep -x suricata
			# kit 126: monitoring WAN only misses the LAN hosts (seen after NAT): application control and $HOME_NET rules
			check_warn "IDS enabled: a LAN interface is monitored (not only WAN)" sh -c 'sed -n "/<IDS /,/<\/general>/p" /conf/config.xml | grep -o "<interfaces>[^<]*</interfaces>" | head -n 1 | grep -q "lan"'
			# kit 143 (SEC-17): name-based - no installed file belongs to a rule set that is switched off. Files
			# without a rule-set entry (local rules, signature packs from DURG-CMS) are always loaded by design;
			# the old count allowed only 5 of them and failed on a unit with several DURG-CMS signature packs.
			check "IDS enabled: no switched-off rule set is installed" sh -c '
				c=/usr/local/etc/suricata/rule-updater.config
				for p in /usr/local/etc/suricata/opnsense.rules/*.rules; do
					[ -e "$p" ] || continue; f=${p##*/}
					grep -qxF "[$f]" "$c" 2>/dev/null || continue
					awk -v s="[$f]" "\$0==s{x=1;next} /^\[/{x=0} x && /^enabled *= *1/{e=1} END{exit !e}" "$c" || { echo "switched off but installed: $f"; exit 1; }
				done; exit 0'
		fi
		# kit 126: the gateway antivirus really scans (c-icap answered "clean" for every file when it started before
		# clamd; WEB-03 of the 125 acceptance test). A warning only: clamd needs a minute or two after boot.
		if [ "${MODE}" = "runtime" ] && /usr/local/etc/rc.d/c-icap enabled >/dev/null 2>&1 && command -v c-icap-client >/dev/null 2>&1; then
			check_warn "gateway antivirus: c-icap detects the EICAR test file" sh -c '
				t=$(mktemp) || exit 1
				printf "X5O!P%%@AP[4\\\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*" > "$t"
				r=$(c-icap-client -i ::1 -p 1344 -s avscan -f "$t" -resp http://durg-verify.local/eicar.com 2>&1); rm -f "$t"
				printf "%s" "$r" | grep -q "ICAP server" && ! printf "%s" "$r" | grep -q "Allow 204"'
		fi
		if [ -f /conf/durg-features.applied ]; then
			check "the components chosen in the installer were applied at first boot" test -f /conf/durg-features.applied
		fi
	fi
	_aip="${R}/usr/local/opnsense/scripts/durgai/suggestions.py"
	if [ -f "${_aip}" ]; then
		check "AI assistant: model-signing public key pinned (no private key)" sh -c '[ -f "$1" ] && ! grep -q "PRIVATE KEY" "$1"' sh "${R}/usr/local/etc/durgai/model-signing.pub"
		check "AI assistant: llama-server is installed" test -x "${R}/usr/local/bin/llama-server"
		check "AI assistant: ggml CPU backends for any x86-64 and for AVX2 (best one chosen at start)" \
			sh -c 'test -f "$1/usr/local/lib/ggml/libggml-cpu-x64.so" && test -f "$1/usr/local/lib/ggml/libggml-cpu-haswell.so"' sh "${R}"
		if ls "${R}"/usr/local/share/durgai/packs/*.tar >/dev/null 2>&1; then
			check "AI assistant: the language model pack in the image is signed by the pinned key" sh -c '
				t=$(mktemp -d) && tar -xf "$(ls "$1"/usr/local/share/durgai/packs/*.tar | head -n 1)" -C "$t" MANIFEST MANIFEST.sig \
				&& openssl dgst -sha256 -verify "$1/usr/local/etc/durgai/model-signing.pub" -signature "$t/MANIFEST.sig" "$t/MANIFEST" >/dev/null 2>&1; r=$?; rm -rf "$t"; exit $r' sh "${R}"
		fi
		# kit 141 / os-durg-ai 0.4.3: the language model is shown by a functional name only
		check "AI assistant: functional model name only (status, accuracy test, image file names)" sh -c '
			grep -q "DURG AI language model" "$1/usr/local/opnsense/scripts/durgai/model_pack.sh" \
			&& grep -q "DURG AI language model" "$1/usr/local/opnsense/scripts/durgai/eval_rules.py" \
			&& ! ls "$1"/usr/local/share/durgai/packs 2>/dev/null | grep -qiE "phi-?3"' sh "${R}"
		# os-durg-ai 0.4: own menu, overview, page buttons, intent check and the rule test set
		check "AI assistant: own top-level menu AI with an Overview page" sh -c 'grep -q "<DurgAI VisibleName=\"AI\"" "$1" && grep -q "/ui/durgai/index/overview" "$1" && ! grep -Eq "url=\"/ui/durgai/[a-z]+\"" "$1"' sh "$(ls "${R}"/usr/local/opnsense/mvc/app/models/OPNsense/DurgAI/Menu/Menu.xml 2>/dev/null | head -n 1)"
		check "AI assistant: page-buttons script loaded by the layout (once, only if installed)" sh -c '[ "$(grep -c "durgai_hooks.js" "$1")" = 2 ] && test -f "$2"' sh "${R}/usr/local/opnsense/mvc/app/views/layouts/default.volt" "${R}/usr/local/opnsense/www/js/durgai_hooks.js"
		check "AI assistant: page buttons show model text as text only" lacks '\.html\(' "${R}/usr/local/opnsense/www/js/durgai_hooks.js"
		check "AI assistant: llama-server uses the built-in chat template (--no-jinja, needed for constrained drafts)" grep -q -- "--no-jinja" "${R}/usr/local/opnsense/service/templates/OPNsense/DurgAI/jail.conf"
		check "AI assistant: rule test set has 100 or more requests" sh -c '[ "$(grep -c "\"request\"" "$1")" -ge 100 ]' sh "${R}/usr/local/opnsense/scripts/durgai/eval_rules.json"
		# python3 exists on the unit (AI plugin), not on the FreeBSD build host: there the check is skipped
		if ! command -v python3 >/dev/null 2>&1; then
			result INFO "AI assistant: intent check not run here (no python3 on this host; it runs with --runtime on the unit)"
		else
		check "AI assistant: intent check turns \"allow DNS ... only\" into allow + block-the-rest" sh -c 'cd "$1" && python3 -c "
import rules
ctx = {\"interfaces\": {\"lan\": \"LAN\"}, \"aliases\": set(), \"gui_port\": \"443\"}
r = {\"action\": \"block\", \"interface\": \"lan\", \"direction\": \"in\", \"ipprotocol\": \"inet\", \"protocol\": \"any\", \"source_net\": \"lan\", \"source_port\": \"\", \"destination_net\": \"8.8.8.8\", \"destination_port\": \"\", \"log\": True, \"description\": \"t\"}
q = \"allow DNS from LAN to 8.8.8.8 only\"
raw, notes, only = rules.apply_intent(q, r, ctx)
rule, w = rules.validate_rule(raw, ctx)
c = rules.companion_block(rule, q)
assert rule[\"action\"] == \"pass\" and rule[\"destination_port\"] == \"53\" and only and c[\"action\"] == \"block\" and c[\"destination_net\"] == \"any\"
"' sh "${R}/usr/local/opnsense/scripts/durgai"
		fi
		if [ "${MODE}" = "runtime" ]; then
			check "AI assistant: off unless chosen (installer, console 15 or its page)" sh -c 'grep -q "<durgai>" /conf/config.xml || exit 0; [ -f /conf/durg-features.applied ] || ! sed -n "/<durgai>/,/<\/durgai>/p" /conf/config.xml | grep -q "<enabled>1</enabled>"'
		fi
	fi
	_rp="${R}/usr/local/opnsense/mvc/app/views/OPNsense/DurgCms/report.volt"
	if [ -f "${_rp}" ]; then
		check "Reporting: Security report page is installed" test -f "${R}/usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/ReportController.php"
		check "Security report has its own privilege (page-reporting-durg-security)" grep -q '<page-reporting-durg-security>' "${R}/usr/local/opnsense/mvc/app/models/OPNsense/DurgCms/ACL/ACL.xml"
		check "Security report shows unit data as text only" lacks '\.html\((r|last|x|s|ids|apps|av)\.' "${_rp}"
		# kit 141: firewall and security-function sections, report fingerprint (logged), no package names in change paths
		# kit 142: the sections moved to the shared DurgSections.js and the fingerprint/log line to report-run.php
		check "Security report: firewall and security-function sections, JSON save" sh -c 'grep -q "Security functions" "$1" && grep -q "dr_json" "$1" && grep -q "Blocked per day" "$2"' sh "${_rp}" "${R}/usr/local/opnsense/www/js/widgets/DurgSections.js"
		check "Security report: fingerprint (SHA-256) returned and written to the system log" sh -c 'grep -q "openlog(.durg-report." "$1" && grep -q "Security report (%s to %s) generated, sha256" "$1" && grep -q "hash(.sha256., \$text)" "$1"' sh "${R}/usr/local/opnsense/scripts/durg/report-run.php"
		check "Security report: evidence collected (--report), change paths shown by function" sh -c 'grep -q "function evidence_summary" "$1" && grep -q "function functional_path" "$1" && sed -n "/^\[status.report\]/,/^\[/p" "$2" | grep -q "^parameters:--days=%s --report$"' sh "${_ssp:-${R}/usr/local/opnsense/scripts/durg/status-summary.php}" "${R}/usr/local/opnsense/service/conf/actions.d/actions_durgcms.conf"
		# kit 142: report archive / custom range / schedule, sections shared with the dashboard widgets
		check "Security report: backend with archive, custom range and schedule (report-run.php, schedule model, hourly cron)" sh -c '
			test -x "$1/usr/local/opnsense/scripts/durg/report-run.php" && grep -q "JSON_HEX_TAG" "$1/usr/local/opnsense/scripts/durg/report-run.php" \
			&& test -f "$1/usr/local/opnsense/mvc/app/models/OPNsense/DurgCms/ReportSchedule.xml" \
			&& grep -q "configctl durgcms report schedule" "$1/usr/local/etc/cron.d/durg-cms"' sh "${R}"
		# kit 143 (TR-142-01 F7): the ACL is matched against the URL with its query string - DURG-CMS downloads with ?id=
		check "DURG-CMS report privilege matches the download with its query string (report/download*)" \
			grep -q "<pattern>api/durgcms/report/download\*</pattern>" "${R}/usr/local/opnsense/mvc/app/models/OPNsense/DurgCms/ACL/ACL.xml"
		check "Security report e-mail: any provider (PLAIN/LOGIN in TLS only), test e-mail, outbox with hourly retry (kit 143)" sh -c '
			_r="$1/usr/local/opnsense/scripts/durg/report-run.php"
			grep -q "AUTH PLAIN" "$_r" && grep -q "does not offer STARTTLS" "$_r" && grep -q "function outbox_run" "$_r" \
			&& grep -q "mailtest" "$_r" && grep -q "<retry_hours" "$1/usr/local/opnsense/mvc/app/models/OPNsense/DurgCms/ReportSchedule.xml" \
			&& grep -q "function mailtestAction" "$1/usr/local/opnsense/mvc/app/controllers/OPNsense/DurgCms/Api/ReportController.php" \
			&& ! grep -qE "verify_peer(_name)?. *=> *false" "$_r"' sh "${R}"
		check "Security report: sections shared with dashboard widgets (DurgSections.js; 5 new widgets registered)" sh -c '
			test -f "$1/usr/local/opnsense/www/js/widgets/DurgSections.js" && grep -q "DurgSections.js" "$2" \
			&& [ "$(grep -cE "<(durgsecurity|durgchanges|durgvpn|durgwebfilter|durgdns)>" "$1/usr/local/opnsense/www/js/widgets/Metadata/DurgDashboard.xml")" = 5 ]' sh "${R}" "${_rp}"
		if [ "${MODE}" = "runtime" ]; then
			_rr="$(configctl durgcms status report 7 2>/dev/null)"
			check "configctl durgcms status report 7 returns a 7-day report" sh -c 'printf "%s" "$1" | grep -q "\"period_days\":7"' sh "${_rr}"
		fi
	fi
fi

# ---------------------------------------------------------------- display version vs ABI/series
# The DISPLAY version (product_version) may be a DURG-FW version while the ABI
# and series stay the OPNsense series (e.g. 26.7) so updates/plugins keep working.
# Checked wherever version/core is readable (runtime, or an extracted --root tree;
# a mounted DVD keeps it inside base.txz, so this is skipped there).
if [ -n "${DV_PRODUCT_VERSION}" ] || [ -n "${DV_SERIES}" ]; then
	_vfile="${R}/usr/local/opnsense/version/core"
	if [ -f "${_vfile}" ]; then
		section "Product version / ABI identity"
		if [ -n "${DV_PRODUCT_VERSION}" ]; then
			check "displayed product_version is ${DV_PRODUCT_VERSION}" \
				grep -qF "\"product_version\": \"${DV_PRODUCT_VERSION}\"" "${_vfile}"
		fi
		if [ -n "${DV_SERIES}" ]; then
			check "product_abi stays ${DV_SERIES} (updates/plugins unaffected)" \
				grep -qF "\"product_abi\": \"${DV_SERIES}\"" "${_vfile}"
			check "product_series stays ${DV_SERIES}" \
				grep -qF "\"product_series\": \"${DV_SERIES}\"" "${_vfile}"
		fi
	elif [ "${MODE}" = "runtime" ] && command -v opnsense-version >/dev/null 2>&1; then
		section "Product version / ABI identity"
		[ -z "${DV_PRODUCT_VERSION}" ] || check "opnsense-version -v is ${DV_PRODUCT_VERSION}" \
			sh -c "[ \"\$(opnsense-version -v)\" = \"${DV_PRODUCT_VERSION}\" ]"
		[ -z "${DV_SERIES}" ] || check "opnsense-version -a (ABI) stays ${DV_SERIES}" \
			sh -c "[ \"\$(opnsense-version -a)\" = \"${DV_SERIES}\" ]"
	fi
fi

# ---------------------------------------------------------------- PHP2Shell mitigation (CVE-2026-109618/9)
if [ "${DV_PHP_UPLOAD_PROGRESS}" = "1" ] || [ -n "${DV_PHP_MIN_VERSION}" ]; then
	section "PHP hardening (CVE-2026-109618 / CVE-2026-109619)"
	if [ "${DV_PHP_UPLOAD_PROGRESS}" = "1" ]; then
		# Check wherever a PHP config carrying the setting is present (GUI template
		# or the scan-dir hardening ini; a mounted DVD keeps them in base.txz).
		_phpcfg=""
		for _c in \
			"${R}/usr/local/opnsense/service/templates/OPNsense/WebGui/php.ini" \
			"${R}/usr/local/etc/php/99-durg-hardening.ini"; do
			[ -f "${_c}" ] && _phpcfg="${_phpcfg} ${_c}"
		done
		if [ -n "${_phpcfg}" ]; then
			_upok=0
			for _c in ${_phpcfg}; do
				grep -qE '^[[:space:]]*session\.upload_progress\.enabled[[:space:]]*=[[:space:]]*(0|Off|off)' "${_c}" && _upok=1
			done
			if [ "${_upok}" = "1" ]; then
				result PASS "session.upload_progress is disabled (PHP2Shell primary path mitigated)"
			else
				result FAIL "session.upload_progress is NOT disabled in the PHP config"
			fi
			_febok=0
			for _c in ${_phpcfg}; do
				grep -qE '^[[:space:]]*fatal_error_backtraces[[:space:]]*=[[:space:]]*(0|Off|off)' "${_c}" && _febok=1
			done
			if [ "${_febok}" = "1" ]; then
				result PASS "fatal_error_backtraces is off (CVE-2026-109619 8.5 path mitigated)"
			else
				result WARN "fatal_error_backtraces not disabled (PHP 8.5 interim mitigation; patched PHP is the real fix)"
			fi
		else
			result WARN "no readable PHP config here (base.txz on a DVD) - check on the running firewall with --runtime"
		fi
	fi
	if [ -n "${DV_PHP_MIN_VERSION}" ] && [ "${MODE}" = "runtime" ] && command -v php >/dev/null 2>&1; then
		_phpv="$(php -r 'echo PHP_VERSION;' 2>/dev/null | sed 's/[^0-9.].*//')"
		if [ -n "${_phpv}" ] && version_ge "${_phpv}" "${DV_PHP_MIN_VERSION}"; then
			result PASS "PHP ${_phpv} >= ${DV_PHP_MIN_VERSION} (PHP2Shell-fixed release)"
		else
			result FAIL "PHP ${_phpv:-unknown} is older than ${DV_PHP_MIN_VERSION} - apply the PHP2Shell fix"
		fi
	fi
fi

if [ "${DV_AIRGAP}" = "1" ]; then verify_airgap; fi
if [ "${DV_CMS_GROUP}" = "1" ]; then verify_cms; fi

say ""
say "Summary: ${PASS} passed, ${FAIL} failed, ${WARN} warnings"
if [ -n "${REPORT}" ] && cp "${OUT}" "${REPORT}"; then
	echo "Report written to ${REPORT}"
fi
if [ "${FAIL}" -eq 0 ]; then
	exit 0
fi
exit 1
