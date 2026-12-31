#!/bin/sh
#
# durg-cms-enroll - enroll this DURG-FW unit with DURG-CMS (DURG-FW kit .46)
#
# Installed as /usr/local/sbin/durg-cms-enroll. Run as root, on the console or
# over SSH. POSIX sh, FreeBSD base tools only (openssl comes from the base system).
#
#   durg-cms-enroll --tunnel-ip 10.255.0.37 [--site-type closed|isolated] [--expires YYYY-MM-DD]
#                   [--tier manage|monitor] [--cms-address LIST] [--cms-interfaces LIST] [--cms-ports gui|gui+ssh]
#                   [--wg-hub-key KEY --wg-endpoint HOST:PORT --wg-net CIDR | --no-wg]
#   durg-cms-enroll --manifest /path/sites.csv --site br037
#   durg-cms-enroll --update-access --cms-address LIST [--cms-interfaces LIST] [--cms-ports gui|gui+ssh]
#   durg-cms-enroll --renew [--expires YYYY-MM-DD]
#   durg-cms-enroll --revoke
#   durg-cms-enroll --status [--kv]
#   durg-cms-enroll --sync-privileges                                    (boot hook 92-durg-cmsprivs, kit 144)
#   durg-cms-enroll --enroll-cert /media/cms-enroll.crt --fingerprint <sha256>
#   durg-cms-enroll --check-cert FILE --fingerprint <sha256> [--airgap]   (used by the build and durg-verify.sh)
#   durg-cms-enroll --manifest-check FILE                                (used by durg-cms-peers.sh)
#
# Everything that differs from network to network is chosen at enrollment, not at
# build time (kit .47): the privilege tier, the DURG-CMS address(es) (IPv4/IPv6
# addresses, networks or host names), the interfaces the DURG-CMS access rule is
# on, and the optional management WireGuard tunnel. The web GUI page
# System: DURG-CMS runs this same command through configd.
#
# What it does is described in DURG-FW-AIRGAP-46.md. Every action is logged to
# syslog (facility auth) with who and when; --reason "text" adds the why.

KIT_VERSION="2026-11-16.46"

set -u
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH
umask 077

# Everything below can be redirected for tests; the defaults are the installed locations.
DURG_ETC="${DURG_ETC:-/usr/local/etc/durg}"
CMS_PHP="${DURG_CMS_PHP:-/usr/local/bin/php}"
CMS_HELPER="${DURG_CMS_HELPER:-/usr/local/opnsense/scripts/durg/cms-enroll.php}"
RATELIMIT="${DURG_RATELIMIT:-/usr/local/sbin/durg-ratelimit}"
VERIFY="${DURG_VERIFY:-/usr/local/opnsense/scripts/durg/durg-verify.sh}"
OUTDIR="${DURG_ENROLL_OUT:-/root}"
# the web GUI certificate: /usr/local/etc/lighttpd_webgui/cert.pem since OPNsense 24.x (26.7 has no /var/etc/cert.pem)
GUI_CERT="${DURG_GUI_CERT:-}"
if [ -z "${GUI_CERT}" ]; then
	for _gc in /usr/local/etc/lighttpd_webgui/cert.pem /var/etc/cert.pem; do
		[ -r "${_gc}" ] && GUI_CERT="${_gc}" && break
	done
	: "${GUI_CERT:=/usr/local/etc/lighttpd_webgui/cert.pem}"
fi
STATE="${DURG_CMS_STATE:-/conf/durg-cms-enroll.state}"
WG_TOOL="${DURG_WG_TOOL:-}"
CONFIGCTL="${DURG_CONFIGCTL:-/usr/local/sbin/configctl}"
LOGGER="${DURG_LOGGER:-logger}"

say() { printf '%s\n' "$*"; }
err() { printf 'durg-cms-enroll: %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

actor() {
	# the web GUI passes its own user and address (--by "gui user admin from 192.0.2.10")
	if [ -n "${BY:-}" ]; then printf '%s' "${BY}"; return; fi
	_au="${SUDO_USER:-$(id -un 2>/dev/null || echo root)}"
	if [ -n "${SSH_CONNECTION:-}" ]; then
		printf '%s via ssh from %s' "${_au}" "$(printf '%s' "${SSH_CONNECTION}" | cut -d ' ' -f 1)"
	else
		printf '%s on console' "${_au}"
	fi
}
# one syslog line per action (facility auth), like durg-ratelimit
slog() {
	_why=""
	[ -n "${REASON:-}" ] && _why=" why: ${REASON}"
	"${LOGGER}" -p auth.notice -t durg-cms-enroll "$1${_why} [by $(actor)]" 2>/dev/null || true
}

usage() {
	cat <<'EOF'
Usage: durg-cms-enroll --tunnel-ip IP [--site-type closed|isolated] [--expires YYYY-MM-DD] [--reason TEXT]
       durg-cms-enroll --manifest FILE --site SITE_ID [--reason TEXT]
       durg-cms-enroll --renew [--expires YYYY-MM-DD] [--reason TEXT]
       durg-cms-enroll --update-access [--cms-address LIST] [--cms-interfaces LIST] [--cms-ports gui|gui+ssh]
       durg-cms-enroll --revoke [--reason TEXT]
       durg-cms-enroll --status [--kv]
       durg-cms-enroll --enroll-cert FILE --fingerprint SHA256
Enrollment options (chosen per site; the build values are only defaults):
       --tier manage|monitor        privilege tier of the durg-cms group
       --cms-address LIST           where DURG-CMS connects from: IPv4/IPv6 addresses, networks
                                    and host names, comma separated (firewall alias durg_cms)
       --cms-interfaces LIST        interfaces of the DURG-CMS access rule (default wan); the
                                    WireGuard group is added when the tunnel is used
       --cms-ports gui|gui+ssh      ports the rule opens to DURG-CMS (default gui+ssh)
       --wg-hub-key KEY --wg-endpoint HOST:PORT --wg-net CIDR
                                    management WireGuard tunnel to the DURG-CMS hub; --no-wg: none
       --outdir DIR                 where the enrollment file is written (default /root)
       --ignore-cert-mismatch       accept a GUI certificate that does not name the tunnel address
                                    (only needed for a certificate from your own CA: the unit's
                                    self-signed web certificate is replaced by one that names it)
EOF
}

# ------------------------------------------------------------------ values
# cfg KEY - a value from the settings the build installed (no code is ever executed from that file)
cfg() { sed -n "s/^$1=//p" "${DURG_ETC}/cms.conf" 2>/dev/null | head -n 1; }

is_ipv4() {
	printf '%s\n' "$1" | awk -F. 'NF != 4 { exit 1 } { for (i = 1; i <= 4; i++) { if ($i !~ /^(0|[1-9][0-9]*)$/ || length($i) > 3 || $i + 0 > 255) exit 1 } }'
}
valid_date() {
	printf '%s\n' "$1" | awk -F- 'NF != 3 || $1 !~ /^[0-9][0-9][0-9][0-9]$/ || $2 !~ /^[0-9][0-9]$/ || $3 !~ /^[0-9][0-9]$/ { exit 1 }
		{ y = $1 + 0; m = $2 + 0; d = $3 + 0
		  if (m < 1 || m > 12 || d < 1) exit 1
		  dm = 31; if (m == 4 || m == 6 || m == 9 || m == 11) dm = 30
		  if (m == 2) { dm = 28; if ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) dm = 29 }
		  if (d > dm) exit 1 }'
}
# day number of YYYY-MM-DD (any fixed epoch, only differences are used)
daynum() {
	printf '%s\n' "$1" | awk -F- '{ y = $1 + 0; m = $2 + 0; d = $3 + 0
		a = int((14 - m) / 12); yy = y + 4800 - a; mm = m + 12 * a - 3
		print d + int((153 * mm + 2) / 5) + 365 * yy + int(yy / 4) - int(yy / 100) + int(yy / 400) - 32045 }'
}
today() { date -u +%Y-%m-%d; }
days_until() { echo $(( $(daynum "$1") - $(daynum "$(today)") )); }
# today + N days as YYYY-MM-DD (BSD date first, GNU date as the fallback)
plus_days() {
	date -u -v+"$1"d +%Y-%m-%d 2>/dev/null || date -u -d "+$1 days" +%Y-%m-%d 2>/dev/null
}
iso_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
ymd_to_mdy() { printf '%s\n' "$1" | awk -F- '{ print $2 "/" $3 "/" $1 }'; }
mdy_to_ymd() { printf '%s\n' "$1" | awk -F/ 'NF == 3 { print $3 "-" $1 "-" $2 }'; }
sha256_of() { openssl dgst -sha256 "$1" 2>/dev/null | awk '{ print $NF }'; }
hex_norm() { printf '%s' "$1" | tr -d ': \t\r\n' | tr 'A-F' 'a-f'; }

# list_norm LIST: commas and blanks -> one comma separated list without empty or repeated entries
list_norm() { printf '%s' "$1" | tr ' \t\r\n;' ',,,,,' | tr -s ',' | awk -F, '{ o = ""; for (i = 1; i <= NF; i++) if ($i != "" && !s[$i]++) o = o (o == "" ? "" : ",") $i; print o }'; }
# one DURG-CMS source: IPv4 or IPv6 address, network (address/prefix) or host name (FQDN)
cms_src_ok() {
	printf '%s\n' "$1" | awk '
	function v4(s,   a, n, i) { n = split(s, a, "."); if (n != 4) return 0
		for (i = 1; i <= 4; i++) if (a[i] !~ /^(0|[1-9][0-9]*)$/ || length(a[i]) > 3 || a[i] + 0 > 255) return 0
		return 1 }
	function v6(s) { return s ~ /^[0-9A-Fa-f:.]+$/ && s ~ /:/ && length(s) <= 45 && gsub(/::/, "::", s) <= 1 }
	{ s = $0; p = ""
	  if (index(s, "/")) { p = substr(s, index(s, "/") + 1); s = substr(s, 1, index(s, "/") - 1)
	      if (p !~ /^[0-9]+$/) exit 1
	      if (v4(s)) exit !(p + 0 >= 8 && p + 0 <= 32)
	      if (v6(s)) exit !(p + 0 >= 16 && p + 0 <= 128)
	      exit 1 }
	  if (v4(s) || v6(s)) exit 0
	  if (length(s) <= 253 && s ~ /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$/ && s ~ /[A-Za-z]/) exit 0
	  exit 1 }'
}
cms_list_ok() { # cms_list_ok LIST: every entry valid, at most 64
	_cn=0
	for _e in $(printf '%s' "$1" | tr ',' ' '); do
		cms_src_ok "${_e}" || { err "DURG-CMS address '${_e}' is not an IP address, network or host name"; return 1; }
		_cn=$((_cn + 1))
	done
	[ "${_cn}" -le 64 ] || { err "at most 64 DURG-CMS addresses"; return 1; }
	return 0
}
ifaces_ok() { # ifaces_ok LIST: interface identifiers (wan, lan, opt3, ...); the helper checks they exist
	for _e in $(printf '%s' "$1" | tr ',' ' '); do
		printf '%s' "${_e}" | grep -qE '^[a-z][a-z0-9_]{0,31}$' || { err "interface '${_e}' is not an interface identifier (wan, lan, opt1, ...)"; return 1; }
	done
	return 0
}
wg_key_ok() { printf '%s' "$1" | grep -qE '^[A-Za-z0-9+/]{43}=$'; }
wg_ep_ok() {
	printf '%s' "$1" | grep -qE '^([A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\]):[0-9]{1,5}$' || return 1
	_p="${1##*:}"; [ "${_p}" -ge 1 ] && [ "${_p}" -le 65535 ]
}
wg_net_ok() {
	printf '%s' "$1" | grep -q '/' || return 1
	is_ipv4 "${1%/*}" || return 1
	_p="${1##*/}"; printf '%s' "${_p}" | grep -qE '^[0-9]{1,2}$' && [ "${_p}" -ge 8 ] && [ "${_p}" -le 30 ]
}

# ------------------------------------------------------------------ manifest
# manifest_check FILE: validates the whole file; prints problems, returns 1 if any
MANIFEST_HEADER="site_id,name,location,mgmt_url,api_user_expires,hostname,tunnel_ip,site_type"
manifest_check() {
	[ -r "$1" ] || { err "manifest $1 not readable"; return 1; }
	tr -d '\r' < "$1" | awk -v hdr="${MANIFEST_HEADER}" '
	function isip(s,   a, n, i) {
		n = split(s, a, ".")
		if (n != 4) return 0
		for (i = 1; i <= 4; i++) if (a[i] !~ /^(0|[1-9][0-9]*)$/ || length(a[i]) > 3 || a[i] + 0 > 255) return 0
		return 1
	}
	function isdate(s,   p, y, m, d, dm) {
		if (split(s, p, "-") != 3 || p[1] !~ /^[0-9][0-9][0-9][0-9]$/ || p[2] !~ /^[0-9][0-9]$/ || p[3] !~ /^[0-9][0-9]$/) return 0
		y = p[1] + 0; m = p[2] + 0; d = p[3] + 0
		if (m < 1 || m > 12 || d < 1) return 0
		dm = 31; if (m == 4 || m == 6 || m == 9 || m == 11) dm = 30
		if (m == 2) { dm = 28; if ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) dm = 29 }
		return d <= dm
	}
	function bad(msg) { printf "manifest line %d: %s\n", NR, msg; errs++ }
	/^[ \t]*#/ || /^[ \t]*$/ { next }
	!seenhdr { seenhdr = 1; if ($0 != hdr) bad("the header must be exactly: " hdr); next }
	{
		rows++
		n = split($0, f, ",")
		if (n != 8) { bad("expected 8 comma-separated fields, found " n " (no quoting, no commas inside a field)"); next }
		if (f[1] !~ /^[A-Za-z0-9][A-Za-z0-9_-]*$/ || length(f[1]) > 32) bad("site_id \"" f[1] "\" must be 1-32 letters, digits, _ or -")
		if (f[1] in seen) bad("duplicate site_id " f[1]); seen[f[1]] = 1
		if (f[2] == "" || f[2] ~ /[^ -~]/) bad("name is empty or not printable ASCII")
		if (f[3] ~ /[^ -~]/) bad("location is not printable ASCII")
		if (f[4] !~ /^https:\/\/[0-9A-Za-z.-]+(:[0-9]+)?$/) bad("mgmt_url must be https://host or https://host:port")
		if (!isdate(f[5])) bad("api_user_expires \"" f[5] "\" is not a real YYYY-MM-DD date")
		if (f[6] !~ /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/ || length(f[6]) > 63) bad("hostname \"" f[6] "\" must be a host name label (letters, digits, hyphen, max 63)")
		if (!isip(f[7])) bad("tunnel_ip \"" f[7] "\" is not an IPv4 address")
		else { if (f[7] in tip) bad("duplicate tunnel_ip " f[7] " (also site " tip[f[7]] ")"); tip[f[7]] = f[1] }
		if (f[8] != "closed" && f[8] != "isolated") bad("site_type must be closed or isolated")
		h = f[4]; sub(/^https:\/\//, "", h); sub(/:[0-9]+$/, "", h)
		if (isip(f[7]) && h != f[7]) bad("mgmt_url host " h " differs from tunnel_ip " f[7])
	}
	END {
		if (!seenhdr) { print "manifest: no header row"; errs++ }
		else if (rows == 0) { print "manifest: no site rows"; errs++ }
		exit errs ? 1 : 0
	}'
}
# manifest_row FILE SITE_ID: the row as one line, or nothing
manifest_row() {
	tr -d '\r' < "$1" | awk -F, -v id="$2" '/^[ \t]*#/ || /^[ \t]*$/ { next } !h { h = 1; next } $1 == id { print; exit }'
}

# ------------------------------------------------------------------ certificate
# cert_check FILE FINGERPRINT [airgap]: prints "cert: PASS|WARN|FAIL: text" lines; returns 1 if any FAIL
cert_check() {
	_cf="$1"; _cfp="$2"; _cag="${3:-0}"; _cbad=0
	_cp() { say "cert: $1: $2"; }
	if [ ! -r "${_cf}" ]; then _cp FAIL "${_cf} is missing or not readable"; return 1; fi
	if grep -q 'PRIVATE KEY' "${_cf}"; then
		_cp FAIL "${_cf} contains a PRIVATE KEY. Copy only cms-enroll.crt, never cms-enroll.key or a combined file; treat that key as exposed and run: durgctl enroll-keygen --force"
		return 1
	fi
	_nb="$(grep -c '^-----BEGIN ' "${_cf}")"; _ne="$(grep -c '^-----END ' "${_cf}")"
	if [ "${_nb}" != "1" ] || [ "${_ne}" != "1" ] || ! grep -q '^-----BEGIN CERTIFICATE-----' "${_cf}"; then
		_cp FAIL "${_cf} must hold exactly one PEM certificate (found ${_nb} PEM blocks)"
		return 1
	fi
	_ctext="$(openssl x509 -in "${_cf}" -noout -text 2>/dev/null)" || { _cp FAIL "${_cf} is not a readable certificate"; return 1; }
	_csub="$(openssl x509 -in "${_cf}" -noout -subject 2>/dev/null | sed 's/^subject= *//')"
	_cend="$(openssl x509 -in "${_cf}" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')"
	_cfpr="$(hex_norm "$(openssl x509 -in "${_cf}" -noout -fingerprint -sha256 2>/dev/null | sed 's/^[^=]*=//')")"
	if ! printf '%s\n' "${_ctext}" | grep -q 'Public Key Algorithm: rsaEncryption'; then
		_cp FAIL "the certificate key is not RSA (the enrollment files are encrypted with RSA key transport)"; _cbad=1
	else
		_cbits="$(printf '%s\n' "${_ctext}" | sed -n 's/.*Public-Key: (\([0-9]*\) bit).*/\1/p' | head -n 1)"
		if [ -z "${_cbits}" ] || [ "${_cbits}" -lt 2048 ]; then
			_cp FAIL "RSA key is ${_cbits:-of unknown size}, at least 2048 bits are required"; _cbad=1
		else
			_cp PASS "RSA ${_cbits} bit"
		fi
	fi
	if printf '%s\n' "${_ctext}" | grep -q 'CA:TRUE'; then
		_cp FAIL "the certificate is a CA (CA:TRUE); an enrollment certificate must be CA:FALSE"; _cbad=1
	elif printf '%s\n' "${_ctext}" | grep -q 'CA:FALSE'; then
		_cp PASS "basicConstraints CA:FALSE"
	else
		_cp FAIL "no basicConstraints CA:FALSE in the certificate"; _cbad=1
	fi
	if printf '%s\n' "${_ctext}" | grep -q 'Key Encipherment'; then
		_cp PASS "keyUsage includes keyEncipherment"
	else
		_cp FAIL "keyUsage does not include keyEncipherment"; _cbad=1
	fi
	if ! openssl x509 -in "${_cf}" -noout -checkend 0 >/dev/null 2>&1; then
		_cp FAIL "the certificate expired on ${_cend}"; _cbad=1
	elif ! openssl x509 -in "${_cf}" -noout -checkend $((90 * 86400)) >/dev/null 2>&1; then
		_cp FAIL "the certificate expires on ${_cend}, within 90 days"; _cbad=1
	elif ! openssl x509 -in "${_cf}" -noout -checkend $((730 * 86400)) >/dev/null 2>&1; then
		_cp WARN "the certificate expires on ${_cend}, in under 2 years: plan a key rotation (durgctl enroll-keygen --force)"
	else
		_cp PASS "valid until ${_cend}"
	fi
	_cfp="$(hex_norm "${_cfp}")"
	if [ -z "${_cfp}" ]; then
		_cp FAIL "no expected fingerprint to compare with"; _cbad=1
	elif ! printf '%s' "${_cfp}" | grep -qE '^[0-9a-f]{64}$'; then
		_cp FAIL "the expected fingerprint is not 64 hex digits"; _cbad=1
	elif [ "${_cfp}" != "${_cfpr}" ]; then
		_cp FAIL "fingerprint mismatch: the certificate is ${_cfpr}, expected ${_cfp}"; _cbad=1
	else
		_cp PASS "SHA-256 fingerprint matches the expected value"
	fi
	_cp INFO "subject ${_csub}"
	_cp INFO "expires ${_cend}"
	_cp INFO "SHA-256 ${_cfpr}"
	[ "${_cbad}" -eq 0 ]
}

# ------------------------------------------------------------------ helper calls
helper() { "${CMS_PHP}" "${CMS_HELPER}" "$@"; }
hval() { printf '%s\n' "$1" | sed -n "s/^$2=//p" | head -n 1; }

# ------------------------------------------------------------------ web GUI certificate (kit .49)
# gui_cert_own: 0 when the web GUI serves the unit's own self-signed certificate (issuer = subject,
# made by the boot or by an earlier enrollment), not one from the organisation's CA
gui_cert_own() {
	_gs="$(openssl x509 -in "${GUI_CERT}" -noout -subject -nameopt compat 2>/dev/null | sed 's/^subject= *//')"
	_gi="$(openssl x509 -in "${GUI_CERT}" -noout -issuer -nameopt compat 2>/dev/null | sed 's/^issuer= *//')"
	[ -n "${_gs}" ] && [ "${_gs}" = "${_gi}" ] && printf '%s' "${_gs}" | grep -q 'self-signed web certificate'
}
# gui_cert_issue: a new self-signed web GUI certificate with the same subject and key size, naming the
# host name and the management address; installed as the GUI certificate (the old one stays in
# System: Trust: Certificates). The web GUI is restarted at the end (gui_restart_later).
GUI_CERT_NEW=""; GUI_RESTART=""
gui_cert_issue() {
	_cd="$(mktemp -d "${TMPDIR:-/var/tmp}/durg-gui-cert.XXXXXX")" || return 1
	_fq="$(hostname 2>/dev/null)"
	_san="IP:${TUNNEL_IP}"
	[ -n "${_fq}" ] && _san="DNS:${_fq},${_san}"
	_cnf=""
	for _c in /usr/local/etc/ssl/opnsense.cnf /usr/local/etc/ssl/openssl.cnf; do [ -f "${_c}" ] && _cnf="${_c}" && break; done
	if ! RANDFILE=/dev/null openssl req -new -x509 -newkey rsa:4096 -sha256 -days 397 -nodes \
		${_cnf:+-config "${_cnf}" -extensions server_cert} -subj "${_gs}" -addext "subjectAltName = ${_san}" \
		-keyout "${_cd}/key.pem" -out "${_cd}/cert.pem" >/dev/null 2>&1; then
		rm -rf "${_cd}"; return 1
	fi
	openssl x509 -in "${_cd}/cert.pem" -noout -text 2>/dev/null | grep -q "IP Address:${TUNNEL_IP}" || { rm -rf "${_cd}"; return 1; }
	_go="$(helper gui-cert-install "${_cd}/cert.pem" "${_cd}/key.pem" "${TUNNEL_IP}")" || { rm -rf "${_cd}"; return 1; }
	rm -f "${_cd}/key.pem"
	GUI_CERT_NEW="${_cd}/cert.pem"; GUI_RESTART=1
	say "GUI certificate: the self-signed certificate did not name ${TUNNEL_IP}; a new one for ${_san} is installed ($(hval "${_go}" certref)). The web GUI restarts with it when this run ends; browsers show a new certificate."
	slog "web GUI certificate replaced: ${_san}"
}
# gui_restart_later: restart the web GUI a few seconds after this run, so a GUI page that started
# the enrollment still receives its answer
gui_restart_later() {
	[ "${GUI_RESTART}" = "1" ] || return 0
	daemon -f /usr/local/etc/rc.restart_webgui 5 >/dev/null 2>&1 || "${CONFIGCTL}" webgui restart >/dev/null 2>&1 || err "WARNING: restart the web GUI to use its new certificate (configctl webgui restart)"
	[ -n "${GUI_CERT_NEW}" ] && rm -rf "${GUI_CERT_NEW%/*}"
}
# old_files_clear [KEEP]: delete the enrollment files this tool wrote earlier (their API keys are gone)
old_files_clear() {
	for _of in "${OUTDIR}"/durg-cms-enroll-*.p7m "${OUTDIR}"/durg-cms-enroll-*.txt; do
		[ -f "${_of}" ] || continue
		[ "${_of}" = "${1:-}" ] && continue
		rm -f "${_of}" && say "Removed the earlier enrollment file ${_of} (its API key no longer exists)."
	done
}

# ------------------------------------------------------------------ arguments
MODE="enroll"; IGNORE_CERT=0
TUNNEL_IP=""; SITE_TYPE=""; EXPIRES=""; MANIFEST=""; SITE=""; CERT_FILE=""; FPR=""; REASON=""; AG=0
TIER_ARG=""; CMSADDR_ARG="-"; IFACES_ARG=""; PORTS_ARG=""; WGKEY_ARG=""; WGEP_ARG=""; WGNET_ARG=""; NO_WG=0
OUTDIR_ARG=""; BY=""; KV=0
while [ $# -gt 0 ]; do
	case "$1" in
	--tier)        [ $# -ge 2 ] || die "$1 needs a value"; TIER_ARG="$2"; shift 2 ;;
	--cms-address) [ $# -ge 2 ] || die "$1 needs a value"; CMSADDR_ARG="$2"; shift 2 ;;
	--cms-interfaces) [ $# -ge 2 ] || die "$1 needs a value"; IFACES_ARG="$2"; shift 2 ;;
	--cms-ports)   [ $# -ge 2 ] || die "$1 needs a value"; PORTS_ARG="$2"; shift 2 ;;
	--wg-hub-key)  [ $# -ge 2 ] || die "$1 needs a value"; WGKEY_ARG="$2"; shift 2 ;;
	--wg-endpoint) [ $# -ge 2 ] || die "$1 needs a value"; WGEP_ARG="$2"; shift 2 ;;
	--wg-net)      [ $# -ge 2 ] || die "$1 needs a value"; WGNET_ARG="$2"; shift 2 ;;
	--no-wg)       NO_WG=1; shift ;;
	--outdir)      [ $# -ge 2 ] || die "$1 needs a value"; OUTDIR_ARG="$2"; shift 2 ;;
	--by)          [ $# -ge 2 ] || die "$1 needs a value"; BY="$2"; shift 2 ;;
	--kv)          KV=1; shift ;;
	--update-access) MODE="update-access"; shift ;;
	--tunnel-ip)   [ $# -ge 2 ] || die "$1 needs a value"; TUNNEL_IP="$2"; shift 2 ;;
	--site-type)   [ $# -ge 2 ] || die "$1 needs a value"; SITE_TYPE="$2"; shift 2 ;;
	--expires)     [ $# -ge 2 ] || die "$1 needs a value"; EXPIRES="$2"; shift 2 ;;
	--manifest)    [ $# -ge 2 ] || die "$1 needs a value"; MANIFEST="$2"; shift 2 ;;
	--site)        [ $# -ge 2 ] || die "$1 needs a value"; SITE="$2"; shift 2 ;;
	--reason)      [ $# -ge 2 ] || die "$1 needs a value"; REASON="$2"; shift 2 ;;
	--fingerprint) [ $# -ge 2 ] || die "$1 needs a value"; FPR="$2"; shift 2 ;;
	--enroll-cert) [ $# -ge 2 ] || die "$1 needs a value"; MODE="enroll-cert"; CERT_FILE="$2"; shift 2 ;;
	--check-cert)  [ $# -ge 2 ] || die "$1 needs a value"; MODE="check-cert"; CERT_FILE="$2"; shift 2 ;;
	--manifest-check) [ $# -ge 2 ] || die "$1 needs a value"; MODE="manifest-check"; MANIFEST="$2"; shift 2 ;;
	--airgap)      AG=1; shift ;;
	--ignore-cert-mismatch) IGNORE_CERT=1; shift ;;
	--renew)       MODE="renew"; shift ;;
	--revoke)      MODE="revoke"; shift ;;
	--status)      MODE="status"; shift ;;
	--sync-privileges) MODE="sync-privileges"; shift ;;
	-h|--help)     usage; exit 0 ;;
	*)             err "unknown option: $1"; usage >&2; exit 2 ;;
	esac
done
case "${REASON}" in *[!\ -~]*) die "--reason must be printable ASCII" ;; esac
case "${BY}" in *[!\ -~]*) die "--by must be printable ASCII" ;; esac
[ "${#BY}" -le 120 ] || die "--by is longer than 120 characters"
case "${TIER_ARG}" in ""|manage|monitor) ;; *) die "--tier must be manage or monitor" ;; esac
case "${PORTS_ARG}" in ""|gui|gui+ssh) ;; *) die "--cms-ports must be gui or gui+ssh" ;; esac
if [ "${CMSADDR_ARG}" != "-" ]; then
	CMSADDR_ARG="$(list_norm "${CMSADDR_ARG}")"
	cms_list_ok "${CMSADDR_ARG}" || exit 2
fi
if [ -n "${IFACES_ARG}" ]; then
	IFACES_ARG="$(list_norm "$(printf '%s' "${IFACES_ARG}" | tr 'A-Z' 'a-z')")"
	ifaces_ok "${IFACES_ARG}" || exit 2
fi
if [ -n "${WGKEY_ARG}${WGEP_ARG}${WGNET_ARG}" ]; then
	[ "${NO_WG}" = "0" ] || die "--no-wg and --wg-* do not go together"
	[ -n "${WGKEY_ARG}" ] && [ -n "${WGEP_ARG}" ] && [ -n "${WGNET_ARG}" ] || die "the tunnel needs all three: --wg-hub-key, --wg-endpoint and --wg-net"
	wg_key_ok "${WGKEY_ARG}" || die "--wg-hub-key must be a WireGuard public key (44 base64 characters ending in =)"
	wg_ep_ok "${WGEP_ARG}" || die "--wg-endpoint must be host:port (port 1-65535)"
	wg_net_ok "${WGNET_ARG}" || die "--wg-net must be an IPv4 network such as 10.255.0.0/23 (prefix /8 to /30)"
fi
if [ -n "${OUTDIR_ARG}" ]; then
	[ -d "${OUTDIR_ARG}" ] || die "--outdir ${OUTDIR_ARG} is not a directory"
	OUTDIR="${OUTDIR_ARG}"
fi

# modes that need neither root nor the installed settings
case "${MODE}" in
check-cert)
	cert_check "${CERT_FILE}" "${FPR}" "${AG}"
	exit $?
	;;
manifest-check)
	if manifest_check "${MANIFEST}"; then say "manifest ${MANIFEST}: OK"; exit 0; fi
	exit 1
	;;
esac

if [ "${DURG_CMS_ALLOW_NONROOT:-0}" != "1" ] && [ "$(id -u)" != "0" ]; then
	die "run as root"
fi
[ -r "${DURG_ETC}/cms.conf" ] || die "${DURG_ETC}/cms.conf is missing: this image was built without CMS_GROUP=1"

state_get() { sed -n "s/^$1=//p" "${STATE}" 2>/dev/null | head -n 1; }

BUILD_TIER="$(cfg CMS_GROUP_TIER)"; API_USER="$(cfg CMS_API_USER)"; GROUP="durg-cms"
EXP_CLOSED="$(cfg CMS_EXPIRY_DAYS)"; EXP_ISOL="$(cfg CMS_EXPIRY_DAYS_ISOLATED)"
AIRGAP="$(cfg DURG_AIRGAP)"; PLAINTEXT="$(cfg CMS_ENROLL_PLAINTEXT)"
MGMT_WG="$(cfg MGMT_WG)"; ALLOWLIST="$(cfg MGMT_ALLOWLIST)"
CERT="${DURG_ETC}/cms-enroll.crt"; CERT_FP_FILE="${DURG_ETC}/cms-enroll.crt.sha256"
[ -n "${API_USER}" ] && [ -n "${BUILD_TIER}" ] || die "${DURG_ETC}/cms.conf is incomplete"

# Per-site choices: the option given now, else what this unit was enrolled with, else the build default.
TIER="${TIER_ARG:-$(state_get tier)}"; TIER="${TIER:-${BUILD_TIER}}"
if [ "${CMSADDR_ARG}" != "-" ]; then
	CMS_ADDRESS="${CMSADDR_ARG}"
elif [ -r "${STATE}" ] && grep -q '^cms_address=' "${STATE}" && { [ "${MODE}" = "status" ] || [ "$(state_get enrolled | cut -c1-7)" != "REVOKED" ]; }; then
	# after a revoke the saved access is empty (kit .49): the status shows none, a new enrollment
	# starts again from the build default
	CMS_ADDRESS="$(state_get cms_address)"
else
	CMS_ADDRESS="$(list_norm "$(cfg CMS_ADDRESS)")"
fi
CMS_IFACES="${IFACES_ARG:-$(state_get cms_interfaces)}"; CMS_IFACES="${CMS_IFACES:-wan}"
CMS_PORTS="${PORTS_ARG:-$(state_get cms_ports)}"; CMS_PORTS="${CMS_PORTS:-gui+ssh}"

# the privilege list of the tier: cms-privileges-<tier>.txt (kit .47 ships both tiers);
# an older image has only cms-privileges.txt, for its build tier
PRIVLIST="${DURG_ETC}/cms-privileges-${TIER}.txt"; PRIVSUM="${DURG_ETC}/cms-privileges-${TIER}.sha256"
if [ ! -r "${PRIVLIST}" ]; then
	[ "${TIER}" = "${BUILD_TIER}" ] || die "this image has no privilege list for tier ${TIER} (only ${BUILD_TIER})"
	PRIVLIST="${DURG_ETC}/cms-privileges.txt"; PRIVSUM="${DURG_ETC}/cms-privileges.sha256"
fi
[ -r "${PRIVLIST}" ] || die "${PRIVLIST} is missing"

# the privilege list must still be the one the build installed
if [ -r "${PRIVSUM}" ]; then
	[ "$(sha256_of "${PRIVLIST}")" = "$(awk '{ print $1; exit }' "${PRIVSUM}")" ] \
		|| die "${PRIVLIST} does not match ${PRIVSUM} - it was changed after the build"
fi

# ------------------------------------------------------------------ privileges after an update (kit 144)
# A new release can bring new DURG-CMS functions with their own privileges. An enrolled unit gives them to its
# durg-cms group itself, from the list of the tier chosen at enrollment - never another tier, never on a unit that is
# not enrolled or was revoked, and only when the shipped list changed since the last time.
if [ "${MODE}" = "sync-privileges" ]; then
	_done="${STATE%.state}.privileges"
	[ -r "${STATE}" ] || exit 0
	case "$(state_get enrolled)" in ''|REVOKED*) exit 0 ;; esac
	_st="$(state_get tier)"
	case "${_st}" in manage|monitor) ;; *) say "DURG-CMS privileges: the tier of this enrollment is not recorded; not changed (durg-cms-enroll --renew sets it)"; exit 0 ;; esac
	[ "${TIER}" = "${_st}" ] || die "--sync-privileges does not take a tier"
	_ls="$(sha256_of "${PRIVLIST}")"
	[ "$(cat "${_done}" 2>/dev/null)" = "${_st} ${_ls}" ] && exit 0
	_go="$(helper group-ensure "${PRIVLIST}" "${GROUP}")" || die "could not update the privileges of the group ${GROUP}"
	printf '%s %s\n' "${_st}" "${_ls}" > "${_done}" && chmod 0600 "${_done}"
	if [ "$(hval "${_go}" group_changed)" = 1 ]; then
		say "DURG-CMS privileges: group ${GROUP} updated to the ${_st} list of this release ($(hval "${_go}" privileges) privileges)"
		slog "privileges of group ${GROUP} updated after an update: tier=${_st}, $(hval "${_go}" privileges) privileges, list sha256 ${_ls}"
	fi
	exit 0
fi

# ------------------------------------------------------------------ enrollment certificate gate
cert_gate() {
	if [ ! -f "${CERT}" ]; then
		if [ "${PLAINTEXT}" = "1" ] && [ "${AIRGAP}" != "1" ]; then
			err "WARNING: no enrollment certificate installed; CMS_ENROLL_PLAINTEXT=1 allows an UNENCRYPTED enrollment file (lab use only)"
			return 0
		fi
		err "no enrollment certificate is installed (${CERT}). Build with CMS_ENROLL_CERT, or install one with: durg-cms-enroll --enroll-cert FILE --fingerprint SHA256"
		return 1
	fi
	_gfp="$(awk '{ print $1; exit }' "${CERT_FP_FILE}" 2>/dev/null)"
	if [ -z "${_gfp}" ]; then err "${CERT_FP_FILE} is missing: the installed enrollment certificate cannot be trusted"; return 1; fi
	_gout="$(cert_check "${CERT}" "${_gfp}" "${AIRGAP}")" || {
		err "the installed enrollment certificate fails its checks:"
		printf '%s\n' "${_gout}" | grep 'cert: FAIL' >&2
		return 1
	}
	return 0
}

# ------------------------------------------------------------------ enroll-cert
if [ "${MODE}" = "enroll-cert" ]; then
	[ -n "${FPR}" ] || die "--enroll-cert needs --fingerprint SHA256 (the value printed by: durgctl enroll-keygen --show)"
	_eout="$(cert_check "${CERT_FILE}" "${FPR}" "${AIRGAP}")" || {
		printf '%s\n' "${_eout}"
		die "the certificate was NOT installed"
	}
	printf '%s\n' "${_eout}"
	mkdir -p "${DURG_ETC}" || die "cannot create ${DURG_ETC}"
	_nfp="$(hex_norm "${FPR}")"
	cp "${CERT_FILE}" "${CERT}.new" && chmod 0444 "${CERT}.new" && printf '%s\n' "${_nfp}" > "${CERT_FP_FILE}.new" \
		&& chmod 0444 "${CERT_FP_FILE}.new" && mv -f "${CERT}.new" "${CERT}" && mv -f "${CERT_FP_FILE}.new" "${CERT_FP_FILE}" \
		|| die "could not install the certificate"
	slog "enrollment certificate replaced sha256=${_nfp}"
	say "Enrollment certificate installed (SHA-256 ${_nfp})."
	say "Enrollment files made from now on can be read only with the matching DURG-CMS private key."
	exit 0
fi

# ------------------------------------------------------------------ state
# state_load: every recorded value into ST_<key> (a later state_put writes them back)
STATE_KEYS="site_id site_type hostname tunnel_ip expires enrolled wg_pubkey tier cms_address cms_interfaces cms_ports wg_hub_key wg_endpoint wg_net"
state_load() {
	for _k in ${STATE_KEYS}; do
		_v="$(state_get "${_k}")"
		eval "ST_${_k}=\${_v}"
	done
}
state_put() {
	mkdir -p "$(dirname "${STATE}")" 2>/dev/null || true
	{
		for _k in ${STATE_KEYS}; do
			eval "_v=\${ST_${_k}:-}"
			# cms_address is written even when empty: "no DURG-CMS address" is a choice, not "use the build default"
			if [ -n "${_v}" ] || [ "${_k}" = "cms_address" ]; then printf '%s=%s\n' "${_k}" "${_v}"; fi
		done
	} > "${STATE}.new" && chmod 0600 "${STATE}.new" && mv -f "${STATE}.new" "${STATE}"
}

# ------------------------------------------------------------------ DURG-CMS access
# access_apply: firewall alias durg_cms (+ durg_cms_hosts for host names), the access rule settings
# (system/durg/cms: interfaces, ports) and the management guard token; then the rules are reloaded.
# The management guard (rate-limit exempt, allowed sources) holds the alias NAME, so a host name that
# moves to a new address is followed without a change here.
access_apply() {
	_ifs="${CMS_IFACES}"
	[ -n "${WG_IN_USE:-}" ] && _ifs="${_ifs},wireguard"
	_ao="$(helper access-set "${CMS_ADDRESS}" "$(list_norm "${_ifs}")" "${CMS_PORTS}")" || return 1
	if [ -x "${RATELIMIT}" ]; then
		if [ -n "${CMS_ADDRESS}" ]; then
			"${RATELIMIT}" exempt add durg_cms >/dev/null 2>&1 || err "WARNING: durg-ratelimit exempt add durg_cms failed"
			if [ "${ALLOWLIST}" = "1" ]; then
				"${RATELIMIT}" allow add durg_cms >/dev/null 2>&1 || err "WARNING: durg-ratelimit allow add durg_cms failed"
			fi
		else
			"${RATELIMIT}" exempt del durg_cms >/dev/null 2>&1 || true
		fi
	fi
	"${CONFIGCTL}" filter reload >/dev/null 2>&1 || err "WARNING: configctl filter reload failed: apply the firewall rules from Firewall: Rules"
	if [ -n "${CMS_ADDRESS}" ]; then
		say "DURG-CMS access: alias durg_cms = ${CMS_ADDRESS}; rule on $(hval "${_ao}" interfaces), ports $(hval "${_ao}" ports); rate-limit exempt$([ "${ALLOWLIST}" = 1 ] && echo ", allowed source")"
	else
		err "WARNING: no DURG-CMS address: no access rule is made, DURG-CMS reaches this unit only through rules you write yourself"
	fi
	return 0
}
access_clear() {
	helper access-clear >/dev/null || err "WARNING: the DURG-CMS alias and rule settings could not be removed"
	if [ -x "${RATELIMIT}" ]; then
		"${RATELIMIT}" exempt del durg_cms >/dev/null 2>&1 || true
		"${RATELIMIT}" allow del durg_cms >/dev/null 2>&1 || err "WARNING: durg_cms is still in the management allowed sources (durg-ratelimit allow del durg_cms; it is refused while it is the last allowed source and enforcement is on)"
	fi
	"${CONFIGCTL}" filter reload >/dev/null 2>&1 || err "WARNING: configctl filter reload failed"
}

# ------------------------------------------------------------------ status
if [ "${MODE}" = "status" ]; then
	_so="$(helper status "${API_USER}" "${GROUP}" "${PRIVLIST}")" || die "cannot read the configuration"
	_crc=2; _cg=""
	if [ -f "${CERT}" ]; then
		_cg="$(cert_check "${CERT}" "$(awk '{ print $1; exit }' "${CERT_FP_FILE}" 2>/dev/null)" "${AIRGAP}")"; _crc=$?
	fi
	_sx="$(mdy_to_ymd "$(hval "${_so}" expires_mdy)")"
	if [ "${KV}" = "1" ]; then
		# machine-readable, one key=value per line (read by the web GUI page)
		_en="0"; [ -r "${STATE}" ] && _en="1"
		case "$(state_get enrolled)" in REVOKED*) _en="revoked" ;; esac
		[ "$(hval "${_so}" user_exists)" = "1" ] && [ "$(hval "${_so}" api_keys)" = "0" ] && [ "${_en}" = "1" ] && _en="nokey"
		printf 'kit=%s\nenrolled=%s\ntier=%s\nbuild_tier=%s\n' "${KIT_VERSION}" "${_en}" "${TIER}" "${BUILD_TIER}"
		printf 'tiers_available=%s\n' "$(for _t in manage monitor; do [ -r "${DURG_ETC}/cms-privileges-${_t}.txt" ] && printf '%s ' "${_t}"; done; [ -r "${DURG_ETC}/cms-privileges-manage.txt" ] || [ -r "${DURG_ETC}/cms-privileges-monitor.txt" ] || printf '%s' "${BUILD_TIER}")"
		for _k in site_id site_type hostname tunnel_ip expires wg_pubkey wg_endpoint wg_net; do
			printf '%s=%s\n' "${_k}" "$(state_get "${_k}")"
		done
		printf 'enrolled_at=%s\n' "$(state_get enrolled)"
		if [ -n "${CMS_ADDRESS}" ]; then
			printf 'cms_address=%s\ncms_interfaces=%s\ncms_ports=%s\n' "${CMS_ADDRESS}" "${CMS_IFACES}" "${CMS_PORTS}"
		else
			printf 'cms_address=\ncms_interfaces=\ncms_ports=\n'	# no access (revoked or never set)
		fi
		printf 'build_cms_address=%s\n' "$(list_norm "$(cfg CMS_ADDRESS)")"
		printf 'build_wg=%s\n' "${MGMT_WG:-0}"
		printf 'build_wg_endpoint=%s\nbuild_wg_net=%s\n' "$(sed -n 's/^hub_endpoint=//p' "${DURG_ETC}/mgmt-wg.conf" 2>/dev/null | head -n 1)" "$(sed -n 's/^tunnel_net=//p' "${DURG_ETC}/mgmt-wg.conf" 2>/dev/null | head -n 1)"
		printf 'group_exists=%s\ngroup_privileges=%s\ngroup_matches_list=%s\ngroup_has_page_all=%s\n' \
			"$(hval "${_so}" group_exists)" "$(hval "${_so}" group_privileges)" "$(hval "${_so}" group_matches_list)" "$(hval "${_so}" group_has_page_all)"
		printf 'user=%s\nuser_exists=%s\nuser_disabled=%s\nuser_expires=%s\napi_keys=%s\n' \
			"${API_USER}" "$(hval "${_so}" user_exists)" "$(hval "${_so}" disabled)" "${_sx}" "$(hval "${_so}" api_keys)"
		printf 'cert_installed=%s\ncert_ok=%s\n' "$([ -f "${CERT}" ] && echo 1 || echo 0)" "$([ ${_crc} -eq 0 ] && echo 1 || echo 0)"
		printf '%s\n' "${_cg}" | sed -n 's/^cert: INFO: subject /cert_subject=/p; s/^cert: INFO: expires /cert_expires=/p; s/^cert: INFO: SHA-256 /cert_sha256=/p'
		printf '%s\n' "${_cg}" | sed -n -E 's/^cert: (FAIL|WARN): /cert_problem=\1: /p'
		printf 'airgap=%s\nplaintext_allowed=%s\nallowlist=%s\n' "${AIRGAP:-0}" "${PLAINTEXT:-0}" "${ALLOWLIST:-0}"
		exit 0
	fi
	say "DURG-CMS enrollment status (kit ${KIT_VERSION})"
	say "  tier: ${TIER} (build default ${BUILD_TIER}); privilege list sha256 $(sha256_of "${PRIVLIST}")"
	if [ "$(hval "${_so}" group_exists)" = "1" ]; then
		say "  group ${GROUP}: present, $(hval "${_so}" group_privileges) privileges, matches the ${TIER} list: $([ "$(hval "${_so}" group_matches_list)" = 1 ] && echo yes || echo NO)"
		[ "$(hval "${_so}" group_has_page_all)" = "1" ] && say "  group ${GROUP}: HAS page-all (full administrator) - remove it"
	else
		say "  group ${GROUP}: MISSING (run an enrollment)"
	fi
	if [ "$(hval "${_so}" user_exists)" = "1" ]; then
		_sd="no expiry set"; [ -n "${_sx}" ] && _sd="expires ${_sx} ($(days_until "${_sx}") days)"
		say "  user ${API_USER}: present, disabled: $([ "$(hval "${_so}" disabled)" = 1 ] && echo yes || echo no), ${_sd}, API keys: $(hval "${_so}" api_keys), groups: $(hval "${_so}" groups)"
	else
		say "  user ${API_USER}: not created"
	fi
	if [ -r "${STATE}" ]; then
		say "  site: $(state_get site_id) ($(state_get site_type)), tunnel $(state_get tunnel_ip), host $(state_get hostname), enrolled $(state_get enrolled)"
	else
		say "  site: not enrolled"
	fi
	if [ -z "${CMS_ADDRESS}" ]; then
		say "  DURG-CMS addresses: none; no access rule"
	else
		say "  DURG-CMS addresses: ${CMS_ADDRESS}; access rule on ${CMS_IFACES}, ports ${CMS_PORTS}"
	fi
	if [ -n "$(state_get wg_endpoint)" ] || [ -n "$(state_get wg_pubkey)" ]; then
		say "  management tunnel: hub $(state_get wg_endpoint), network $(state_get wg_net), this unit's key $(state_get wg_pubkey)"
	else
		say "  management tunnel: none"
	fi
	if [ -f "${CERT}" ]; then
		say "  enrollment certificate: $([ ${_crc} -eq 0 ] && echo OK || echo "FAILS ITS CHECKS")"
		printf '%s\n' "${_cg}" | grep 'cert: \(INFO\|WARN\|FAIL\)' | sed 's/^cert: /    /'
	else
		say "  enrollment certificate: none installed$([ "${PLAINTEXT}" = 1 ] && echo " (plaintext allowed by this build)")"
	fi
	say "  air-gap profile: $([ "${AIRGAP}" = 1 ] && echo on || echo off); encrypted output: $([ "${PLAINTEXT}" = 1 ] && echo "plaintext allowed" || echo "required")"
	if [ -x "${RATELIMIT}" ]; then
		say "  management guard: $("${RATELIMIT}" allow list 2>&1 | head -n 1)"
	fi
	exit 0
fi

# ------------------------------------------------------------------ update-access
# the DURG-CMS address changes from network to network: change the alias and the rule, nothing else
if [ "${MODE}" = "update-access" ]; then
	[ -r "${STATE}" ] || die "this unit is not enrolled; the DURG-CMS access is set with the enrollment"
	case "$(state_get enrolled)" in REVOKED*) die "this unit's enrollment is revoked; enroll again" ;; esac
	state_load
	WG_IN_USE=""; [ -n "${ST_wg_pubkey}" ] && WG_IN_USE=1
	access_apply || die "could not change the DURG-CMS access; check Firewall: Aliases (durg_cms, durg_cms_hosts) and apply again. The API key and the enrollment were not touched"
	ST_cms_address="${CMS_ADDRESS}"; ST_cms_interfaces="${CMS_IFACES}"; ST_cms_ports="${CMS_PORTS}"
	state_put
	slog "update-access: cms=${CMS_ADDRESS:-none} interfaces=${CMS_IFACES} ports=${CMS_PORTS}"
	exit 0
fi

# ------------------------------------------------------------------ revoke
if [ "${MODE}" = "revoke" ]; then
	_ro="$(helper user-disable "${API_USER}")" || die "could not disable ${API_USER}"
	_rk=""
	if [ "$(hval "${_ro}" user_exists)" = "1" ]; then
		_rk="$(helper key-del "${API_USER}" ALL)" || die "could not delete the API keys of ${API_USER}"
	fi
	# the access rule, the alias, the management guard token and the tunnel go as well
	access_clear
	_wo="$(helper wg-disable durg-mgmt 2>/dev/null)"
	if [ "$(hval "${_wo}" wg_disabled)" = "1" ]; then
		"${CONFIGCTL}" wireguard configure >/dev/null 2>&1 || err "WARNING: configctl wireguard configure failed"
		say "Management WireGuard instance durg-mgmt disabled."
	fi
	if [ -r "${STATE}" ]; then
		state_load
		ST_enrolled="REVOKED $(iso_now)"
		# the access is gone: the status no longer lists DURG-CMS addresses (kit .49)
		ST_cms_address=""; ST_cms_interfaces=""; ST_cms_ports=""
		state_put
	fi
	old_files_clear
	if [ "$(hval "${_ro}" user_exists)" != "1" ]; then
		say "User ${API_USER} does not exist; the DURG-CMS access rule and alias were removed."
		slog "revoke: user ${API_USER} did not exist, access removed"
		exit 0
	fi
	slog "revoke: user ${API_USER} disabled, $(hval "${_rk}" deleted) API key(s) deleted, access rule and alias removed site=${ST_site_id:-?}"
	say "Revoked: user ${API_USER} is disabled, $(hval "${_rk}" deleted) API key(s) were deleted, the DURG-CMS access rule and alias were removed."
	say "DURG-CMS can no longer use this unit. To enroll again: durg-cms-enroll --tunnel-ip IP (a new key is made)."
	exit 0
fi

# ------------------------------------------------------------------ enroll / renew
if [ "${MODE}" = "renew" ]; then
	[ -r "${STATE}" ] || die "this unit has no enrollment record (${STATE}); run a first enrollment instead"
	[ -n "${TUNNEL_IP}" ] || TUNNEL_IP="$(state_get tunnel_ip)"
	[ -n "${SITE_TYPE}" ] || SITE_TYPE="$(state_get site_type)"
	SITE_ID="$(state_get site_id)"; HOSTNAME_NEW=""
else
	SITE_ID=""; HOSTNAME_NEW=""
	if [ -n "${MANIFEST}" ] || [ -n "${SITE}" ]; then
		[ -n "${MANIFEST}" ] && [ -n "${SITE}" ] || die "--manifest and --site go together"
		manifest_check "${MANIFEST}" || die "the manifest is not valid, nothing was changed"
		_row="$(manifest_row "${MANIFEST}" "${SITE}")"
		[ -n "${_row}" ] || die "unknown site_id '${SITE}' in ${MANIFEST}"
		SITE_ID="${SITE}"
		[ -n "${TUNNEL_IP}" ] || TUNNEL_IP="$(printf '%s' "${_row}" | cut -d, -f7)"
		[ -n "${SITE_TYPE}" ] || SITE_TYPE="$(printf '%s' "${_row}" | cut -d, -f8)"
		[ -n "${EXPIRES}" ] || EXPIRES="$(printf '%s' "${_row}" | cut -d, -f5)"
		HOSTNAME_NEW="$(printf '%s' "${_row}" | cut -d, -f6)"
	fi
	[ -n "${TUNNEL_IP}" ] || die "a first enrollment needs --tunnel-ip IP (or --manifest FILE --site SITE_ID)"
	[ -n "${SITE_ID}" ] || SITE_ID="$(hostname -s 2>/dev/null | tr -cd 'A-Za-z0-9_-')"
	[ -n "${SITE_ID}" ] || SITE_ID="unit"
fi
[ -n "${SITE_TYPE}" ] || SITE_TYPE="closed"
case "${SITE_TYPE}" in closed|isolated) ;; *) die "--site-type must be closed or isolated" ;; esac
is_ipv4 "${TUNNEL_IP}" || die "tunnel IP '${TUNNEL_IP}' is not an IPv4 address"
if [ -n "${EXPIRES}" ]; then
	valid_date "${EXPIRES}" || die "--expires '${EXPIRES}' is not a real YYYY-MM-DD date"
	[ "$(days_until "${EXPIRES}")" -gt 0 ] || die "--expires ${EXPIRES} is not in the future"
elif [ "${MODE}" != "renew" ] && [ -n "$(state_get expires)" ] && [ "$(state_get enrolled | cut -c1-7)" != "REVOKED" ]; then
	EXPIRES="$(state_get expires)"	# a repeated enrollment keeps the expiry it has; --expires or --renew changes it
else
	_dd="${EXP_CLOSED}"; [ "${SITE_TYPE}" = "isolated" ] && _dd="${EXP_ISOL}"
	EXPIRES="$(plus_days "${_dd}")"
	valid_date "${EXPIRES}" || die "cannot work out today + ${_dd} days; give --expires YYYY-MM-DD"
fi

cert_gate || die "refusing to enroll"

# 0 the web GUI certificate must cover the tunnel address (checked before anything is changed)
PIN=""
if [ -r "${GUI_CERT}" ]; then
	_gt="$(openssl x509 -in "${GUI_CERT}" -noout -text 2>/dev/null)"
	if printf '%s\n' "${_gt}" | grep -q "IP Address:${TUNNEL_IP}\\(,\\|\$\\)" || openssl x509 -in "${GUI_CERT}" -noout -subject 2>/dev/null | grep -q "CN *= *${TUNNEL_IP}\$"; then
		say "GUI certificate covers ${TUNNEL_IP}."
	else
		if [ "${IGNORE_CERT}" = "1" ]; then
			err "WARNING: the web GUI certificate does not name ${TUNNEL_IP} (CN or IP SAN); continuing because of --ignore-cert-mismatch (DURG-CMS pins the key, a CA-checked fleet needs a certificate for this address)"
		elif gui_cert_own; then
			# kit .49: the unit's own self-signed certificate (made at first boot for the host name only)
			# is replaced by one that also names the management address; DURG-CMS pins the new key
			gui_cert_issue || die "could not make a web GUI certificate for ${TUNNEL_IP}. Nothing else was changed."
			GUI_CERT="${GUI_CERT_NEW}"
		else
			slog "enroll refused: GUI certificate does not name ${TUNNEL_IP}"
			die "the web GUI certificate (from your CA) does not name the tunnel address ${TUNNEL_IP} (CN or IP SAN). Issue a certificate for it (System: Trust: Certificates, then System: Settings: Administration), or use --ignore-cert-mismatch if DURG-CMS pins the key and no CA check is made. Nothing was changed."
		fi
	fi
	# the same method as DURG-CMS sites/site-check.sh (base64 of the SHA-256 of the public key)
	PIN="$(openssl x509 -in "${GUI_CERT}" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null | openssl dgst -sha256 -binary | openssl enc -base64)"
else
	err "WARNING: ${GUI_CERT} not found; pin_sha256 will be empty"
fi

# 0b the management tunnel settings for this site: --wg-* now, else the earlier enrollment, else the
#   build default (MGMT_WG=1, closed sites only); --no-wg: none
WG_HUBK=""; WG_HUBE=""; WG_NET=""
if [ "${NO_WG}" = "1" ]; then
	:
elif [ -n "${WGKEY_ARG}" ]; then
	WG_HUBK="${WGKEY_ARG}"; WG_HUBE="${WGEP_ARG}"; WG_NET="${WGNET_ARG}"
elif [ -n "$(state_get wg_hub_key)" ] && [ "$(state_get enrolled | cut -c1-7)" != "REVOKED" ]; then
	WG_HUBK="$(state_get wg_hub_key)"; WG_HUBE="$(state_get wg_endpoint)"; WG_NET="$(state_get wg_net)"
elif [ "${MGMT_WG}" = "1" ] && [ "${SITE_TYPE}" = "closed" ]; then
	WG_HUBK="$(sed -n 's/^hub_pubkey=//p' "${DURG_ETC}/mgmt-wg.conf" 2>/dev/null | head -n 1)"
	WG_HUBE="$(sed -n 's/^hub_endpoint=//p' "${DURG_ETC}/mgmt-wg.conf" 2>/dev/null | head -n 1)"
	WG_NET="$(sed -n 's/^tunnel_net=//p' "${DURG_ETC}/mgmt-wg.conf" 2>/dev/null | head -n 1)"
	[ -n "${WG_HUBK}" ] && [ -n "${WG_HUBE}" ] && [ -n "${WG_NET}" ] || die "MGMT_WG=1 but ${DURG_ETC}/mgmt-wg.conf is incomplete; give --wg-hub-key, --wg-endpoint and --wg-net, or --no-wg"
fi
WG_IN_USE=""
if [ -n "${WG_HUBK}" ]; then
	WG_IN_USE=1
	# the unit's tunnel address must lie in the tunnel network
	_inn="$(printf '%s %s\n' "${TUNNEL_IP}" "${WG_NET}" | awk '{ split($1, a, "."); split($2, n, "/"); split(n[1], b, ".")
		ip = ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4]; nw = ((b[1] * 256 + b[2]) * 256 + b[3]) * 256 + b[4]
		sz = 2 ^ (32 - n[2]); print (int(ip / sz) == int(nw / sz)) ? 1 : 0 }')"
	[ "${_inn}" = "1" ] || die "the management address ${TUNNEL_IP} is not in the tunnel network ${WG_NET}; nothing was changed"
	if [ -z "${WG_TOOL}" ]; then
		for _w in /usr/bin/wg /usr/local/bin/wg; do [ -x "${_w}" ] && WG_TOOL="${_w}" && break; done
	fi
	[ -n "${WG_TOOL}" ] || die "no wg(8) found to make the WireGuard key pair on this unit; nothing was changed"
fi

# 1 group, 2 user
_go="$(helper group-ensure "${PRIVLIST}" "${GROUP}")" || die "could not set up the group ${GROUP}"
say "Group ${GROUP}: tier ${TIER}, $(hval "${_go}" privileges) privileges$([ "$(hval "${_go}" group_changed)" = 1 ] && echo " (written)" || echo " (already current)")"
_uo="$(helper user-ensure "${API_USER}" "${EXPIRES}" "${GROUP}")" || die "could not set up the user ${API_USER}"
say "User ${API_USER}: $([ "$(hval "${_uo}" user_created)" = 1 ] && echo created || echo updated), no shell, member of ${GROUP} only, expires ${EXPIRES}"

# 4 DURG-CMS access: alias, access rule, management guard
access_apply || die "could not set up the DURG-CMS access (alias and rule); the group and user above were updated, the API key and enrollment were not touched. Check Firewall: Aliases (durg_cms) and run the step again"

# 5 host name
if [ -n "${HOSTNAME_NEW}" ]; then
	helper hostname-set "${HOSTNAME_NEW}" >/dev/null || die "could not set the host name ${HOSTNAME_NEW}"
	say "Host name: ${HOSTNAME_NEW}"
fi

# already enrolled? a second run changes nothing more (the tunnel key is not regenerated either)
_ko="$(helper key-list "${API_USER}")" || die "cannot list the API keys of ${API_USER}"
OLD_KEYS="$(printf '%s\n' "${_ko}" | sed -n 's/^existing_key=//p')"
if [ -n "${OLD_KEYS}" ] && [ "${MODE}" != "renew" ]; then
	state_load
	_prev_tier="${ST_tier:-}"
	ST_tier="${TIER}"; ST_cms_address="${CMS_ADDRESS}"; ST_cms_interfaces="${CMS_IFACES}"; ST_cms_ports="${CMS_PORTS}"
	[ -r "${STATE}" ] && state_put
	say "Already enrolled: ${API_USER} has an API key. The tier and the DURG-CMS access were updated; no new key or file was written."
	say "To rotate the key and write a new enrollment file: durg-cms-enroll --renew"
	if [ -n "${_prev_tier:-}" ] && [ "${_prev_tier}" != "${TIER}" ]; then
		say "The tier changed (${_prev_tier} -> ${TIER}): renew (durg-cms-enroll --renew) so that DURG-CMS receives a file with the new tier."
	fi
	slog "enroll: already enrolled site=${SITE_ID} tunnel=${TUNNEL_IP} tier=${TIER} cms=${CMS_ADDRESS:-none}, no new key"
	gui_restart_later
	exit 0
fi
# 6 management WireGuard
WG_PUB=""
if [ -n "${WG_IN_USE}" ]; then
	_pfx="${WG_NET#*/}"
	WG_PUB="$(state_get wg_pubkey)"
	if [ "${MODE}" = "renew" ] && [ -n "${WG_PUB}" ] && { [ -z "$(state_get wg_hub_key)" ] || [ "$(state_get wg_hub_key)" = "${WG_HUBK}" ]; }; then
		# a renewal rotates the API key only: the tunnel and its key are left alone
		say "Management WireGuard: unchanged (public key ${WG_PUB})"
	else
		_wk="$(${WG_TOOL} genkey)" && [ -n "${_wk}" ] || die "wg genkey failed"
		WG_PUB="$(printf '%s\n' "${_wk}" | ${WG_TOOL} pubkey)" && [ -n "${WG_PUB}" ] || die "wg pubkey failed"
		helper wg-setup durg-mgmt "${TUNNEL_IP}/${_pfx}" "${WG_HUBK}" "${WG_HUBE}" "${WG_NET}" "${_wk}" "${WG_PUB}" >/dev/null \
			|| die "could not set up the management WireGuard instance"
		_wk=""
		"${CONFIGCTL}" wireguard configure >/dev/null 2>&1 || err "WARNING: configctl wireguard configure failed: start the tunnel from VPN: WireGuard in the GUI (the instance is saved)"
		say "Management WireGuard: instance durg-mgmt, ${TUNNEL_IP}/${_pfx}, hub ${WG_HUBE}; public key ${WG_PUB}"
	fi
else
	# no tunnel for this site: a tunnel from an earlier enrollment is switched off
	_wo="$(helper wg-disable durg-mgmt 2>/dev/null)"
	if [ "$(hval "${_wo}" wg_disabled)" = "1" ]; then
		"${CONFIGCTL}" wireguard configure >/dev/null 2>&1 || true
		say "Management WireGuard: none for this site (the earlier durg-mgmt instance was disabled)"
	fi
fi

# 7 the API key (only here is the secret ever shown, and only inside the encrypted file)
_kn="$(helper key-add "${API_USER}")" || die "could not create the API key"
API_KEY="$(hval "${_kn}" key)"; API_SECRET="$(hval "${_kn}" secret)"
[ -n "${API_KEY}" ] && [ -n "${API_SECRET}" ] || die "the API key came back empty"

# 8 audit counts
counts() { # counts MODEFLAG -> "pass/warn/fail" or n/a
	[ -r "${VERIFY}" ] || { printf 'n/a'; return; }
	_co="$(sh "${VERIFY}" "$@" 2>/dev/null | sed -n 's/^Summary: \([0-9]*\) passed, \([0-9]*\) failed, \([0-9]*\) warnings.*/\1 \3 \2/p' | tail -n 1)"
	[ -n "${_co}" ] || { printf 'n/a'; return; }
	set -- ${_co}
	printf '%s/%s/%s' "$1" "$2" "$3"
}
# kit .49: the checks read the enrollment state, which is written only at the end of this run. Right
# after a revoke it still says REVOKED, so the user, alias and rule set up above counted as failures
# (37/0/5 on a re-enrollment). They read a copy that already describes this enrollment.
_cst="$(mktemp "${TMPDIR:-/var/tmp}/durg-cms-state.XXXXXX")" || die "cannot create a temporary file"
{
	[ -r "${STATE}" ] && grep -vE '^(enrolled|site_id|site_type|tunnel_ip|tier|cms_address|cms_interfaces|cms_ports)=' "${STATE}"
	printf 'enrolled=%s\nsite_id=%s\nsite_type=%s\ntunnel_ip=%s\ntier=%s\n' "$(iso_now)" "${SITE_ID}" "${SITE_TYPE}" "${TUNNEL_IP}" "${TIER}"
	printf 'cms_address=%s\ncms_interfaces=%s\ncms_ports=%s\n' "${CMS_ADDRESS}" "${CMS_IFACES}" "${CMS_PORTS}"
} > "${_cst}"
export DURG_CMS_STATE="${_cst}"
if [ -r /usr/local/etc/durg/airgap.conf ]; then
	AUDIT="$(counts --airgap --runtime)"
else
	AUDIT="off"     # image built without DURG_AIRGAP=1: nothing to audit (DURG-CMS reads "off" as not applicable)
fi
READY="$(counts --cms --runtime)"
case "${READY}" in
*/*/0|n/a) ;;
*)	# kit .49: right after the access rule is written the rule set may still be loading (seen as
	# 37/0/5 on a re-enrollment, 45/0/0 a minute later); count once more before it goes into the file
	sleep 10
	READY="$(counts --cms --runtime)" ;;
esac
unset DURG_CMS_STATE
rm -f "${_cst}"
say "Air-gap audit pass/warn/fail: ${AUDIT}; DURG-CMS readiness pass/warn/fail: ${READY}"

# 9 the record
# mgmt_url carries the GUI port when it is not 443 (DURG-CMS accepts https://IP and https://IP:PORT)
GUI_PORT_SUFFIX=""
_gp="$(helper gui-port 2>/dev/null | sed -n 's/^port=//p')"
case "${_gp}" in ""|443) ;; *[!0-9]*) ;; *) GUI_PORT_SUFFIX=":${_gp}" ;; esac
VERSION_STR=""
command -v opnsense-version >/dev/null 2>&1 && VERSION_STR="$(opnsense-version -v 2>/dev/null | head -n 1)"
[ -n "${VERSION_STR}" ] || VERSION_STR="$(sed -n 's/^product_version=//p' /usr/local/opnsense/version/core 2>/dev/null | head -n 1)"
[ -n "${VERSION_STR}" ] || VERSION_STR="$(sed -n 's/.*"product_version"[: ]*"\([^"]*\)".*/\1/p' /usr/local/opnsense/version/core 2>/dev/null | head -n 1)"
[ -n "${VERSION_STR}" ] || VERSION_STR="$(cfg DURG_VERSION)"
[ -n "${VERSION_STR}" ] || VERSION_STR="unknown"
EC_FP=""
[ -f "${CERT}" ] && EC_FP="$(hex_norm "$(openssl x509 -in "${CERT}" -noout -fingerprint -sha256 2>/dev/null | sed 's/^[^=]*=//')")"
RECDIR="$(mktemp -d "${TMPDIR:-/var/tmp}/durg-cms-enroll.XXXXXX")" || die "cannot create a temporary directory"
trap 'rm -rf "${RECDIR}"' EXIT
REC="${RECDIR}/record.txt"
HOSTNAME_NOW="${HOSTNAME_NEW:-$(hostname -s 2>/dev/null)}"
{
	printf 'format=durg-cms-enroll/1\n'
	printf 'site_id=%s\n' "${SITE_ID}"
	printf 'site_type=%s\n' "${SITE_TYPE}"
	printf 'hostname=%s\n' "${HOSTNAME_NOW}"
	printf 'product=DURG-FW\n'
	printf 'version=%s\n' "${VERSION_STR}"
	printf 'mgmt_url=https://%s%s\n' "${TUNNEL_IP}" "${GUI_PORT_SUFFIX}"
	printf 'tunnel_ip=%s\n' "${TUNNEL_IP}"
	printf 'wg_pubkey=%s\n' "${WG_PUB}"
	printf 'pin_sha256=%s\n' "${PIN}"
	printf 'api_user=%s\n' "${API_USER}"
	printf 'api_user_expires=%s\n' "${EXPIRES}"
	printf 'group_tier=%s\n' "${TIER}"
	printf 'privileges_sha256=%s\n' "$(sha256_of "${PRIVLIST}")"
	printf 'airgap_audit=%s\n' "${AUDIT}"
	printf 'enroll_cert_sha256=%s\n' "${EC_FP}"
	printf 'key=%s\n' "${API_KEY}"
	printf 'secret=%s\n' "${API_SECRET}"
	printf 'created=%s\n' "$(iso_now)"
} > "${REC}"
API_SECRET=""

STAMP="$(date -u +%Y%m%d)"
OUTFILE="${OUTDIR}/durg-cms-enroll-${SITE_ID}-${STAMP}.p7m"
if [ -e "${OUTFILE}" ]; then OUTFILE="${OUTDIR}/durg-cms-enroll-${SITE_ID}-${STAMP}-$(date -u +%H%M%S).p7m"; fi
if [ -f "${CERT}" ]; then
	openssl cms -encrypt -aes256 -binary -outform DER -in "${REC}" -out "${OUTFILE}.tmp" "${CERT}" 2>/dev/null \
		&& [ -s "${OUTFILE}.tmp" ] || { rm -f "${OUTFILE}.tmp"; helper key-del "${API_USER}" "${API_KEY}" >/dev/null 2>&1; die "encrypting the enrollment record failed; the new API key was removed again"; }
	mv "${OUTFILE}.tmp" "${OUTFILE}" && chmod 0400 "${OUTFILE}"
	say "Enrollment file (encrypted to the DURG-CMS certificate): ${OUTFILE}"
	say "  SHA-256 (first 16 hex, to confirm the file at HQ): $(sha256_of "${OUTFILE}" | cut -c1-16 | sed 's/\(....\)/\1 /g; s/ $//')"
else
	OUTFILE="${OUTFILE%.p7m}.txt"
	cp "${REC}" "${OUTFILE}" && chmod 0400 "${OUTFILE}" || { helper key-del "${API_USER}" "${API_KEY}" >/dev/null 2>&1; die "cannot write ${OUTFILE}"; }
	err "WARNING: PLAINTEXT enrollment file ${OUTFILE} holds the API secret - lab use only, delete it after import"
fi
rm -rf "${RECDIR}"

# the old key goes only after the new file exists
if [ "${MODE}" = "renew" ] && [ -n "${OLD_KEYS}" ]; then
	for _ok in ${OLD_KEYS}; do
		helper key-del "${API_USER}" "${_ok}" >/dev/null 2>&1 || err "WARNING: an old API key could not be removed"
	done
	say "Old API key(s) removed after the new file was written."
	old_files_clear "${OUTFILE}"
fi

ST_site_id="${SITE_ID}"; ST_site_type="${SITE_TYPE}"; ST_hostname="${HOSTNAME_NOW}"; ST_tunnel_ip="${TUNNEL_IP}"
ST_expires="${EXPIRES}"; ST_enrolled="$(iso_now)"; ST_wg_pubkey="${WG_PUB}"; ST_tier="${TIER}"
ST_cms_address="${CMS_ADDRESS}"; ST_cms_interfaces="${CMS_IFACES}"; ST_cms_ports="${CMS_PORTS}"
ST_wg_hub_key="${WG_HUBK}"; ST_wg_endpoint="${WG_HUBE}"; ST_wg_net="${WG_NET}"
state_put
slog "${MODE}: site=${SITE_ID} type=${SITE_TYPE} tunnel=${TUNNEL_IP} tier=${TIER} cms=${CMS_ADDRESS:-none} wg=${WG_HUBE:-none} expires=${EXPIRES} file=${OUTFILE} audit=${AUDIT} ready=${READY}"
say "Done. Bring ${OUTFILE} to DURG-CMS (over the tunnel, scp at the bench, or USB), then delete it from this unit."
[ -n "${WG_PUB}" ] && say "Add this unit's public key to the hub: ${WG_PUB}   (tunnel ${TUNNEL_IP}/32)"
gui_restart_later
exit 0
