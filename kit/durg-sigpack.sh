#!/bin/sh
# durg-sigpack.sh - fetch, verify and pack Suricata rules and ClamAV databases
# DURG-FW kit 2026-11-16.46
#
# Used two ways:
#   * build-durg-fw.sh calls it to stage the signatures that go INTO the images;
#   * you run it on a workstation to make an UPDATE pack and push it to a
#     firewall over SSH (or publish the raw files on your own mirror).
#
# What it checks before it packs anything
#   Suricata  the Emerging Threats archive is compared with the published
#             .md5 file; every selected rule file must exist and hold rules.
#   ClamAV    every .cvd must start with the ClamAV-VDB header and the md5 in
#             that header must match the file body. The CVD's digital
#             signature is NOT checked here (that needs ClamAV's own code);
#             clamd/freshclam check it themselves and refuse a bad database.
#
# More rule sets, fetched and packed the same way as Emerging Threats Open:
#   abuse.ch  sslbl (SSL fingerprint blacklist) and feodo (Feodo Tracker) need no
#             login; urlhaus and threatfox need a free abuse.ch Auth-Key.
#   community the OPNsense application-detection rules (rulesets.opnsense.org).
#   Each file must hold only rule lines (a login or error page that comes back
#   as "200 OK" is refused) and at least one rule. The Auth-Key is read from
#   ABUSE_CH_TOKEN or --abuse-token-file, goes to curl through its config on
#   stdin (not the process list), and is never printed or written to the pack.
#
# The pack is a tar.gz of:  SHA256SUMS  PACK-INFO  suricata/  clamav/
# The loader on the firewall (sigload.sh) re-checks every file against
# SHA256SUMS and refuses files that are not listed.
#
# Needs: sh, tar, gzip, openssl, and curl or fetch (not with --src).
# Exit status: 0 = ok, 1 = failed, 2 = bad usage.

KIT_VERSION="2026-11-16.46"
UA="ClamAV/1.5.4 (OS: linux-gnu, ARCH: x86_64, CPU: x86_64)"
ET_DEFAULT_URL="https://rules.emergingthreats.net/open/suricata-8.0/"
CLAMAV_DEFAULT_URL="https://database.clamav.net/"
# A moderate default: detection that matters on a perimeter firewall, without
# the policy/chat/game/p2p categories and without the very large web-client set.
DEFAULT_SETS="botcc.rules ciarmy.rules compromised.rules drop.rules dshield.rules emerging-attack_response.rules emerging-coinminer.rules emerging-current_events.rules emerging-dos.rules emerging-exploit.rules emerging-exploit_kit.rules emerging-malware.rules emerging-mobile_malware.rules emerging-phishing.rules emerging-scada.rules emerging-scan.rules emerging-shellcode.rules emerging-web_server.rules emerging-web_specific_apps.rules emerging-worm.rules"

usage() {
	cat <<'EOF'
usage: durg-sigpack.sh --out DIR [options]

  --out DIR            work directory (created). DIR/pack is the pack tree,
                       DIR/raw holds the unmodified downloads (publish these on
                       your own mirror).
  --pack FILE.tgz      also write the pack as a tar.gz
  --push USER@HOST     copy the pack to a firewall and load it there
  --port N             SSH port for --push (default 22)
  --ssh-opts "..."     extra options for ssh/scp, e.g. "-i key -J jumphost"
  --sudo               run the loader through sudo on the firewall
  --suricata-url URL   directory holding emerging.rules.tar.gz and version.txt
                       (default: Emerging Threats Open for Suricata 8.0)
  --rulesets LIST      "default", "all" or a space-separated list of rule files
  --rulesets-available skip files of the list that the archive does not have (a note, not an error)
  --no-et              leave Emerging Threats out (abuse.ch / community stay)
  --abuse-ch LIST      abuse.ch sets: "default" (sslbl feodo), "all" (adds urlhaus
                       threatfox, which need a token), "none", or a list of names
  --abuse-token-file F first line of F is your abuse.ch Auth-Key (or set the
                       environment variable ABUSE_CH_TOKEN)
  --community LIST     "none" (default) or "opnsense" (the OPNsense application-detection
                       rules; they overlap the DURG application-control rules)
  --extra LIST         extra rule sets from archives, comma separated: ptopen
                       (Positive Technologies PT Open), antiphishing (julioliraup
                       Antiphishing, rules + two dataset lists); --src: the archive
                       as NAME.tar.gz or under its upstream file name
  --extra-dir DIR      directory with archives you downloaded yourself in a browser
                       (ptopen.rules.tar.gz from https://ptrules.com/files/ - that host
                       refuses automated downloads); checked like any download
  --rules-mirror URL   fetch the abuse.ch and community files from your own
                       https directory instead; it serves them under the names
                       listed in the pack (abuse.ch.sslblacklist.rules ...); no token
  --add-rules FILE     add your own rule file (repeatable); installed as-is
  --add-hashlist FILE  add a Suricata hash list for filesha256 (repeatable); the name
                       ends in .sha256; every line is a comment or 64 hex digits; it is
                       installed next to the rule files, never loaded as rules
  --add-yara FILE      add a ClamAV signature file (.yar or .yara, repeatable); it goes
                       into the ClamAV database directory
  --clamav-url URL     ClamAV database mirror (default database.clamav.net);
                       a bare host name is read as https://HOST/
  --src DIR            offline: use files already in DIR (emerging.rules.tar.gz,
                       version.txt, main.cvd, daily.cvd, bytecode.cvd, and the
                       upstream file names sslblacklist_tls_cert.rules,
                       feodotracker.rules, urlhaus_ids_suricata.rules,
                       threatfox_suricata.rules, opnsense.*.rules; or the same files under the names
                       abuse.ch.sslblacklist.rules etc., as in a previous run's DIR/raw)
  --no-suricata        leave Suricata out
  --no-clamav          leave ClamAV out
  --abuse-fallback DIR   when an abuse.ch download fails or arrives incomplete, use DIR/<file> if it
                       is at most 3 days old and passes the same checks (recorded in PACK-INFO)
  --clamav-fallback DIR  when a ClamAV download fails (rate limit 429, outage), use DIR/<name>.cvd
                       instead if it passes the same header check and is at most 7 days old
  --list-sets          print the abuse.ch / community file table and exit
  --version            print the kit version
EOF
}

OUT=""; PACKFILE=""; PUSH=""; PORT=22; SSHOPTS=""; USE_SUDO=0
ET_URL="${ET_DEFAULT_URL}"; SETS="default"; CL_URL="${CLAMAV_DEFAULT_URL}"; SRC=""; CL_FALLBACK=""; AB_FALLBACK=""
DO_SURI=1; DO_CLAM=1; ADDRULES=""; DO_ET=1; LISTSETS=0; ADDHASH=""; ADDYARA=""
ABUSE="default"; COMM="none"; TOKFILE=""; RULES_MIRROR=""; EXTRA=""; EXTRADIR=""
TOKEN="${ABUSE_CH_TOKEN:-}"; unset ABUSE_CH_TOKEN

die() { printf 'durg-sigpack: ERROR: %s\n' "$*" >&2; exit 1; }
say() { printf 'durg-sigpack: %s\n' "$*"; }
need_val() { [ -n "${2:-}" ] || { printf 'durg-sigpack: %s needs a value\n' "$1" >&2; exit 2; }; }

while [ $# -gt 0 ]; do
	case "$1" in
	--out)          need_val "$1" "${2:-}"; OUT="$2"; shift 2 ;;
	--pack)         need_val "$1" "${2:-}"; PACKFILE="$2"; shift 2 ;;
	--push)         need_val "$1" "${2:-}"; PUSH="$2"; shift 2 ;;
	--port)         need_val "$1" "${2:-}"; PORT="$2"; shift 2 ;;
	--ssh-opts)     need_val "$1" "${2:-}"; SSHOPTS="$2"; shift 2 ;;
	--sudo)         USE_SUDO=1; shift ;;
	--suricata-url) need_val "$1" "${2:-}"; ET_URL="$2"; shift 2 ;;
	--rulesets)     need_val "$1" "${2:-}"; SETS="$2"; shift 2 ;;
	--rulesets-available) SETS_AVAILABLE=1; shift ;;
	--no-et)        DO_ET=0; shift ;;
	--list-sets)    LISTSETS=1; shift ;;
	--abuse-ch)     need_val "$1" "${2:-}"; ABUSE="$2"; shift 2 ;;
	--abuse-token-file) need_val "$1" "${2:-}"; TOKFILE="$2"; shift 2 ;;
	--community)    need_val "$1" "${2:-}"; COMM="$2"; shift 2 ;;
	--extra)        need_val "$1" "${2:-}"; EXTRA="$2"; shift 2 ;;
	--extra-dir)    need_val "$1" "${2:-}"; EXTRADIR="$2"; shift 2 ;;
	--rules-mirror) need_val "$1" "${2:-}"; RULES_MIRROR="$2"; shift 2 ;;
	--add-rules)    need_val "$1" "${2:-}"; ADDRULES="${ADDRULES} $2"; shift 2 ;;
	--add-hashlist) need_val "$1" "${2:-}"; ADDHASH="${ADDHASH} $2"; shift 2 ;;
	--add-yara)     need_val "$1" "${2:-}"; ADDYARA="${ADDYARA} $2"; shift 2 ;;
	--clamav-url)   need_val "$1" "${2:-}"; CL_URL="$2"; shift 2 ;;
	--src)          need_val "$1" "${2:-}"; SRC="$2"; shift 2 ;;
	--no-suricata)  DO_SURI=0; shift ;;
	--no-clamav)    DO_CLAM=0; shift ;;
	--clamav-fallback) need_val "$1" "${2:-}"; CL_FALLBACK="$2"; shift 2 ;;
	--abuse-fallback) need_val "$1" "${2:-}"; AB_FALLBACK="$2"; shift 2 ;;
	--version)      echo "durg-sigpack ${KIT_VERSION}"; exit 0 ;;
	-h|--help)      usage; exit 0 ;;
	*)              printf 'durg-sigpack: unknown option %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done
[ -n "${OUT}" ] || [ "${LISTSETS}" = "1" ] || { usage >&2; exit 2; }
[ "${DO_SURI}" = "1" ] || [ "${DO_CLAM}" = "1" ] || [ -n "${ADDRULES}" ] || [ -n "${ADDHASH}" ] || [ -n "${ADDYARA}" ] || die "nothing to do (both --no-suricata and --no-clamav, and no --add-rules, --add-hashlist or --add-yara)"
case "${PORT}" in ''|*[!0-9]*) die "--port must be a number" ;; esac
command -v openssl >/dev/null 2>&1 || die "openssl not found"
command -v tar >/dev/null 2>&1 || die "tar not found"

# URLs: https only (an --src directory is a local path and has no URL)
dirurl() {
	case "$1" in
	https://*) ;;
	*://*) die "$1: only https:// mirrors are accepted" ;;
	*) set -- "https://$1" ;;
	esac
	printf '%s' "$1" | grep -qE '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$' || die "$1 is not a plain https URL"
	printf '%s/' "${1%/}"
}
ET_URL="$(dirurl "${ET_URL}")"
CL_URL="$(dirurl "${CL_URL}")"
[ -z "${RULES_MIRROR}" ] || RULES_MIRROR="$(dirurl "${RULES_MIRROR}")"
[ "${DO_SURI}" = "1" ] || { ABUSE="none"; COMM="none"; DO_ET=0; EXTRA=""; }

# ---- the rule sets besides ET. Names are the ones OPNsense knows (sslbl.xml,
# opnsense.xml in the core), so the rule updater keeps the files.
#   abuse.ch:   name|upstream URL|file name on the firewall|needs token
#   community:  file name on the firewall (all at COMM_BASE)
AB_TABLE="sslbl|https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules|abuse.ch.sslblacklist.rules|0
feodo|https://feodotracker.abuse.ch/downloads/feodotracker.rules|abuse.ch.feodotracker.rules|0
urlhaus|https://urlhaus-api.abuse.ch/v2/files/exports/%%abuse_ch.token%%/urlhaus_ids_suricata.rules|abuse.ch.urlhaus.rules|1
threatfox|https://threatfox-api.abuse.ch/v2/files/exports/%%abuse_ch.token%%/threatfox_suricata.rules|abuse.ch.threatfox.rules|1"
COMM_BASE="https://rulesets.opnsense.org/suricata/"
COMM_FILES="opnsense.file_transfer.rules opnsense.mail.rules opnsense.media_streaming.rules opnsense.messaging.rules opnsense.social_media.rules opnsense.adult.rules"
#   extra:      name|archive URL|how (fetch = downloaded here; manual = the publisher refuses
#               automated clients, so an operator downloads the archive in a browser and
#               names its directory with --extra-dir)|member=file name on the firewall ...
#   File names are the ones in the matching OPNsense content plugin metadata (pt-open.xml,
#   julioliraup-antiphing.xml), which the build copies into the core. PT Open moved from
#   rules.ptsecurity.com (Russian Trusted CA, not in standard trust stores) to ptrules.com
#   (Let's Encrypt); the old host only redirects there. The kit never disguises its
#   user agent to get past a publisher's bot protection.
EX_TABLE="ptopen|https://ptrules.com/files/ptopen.rules.tar.gz|manual|rules/ptopen-attacks.rules=ptopen-attacks.rules rules/ptopen-info.rules=ptopen-info.rules rules/ptopen-malware.rules=ptopen-malware.rules rules/ptopen-tools.rules=ptopen-tools.rules rules/ptopen-windows.rules=ptopen-windows.rules
antiphishing|https://github.com/julioliraup/Antiphishing/raw/refs/heads/main/antiphishing-opnsense.tar.gz|fetch|antiphishing-opnsense.rules=antiphishing-opnsense.rules phishing.lst=phishing.lst phishing_ips.lst=phishing_ips.lst
agentic|https://github.com/ThreatDefence/agentic-attack-detections/releases/download/v2.16.0/agentic-attack-detections-all.rules|file:19445a2d41b207c2933e2e1439f6994385af3f6257443b6644ca43f465bfca7a|agentic-attack-detections-all.rules=agentic-attack-detections.rules"

if [ "${LISTSETS}" = "1" ]; then
	# machine-readable: the build script checks these against the core's metadata
	printf '%s\n' "${AB_TABLE}" | sed 's/^/abuse|/'
	printf 'community|%s|%s\n' "${COMM_BASE}" "${COMM_FILES}"
	printf '%s\n' "${EX_TABLE}" | sed 's/^/extra|/'
	exit 0
fi

ABUSE="$(printf '%s' "${ABUSE}" | tr ',' ' ')"
case "${ABUSE}" in
default) ABUSE="sslbl feodo" ;;
all)     ABUSE="sslbl feodo urlhaus threatfox" ;;
none)    ABUSE="" ;;
esac
for _a in ${ABUSE}; do
	printf '%s\n' "${AB_TABLE}" | grep -q "^${_a}|" || die "--abuse-ch: unknown set '${_a}' (sslbl feodo urlhaus threatfox)"
done
EXTRA="$(printf '%s' "${EXTRA}" | tr ',' ' ')"
case "${EXTRA}" in none) EXTRA="" ;; all) EXTRA="ptopen antiphishing agentic" ;; esac
for _x in ${EXTRA}; do
	printf '%s\n' "${EX_TABLE}" | grep -q "^${_x}|" || die "--extra: unknown set '${_x}' (ptopen antiphishing agentic)"
done
case "${COMM}" in
opnsense|all) ;;
none) COMM_FILES="" ;;
*) die "--community: '${COMM}' is not opnsense or none" ;;
esac
if [ -n "${TOKFILE}" ]; then
	[ -r "${TOKFILE}" ] || die "--abuse-token-file ${TOKFILE}: not readable"
	TOKEN="$(head -n 1 "${TOKFILE}" | tr -d '[:space:]')"
fi
if [ -n "${TOKEN}" ]; then
	printf '%s' "${TOKEN}" | grep -qE '^[A-Za-z0-9._-]{8,200}$' || die "the abuse.ch Auth-Key has characters it should not (letters, digits . _ - only)"
fi
for _a in ${ABUSE}; do
	case "${_a}" in urlhaus|threatfox)
		[ -n "${TOKEN}" ] || [ -n "${SRC}" ] || [ -n "${RULES_MIRROR}" ] \
			|| die "abuse.ch '${_a}' needs a free Auth-Key (https://auth.abuse.ch/): set ABUSE_CH_TOKEN or --abuse-token-file, or ask only for the keyless ones: --abuse-ch \"sslbl feodo\"" ;;
	esac
done

FETCHER=""
if [ -z "${SRC}" ]; then
	if command -v curl >/dev/null 2>&1; then FETCHER=curl
	elif command -v fetch >/dev/null 2>&1; then FETCHER=fetch
	else die "neither curl nor fetch found (or use --src DIR)"; fi
else
	[ -d "${SRC}" ] || die "--src ${SRC}: not a directory"
fi

# get <url> <dest> - one file, from the network or from --src
get() {
	_g_name="${1##*/}"
	if [ -n "${SRC}" ]; then
		[ -f "${SRC}/${_g_name}" ] || return 1
		cp "${SRC}/${_g_name}" "$2" || return 1
		return 0
	fi
	case "${FETCHER}" in
	# --retry-max-time: a mirror answering 429 with a long Retry-After must not stall the build for hours
	# --http1.1 and --retry-all-errors: abuse.ch has reset HTTP/2 streams mid-download (2026-11-26)
	curl)  curl -fsSL --proto '=https' --tlsv1.2 --http1.1 --retry 4 --retry-all-errors --retry-delay 5 --retry-max-time 300 --connect-timeout 20 -A "${UA}" -o "$2" "$1" ;;
	fetch) fetch -q -o "$2" "$1" ;;
	esac
}

md5_of() { openssl md5 -r | cut -d' ' -f1; }
sha256_of() { openssl dgst -sha256 -r "$1" | cut -d' ' -f1; }

# the header of a ClamAV database: ClamAV-VDB:time:version:sigs:flevel:md5:dsig:builder
cvd_check() {
	_c_h="$(head -c 512 "$1" | tr -d '\000')"
	[ "${_c_h%%:*}" = "ClamAV-VDB" ] || return 1
	_c_md5="$(printf '%s' "${_c_h}" | cut -d: -f6)"
	_c_sum="$(tail -c +513 "$1" | md5_of)"
	[ -n "${_c_md5}" ] && [ "${_c_md5}" = "${_c_sum}" ]
}
cvd_field() { head -c 512 "$1" | tr -d '\000' | cut -d: -f"$2"; }

rm -rf "${OUT}"
mkdir -p "${OUT}/pack" "${OUT}/raw" || die "cannot create ${OUT}"
P="${OUT}/pack"; RAW="${OUT}/raw"
INFO="${P}/PACK-INFO"
{
	echo "kit=${KIT_VERSION}"
	echo "created=$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
} > "${INFO}"

# ---------------------------------------------------------------- Suricata
if [ "${DO_ET}" = "1" ]; then
	say "Suricata: ${SRC:-${ET_URL}}"
	get "${ET_URL}emerging.rules.tar.gz" "${RAW}/emerging.rules.tar.gz" || die "cannot get ${ET_URL}emerging.rules.tar.gz"
	get "${ET_URL}version.txt" "${RAW}/version.txt" || die "cannot get ${ET_URL}version.txt (OPNsense compares it to decide whether to download again)"
	if get "${ET_URL}emerging.rules.tar.gz.md5" "${RAW}/emerging.rules.tar.gz.md5" 2>/dev/null; then
		_want="$(awk '{print $1; exit}' "${RAW}/emerging.rules.tar.gz.md5")"
		_have="$(md5_of < "${RAW}/emerging.rules.tar.gz")"
		[ "${_want}" = "${_have}" ] || die "emerging.rules.tar.gz does not match its .md5 file (${_have} vs ${_want}) - download damaged or tampered with"
		say "  archive md5 matches the published .md5"
	else
		rm -f "${RAW}/emerging.rules.tar.gz.md5"
		say "  WARNING: no .md5 file at the source - the archive is checked only by TLS"
	fi
	tar -tzf "${RAW}/emerging.rules.tar.gz" > "${OUT}/members.txt" 2>/dev/null || die "emerging.rules.tar.gz is not a readable tar.gz"
	case "${SETS}" in
	default) SETS="${DEFAULT_SETS}" ;;
	all)     SETS="$(sed -n 's|^rules/\([A-Za-z0-9._-]*\.rules\)$|\1|p' "${OUT}/members.txt" | tr '\n' ' ')" ;;
	esac
	[ -n "${SETS}" ] || die "no rule files selected"
	mkdir -p "${P}/suricata/rules" "${OUT}/x"
	: > "${P}/suricata/et.list"
	_miss=""; _total=0
	for _r in ${SETS}; do
		case "${_r}" in *[!A-Za-z0-9._-]*|.*) die "rule file name '${_r}' has characters that are not allowed" ;; esac
		grep -qx "rules/${_r}" "${OUT}/members.txt" || { _miss="${_miss} ${_r}"; continue; }
		tar -xzf "${RAW}/emerging.rules.tar.gz" -C "${OUT}/x" "rules/${_r}" || die "cannot extract rules/${_r}"
		mv "${OUT}/x/rules/${_r}" "${P}/suricata/rules/${_r}"
		_n="$(grep -cE '^[[:space:]]*(alert|drop|reject|pass) ' "${P}/suricata/rules/${_r}" || true)"
		[ "${_n}" -gt 0 ] || say "  note: ${_r} holds no active rules (all commented out, or empty)"
		_total=$((_total + _n))
		echo "${_r}" >> "${P}/suricata/et.list"
	done
	if [ -n "${_miss}" ]; then
		# --rulesets-available (SURICATA_RULESETS=all): OPNsense's et-open.xml still lists files that
		# Emerging Threats no longer ships for this Suricata version; those are skipped, not fatal
		[ "${SETS_AVAILABLE:-0}" = "1" ] || die "not in the archive (renamed or retired upstream?):${_miss}"
		say "  note: listed by OPNsense but not in the Emerging Threats archive (skipped):${_miss}"
	fi
	cp "${RAW}/version.txt" "${P}/suricata/version.txt"
	[ "${_total}" -gt 0 ] || die "the selected rule files hold no rules at all"
	{
		echo "suricata_version=$(tr -d '[:space:]' < "${RAW}/version.txt")"
		echo "suricata_files=$(wc -l < "${P}/suricata/et.list" | tr -d ' ')"
		echo "suricata_rules=${_total}"
		echo "suricata_source=${SRC:-${ET_URL}}"
	} >> "${INFO}"
	say "  $(wc -l < "${P}/suricata/et.list" | tr -d ' ') rule files, ${_total} active rules, ET version $(tr -d '[:space:]' < "${RAW}/version.txt")"
fi

# ------------------------------------------------- abuse.ch and community sets
# rules_scan <file>: prints "BAD <line>" for the first line that is not a rule,
# a comment, a blank or the continuation of a rule; else "N <rule count>".
rules_scan() {
	awk '
		cont { cont = ($0 ~ /\\[ \t\r]*$/); next }
		$0 ~ /^[ \t\r]*(#.*)?$/ { next }
		$0 ~ /^[ \t]*(alert|drop|reject|pass)[ \t]/ { n++; cont = ($0 ~ /\\[ \t\r]*$/); next }
		{ print "BAD " $0; bad = 1; exit }
		END { if (!bad) print "N " n + 0 }
	' "$1"
}

# ab_fallback <label> <file name> <target>: the last verified copy (at most 3 days old, valid
# rules) instead of a failed or incomplete download; 0 when it was used
ab_fallback() {
	[ -n "${AB_FALLBACK}" ] && [ -f "${AB_FALLBACK}/$2" ] || return 1
	[ -n "$(find "${AB_FALLBACK}/$2" -mtime -3 2>/dev/null)" ] || return 1
	case "$(rules_scan "${AB_FALLBACK}/$2")" in BAD*|"N 0") return 1 ;; esac
	cp -p "${AB_FALLBACK}/$2" "$3" || return 1
	say "  WARNING: $1: download failed or incomplete - using the last verified copy of $(date -r "${AB_FALLBACK}/$2" '+%Y-%m-%d %H:%M' 2>/dev/null)"
	echo "abuse_$1_fallback=$(date -u -r "${AB_FALLBACK}/$2" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)" >> "${INFO}"
	return 0
}

# rules_get <label> <url> <file name> <secret 0|1>: download, check, stage
RULES_TOTAL=0
rules_get() {
	_rl="$1"; _ru="$2"; _rn="$3"; _rs="$4"; _rd="${RAW}/${_rn}"
	if [ "${_rs}" = "1" ] && [ -z "${SRC}" ] && [ -z "${RULES_MIRROR}" ]; then
		[ "${FETCHER}" = "curl" ] || die "${_rl}: the Auth-Key is passed to curl through its config on stdin; fetch(1) cannot do that - install curl"
		# the abuse.ch export API may close TLS without close_notify ("unexpected eof", curl exit 56):
		# the file is accepted only if it ends complete (footer or a finished rule); a transfer cut
		# short (2026-11-26: ThreatFox stopped at 65108 bytes, mid-rule) goes to the fallback copy
		_cr=0
		printf 'url = "%s"\n' "${_ru}" | curl -fsSL --proto '=https' --tlsv1.2 --http1.1 --retry 5 --retry-delay 30 --retry-max-time 400 --connect-timeout 20 -A "${UA}" -K - -o "${_rd}" || _cr=$?
		# complete = the export's last line is its footer ("# Number of entries: N") or a finished rule
		if [ "${_cr}" = "56" ] && [ -s "${_rd}" ] && tail -n 1 "${_rd}" | grep -qE '^# Number of entries: [0-9]+[[:space:]]*$|;\)[[:space:]]*$'; then
			say "  note: ${_rl}: the server closed TLS without close_notify after the complete file (accepted, checked below)"
		elif [ "${_cr}" != "0" ]; then
			ab_fallback "${_rl}" "${_rn}" "${_rd}" \
				|| die "${_rl}: download failed or incomplete (curl ${_cr}; wrong, expired or rate-limited Auth-Key, or an abuse.ch outage)$([ -n "${AB_FALLBACK}" ] && echo " and no usable copy, at most 3 days old, in ${AB_FALLBACK}")"
		fi
	else
		get "${_ru}" "${_rd}" 2>/dev/null \
			|| { [ -n "${SRC}" ] && [ -f "${SRC}/${_rn}" ] && cp "${SRC}/${_rn}" "${_rd}"; } \
			|| ab_fallback "${_rl}" "${_rn}" "${_rd}" \
			|| die "${_rl}: cannot get the file (${_ru##*/}${SRC:+ or ${_rn}} in ${SRC:-the source})"
	fi
	# abuse.ch has served some .rules files empty (HTTP 200, 0 bytes) while the .tar.gz of the same
	# list was complete (sslblacklist_tls_cert, 2026-11-26): take the archive then, same checks after
	if [ ! -s "${_rd}" ] && [ "${_rs}" = "0" ] && [ -z "${SRC}" ] && [ -z "${RULES_MIRROR}" ]; then
		case "${_ru}" in
		https://*.abuse.ch/*.rules)
			if get "${_ru%.rules}.tar.gz" "${_rd}.tgz" 2>/dev/null && [ -s "${_rd}.tgz" ]; then
				tar -xOzf "${_rd}.tgz" "${_ru##*/}" > "${_rd}" 2>/dev/null || : > "${_rd}"
				rm -f "${_rd}.tgz"
				[ -s "${_rd}" ] && say "  note: ${_rl}: ${_ru##*/} was empty upstream - taken from ${_ru##*/}.tar.gz (same list)"
			fi
			;;
		esac
	fi
	[ -s "${_rd}" ] || ab_fallback "${_rl}" "${_rn}" "${_rd}" || die "${_rl}: the download is empty"
	_rr="$(rules_scan "${_rd}")"
	case "${_rr}" in
	BAD*) die "${_rl}: not a plain rules file (first odd line: $(printf '%s' "${_rr#BAD }" | cut -c1-60)) - an error or login page instead of rules?" ;;
	"N 0") die "${_rl}: holds no rules" ;;
	esac
	_rn_count="${_rr#N }"
	cp "${_rd}" "${P}/suricata/rules/${_rn}" || die "cannot stage ${_rn}"
	RULES_TOTAL=$((RULES_TOTAL + _rn_count))
	say "  ${_rl}: ${_rn_count} rules"
}

if [ -n "${ABUSE}" ] || [ -n "${COMM_FILES}" ]; then
	mkdir -p "${P}/suricata/rules"
	_rsrc="${SRC:-${RULES_MIRROR:-upstream}}"
	if [ -n "${ABUSE}" ]; then
		say "abuse.ch: ${ABUSE} (${_rsrc})"
		: > "${P}/suricata/abuse.list"
		for _a in ${ABUSE}; do
			_row="$(printf '%s\n' "${AB_TABLE}" | grep "^${_a}|")"
			_url="$(printf '%s' "${_row}" | cut -d'|' -f2)"; _fn="$(printf '%s' "${_row}" | cut -d'|' -f3)"; _sec="$(printf '%s' "${_row}" | cut -d'|' -f4)"
			if [ -n "${RULES_MIRROR}" ] && [ -z "${SRC}" ]; then
				_url="${RULES_MIRROR}${_fn}"
			else
				_url="$(printf '%s' "${_url}" | sed "s|%%abuse_ch.token%%|${TOKEN:-none}|")"
			fi
			# abuse.ch cuts connections that follow each other closely (seen 2026-11-26: threatfox
			# right after urlhaus, "unexpected eof"); a pause between its files avoids that
			if [ -z "${SRC}" ] && [ -z "${RULES_MIRROR}" ] && [ "${_ab_n:-0}" -gt 0 ]; then sleep "${ABUSE_PAUSE:-20}"; fi
			_ab_n=$(( ${_ab_n:-0} + 1 ))
			rules_get "${_a}" "${_url}" "${_fn}" "${_sec}"
			echo "${_fn}" >> "${P}/suricata/abuse.list"
		done
		echo "abuse_ch_sets=${ABUSE}" >> "${INFO}"
	fi
	if [ -n "${COMM_FILES}" ]; then
		say "community (OPNsense application detection): ${_rsrc}"
		: > "${P}/suricata/community.list"
		for _fn in ${COMM_FILES}; do
			if [ -n "${RULES_MIRROR}" ] && [ -z "${SRC}" ]; then _url="${RULES_MIRROR}${_fn}"; else _url="${COMM_BASE}${_fn}"; fi
			rules_get "${_fn}" "${_url}" "${_fn}" 0
			echo "${_fn}" >> "${P}/suricata/community.list"
		done
		echo "community_sets=opnsense" >> "${INFO}"
	fi
	echo "suricata_extra_files=$(cat "${P}/suricata/abuse.list" "${P}/suricata/community.list" 2>/dev/null | wc -l | tr -d ' ')" >> "${INFO}"
	echo "suricata_extra_rules=${RULES_TOTAL}" >> "${INFO}"
	echo "suricata_extra_source=${_rsrc}" >> "${INFO}"
fi

# extra rule sets from archives (PT Open, Antiphishing): rules are checked like the
# abuse.ch files; dataset lists (.lst) must be plain text. Both kinds go to rules/.
if [ -n "${EXTRA}" ]; then
	mkdir -p "${P}/suricata/rules"
	: > "${P}/suricata/extra.list"; : > "${P}/suricata/extra-data.list"
	_xt=0
	for _x in ${EXTRA}; do
		_row="$(printf '%s\n' "${EX_TABLE}" | grep "^${_x}|")"
		_xu="$(printf '%s' "${_row}" | cut -d'|' -f2)"; _xa="$(printf '%s' "${_row}" | cut -d'|' -f3)"; _xm="$(printf '%s' "${_row}" | cut -d'|' -f4)"
		_xf="${RAW}/${_x}.tar.gz"
		case "${_xa}" in
		file:*)
			# kit 142: one plain rules file at a pinned release (ThreatDefence agentic-attack-detections, MIT):
			# the SHA-256 must match; alert rules only, no lua/luajit/filestore; rules marked "confidence Low"
			# are shipped commented out (off; the administrator can enable them in the rule manager)
			_xp="${_xa#file:}"; _src="${_xm%%=*}"; _dst="${_xm#*=}"; _xr="${RAW}/${_x}.rules"
			_xd=""
			for _d in "${SRC}" "${EXTRADIR}"; do
				[ -n "${_d}" ] && [ -f "${_d}/${_src}" ] && { _xd="${_d}/${_src}"; break; }
			done
			if [ -n "${_xd}" ]; then cp "${_xd}" "${_xr}" || die "${_x}: cannot copy ${_xd}"
			else get "${_xu}" "${_xr}" || die "${_x}: cannot download ${_xu}"; fi
			[ "$(sha256_of "${_xr}")" = "${_xp}" ] || die "${_x}: ${_src} does not match the pinned SHA-256 ${_xp}"
			grep -qE '^[[:space:]]*(drop|reject|pass)[[:space:]]' "${_xr}" && die "${_x}: ${_src} holds rules that are not alert rules"
			grep -E '^[[:space:]]*alert[[:space:]]' "${_xr}" | grep -qE '(^|[;( ])(lua|luajit|filestore)[[:space:]]*:' && die "${_x}: ${_src} uses lua/luajit/filestore"
			mkdir -p "${P}/suricata/rules"
			[ ! -e "${P}/suricata/rules/${_dst}" ] || die "${_x}: ${_dst} clashes with a file already in the pack"
			awk '/^[[:space:]]*alert[[:space:]]/ && /confidence Low[,;]/ { print "# DURG-FW: confidence Low - off by default"; print "#" $0; next } { print }' \
				"${_xr}" > "${P}/suricata/rules/${_dst}" || die "${_x}: cannot write ${_dst}"
			_rr="$(rules_scan "${P}/suricata/rules/${_dst}")"
			case "${_rr}" in BAD*|"N 0") die "${_x}: ${_dst} is not a usable rules file (${_rr})" ;; esac
			_xoff="$(grep -c '^#alert' "${P}/suricata/rules/${_dst}" || true)"
			say "extra rule set ${_x}: ${SRC:-${_xu}} (sha256 ${_xp}): ${_rr#N } rules on, ${_xoff} Low-confidence rules off"
			_xt=$((_xt + ${_rr#N }))
			echo "${_dst}" >> "${P}/suricata/extra.list"
			continue ;;
		esac
		_xd=""
		for _d in "${SRC}" "${EXTRADIR}"; do
			[ -n "${_d}" ] || continue
			if [ -f "${_d}/${_x}.tar.gz" ]; then _xd="${_d}/${_x}.tar.gz"; break; fi
			if [ -f "${_d}/${_xu##*/}" ]; then _xd="${_d}/${_xu##*/}"; break; fi
		done
		if [ -n "${_xd}" ]; then
			cp "${_xd}" "${_xf}" || die "${_x}: cannot copy ${_xd}"
		elif [ -n "${SRC}" ] || [ "${_xa}" = "manual" ]; then
			die "${_x}: ${_xu##*/} not found in ${SRC:-${EXTRADIR:-(no --extra-dir)}} - download ${_xu} in a browser (the publisher refuses automated downloads) and put it there"
		else
			get "${_xu}" "${_xf}" || die "${_x}: cannot download ${_xu}"
		fi
		tar -tzf "${_xf}" > "${OUT}/x-${_x}.txt" 2>/dev/null || die "${_x}: ${_xu##*/} is not a readable tar.gz (an error page instead of the archive?)"
		say "extra rule set ${_x}: ${SRC:-${_xu}} (sha256 $(sha256_of "${_xf}"))"
		for _pair in ${_xm}; do
			_src="${_pair%%=*}"; _dst="${_pair#*=}"
			grep -qxF "${_src}" "${OUT}/x-${_x}.txt" || die "${_x}: ${_src} is not in the archive (layout changed upstream)"
			[ ! -e "${P}/suricata/rules/${_dst}" ] || die "${_x}: ${_dst} clashes with a file already in the pack"
			tar -xOzf "${_xf}" "${_src}" > "${P}/suricata/rules/${_dst}" || die "${_x}: cannot extract ${_src}"
			[ -s "${P}/suricata/rules/${_dst}" ] || die "${_x}: ${_dst} is empty"
			case "${_dst}" in
			*.rules)
				_rr="$(rules_scan "${P}/suricata/rules/${_dst}")"
				case "${_rr}" in
				BAD*) die "${_x}: ${_dst} is not a plain rules file (first odd line: $(printf '%s' "${_rr#BAD }" | cut -c1-60))" ;;
				"N 0") die "${_x}: ${_dst} holds no rules" ;;
				esac
				_xt=$((_xt + ${_rr#N }))
				say "  ${_dst}: ${_rr#N } rules"
				echo "${_dst}" >> "${P}/suricata/extra.list" ;;
			*.lst)
				[ "$(tr -d '\000' < "${P}/suricata/rules/${_dst}" | wc -c)" = "$(wc -c < "${P}/suricata/rules/${_dst}")" ] \
					|| die "${_x}: ${_dst} is not plain text"
				say "  ${_dst}: $(wc -l < "${P}/suricata/rules/${_dst}" | tr -d ' ') entries (dataset)"
				echo "${_dst}" >> "${P}/suricata/extra-data.list" ;;
			*) die "${_x}: ${_dst}: only .rules and .lst files are allowed" ;;
			esac
		done
		rm -f "${OUT}/x-${_x}.txt"
	done
	[ -s "${P}/suricata/extra-data.list" ] || rm -f "${P}/suricata/extra-data.list"
	{ echo "extra_sets=${EXTRA}"; echo "suricata_extra_sets_rules=${_xt}"; } >> "${INFO}"
	RULES_TOTAL=$((RULES_TOTAL + _xt))
fi

# your own rule files (installed as-is, no download hash)
if [ -n "${ADDRULES}" ]; then
	mkdir -p "${P}/suricata/rules"
	: >> "${P}/suricata/et.list"
	for _f in ${ADDRULES}; do
		[ -f "${_f}" ] || die "--add-rules ${_f}: no such file"
		_b="${_f##*/}"
		case "${_b}" in *[!A-Za-z0-9._-]*|.*) die "rule file name '${_b}' has characters that are not allowed" ;; esac
		[ ! -f "${P}/suricata/rules/${_b}" ] || die "${_b}: same name as a downloaded rule file"
		cp "${_f}" "${P}/suricata/rules/${_b}"
		echo "${_b}" >> "${P}/suricata/local.list"
	done
	[ -f "${P}/suricata/version.txt" ] || : > "${P}/suricata/version.txt"
	echo "suricata_local=$(wc -l < "${P}/suricata/local.list" | tr -d ' ')" >> "${INFO}"
fi

# your own hash lists (filesha256): kept apart from the rule files, so they can never be loaded as rules
if [ -n "${ADDHASH}" ]; then
	mkdir -p "${P}/suricata/hashlists"
	: > "${P}/suricata/hashlist.list"
	for _f in ${ADDHASH}; do
		[ -f "${_f}" ] || die "--add-hashlist ${_f}: no such file"
		_b="${_f##*/}"
		case "${_b}" in *[!A-Za-z0-9._-]*|.*) die "hash list name '${_b}' has characters that are not allowed" ;; esac
		case "${_b}" in *.sha256) ;; *) die "hash list name '${_b}' must end in .sha256" ;; esac
		[ ! -f "${P}/suricata/hashlists/${_b}" ] || die "${_b}: given twice"
		# comment, blank, or one SHA-256 (64 hex digits, optionally followed by ,text)
		_bad="$(LC_ALL=C grep -nvE '^([[:space:]]*|#.*|[0-9A-Fa-f]{64}(,.*)?)$' "${_f}" | head -n 3 | cut -c1-80 | tr '\n' ';' || true)"
		[ -z "${_bad}" ] || die "${_b}: lines that are neither a comment nor a SHA-256: ${_bad}"
		cp "${_f}" "${P}/suricata/hashlists/${_b}"
		echo "${_b}" >> "${P}/suricata/hashlist.list"
		_hn="$(LC_ALL=C grep -cE '^[0-9A-Fa-f]{64}' "${_f}" || true)"
		echo "suricata_hashlist_${_b%.sha256}_entries=${_hn:-0}" >> "${INFO}"
		say "hash list ${_b}: ${_hn:-0} entries"
	done
	echo "suricata_hashlists=$(wc -l < "${P}/suricata/hashlist.list" | tr -d ' ')" >> "${INFO}"
fi

# ----------------------------------------------------------------- ClamAV
if [ "${DO_CLAM}" = "1" ]; then
	say "ClamAV: ${SRC:-${CL_URL}}"
	mkdir -p "${P}/clamav"
	for _d in main daily bytecode; do
		if ! { get "${CL_URL}${_d}.cvd" "${RAW}/${_d}.cvd" && cvd_check "${RAW}/${_d}.cvd"; }; then
			_fb="${CL_FALLBACK:+${CL_FALLBACK}/${_d}.cvd}"
			if [ -n "${_fb}" ] && [ -f "${_fb}" ] && [ -n "$(find "${_fb}" -mtime -7 2>/dev/null)" ] && cvd_check "${_fb}"; then
				cp "${_fb}" "${RAW}/${_d}.cvd" || die "cannot copy ${_fb}"
				say "  WARNING: ${CL_URL}${_d}.cvd could not be downloaded (rate limit or outage); using the last verified copy ${_fb} ($(date -r "${_fb}" '+%Y-%m-%d %H:%M' 2>/dev/null))"
				echo "clamav_${_d}_fallback=${_fb}" >> "${INFO}"
			else
				[ -s "${RAW}/${_d}.cvd" ] && ! cvd_check "${RAW}/${_d}.cvd" && die "${_d}.cvd: not a valid ClamAV database (header or md5 wrong) - download damaged, or the mirror serves something else"
				die "cannot get ${CL_URL}${_d}.cvd$([ -n "${CL_FALLBACK}" ] && echo " (and no usable copy, at most 7 days old, in ${CL_FALLBACK})")"
			fi
		fi
		cp "${RAW}/${_d}.cvd" "${P}/clamav/${_d}.cvd"
		_v="$(cvd_field "${RAW}/${_d}.cvd" 3)"; _s="$(cvd_field "${RAW}/${_d}.cvd" 4)"
		echo "clamav_${_d}_version=${_v}" >> "${INFO}"
		echo "clamav_${_d}_signatures=${_s}" >> "${INFO}"
		say "  ${_d}.cvd version ${_v}, ${_s} signatures (header md5 ok)"
	done
	echo "clamav_source=${SRC:-${CL_URL}}" >> "${INFO}"
fi

# your own ClamAV signature files (YARA etc.): installed next to the databases
if [ -n "${ADDYARA}" ]; then
	mkdir -p "${P}/clamav"
	: > "${P}/clamav/yara.list"
	for _f in ${ADDYARA}; do
		[ -f "${_f}" ] || die "--add-yara ${_f}: no such file"
		_b="${_f##*/}"
		case "${_b}" in *[!A-Za-z0-9._-]*|.*) die "signature file name '${_b}' has characters that are not allowed" ;; esac
		case "${_b}" in *.yar|*.yara) ;; *) die "signature file name '${_b}' must end in .yar or .yara" ;; esac
		[ ! -f "${P}/clamav/${_b}" ] || die "${_b}: given twice"
		cp "${_f}" "${P}/clamav/${_b}"
		echo "${_b}" >> "${P}/clamav/yara.list"
	done
	echo "clamav_yara=$(tr '\n' ' ' < "${P}/clamav/yara.list" | sed 's/ $//')" >> "${INFO}"
	say "ClamAV signature files: $(tr '\n' ' ' < "${P}/clamav/yara.list")"
fi

# ------------------------------------------------------------- SID check
# Suricata keeps ONE rule per sid: when two files carry the same sid (same rev,
# or the older rev), the later one is silently dropped. Your own rules (--add-rules,
# e.g. the DURG application-control rules, sids 1960000-1969999) must never be the
# ones that disappear, and no downloaded file may take a sid from that range.
if [ -d "${P}/suricata/rules" ]; then
	for _f in "${P}"/suricata/rules/*.rules; do
		[ -f "${_f}" ] || continue
		awk -v f="${_f##*/}" '/^[ \t]*#/ { next } { if (match($0, /sid:[ ]*[0-9]+/)) { x = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", x); print x, f } }' "${_f}"
	done | sort -n > "${OUT}/sids.txt"
	_lo=1960000; _hi=1969999
	if [ -s "${P}/suricata/local.list" ]; then
		: > "${OUT}/sidbad.txt"
		awk -v lo="${_lo}" -v hi="${_hi}" 'NR==FNR { loc[$1] = 1; next } ($1 >= lo && $1 <= hi && !($2 in loc)) { print $1, $2 }' \
			"${P}/suricata/local.list" "${OUT}/sids.txt" > "${OUT}/sidbad.txt" 2>/dev/null || true
	else
		awk -v lo="${_lo}" -v hi="${_hi}" '($1 >= lo && $1 <= hi) { print $1, $2 }' "${OUT}/sids.txt" > "${OUT}/sidbad.txt"
	fi
	# the first awk above reads local.list as "name" lines: field 1 is the name
	[ ! -s "${OUT}/sidbad.txt" ] || die "downloaded rule files use sids reserved for DURG-FW (${_lo}-${_hi}): $(head -n 3 "${OUT}/sidbad.txt" | tr '\n' ';') - they would clash with the application-control rules"
	awk '{ c[$1]++; f[$1] = f[$1] " " $2 } END { for (s in c) if (c[s] > 1) print s ":" f[s] }' "${OUT}/sids.txt" | sort -n > "${OUT}/siddup.txt"
	if [ -s "${OUT}/siddup.txt" ]; then
		_dupn="$(wc -l < "${OUT}/siddup.txt" | tr -d ' ')"
		if [ -s "${P}/suricata/local.list" ]; then
			while IFS= read -r _l; do
				while IFS= read -r _loc; do
					case " ${_l#*:} " in *" ${_loc} "*) die "sid ${_l%%:*} appears in more than one rule file (${_l#*:}), one of them yours (${_loc}): Suricata would drop one of the rules" ;; esac
				done < "${P}/suricata/local.list"
			done < "${OUT}/siddup.txt"
		fi
		say "  note: ${_dupn} sid(s) appear in more than one downloaded file (Suricata keeps one rule per sid); first: $(head -n 2 "${OUT}/siddup.txt" | tr '\n' ';')"
		echo "sid_duplicates=${_dupn}" >> "${INFO}"
	else
		say "  sid check: no sid is used twice"
	fi
	rm -f "${OUT}/sids.txt" "${OUT}/sidbad.txt" "${OUT}/siddup.txt"
fi

# ----------------------------------------------------------- SHA256SUMS
( cd "${P}" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r _f; do
	case "${_f}" in *[!A-Za-z0-9._/-]*) echo "bad file name: ${_f}" >&2; exit 1 ;; esac
	printf '%s  %s\n' "$(openssl dgst -sha256 -r "${_f}" | cut -d' ' -f1)" "${_f}"
done > SHA256SUMS ) || die "cannot write SHA256SUMS"
[ -s "${P}/SHA256SUMS" ] || die "the pack is empty"
[ "$(wc -l < "${P}/SHA256SUMS" | tr -d ' ')" -gt 1 ] || die "nothing was selected: the pack would hold only PACK-INFO"
rm -rf "${OUT}/x" "${OUT}/members.txt"
say "pack tree: ${P} ($(wc -l < "${P}/SHA256SUMS" | tr -d ' ') files)"

if [ -n "${PACKFILE}" ] || [ -n "${PUSH}" ]; then
	[ -n "${PACKFILE}" ] || PACKFILE="${OUT}/durg-sigpack.tgz"
	case "${PACKFILE}" in /*) ;; *) PACKFILE="$(pwd)/${PACKFILE}" ;; esac
	( cd "${P}" && tar -czf "${PACKFILE}.tmp" . ) || die "cannot write ${PACKFILE}"
	mv "${PACKFILE}.tmp" "${PACKFILE}"
	say "pack file: ${PACKFILE} ($(wc -c < "${PACKFILE}" | tr -d ' ') bytes)"
fi

if [ -n "${PUSH}" ]; then
	printf '%s' "${PUSH}" | grep -qE '^[A-Za-z0-9._-]+@[A-Za-z0-9._:-]+$' || die "--push wants user@host"
	_pre=""; [ "${USE_SUDO}" = "1" ] && _pre="sudo "
	_rf="/tmp/durg-sigpack.$$.tgz"
	say "pushing to ${PUSH}:${PORT}"
	# shellcheck disable=SC2086
	scp -P "${PORT}" ${SSHOPTS} "${PACKFILE}" "${PUSH}:${_rf}" || die "scp failed"
	# shellcheck disable=SC2086
	ssh -p "${PORT}" ${SSHOPTS} "${PUSH}" "${_pre}/usr/local/opnsense/scripts/durg/sigload.sh ${_rf}; _rc=\$?; rm -f ${_rf}; exit \$_rc" || die "the firewall refused or failed to load the pack (see its output above)"
	say "loaded on ${PUSH}"
fi
exit 0
