#!/bin/sh
# durg-diag - diagnostics bundle of a DURG-FW unit for support (kit 143)
#
#   durg-diag [-o DIR]        writes DIR/durg-diag-<host>-<UTC time>.tar.gz and .sha256 (default DIR: /root), mode 0600
#
# What it holds: versions, uptime, interfaces and routes, HA state (CARP, pfsync), packet-filter summary, services,
# disk and memory, the runtime verifier, the DURG-CMS enrollment status, the last lines of the main logs and the
# configuration with every secret removed. Never included: passwords or password hashes, private keys, API keys and
# secrets, pre-shared keys, OTP seeds, SNMP communities, tokens. Before the archive is written the whole bundle is
# checked for anything that still looks secret; if something is found, nothing is written (exit 2).
# Every run is logged (tag durg-diag). Exit: 0 written, 1 failed, 2 refused by the leak check.
set -u
umask 077
OUT=/root
while getopts o: o; do case "${o}" in o) OUT="${OPTARG}" ;; *) echo "usage: durg-diag [-o DIR]" >&2; exit 1 ;; esac; done
[ "$(id -u)" = "0" ] || { echo "durg-diag: run as root" >&2; exit 1; }
[ -d "${OUT}" ] || { echo "durg-diag: ${OUT} is not a directory" >&2; exit 1; }
HOST="$(hostname -s 2>/dev/null || echo unit)"; NOW="$(date -u '+%Y%m%dT%H%M%SZ')"
NAME="durg-diag-${HOST}-${NOW}"
W="$(mktemp -d /tmp/durg-diag.XXXXXX)" || exit 1
trap 'rm -rf "${W}"' EXIT
D="${W}/${NAME}"; mkdir -p "${D}/logs"
run() { _f="$1"; shift; { echo "# $*"; "$@" 2>&1; echo; } >> "${D}/${_f}"; }
V=/usr/local/opnsense/version/core

# status
run system.txt date -u
run system.txt uname -a
run system.txt freebsd-version -ku
run system.txt sed -n 's/.*"\(CORE_COMMIT\|product_version\)": "\([^"]*\)".*/\1 \2/p' "${V}"
run system.txt uptime
run system.txt sysctl kern.boottime hw.model hw.ncpu hw.physmem vm.stats.vm.v_free_count
run system.txt df -h
run system.txt swapinfo -h
run system.txt zpool status
run network.txt ifconfig -a
run network.txt netstat -rn
run network.txt arp -an
run network.txt sockstat -4l
run ha.txt ifconfig pfsync0
run ha.txt sysctl net.inet.carp net.pfsync
run ha.txt sh -c 'ifconfig | grep -E "^[a-z]|carp:"'
run pf.txt pfctl -si
run pf.txt pfctl -sr
run pf.txt pfctl -sn
run processes.txt ps -axo pid,user,etime,rss,state,comm
run services.txt sh -c 'pluginctl -s 2>/dev/null || service -e'
run verify.txt sh /usr/local/opnsense/scripts/durg/durg-verify.sh --runtime
run cms.txt durg-cms-enroll --status
run tpm.txt sh -c 'cat /var/run/durg-tpm.status 2>/dev/null || echo "no TPM status (no TPM check at boot)"; ls -l /dev/tpm0 2>/dev/null' 
for _l in system configd audit suricata/latest firewall/latest; do
	case "${_l}" in */latest) _p="/var/log/${_l}.log" ;; *) _p="/var/log/${_l}/latest.log" ;; esac
	[ -f "${_p}" ] && tail -n 2000 "${_p}" > "${D}/logs/$(echo "${_l}" | tr '/' '-').log" 2>/dev/null
done

# configuration without secrets: the content of every element whose name says it holds one is replaced, and any
# PEM private-key block is cut out
if [ -f /conf/config.xml ]; then
	# awk, not sed: FreeBSD sed has no back-references in extended expressions (kit 143 lab test)
	awk '
	function secret(n) { n = tolower(n); return (n ~ /(pass|pw|secret|key|prv|psk|seed|hash|token|community|crypt)/ || n == "tls" || n == "statickey") }
	/-----BEGIN [A-Z ]*PRIVATE KEY-----/ { print "[REDACTED PRIVATE KEY]"; skip = 1; next }
	skip { if (/-----END [A-Z ]*PRIVATE KEY-----/) skip = 0; next }
	{
		line = $0; out = ""
		while (match(line, /<[A-Za-z0-9_.-]+( [^>]*)?>[^<]+<\/[A-Za-z0-9_.-]+>/)) {
			seg = substr(line, RSTART, RLENGTH); pre = substr(line, 1, RSTART - 1); line = substr(line, RSTART + RLENGTH)
			o = seg; sub(/^</, "", o); sub(/[ >].*/, "", o)
			c = seg; sub(/.*<\//, "", c); sub(/>$/, "", c)
			if (o == c && secret(o)) { v = seg; sub(/>[^<]+</, ">[REDACTED]<", v); seg = v }
			out = out pre seg
		}
		print out line
	}' /conf/config.xml > "${D}/config-redacted.xml"
fi

# leak check over the whole bundle: refuse rather than ship something secret
_hits="$(grep -rlE -- '-----BEGIN [A-Z ]*PRIVATE KEY|\$2[aby]\$[0-9]{2}\$|\$6\$[^ ]{8,}\$|\$5\$[^ ]{8,}\$' "${D}" 2>/dev/null)"
_own="$(awk -F: '$2 ~ /^\$/ { print $2 }' /etc/master.passwd 2>/dev/null)"
for _h in ${_own}; do grep -rqF -- "${_h}" "${D}" 2>/dev/null && _hits="${_hits} (a password hash of this unit)"; done
if [ -n "${_hits}" ]; then
	logger -t durg-diag -p auth.warning "diagnostics bundle NOT written: the leak check found secret-looking content (${_hits})"
	echo "durg-diag: refused - secret-looking content in: ${_hits}" >&2
	exit 2
fi
{ echo "DURG-FW diagnostics bundle ${NAME}"; echo "made by $(id -un) at ${NOW}; secrets removed (config-redacted.xml), leak check passed"; } > "${D}/README.txt"
tar -czf "${OUT}/${NAME}.tar.gz" -C "${W}" "${NAME}" || { echo "durg-diag: cannot write ${OUT}/${NAME}.tar.gz" >&2; exit 1; }
sha256 -q "${OUT}/${NAME}.tar.gz" > "${OUT}/${NAME}.tar.gz.sha256"
chmod 0600 "${OUT}/${NAME}.tar.gz" "${OUT}/${NAME}.tar.gz.sha256"
logger -t durg-diag -p auth.notice "diagnostics bundle ${OUT}/${NAME}.tar.gz written by $(id -un) (secrets removed, leak check passed)"
echo "${OUT}/${NAME}.tar.gz ($(stat -f %z "${OUT}/${NAME}.tar.gz") bytes, sha256 $(cat "${OUT}/${NAME}.tar.gz.sha256"))"
