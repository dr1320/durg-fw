#!/bin/sh
#
# durg-aslr-audit.sh - exploit-mitigation audit of the programs in an image or on a running unit
# DURG-FW kit 2026-11-16.46
#
# Read-only. For every ELF program it reports whether the program can use ASLR
# fully and whether the usual load-time protections are on:
#   PIE    position-independent executable: the program's own code is moved by ASLR
#          (without it the code stays at a fixed address; libraries, heap and stack
#          are still randomised)
#   RELRO  relocation table made read-only after start-up (PT_GNU_RELRO)
#   NOW    all symbols bound at start-up (BIND_NOW), which makes RELRO complete
#   NX     stack is not executable (PT_GNU_STACK without the E flag)
#   SSP    stack protector in use (the program calls __stack_chk_fail); informational
# A program is GOOD with PIE + RELRO + NOW + NX, PARTIAL with PIE + NX but not both
# RELRO and NOW, and WEAK otherwise. "Exposed" programs are the ones that talk to the
# network or parse untrusted data (web server, PHP, proxy, IPS, VPN, DNS, routing ...).
#
# Usage: durg-aslr-audit.sh [-r ROOT] [-o FILE] [-a] [-l] [-s] [-q]
#   -r ROOT  file tree to audit (default /); use the staged image tree on a build host
#   -o FILE  also write the full table to FILE
#   -a       list every program, not only the exposed and the WEAK ones
#   -l       also audit shared libraries (PIE does not apply to them)
#   -s       strict: exit 1 when an exposed program is WEAK or PARTIAL
#   -q       only the summary
# Needs readelf (FreeBSD base, or binutils). Exit: 0 ok, 1 strict finding, 2 usage/tool error.

KIT_VERSION="2026-11-16.46"
ROOT=/; OUT=""; ALL=0; LIBS=0; STRICT=0; QUIET=0
while getopts r:o:alsq _o; do
	case "${_o}" in
	r) ROOT="${OPTARG}" ;;
	o) OUT="${OPTARG}" ;;
	a) ALL=1 ;;
	l) LIBS=1 ;;
	s) STRICT=1 ;;
	q) QUIET=1 ;;
	*) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
	esac
done
[ -d "${ROOT}" ] || { echo "durg-aslr-audit: ${ROOT} is not a directory" >&2; exit 2; }
command -v readelf >/dev/null 2>&1 || { echo "durg-aslr-audit: readelf not found (FreeBSD base or pkg install binutils)" >&2; exit 2; }
ROOT="${ROOT%/}"

# programs that face the network or parse untrusted data (base name)
EXPOSED=" php php-cgi php-fpm lighttpd sshd squid c-icap clamd freshclam clamscan suricata charon swanctl ipsec starter openvpn unbound dnsmasq kea-dhcp4 kea-dhcp6 kea-ctrl-agent radiusd zebra bgpd ospfd ospf6d ripd ripngd isisd staticd bfdd pimd ldpd snmpd lldpd ntpd chronyd wazuh-agentd wazuh-modulesd wazuh-execd nginx haproxy dhcpd named tftpd ftp-proxy syslog-ng "
EXE_DIRS="bin sbin usr/bin usr/sbin usr/libexec usr/local/bin usr/local/sbin usr/local/libexec usr/local/lib/php"
LIB_DIRS="lib usr/lib usr/local/lib"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/durg-aslr.XXXXXX")" || exit 2
trap 'rm -rf "${TMP}"' EXIT INT TERM
: > "${TMP}/rows"; : > "${TMP}/exposed_bad"

is_elf() {
	[ "$(dd if="$1" bs=4 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "7f454c46" ]
}

audit_file() {
	_f="$1"; _lib="$2"
	_hdr="$(readelf -h "${_f}" 2>/dev/null)" || return 1
	_pl="$(readelf -lW "${_f}" 2>/dev/null || readelf -l "${_f}" 2>/dev/null)"
	_dyn="$(readelf -d "${_f}" 2>/dev/null)"
	_type="$(printf '%s\n' "${_hdr}" | sed -n 's/^ *Type: *\([A-Z]*\).*/\1/p' | head -n 1)"
	case "${_type}" in EXEC|DYN) ;; *) return 1 ;; esac
	if [ "${_lib}" = "1" ]; then _pie="-"
	elif [ "${_type}" = "DYN" ]; then _pie=y
	else _pie=n; fi
	if printf '%s\n' "${_pl}" | grep -q 'GNU_RELRO'; then _relro=y; else _relro=n; fi
	if printf '%s\n' "${_dyn}" | grep -qE 'BIND_NOW|FLAGS_1.*NOW|FLAGS.*NOW'; then _now=y; else _now=n; fi
	_stk="$(printf '%s\n' "${_pl}" | grep 'GNU_STACK' | head -n 1)"
	case "${_stk}" in
	'') _nx=n ;;
	*RWE*) _nx=n ;;
	*) _nx=y ;;
	esac
	if readelf -s "${_f}" 2>/dev/null | grep -q '__stack_chk_fail'; then _ssp=y; else _ssp=n; fi
	if [ "${_lib}" = "1" ]; then
		if [ "${_relro}${_now}${_nx}" = "yyy" ]; then _state=GOOD
		elif [ "${_nx}" = "y" ]; then _state=PARTIAL; else _state=WEAK; fi
	else
		if [ "${_pie}${_relro}${_now}${_nx}" = "yyyy" ]; then _state=GOOD
		elif [ "${_pie}" = "y" ] && [ "${_nx}" = "y" ]; then _state=PARTIAL
		else _state=WEAK; fi
	fi
	return 0
}

scan_dir() {
	_d="$1"; _lib="$2"
	[ -d "${ROOT}/${_d}" ] || return 0
	find "${ROOT}/${_d}" -type f 2>/dev/null | while read -r _p; do
		if [ "${_lib}" = "1" ]; then
			case "${_p##*/}" in *.so|*.so.*) ;; *) continue ;; esac
		else
			[ -x "${_p}" ] || continue
		fi
		is_elf "${_p}" || continue
		audit_file "${_p}" "${_lib}" || continue
		_base="${_p##*/}"; _exp=n
		case "${EXPOSED}" in *" ${_base} "*) _exp=y ;; esac
		printf '%s %s %s %s %s %s %s %s %s\n' "${_state}" "${_pie}" "${_relro}" "${_now}" "${_nx}" "${_ssp}" "${_exp}" "${_lib}" "${_p#${ROOT}}"
	done >> "${TMP}/rows"
}

for _d in ${EXE_DIRS}; do scan_dir "${_d}" 0; done
[ "${LIBS}" = "1" ] && for _d in ${LIB_DIRS}; do scan_dir "${_d}" 1; done

# one row per path (a path can sit in two scanned directories)
sort -k9,9 -u "${TMP}/rows" > "${TMP}/rows.s"

count() { awk -v a="$1" -v v="$2" -v l="$3" '$8==l && $a==v {n++} END{print n+0}' "${TMP}/rows.s"; }
N_EXE="$(awk '$8==0{n++} END{print n+0}' "${TMP}/rows.s")"
N_PIE="$(count 2 y 0)"; N_RELRO="$(count 3 y 0)"; N_NOW="$(count 4 y 0)"; N_NX="$(count 5 y 0)"; N_SSP="$(count 6 y 0)"
N_GOOD="$(count 1 GOOD 0)"; N_PART="$(count 1 PARTIAL 0)"; N_WEAK="$(count 1 WEAK 0)"
N_EXP="$(awk '$7=="y" && $8==0{n++} END{print n+0}' "${TMP}/rows.s")"
N_EXPBAD="$(awk '$7=="y" && $8==0 && $1!="GOOD"{n++} END{print n+0}' "${TMP}/rows.s")"

report() {
	echo "DURG-FW ASLR / exploit-mitigation audit (kit ${KIT_VERSION})"
	echo "Tree: ${ROOT:-/}"
	echo
	if [ "${QUIET}" != "1" ]; then
		printf '%-8s %-4s %-5s %-4s %-3s %-4s %-3s %s\n' STATE PIE RELRO NOW NX SSP EXP PATH
		awk -v all="${ALL}" '{ if (all==1 || $7=="y" || $1=="WEAK") printf "%-8s %-4s %-5s %-4s %-3s %-4s %-3s %s%s\n", $1,$2,$3,$4,$5,$6,$7,$9,($8==1?" (library)":"") }' "${TMP}/rows.s" | sort -k1,1 -k8
		echo
	fi
	echo "Programs checked : ${N_EXE}   GOOD ${N_GOOD}  PARTIAL ${N_PART}  WEAK ${N_WEAK}"
	echo "PIE ${N_PIE}/${N_EXE}   RELRO ${N_RELRO}/${N_EXE}   BIND_NOW ${N_NOW}/${N_EXE}   NX stack ${N_NX}/${N_EXE}   stack protector ${N_SSP}/${N_EXE}"
	echo "Exposed programs : ${N_EXP} found, ${N_EXPBAD} not GOOD"
	if [ "${N_EXPBAD}" -gt 0 ]; then
		echo "Exposed and not GOOD:"
		awk '$7=="y" && $8==0 && $1!="GOOD" {printf "  %-8s PIE=%s RELRO=%s NOW=%s NX=%s  %s\n",$1,$2,$3,$4,$5,$9}' "${TMP}/rows.s" | sort
	fi
	echo
	echo "Note: this reads file headers only. It does not prove that the kernel has ASLR switched on"
	echo "(sysctl kern.elf64.aslr.enable / kern.elf64.aslr.pie_enable); durg-verify.sh --runtime checks that."
}

if [ -n "${OUT}" ]; then report > "${OUT}"; fi
report
[ "${N_EXE}" -gt 0 ] || { echo "durg-aslr-audit: no ELF program found under ${ROOT:-/} - wrong tree?" >&2; exit 2; }
if [ "${STRICT}" = "1" ] && [ "${N_EXPBAD}" -gt 0 ]; then exit 1; fi
exit 0
