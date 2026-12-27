#!/bin/sh
# durg-features - choose which DURG-FW components run (kit .51)
#
#   durg-features installer      installer step: ask, write /tmp/durg-features.conf (no change yet)
#   durg-features menu           console menu "Change components": ask, then apply now
#   durg-features apply [FILE]   apply a choice file (default /conf/durg-features.conf); --boot: first boot,
#                                before the services start (no restarts)
#   durg-features set ids=... apps=... av=... ai=...   apply on the command line
#   durg-features show           current choice
#
# Components (all stay INSTALLED; switching one off only stops it, switching it on needs no download):
#   ids   off | standard | full   Suricata IDS/IPS and its signature profile
#                                 standard: about 23 rule sets (about 3-4 GB of memory)
#                                 full:     every shipped rule set (16 GB or more)
#   apps  0 | 1                   Layer 7 application detection rules (needs the IDS)
#   av    0 | 1                   ClamAV antivirus and c-icap (used by the web proxy when it is enabled)
#   ai    off | detect | llm      AI assistant: detectors and configuration audit, or also the local language model
#
# Defaults offered by the installer follow the installed memory, so the hardware is never overloaded.
KIT_VERSION="2026-11-16.46"
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
DIALOG="${DURG_BSDDIALOG:-bsddialog}"
PHP=/usr/local/bin/php
HELPER=/usr/local/opnsense/scripts/durg/features.php
CONF=/conf/durg-features.conf
AIPACK_DIR=/usr/local/share/durgai/packs
TITLE="${OSNAME:-DURG-FW}"

# called by bsdinstall as "bsdinstall durg-features" (no argument): the installer step
[ $# -eq 0 ] && [ -n "${BSDINSTALL_CHROOT:-}" ] && set -- installer

say() { echo "durg-features: $*"; logger -t durg-features -p daemon.notice -- "$*" 2>/dev/null; return 0; }

ram_gb() { echo $(( $(sysctl -n hw.physmem 2>/dev/null || echo 0) / 1073741824 )); }

# defaults from the installed memory (GB as the kernel reports it, a little under the module size)
defaults() {
	g=$(ram_gb)
	if [ "${g}" -lt 6 ]; then
		D_IDS=off; D_APPS=0; D_AV=0; D_AI=off
	elif [ "${g}" -lt 14 ]; then
		D_IDS=standard; D_APPS=1; D_AV=1; D_AI=detect
	else
		D_IDS=standard; D_APPS=1; D_AV=1; D_AI=llm
	fi
}

# rough memory need in MB of a choice (measured on DURG-FW 4.0.21: standard IDS about 3.6 GB)
need_mb() {
	m=1500                                   # system, web GUI, Unbound, firewall
	case "$1" in standard) m=$((m + 3700)) ;; full) m=$((m + 12000)) ;; esac
	[ "$2" = 1 ] && m=$((m + 300))
	[ "$3" = 1 ] && m=$((m + 1300))
	case "$4" in detect) m=$((m + 300)) ;; llm) m=$((m + 2600)) ;; esac
	echo "${m}"
}

ask() {
	# $1 = current ids, $2 apps, $3 av, $4 ai ; result in C_IDS C_APPS C_AV C_AI ; 1 = cancelled
	g=$(ram_gb)
	on() { [ "$1" = "$2" ] && echo on || echo off; }
	exec 5>&1
	C_IDS="$(${DIALOG} --backtitle "${TITLE} Installer" --title "Components: intrusion detection (${g} GB memory)" \
		--ok-label "Next" --cancel-label "Skip" \
		--radiolist "Intrusion prevention (IDS/IPS) signature profile. Everything stays installed; you can change this later in the web GUI or with console option 15." 0 0 3 \
		off "Off - no intrusion detection" "$(on "$1" off)" \
		standard "Standard - 23 rule sets, about 4 GB memory" "$(on "$1" standard)" \
		full "Full - every shipped rule set, 16 GB or more" "$(on "$1" full)" \
		2>&1 1>&5)" || { exec 5>&-; return 1; }
	sel="$(${DIALOG} --backtitle "${TITLE} Installer" --title "Components (${g} GB memory)" \
		--ok-label "Next" --cancel-label "Skip" --separate-output \
		--checklist "Switch components on or off. Off means installed but stopped: no memory, no CPU." 0 0 4 \
		apps "Layer 7 application detection (needs intrusion detection)" "$([ "$2" = 1 ] && echo on || echo off)" \
		av "Antivirus for files and the web proxy, about 1.3 GB memory" "$([ "$3" = 1 ] && echo on || echo off)" \
		ai "AI assistant: anomaly detection and configuration audit" "$([ "$4" != off ] && echo on || echo off)" \
		llm "AI language model (explanations, rule assistant), about 2.5 GB" "$([ "$4" = llm ] && echo on || echo off)" \
		2>&1 1>&5)" || { exec 5>&-; return 1; }
	exec 5>&-
	C_APPS=0; C_AV=0; C_AI=off
	for s in ${sel}; do
		case "${s}" in apps) C_APPS=1 ;; av) C_AV=1 ;; ai) [ "${C_AI}" = off ] && C_AI=detect ;; llm) C_AI=llm ;; esac
	done
	if [ "${C_APPS}" = 1 ] && [ "${C_IDS}" = off ]; then
		C_IDS=standard
		${DIALOG} --backtitle "${TITLE} Installer" --title "Components" --msgbox "Application detection runs inside the IDS: the IDS profile is set to Standard." 0 0
	fi
	n=$(need_mb "${C_IDS}" "${C_APPS}" "${C_AV}" "${C_AI}")
	have=$(( $(sysctl -n hw.physmem) / 1048576 ))
	if [ "${n}" -gt "${have}" ]; then
		${DIALOG} --backtitle "${TITLE} Installer" --title "Not enough memory" --yes-label "Choose again" --no-label "Keep it" \
			--yesno "This choice needs about $((n / 1024)) GB of memory; the unit has $((have / 1024)) GB.\nServices would be killed when memory runs out (on test units also DNS).\n\nChoose again?" 0 0 \
			&& { ask "${C_IDS}" "${C_APPS}" "${C_AV}" "${C_AI}"; return $?; }
	fi
	return 0
}

write_conf() {
	umask 022
	printf 'ids=%s\napps=%s\nav=%s\nai=%s\nchosen=%s\n' "${C_IDS}" "${C_APPS}" "${C_AV}" "${C_AI}" "$2" > "$1"
}

# parse_kv: read key=value lines (ids, apps, av, ai) from stdin into C_IDS C_APPS C_AV C_AI (valid values only)
parse_kv() {
	while IFS='=' read -r k v; do
		case "${k}=${v}" in
		ids=off|ids=standard|ids=full) C_IDS="${v}" ;;
		apps=0|apps=1) C_APPS="${v}" ;;
		av=0|av=1) C_AV="${v}" ;;
		ai=off|ai=detect|ai=llm) C_AI="${v}" ;;
		ai=missing) C_AI=off ;;
		esac
	done
}

read_conf() {
	[ -f "$1" ] || return 1
	C_IDS=; C_APPS=; C_AV=; C_AI=
	parse_kv < "$1"
	[ -n "${C_IDS}" ] && [ -n "${C_APPS}" ] && [ -n "${C_AV}" ] && [ -n "${C_AI}" ]
}

current() {
	C_IDS=off; C_APPS=0; C_AV=0; C_AI=off
	${PHP} "${HELPER}" get > /tmp/durg-features.get 2>/dev/null && parse_kv < /tmp/durg-features.get
	rm -f /tmp/durg-features.get
}

load_model() {
	# the language model ships in the image as a signed pack; loading copies and verifies it once
	[ "${C_AI}" = llm ] || return 0
	configctl durgai model status 2>/dev/null | grep -q '^language model: none' || return 0
	p="$(ls "${AIPACK_DIR}"/*.tar 2>/dev/null | head -n 1)"
	[ -n "${p}" ] || { say "no language model pack in ${AIPACK_DIR} - AI runs without explanations"; return 0; }
	/usr/local/opnsense/scripts/durgai/model_pack.sh load "${p}" | tail -n 1
}

apply() {
	# $1 = boot | now
	out="$(${PHP} "${HELPER}" set "ids=${C_IDS}" "apps=${C_APPS}" "av=${C_AV}" "ai=${C_AI}")" || return 1
	printf '%s\n' "${out}"
	load_model
	if [ "$1" = boot ]; then
		# the services start after this hook with the new configuration. The early hook 15-templates has
		# already written their rc.conf.d files (enable=NO) and the rule-updater.config from the old
		# configuration: write these templates again (configd runs since 10-configd), then install the rules.
		for t in OPNsense/IDS OPNsense/ClamAV OPNsense/CICAP OPNsense/DurgAI; do
			configctl template reload "${t}" >/dev/null 2>&1 || say "template ${t} not written"
		done
		/usr/local/opnsense/scripts/suricata/installRules.py >/dev/null 2>&1 || true
	else
		configctl template reload OPNsense/IDS >/dev/null
		if [ "${C_IDS}" = off ]; then configctl ids stop >/dev/null 2>&1; else configctl ids install rules >/dev/null && configctl ids restart >/dev/null; fi
		configctl template reload OPNsense/ClamAV >/dev/null 2>&1
		configctl template reload OPNsense/CICAP >/dev/null 2>&1
		if [ "${C_AV}" = 1 ]; then configctl clamav restart >/dev/null 2>&1; configctl cicap restart >/dev/null 2>&1
		else configctl cicap stop >/dev/null 2>&1; configctl clamav stop >/dev/null 2>&1; fi
		configctl template reload OPNsense/DurgAI >/dev/null 2>&1
		if [ "${C_AI}" = off ]; then configctl durgai stop >/dev/null 2>&1; else configctl durgai restart >/dev/null 2>&1; fi
	fi
	say "components: ids=${C_IDS} apps=${C_APPS} av=${C_AV} ai=${C_AI}"
}

case "${1:-}" in
installer)
	[ -t 0 ] || exit 0
	defaults
	ask "${D_IDS}" "${D_APPS}" "${D_AV}" "${D_AI}" || { C_IDS=${D_IDS}; C_APPS=${D_APPS}; C_AV=${D_AV}; C_AI=${D_AI}; }
	write_conf /tmp/durg-features.conf installer
	exit 0
	;;
menu)
	current
	TITLE="${TITLE} console"
	ask "${C_IDS}" "${C_APPS}" "${C_AV}" "${C_AI}" || { echo "No change."; exit 0; }
	echo "Applying: ids=${C_IDS} apps=${C_APPS} av=${C_AV} ai=${C_AI} (this can take a few minutes)"
	apply now && write_conf "${CONF%.conf}.applied" console
	;;
apply)
	mode=now; f="${CONF}"
	[ "${2:-}" = --boot ] && { mode=boot; f="${3:-${CONF}}"; }
	[ "${2:-}" != --boot ] && [ -n "${2:-}" ] && f="$2"
	read_conf "${f}" || { [ "${mode}" = boot ] && exit 0; echo "no valid choice file ${f}" >&2; exit 1; }
	apply "${mode}" || exit 1
	[ "${f}" = "${CONF}" ] && mv -f "${CONF}" "${CONF%.conf}.applied"
	;;
set)
	shift
	current
	for a in "$@"; do
		case "${a}" in
		ids=off|ids=standard|ids=full) C_IDS="${a#ids=}" ;;
		apps=0|apps=1) C_APPS="${a#apps=}" ;;
		av=0|av=1) C_AV="${a#av=}" ;;
		ai=off|ai=detect|ai=llm) C_AI="${a#ai=}" ;;
		*) echo "usage: durg-features set [ids=off|standard|full] [apps=0|1] [av=0|1] [ai=off|detect|llm]" >&2; exit 2 ;;
		esac
	done
	apply now && write_conf "${CONF%.conf}.applied" command
	;;
show)
	${PHP} "${HELPER}" get
	echo "memory_gb=$(ram_gb)"
	;;
*)
	echo "usage: durg-features installer | menu | apply [--boot] [FILE] | set ... | show" >&2
	exit 2
	;;
esac
