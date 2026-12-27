#!/bin/sh
#
# Copyright (C) 2026 DURG Networks
# All rights reserved. BSD 2-Clause.
#
# DURG AI service control. Local backend: llama-server in the "durgai" jail
# (no network, read-only system mounts, pinned cores, rctl memory cap).
# Remote and none backends run no daemon; start/stop only re-assert the
# approved blocks.
#
#   service.sh start|stop|restart|status
#   service.sh jail-created|jail-removed     (called by jail(8))

set -u
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin

ENVFILE=/usr/local/etc/durgai/durgai.env
JAILCONF=/usr/local/etc/durgai/jail.conf
FSTAB=/usr/local/etc/durgai/jail.fstab
STATE=/var/db/durg-ai
ROOT=${STATE}/jail
MODELS=${STATE}/models
RUN=${STATE}/run
JAIL=durgai
JUID=875
LLAMA=/usr/local/bin/llama-server
SCRIPTS=/usr/local/opnsense/scripts/durgai

DURGAI_ENABLED=0
DURGAI_BACKEND=local
DURGAI_CORES=""
DURGAI_THREADS=4
DURGAI_MEMORY_GB=8
DURGAI_CTX=4096
# shellcheck disable=SC1090
[ -f "${ENVFILE}" ] && . "${ENVFILE}"

say()  { logger -t durg-ai -p daemon.notice -- "$*"; echo "$*"; }
fail() { logger -t durg-ai -p daemon.err -- "ERROR: $*"; echo "ERROR: $*" >&2; exit 1; }

jail_running() { jls -j "${JAIL}" jid >/dev/null 2>&1; }

llama_running() {
	[ -f "${RUN}/llama.pid" ] || return 1
	_pid="$(cat "${RUN}/llama.pid" 2>/dev/null)"
	[ -n "${_pid}" ] && kill -0 "${_pid}" 2>/dev/null
}

check_model() {
	[ -e "${MODELS}/active.gguf" ] || fail "no model installed: load a signed model pack (configctl durgai model load /path/pack.tar)"
	[ -f "${MODELS}/active.sha256" ] || fail "model pin ${MODELS}/active.sha256 missing: reload the model pack"
	_want="$(cat "${MODELS}/active.sha256")"
	_have="$(sha256 -q "${MODELS}/active.gguf")"
	[ "${_want}" = "${_have}" ] || fail "model file does not match its pin (${_have} != ${_want}): refusing to start"
}

check_var() {
	if mount -p | awk '$2 == "/var" && $3 == "tmpfs" { found = 1 } END { exit !found }'; then
		fail "/var is a RAM disk: the model would not survive a reboot and would eat RAM. Turn off the RAM disk for /var (System: Settings: Miscellaneous) or use the remote backend."
	fi
}

build_root() {
	# 0.4.1: the hardened system umask (027) made the jail directories 0750 root:wheel, so the model user
	# could not reach /usr/bin/nice inside the jail and llama-server never started (125 acceptance test, AI-01)
	umask 022
	mkdir -p "${ROOT}" "${MODELS}" "${RUN}"
	for _d in lib libexec usr/lib usr/local/lib usr/local/bin usr/bin usr/sbin models run etc dev tmp; do
		mkdir -p "${ROOT}/${_d}"
	done
	for _d in "${ROOT}" "${ROOT}/usr" "${ROOT}/usr/local" lib libexec usr/lib usr/local/lib usr/local/bin usr/bin usr/sbin models run etc dev; do
		case "${_d}" in /*) chmod 0755 "${_d}" ;; *) chmod 0755 "${ROOT}/${_d}" ;; esac
	done
	chmod 0755 "${MODELS}"
	chmod 1777 "${ROOT}/tmp"
	chown "${JUID}:${JUID}" "${RUN}"
	chmod 0750 "${RUN}"
	chmod 0755 "${MODELS}"

	# Only these binaries exist inside the jail. Copied on every start so a
	# llama-cpp package update takes effect and a tampered copy is replaced.
	install -m 0555 -o root -g wheel "${LLAMA}" "${ROOT}/usr/local/bin/llama-server"
	install -m 0555 -o root -g wheel /usr/sbin/daemon "${ROOT}/usr/sbin/daemon"
	install -m 0555 -o root -g wheel /usr/bin/nice "${ROOT}/usr/bin/nice"
	install -m 0555 -o root -g wheel /usr/bin/env "${ROOT}/usr/bin/env"

	cat > "${ROOT}/etc/master.passwd" <<EOF
root:*:0:0::0:0:Charlie &:/nonexistent:/usr/sbin/nologin
durgai:*:${JUID}:${JUID}::0:0:DURG AI model:/nonexistent:/usr/sbin/nologin
EOF
	chmod 0600 "${ROOT}/etc/master.passwd"
	printf 'wheel:*:0:root\ndurgai:*:%s:\n' "${JUID}" > "${ROOT}/etc/group"
	pwd_mkdb -d "${ROOT}/etc" -p "${ROOT}/etc/master.passwd" || fail "pwd_mkdb for the jail failed"

	cat > "${FSTAB}" <<EOF
/lib            ${ROOT}/lib            nullfs ro 0 0
/libexec        ${ROOT}/libexec        nullfs ro 0 0
/usr/lib        ${ROOT}/usr/lib        nullfs ro 0 0
/usr/local/lib  ${ROOT}/usr/local/lib  nullfs ro 0 0
${MODELS}       ${ROOT}/models         nullfs ro 0 0
${RUN}          ${ROOT}/run            nullfs rw 0 0
EOF
}

do_start() {
	[ "${DURGAI_ENABLED}" = "1" ] || { echo "DURG AI is disabled"; return 0; }
	/usr/local/bin/python3 "${SCRIPTS}/suggestions.py" sync >/dev/null 2>&1 || true

	[ "${DURGAI_BACKEND}" = "local" ] || { say "DURG AI started (backend ${DURGAI_BACKEND}, no local model)"; return 0; }

	if jail_running; then
		llama_running && { echo "DURG AI is already running"; return 0; }
		jail -f "${JAILCONF}" -r "${JAIL}" >/dev/null 2>&1 || true
	fi
	[ -x "${LLAMA}" ] || fail "${LLAMA} not found: the llama-cpp package is missing"
	[ -n "${DURGAI_CORES}" ] || fail "no dedicated cores set (Services: DURG AI: Settings)"
	check_var
	check_model
	build_root
	rm -f "${RUN}/llama.sock" "${RUN}/llama.pid"

	# 0.4.2: devfs_ruleset = 4 in jail.conf only restricts /dev when the default rulesets are in the kernel;
	# the DURG-FW boot does not run rc.d/devfs, so load them here (else the jail sees every host device)
	devfs rule -s 4 show 2>/dev/null | grep -q . || /etc/rc.d/devfs start >/dev/null 2>&1
	devfs rule -s 4 show 2>/dev/null | grep -q . || fail "devfs ruleset 4 (devfsrules_jail) is not loaded"
	jail -f "${JAILCONF}" -c "${JAIL}" || fail "could not create the ${JAIL} jail"

	_i=0
	while [ ${_i} -lt 30 ]; do
		[ -S "${RUN}/llama.sock" ] && { say "DURG AI started: llama-server on cores ${DURGAI_CORES}, ${DURGAI_MEMORY_GB} GB cap"; return 0; }
		llama_running || break
		sleep 2
		_i=$((_i + 1))
	done
	llama_running && { say "DURG AI started; the model is still loading"; return 0; }
	tail -n 20 "${RUN}/llama.log" 2>/dev/null >&2
	jail -f "${JAILCONF}" -r "${JAIL}" >/dev/null 2>&1 || true
	fail "llama-server exited during start (log: ${RUN}/llama.log)"
}

do_stop() {
	if jail_running; then
		jail -f "${JAILCONF}" -r "${JAIL}" || fail "could not remove the ${JAIL} jail"
	fi
	rm -f "${RUN}/llama.sock" "${RUN}/llama.pid"
	# with the plugin disabled this takes the approved blocks out of pf
	/usr/local/bin/python3 "${SCRIPTS}/suggestions.py" sync >/dev/null 2>&1 || true
	say "DURG AI stopped"
}

do_status() {
	if [ "${DURGAI_ENABLED}" != "1" ]; then
		echo "durgai is not running"
	elif [ "${DURGAI_BACKEND}" != "local" ]; then
		echo "durgai is running (backend ${DURGAI_BACKEND})"
	elif jail_running && llama_running; then
		echo "durgai is running"
	else
		echo "durgai is not running"
	fi
}

# Host side, called by jail(8) via exec.created: the jail exists, nothing
# runs in it yet. A failure here makes jail(8) tear the jail down again, so
# the model never runs without its core pinning and memory cap.
do_jail_created() {
	_jid="$(jls -j "${JAIL}" jid 2>/dev/null)" || fail "jail ${JAIL} not found"
	cpuset -l "${DURGAI_CORES}" -j "${_jid}" || fail "cpuset -l ${DURGAI_CORES} failed (do those cores exist?)"
	if [ "$(sysctl -n kern.racct.enable 2>/dev/null)" != "1" ]; then
		fail "kern.racct.enable is 0: the memory cap cannot be enforced. Add the tunable kern.racct.enable=1 (System: Settings: Tunables) and reboot."
	fi
	rctl -r "jail:${JAIL}" 2>/dev/null || true
	rctl -a "jail:${JAIL}:vmemoryuse:deny=${DURGAI_MEMORY_GB}g" || fail "rctl memory limit failed"
	rctl -a "jail:${JAIL}:maxproc:deny=32" || fail "rctl maxproc limit failed"
	rctl -a "jail:${JAIL}:openfiles:deny=1024" || fail "rctl openfiles limit failed"
}

do_jail_removed() {
	rctl -r "jail:${JAIL}" 2>/dev/null || true
	rm -f "${RUN}/llama.sock"
}

case "${1:-}" in
start)        do_start ;;
stop)         do_stop ;;
restart)      do_stop; do_start ;;
status)       do_status ;;
jail-created) do_jail_created ;;
jail-removed) do_jail_removed ;;
*)            echo "usage: $0 start|stop|restart|status" >&2; exit 1 ;;
esac
