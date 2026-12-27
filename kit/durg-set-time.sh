#!/bin/sh
# durg-set-time - set the system clock (UTC) on an air-gapped unit.
#   durg-set-time                      ask for the date and time
#   durg-set-time "2026-11-17 10:30"   set it (entry zone; seconds optional)
#   durg-set-time --show               print the clock and the boot-time floor
# The time is entered in the unit's entry zone (IST on a DURG_TIMEZONE=Asia/Kolkata build,
# otherwise UTC); the system clock itself stays UTC. Refuses a time earlier than the build date (the clock floor) or after 2100.
# Installed as /usr/local/sbin/durg-set-time; console menu option 14.
KIT_VERSION="2026-11-16.46"

DATE="${DURG_DATE:-/bin/date}"
LOGGER="${DURG_LOGGER:-/usr/bin/logger}"
FLOOR_FILE="${DURG_CLOCK_FLOOR_FILE:-/usr/local/etc/durg/clock-floor}"

# Entry zone: a fixed offset from UTC (IST = 19800) read from the clock-floor
# file ("offset=" and "label=" lines); UTC when absent. The system clock stays UTC.
ENTRY_OFFSET="$(sed -n 's/^offset=\(-\{0,1\}[0-9][0-9]*\)$/\1/p' "${FLOOR_FILE}" 2>/dev/null | head -n 1)"; ENTRY_OFFSET="${ENTRY_OFFSET:-0}"
ENTRY_LABEL="$(sed -n 's/^label=\([A-Za-z]\{1,6\}\)$/\1/p' "${FLOOR_FILE}" 2>/dev/null | head -n 1)"; ENTRY_LABEL="${ENTRY_LABEL:-UTC}"
fmt_local() { ${DATE} -u -r "$(($1 + ENTRY_OFFSET))" "$2"; }

floor_epoch() {
	[ -r "${FLOOR_FILE}" ] || { echo 0; return; }
	_f="$(sed -n 's/^\([0-9][0-9]*\)$/\1/p' "${FLOOR_FILE}" | head -n 1)"
	echo "${_f:-0}"
}

# parse_ts "YYYY-MM-DD HH:MM[:SS]" -> "EPOCH CCYYMMDDhhmm.ss" or "ERR reason"
parse_ts() {
	awk -v s="$1" 'BEGIN {
		if (!match(s, /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][ T][0-9][0-9]:[0-9][0-9](:[0-9][0-9])?$/)) { print "ERR use the form YYYY-MM-DD HH:MM"; exit }
		y = substr(s,1,4)+0; m = substr(s,6,2)+0; d = substr(s,9,2)+0
		H = substr(s,12,2)+0; M = substr(s,15,2)+0; S = (length(s) >= 19) ? substr(s,18,2)+0 : 0
		if (m < 1 || m > 12 || H > 23 || M > 59 || S > 59) { print "ERR a value is out of range"; exit }
		dm = 31
		if (m == 4 || m == 6 || m == 9 || m == 11) dm = 30
		else if (m == 2) dm = ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) ? 29 : 28
		if (d < 1 || d > dm) { print "ERR that day does not exist in that month"; exit }
		yy = y - (m <= 2); era = int(yy / 400); yoe = yy - era * 400
		mp = (m + 9) % 12; doy = int((153 * mp + 2) / 5) + d - 1
		doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy
		days = era * 146097 + doe - 719468
		printf "%d %04d%02d%02d%02d%02d.%02d\n", days * 86400 + H * 3600 + M * 60 + S, y, m, d, H, M, S
	}'
}

show() {
	printf 'Clock (%s): %s   [UTC %s]\n' "${ENTRY_LABEL}" "$(fmt_local "$(${DATE} -u +%s)" '+%Y-%m-%d %H:%M:%S')" "$(${DATE} -u '+%H:%M:%S')"
	_fl="$(floor_epoch)"
	if [ "${_fl}" -gt 0 ] 2>/dev/null; then
		printf 'Boot floor : %s (the clock is never started earlier than this)\n' "$(fmt_local "${_fl}" '+%Y-%m-%d %H:%M:%S') ${ENTRY_LABEL}"
	fi
}

set_clock() {
	_r="$(parse_ts "$1")"
	case "${_r}" in
	ERR*) echo "Not set: ${_r#ERR }" >&2; return 1 ;;
	esac
	_ep=$(( ${_r%% *} - ENTRY_OFFSET ))
	_st="$(${DATE} -u -r "${_ep}" '+%Y%m%d%H%M.%S')" || { echo "Not set: cannot convert the time." >&2; return 1; }
	_fl="$(floor_epoch)"
	if [ "${_ep}" -lt "${_fl}" ]; then
		echo "Not set: that is earlier than this firmware's build date ($(fmt_local "${_fl}" '+%Y-%m-%d %H:%M') ${ENTRY_LABEL})." >&2
		return 1
	fi
	if [ "${_ep}" -ge 4102444800 ]; then
		echo "Not set: the year must be before 2100." >&2
		return 1
	fi
	_old="$(fmt_local "$(${DATE} -u +%s)" '+%Y-%m-%d %H:%M:%S')"
	if ! ${DATE} -u "${_st}" >/dev/null 2>&1; then
		echo "Not set: the system refused the new time (are you root?)." >&2
		return 1
	fi
	_new="$(fmt_local "$(${DATE} -u +%s)" '+%Y-%m-%d %H:%M:%S')"
	${LOGGER} -t durg-time "clock set by hand: ${_old} -> ${_new} ${ENTRY_LABEL}" 2>/dev/null || true
	echo "Clock set: ${_old} -> ${_new} (${ENTRY_LABEL})"
	echo "Restart the time service if it is running: pluginctl -s ntpd restart"
}

case "${1:-}" in
--show) show ;;
"")
	show
	echo
	printf 'New date and time in %s (YYYY-MM-DD HH:MM), empty to leave it: ' "${ENTRY_LABEL}"
	read -r _in || exit 0
	[ -n "${_in}" ] || { echo "Clock left as it is."; exit 0; }
	set_clock "${_in}"
	;;
*) set_clock "$*" ;;
esac
