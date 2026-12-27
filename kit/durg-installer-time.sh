#!/bin/sh
# Installer step "durg-time": ask for the date and time  before anything
# is installed, so the installed unit starts with a sane clock. Placed in the
# installer package by the DURG-FW build as /usr/libexec/bsdinstall/durg-time.
# Skipped when not interactive. Cancel keeps the clock as it is.
KIT_VERSION="2026-11-16.46"
FLOOR_EPOCH=@@FLOOR_EPOCH@@
ENTRY_OFFSET=@@ENTRY_OFFSET@@	# seconds east of UTC (IST = 19800)
ENTRY_LABEL=@@ENTRY_LABEL@@

DATE="${DURG_DATE:-/bin/date}"
DIALOG="${DURG_BSDDIALOG:-bsddialog}"

[ -t 0 ] || [ -n "${DURG_FORCE_INTERACTIVE:-}" ] || exit 0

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

fmt_local() { ${DATE} -u -r "$(($1 + ENTRY_OFFSET))" "$2"; }

now="$(${DATE} -u +%s)"
if [ "${now}" -lt "${FLOOR_EPOCH}" ]; then
	suggest="$(fmt_local "${FLOOR_EPOCH}" '+%Y-%m-%d %H:%M')"
	note="The clock reads $(fmt_local "${now}" '+%Y-%m-%d %H:%M') ${ENTRY_LABEL}, which is before this firmware was built. Please enter the correct date."
else
	suggest="$(fmt_local "${now}" '+%Y-%m-%d %H:%M')"
	note="The clock reads ${suggest} ${ENTRY_LABEL}. Correct it if it is wrong."
fi

err=""
while :; do
	exec 5>&1
	ans="$(${DIALOG} --backtitle "${OSNAME:-DURG-FW} Installer" --title "Date and time (${ENTRY_LABEL})" \
		--ok-label "Set" --cancel-label "Keep" \
		--inputbox "${err:+${err}\n\n}${note}\n\nUse the form YYYY-MM-DD HH:MM in ${ENTRY_LABEL}.\nThe unit has no network time in an air-gapped site." \
		0 0 "${suggest}" 2>&1 1>&5)" || { exec 5>&-; exit 0; }
	exec 5>&-
	r="$(parse_ts "${ans}")"
	case "${r}" in
	ERR*) err="${r#ERR }"; suggest="${ans}"; continue ;;
	esac
	ep=$(( ${r%% *} - ENTRY_OFFSET ))
	st="$(${DATE} -u -r "${ep}" '+%Y%m%d%H%M.%S')"
	if [ "${ep}" -lt "${FLOOR_EPOCH}" ]; then
		err="That is earlier than this firmware's build date."; suggest="${ans}"; continue
	fi
	if [ "${ep}" -ge 4102444800 ]; then
		err="The year must be before 2100."; suggest="${ans}"; continue
	fi
	if ${DATE} -u "${st}" >/dev/null 2>&1; then
		exit 0
	fi
	err="The system refused the new time."; suggest="${ans}"
done
