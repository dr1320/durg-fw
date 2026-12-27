#!/bin/sh
#
# DURG-FW clock floor - installed as rc.syshook.d/early/01-durg-clockfloor.
# A unit whose hardware clock lost its battery (or was never set) starts in
# 1999/2000 and, air-gapped, has nothing to correct it. Certificates, logs
# and signed update packs need a sane date, so if the clock is earlier than
# the build date stamped into the image, move it forward to that date. It
# never moves the clock backwards.
#
KIT_VERSION="2026-11-16.46"
DATE="${DURG_DATE:-/bin/date}"
LOGGER="${DURG_LOGGER:-/usr/bin/logger}"
FLOOR_FILE="${DURG_CLOCK_FLOOR_FILE:-/usr/local/etc/durg/clock-floor}"

[ -r "${FLOOR_FILE}" ] || exit 0
floor="$(sed -n 's/^\([0-9][0-9]*\)$/\1/p' "${FLOOR_FILE}" | head -n 1)"
[ -n "${floor}" ] || exit 0
now="$(${DATE} -u +%s)" || exit 0
[ "${now}" -lt "${floor}" ] || exit 0

stamp="$(${DATE} -u -r "${floor}" +%Y%m%d%H%M.%S)" || exit 0
if ${DATE} -u "${stamp}" >/dev/null 2>&1; then
	${LOGGER} -t durg-clockfloor "clock was before the build date; set to ${stamp} UTC (set the real time: console option 14, or an NTP source)" 2>/dev/null || true
else
	${LOGGER} -t durg-clockfloor "clock is before the build date and could not be set" 2>/dev/null || true
fi
exit 0
