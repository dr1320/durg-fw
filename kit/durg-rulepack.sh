#!/bin/sh
# durg-rulepack.sh - signature pack that carries only rule files, for DURG-CMS (kit 143)
#
#   durg-rulepack.sh NAME RULES-FILE [RULES-FILE...]
#
# Writes NAME.tgz and NAME.tgz.sha256 in the current directory: the same pack as
#   durg-sigpack.sh --no-suricata --no-clamav --add-rules FILE ... --pack NAME.tgz
# Use it for rule sets that firmware updates do not carry (e.g. a new ThreatDefence agentic-attack release, or
# your own rules). The files are installed as local rule files: units of every release load them (on 4.0.42+ a
# file that belongs to a known rule set, such as agentic-attack-detections.rules, follows that set's on/off switch).
# A pack never deletes files and never lowers the Emerging Threats version. Then, on the DURG-CMS host:
#   durgctl sigpack-import NAME.tgz --sha256 <sha256 from NAME.tgz.sha256> --name NAME
# and push it from Updates > Signatures. (SEC-17 of TR-142-01.)
set -eu
[ $# -ge 2 ] || { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
NAME="$1"; shift
case "${NAME}" in *[!A-Za-z0-9._-]*|'') echo "durg-rulepack: the name may hold letters, digits, . _ - only" >&2; exit 2 ;; esac
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -f "${HERE}/durg-sigpack.sh" ] || { echo "durg-rulepack: durg-sigpack.sh not next to this script" >&2; exit 1; }
ARGS=""
for f in "$@"; do
	[ -s "${f}" ] || { echo "durg-rulepack: ${f}: no such file or empty" >&2; exit 1; }
	grep -qE '^[[:space:]]*(alert|drop|reject|pass)[[:space:]]' "${f}" || { echo "durg-rulepack: ${f} holds no rule" >&2; exit 1; }
	ARGS="${ARGS} --add-rules $(cd "$(dirname "${f}")" && pwd)/$(basename "${f}")"
done
W="$(mktemp -d "${TMPDIR:-/tmp}/durg-rulepack.XXXXXX")"
trap 'rm -rf "${W}"' EXIT
# shellcheck disable=SC2086
sh "${HERE}/durg-sigpack.sh" --out "${W}/work" --no-suricata --no-clamav ${ARGS} --pack "${W}/${NAME}.tgz" >/dev/null
mv "${W}/${NAME}.tgz" "./${NAME}.tgz"
if command -v sha256sum >/dev/null 2>&1; then sha256sum "${NAME}.tgz" > "${NAME}.tgz.sha256"; else sha256 -r "${NAME}.tgz" > "${NAME}.tgz.sha256"; fi
echo "${NAME}.tgz  $(cut -d' ' -f1 "${NAME}.tgz.sha256")  ($(tar -tzf "${NAME}.tgz" | grep -c '^\./suricata/rules/.*\.rules$') rule file(s))"
echo "DURG-CMS host: durgctl sigpack-import ${NAME}.tgz --sha256 $(cut -d' ' -f1 "${NAME}.tgz.sha256") --name ${NAME}"
