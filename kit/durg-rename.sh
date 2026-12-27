#!/bin/sh
#
# durg-rename.sh - DURG-FW complete rename of the OPNsense identifiers (kit .48)
#
# Below each DIR, in the contents of every text file and in every file and folder name:
#   OPNsense, OPNSense, OpnSense -> DurgFW   (PHP namespaces, model mounts, MVC and template folders,
#                                             gettext domain, dotted model names)
#   OPNSENSE -> DURGFW, Opnsense -> Durgfw, opnsense -> durgfw
#                                            (/usr/local/opnsense, config root <opnsense>, commands,
#                                             *.opnsense.d folders, file names)
#   any other spelling (case-insensitive)  -> DurgFW
# Before the rename (so that no reference to the upstream project is left):
#   - copyright and author lines that name OPNsense or Deciso are REMOVED from the files; with
#     -c FILE each removed line is recorded there ("path: line") for the central legal notices
#   - MAINTAINER / PLUGIN_MAINTAINER addresses become the -e address
#   - links and references to the upstream project are rewritten:
#       github.com/opnsense/<repo>/<issues|pull|commit|blob|tree>/<id>  -> "upstream <repo> <kind> <id>"
#       github.com/opnsense/<repo>                                       -> "upstream <repo> repository"
#       opnsense/<repo>/<pull|issues|commit>/<id>                        -> "upstream <repo> <kind> <id>"
#       https://rulesets.opnsense.org/...                                -> <-m mirror>/rulesets/...
#       https://(www|docs|forum.)opnsense.org/...                        -> <-w website>
#       opnsense-update.deciso.com (subscription mirror test)            -> business.durgfw.invalid
#       <name>.opnsense.org (examples in tests and help texts)           -> <name>.example.org
# Never touched: binary files (renamed by name only), .git, distinfo, LICENSE*, COPYING*,
# *LEGAL-NOTICES*, anything below a legal/ folder (the central licence texts). COPYRIGHT* files keep
# their licence text; only their copyright/author lines naming OPNsense or Deciso are removed (noted with -c).
#
# Usage: durg-rename.sh [-n] [-l LIST] [-c NOTICES] [-e EMAIL] [-w URL] [-m URL] DIR...
#   -n  dry run              -l  append each changed or renamed path to LIST
#   -c  record removed copyright/author lines in NOTICES
#   -e  maintainer address   (default: maintainer@durg-fw.invalid)
#   -w  website URL          (default: https://www.durg-fw.com/)
#   -m  mirror base URL      (default: https://pkg.durg-fw.in)
# Exit 0 = done, 1 = error. "left" counts lines that still name OPNsense in any spelling
# outside the never-touched files (0 expected).
#
# POSIX sh + sed + find only: it also runs inside the ports build chroot (no python there).

set -u
DRY=0; LIST=""; NOTICES=""; EMAIL="maintainer@durg-fw.invalid"; WWW="https://www.durg-fw.com/"; MIRROR="https://pkg.durg-fw.in"
USAGE="usage: durg-rename.sh [-n] [-l LIST] [-c NOTICES] [-e EMAIL] [-w URL] [-m URL] DIR..."
while getopts "nl:c:e:w:m:" _o; do
	case "${_o}" in
	n) DRY=1 ;;
	l) LIST="${OPTARG}" ;;
	c) NOTICES="${OPTARG}" ;;
	e) EMAIL="${OPTARG}" ;;
	w) WWW="${OPTARG}" ;;
	m) MIRROR="${OPTARG%/}" ;;
	*) echo "${USAGE}" >&2; exit 1 ;;
	esac
done
shift $((OPTIND - 1))
[ $# -ge 1 ] || { echo "${USAGE}" >&2; exit 1; }
for _v in "${EMAIL}" "${WWW}" "${MIRROR}"; do
	case "${_v}" in *'#'*|*'\'*|*'&'*) echo "durg-rename: '#', '\\' and '&' are not allowed in -e/-w/-m" >&2; exit 1 ;; esac
done

# case-insensitive building blocks (BSD sed has no I flag on addresses)
W='[Oo][Pp][Nn][Ss][Ee][Nn][Ss][Ee]'
D='[Dd][Ee][Cc][Ii][Ss][Oo]'
C='([Cc][Oo][Pp][Yy][Rr][Ii][Gg][Hh][Tt]|\([Cc]\)[[:space:]]*[0-9]|[Aa][Uu][Tt][Hh][Oo][Rr])'
# a copyright or author line that names the upstream project or its company
COPY_RE="${C}.*(${W}|${D})|(${W}|${D}).*${C}"
MAINT_RE='MAINTAINER'


skip_file() { # path -> 0 when the file is never touched
	case "$1" in
	*/.git/*|*/legal/*|*/LICENSE*|*/COPYING*|*/COPYRIGHT*|*LEGAL-NOTICES*|*/distinfo) return 0 ;;
	esac
	return 1
}

note() { [ -z "${LIST}" ] || printf '%s\n' "$1" >> "${LIST}"; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/durg-rename.XXXXXX")" || exit 1
trap 'rm -rf "${TMP}"' EXIT
# the whole transformation, in order: maintainer addresses (replaced), copyright/author lines
# naming OPNsense or Deciso (removed), upstream links and references (rewritten), the rename
{
	printf '/%s/{\ns#[A-Za-z0-9._%%+-]+@%s\\.org#%s#g\n}\n' "${MAINT_RE}" "${W}" "${EMAIL}"
	printf '/%s/{\n/%s/!d\n}\n' "${COPY_RE}" "${MAINT_RE}"
	cat <<SED
s#https?://github\\.com/${W}/([A-Za-z0-9_.-]+)/(issues|pull|commit|blob|tree|compare)/([A-Za-z0-9_.-]+)[^] "'<>)\`]*#upstream \\1 \\2 \\3#g
s#https?://github\\.com/${W}/([A-Za-z0-9_.-]+)[^] "'<>)\`]*#upstream \\1 repository#g
s#github\\.com/${W}/?#upstream repository #g
s#(^|[^A-Za-z0-9_.-])${W}/([a-z]+)/(pull|issues|commit)/([A-Za-z0-9_]+)#\\1upstream \\2 \\3 \\4#g
s#https?://rulesets\\.${W}\\.org#${MIRROR}/rulesets#g
s#https?://((www|docs|forum)\\.)?${W}\\.org[^] "'<>)\`]*#${WWW}#g
s#${W}-update\\.deciso\\.com#business.durgfw.invalid#g
s#([A-Za-z0-9_*-]+)\\.${W}\\.org#\\1.example.org#g
s#${W}\\.org#example.org#g
s/OPNsense/DurgFW/g
s/OPNSense/DurgFW/g
s/OpnSense/DurgFW/g
s/OPNSENSE/DURGFW/g
s/Opnsense/Durgfw/g
s/opnsense/durgfw/g
s/${W}/DurgFW/g
SED
} > "${TMP}/prog.sed"

NF=0; NR=0; NL=0; NC=0
for DIR in "$@"; do
	[ -d "${DIR}" ] || { echo "durg-rename: ${DIR} is not a folder" >&2; exit 1; }
	# 1. contents: text files only (grep -I skips binaries); a file naming Deciso only in a
	#    copyright line is processed too
	grep -rlIiE 'opnsense|deciso' "${DIR}" 2>/dev/null > "${TMP}/files" || true
	while IFS= read -r F; do
		[ -L "${F}" ] && continue
		# a COPYRIGHT file of a tool (not below legal/): the licence text stays word for word, only its
		# copyright/author lines that name the upstream project move to the central notices
		case "${F}" in
		*/.git/*|*/legal/*|*LEGAL-NOTICES*) continue ;;
		*/COPYRIGHT*)
			if [ -n "${NOTICES}" ]; then
				grep -nE "${COPY_RE}" "${F}" 2>/dev/null | sed "s#^#${F}:#" >> "${TMP}/notices" || true
			fi
			sed -E "/${COPY_RE}/d" "${F}" > "${TMP}/out" || { echo "durg-rename: sed failed on ${F}" >&2; exit 1; }
			if ! cmp -s "${F}" "${TMP}/out"; then
				NF=$((NF + 1))
				[ "${DRY}" = "0" ] && cat "${TMP}/out" > "${F}"
				note "${F}"
			fi
			continue ;;
		esac
		skip_file "${F}" && continue
		if [ -n "${NOTICES}" ]; then
			grep -nE "${COPY_RE}" "${F}" 2>/dev/null | grep -v "${MAINT_RE}" \
				| sed "s#^#${F}:#" >> "${TMP}/notices" || true
		fi
		sed -E -f "${TMP}/prog.sed" "${F}" > "${TMP}/out" || { echo "durg-rename: sed failed on ${F}" >&2; exit 1; }
		if ! cmp -s "${F}" "${TMP}/out"; then
			NF=$((NF + 1))
			[ "${DRY}" = "0" ] && cat "${TMP}/out" > "${F}"      # keeps mode and owner
			note "${F}"
		fi
	done < "${TMP}/files"
	# 2. names: deepest first, so a folder is renamed after its contents; DIR itself keeps its name
	#    (a port's WRKSRC must stay where the ports framework expects it)
	find "${DIR}" -mindepth 1 -depth -iname '*opnsense*' ! -path '*/.git/*' 2>/dev/null > "${TMP}/names" || true
	while IFS= read -r P; do
		skip_file "${P}" && continue
		B="$(basename "${P}")"; Dn="$(dirname "${P}")"
		N="$(printf '%s' "${B}" | sed -E -e 's/OPNsense/DurgFW/g' -e 's/OPNSense/DurgFW/g' -e 's/OpnSense/DurgFW/g' \
			-e 's/OPNSENSE/DURGFW/g' -e 's/Opnsense/Durgfw/g' -e 's/opnsense/durgfw/g' -e "s/${W}/DurgFW/g")"
		[ "${N}" = "${B}" ] && continue
		if [ -e "${Dn}/${N}" ] && [ ! -L "${Dn}/${N}" ]; then
			echo "durg-rename: ${Dn}/${N} exists already - not renaming ${P}" >&2; exit 1
		fi
		NR=$((NR + 1))
		[ "${DRY}" = "0" ] && mv "${P}" "${Dn}/${N}"
		note "${P} -> ${Dn}/${N}"
	done < "${TMP}/names"
done

if [ -n "${NOTICES}" ] && [ -s "${TMP}/notices" ]; then
	NC="$(wc -l < "${TMP}/notices" | tr -d ' ')"
	[ "${DRY}" = "0" ] && cat "${TMP}/notices" >> "${NOTICES}"
fi

# 3. what is left: any spelling, outside the never-touched files (after a real run)
if [ "${DRY}" = "0" ]; then
	for DIR in "$@"; do
		grep -rnIi 'opnsense' "${DIR}" 2>/dev/null | while IFS= read -r L; do
			skip_file "${L%%:*}" || printf '%s\n' "${L}"
		done
	done > "${TMP}/left"
	NL="$(wc -l < "${TMP}/left" | tr -d ' ')"
	[ "${NL}" = "0" ] || { echo "durg-rename: lines still naming it (first 20):" >&2; head -n 20 "${TMP}/left" >&2; }
fi
echo "durg-rename: files changed ${NF}, names renamed ${NR}, notices moved ${NC}, left ${NL}$( [ "${DRY}" = "1" ] && echo ' (dry run)')"
exit 0
