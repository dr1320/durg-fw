#!/bin/sh
#
# durg-audit.sh - read-only branding audit for DURG-FW (OPNsense based)
#
# Collects what is needed to plan the complete DURG-FW rebranding:
#   * build pipeline in use, upstream versions, your existing
#     customisations (git diffs against the upstream release tags)
#   * every "opnsense" occurrence (any letter case), pre-classified:
#       1 = user-visible branding            -> replace
#       2 = internal identifier/code/comment -> keep
#       3 = legal or licence notice          -> keep
#       4 = unused/obsolete                  -> manual decision only
#       5 = unclear                          -> manual review
#   * where "durg.internal" comes from, and every absolute URL in the GUI
#   * boot loader, installer, theme image and favicon inventory
#   * optionally a built ISO (-i) or an installed firewall (automatic)
#
# Nothing is modified. The ISO is attached read-only and detached again.
# Private keys and SSH material are never collected.
#
# Usage: sh durg-audit.sh [-i ISO] [-s DIR]... [-o OUTDIR]
# Result: OUTDIR/durg-audit-<host>-<date>.tar.gz

set -u
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH
umask 077

usage() {
	cat <<'EOF'
Usage: sh durg-audit.sh [-i ISO] [-s DIR]... [-o OUTDIR]

  -i ISO     also inspect a built DVD image (uncompressed .iso)
  -s DIR     extra directory with your own build scripts or sources;
             repeat for several directories (paths without spaces)
  -o OUTDIR  where to write the result (default: /root)

Run as root on the build VM, ideally with the ISO that shows the problems:
  sh durg-audit.sh -i /usr/local/opnsense/build/26.7/amd64/images/<name>.iso
It also runs on an installed DURG-FW firewall (no options needed).
Nothing is changed. Upload the .tar.gz printed at the end.
EOF
}

die() { echo "ERROR: $*" >&2; exit 1; }

: "${ROOTDIR:=/usr}"                      # where opnsense/tools keeps its repositories
: "${DURG_CONF:=/root/durg-fw.conf}"      # settings file of build-durg-fw.sh
ISO=""
EXTRA_DIRS=""
OUT_DIR="/root"
while getopts "i:s:o:h" _o; do
	case "${_o}" in
	i) ISO="${OPTARG}" ;;
	s) case "${OPTARG}" in *' '*) die "-s paths must not contain spaces" ;; esac
	   EXTRA_DIRS="${EXTRA_DIRS} ${OPTARG}" ;;
	o) OUT_DIR="${OPTARG}" ;;
	h) usage; exit 0 ;;
	*) usage; exit 2 ;;
	esac
done

TOOLSDIR="${ROOTDIR}/tools"
COREDIR="${ROOTDIR}/core"
PLUGINSDIR="${ROOTDIR}/plugins"
PORTSDIR="${ROOTDIR}/ports"
SRCDIR="${ROOTDIR}/src"
HOST="$(hostname -s 2>/dev/null || hostname)"
TS="$(date +%Y%m%d-%H%M%S)"
NAME="durg-audit-${HOST}-${TS}"
TAB="$(printf '\t')"

[ -d "${OUT_DIR}" ] || die "Output directory ${OUT_DIR} does not exist"
if [ "$(id -u)" -ne 0 ]; then
	[ -z "${ISO}" ] || die "-i needs root (the ISO is attached with mdconfig)"
	echo "WARNING: not running as root - some files may be unreadable" >&2
fi
if [ -n "${ISO}" ]; then
	case "${ISO}" in *.bz2) die "Decompress the image first: bunzip2 -k ${ISO}" ;; esac
	[ -f "${ISO}" ] || die "ISO ${ISO} not found"
fi

WORK="$(mktemp -d /var/tmp/durg-audit.XXXXXX)" || die "Cannot create a work directory"
B="${WORK}/${NAME}"
S="${B}/SUMMARY.txt"
mkdir -p "${B}/pipeline" "${B}/branding" "${B}/links" "${B}/boot" \
	"${B}/installer" "${B}/images" "${B}/scripts"
ISO_ROOT=""
MD_UNIT=""
CORE_BASE=""
PLUGIN_DIRS=""

cleanup() {
	if [ -n "${ISO_ROOT}" ] && mount | grep -q " on ${ISO_ROOT} "; then
		umount "${ISO_ROOT}" 2>/dev/null
	fi
	if [ -n "${MD_UNIT}" ]; then
		mdconfig -d -u "${MD_UNIT}" 2>/dev/null
	fi
	if [ -n "${ISO_ROOT}" ] && mount | grep -q " on ${ISO_ROOT} "; then
		echo "WARNING: ${ISO_ROOT} is still mounted; remove ${WORK} by hand later" >&2
	else
		rm -rf "${WORK}"
	fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# ---------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------
say()  { printf '%s\n' "$*"; }
note() { printf '%s\n' "$*" >> "${S}"; }
hdr()  { printf '\n== %s ==\n' "$*" >> "${S}"; say ">> $*"; }
have() { command -v "$1" >/dev/null 2>&1; }
sha()  { if have sha256; then sha256 -q "$1"; else sha256sum "$1" | cut -d' ' -f1; fi; }
iso_rel() { sed "s#${ISO_ROOT:-@@no-iso@@}#<ISO>#g"; }

is_secret() {
	case "$1" in
		*/.ssh/*|*/durg-keys/*|*.key|*.pem|*.p12|*.pfx|*id_rsa*|*id_ed25519*|*id_ecdsa*) return 0 ;;
	esac
	if grep -q 'PRIVATE KEY' "$1" 2>/dev/null; then return 0; fi
	return 1
}

# keep <file> <bundle-subdir> - copy a file into the bundle, never secrets
keep() {
	[ -f "$1" ] || return 0
	if is_secret "$1"; then
		note "  skipped (may contain a secret): $1"
		return 0
	fi
	mkdir -p "${B}/$2$(dirname "$1")"
	cp -p "$1" "${B}/$2$1" 2>/dev/null
	return 0
}

# base_tag <repo> - nearest upstream tag (ignores DURG build tags such as 26.7.4_101)
base_tag() {
	git -C "$1" describe --tags --abbrev=0 --exclude='*_[1-9][0-9][0-9]' HEAD 2>/dev/null \
		|| git -C "$1" describe --tags --abbrev=0 HEAD 2>/dev/null
}

repo_info() {
	echo "### $1"
	git -C "$1" remote -v 2>/dev/null | head -n 2
	echo "branch        : $(git -C "$1" rev-parse --abbrev-ref HEAD 2>/dev/null)"
	echo "head          : $(git -C "$1" log -1 --format='%h %cd %s' --date=short 2>/dev/null)"
	echo "describe      : $(git -C "$1" describe --tags --always 2>/dev/null)"
	echo "tags at HEAD  : $(git -C "$1" tag --points-at HEAD 2>/dev/null | tr '\n' ' ')"
	echo "local branches: $(git -C "$1" branch --format='%(refname:short)' 2>/dev/null | tr '\n' ' ')"
	echo "uncommitted   : $(git -C "$1" status --short -uno 2>/dev/null | wc -l | tr -d ' ') file(s)"
	echo
}

# Pattern-based first pass; input is "@@FILE<TAB>path" markers followed
# by "line:text" records from grep -n.
cat > "${WORK}/classify.awk" <<'AWK'
BEGIN { OFS = "\t" }
/^@@FILE\t/ {
	file = substr($0, 8)
	if (strip != "" && index(file, strip) == 1) file = "<ISO>" substr(file, length(strip) + 1)
	next
}
{
	i = index($0, ":")
	ln = substr($0, 1, i - 1)
	t = substr($0, i + 1)
	gsub(/\t/, " ", t)
	sub(/^[ ]+/, "", t)
	lt = tolower(t)

	# remove code forms of the name; whatever is left is prose
	u = t
	gsub(/\\OPNsense|OPNsense\\/, "", u)
	gsub(/\/OPNsense\//, "/", u)
	gsub(/OPNsense\.[A-Za-z]/, "", u)
	gsub(/\[["']OPNsense["']\]/, "", u)
	gsub(/<\/?OPNsense[ >\/]/, "", u)
	gsub(/->OPNsense/, "", u)
	gsub(/[A-Za-z0-9_]OPNsense|OPNsense[A-Za-z0-9_]/, "", u)
	comment = (t ~ /^(#|\/\/|\/\*|\*|<!--|--|;|dnl )/)
	shown = (file ~ /\.(volt|html?|js|xml|json|lua|txt|tpl)$/ || file ~ /motd|issue/)

	if (t ~ /[Cc]opyright|[Aa]ll [Rr]ights [Rr]eserved|Redistribution and use|SPDX-License-Identifier|THIS SOFTWARE IS PROVIDED/) {
		cat = 3
		if (shown && !comment) why = "legal notice shown to users (keep the attribution)"
		else why = "legal notice"
	} else if (t ~ /^CORE_[A-Z_]+\?=/) {
		if (lt ~ /pkg\.opnsense\.org/) { cat = 2; why = "core repository variable (depends on update strategy)" }
		else { cat = 1; why = "core identity variable (product name, website, maintainer)" }
	} else if (t ~ /loader_brand|loader_logo|loader_menu_title|addBrand|addLogo/) {
		cat = 1; why = "boot menu branding"
	} else if (lt ~ /pkg\.opnsense\.org/) {
		cat = 2; why = "package repository host (depends on update strategy)"
	} else if (lt ~ /@opnsense\.org/) {
		cat = 5; why = "upstream e-mail address"
	} else if (lt ~ /opnsense\.org/) {
		if (comment) { cat = 2; why = "upstream URL in a comment" }
		else         { cat = 1; why = "upstream website/docs/forum link" }
	} else if (u ~ /OPNsense/) {
		if (comment) { cat = 2; why = "comment (not shown to users)" }
		else         { cat = 1; why = "product name in text" }
	} else if (t ~ /OPNSENSE/) {
		cat = 5; why = "upper-case spelling"
	} else if (t !~ /OPNsense/) {
		cat = 2; why = "lower-case identifier (path, package, command)"
	} else {
		cat = 2; why = "code identifier (namespace, model path, config key)"
	}
	# build scripts are not what users see; they may generate what users see
	if ((scope == "tools" || scope == "extra") && cat == 1) {
		cat = 5; why = why " (in build tooling)"
	}
	if (length(t) > 220) t = substr(t, 1, 220) "..."
	print scope, cat, why, file, ln, t
}
AWK

# scan <scope> <path>... - classify every occurrence of "opnsense"
scan() {
	_scope="$1"; shift
	_list="${WORK}/files.${_scope}"
	: > "${_list}"
	for _root in "$@"; do
		[ -e "${_root}" ] || continue
		grep -rIl -i 'opnsense' --exclude-dir=.git --exclude-dir=work "${_root}" 2>/dev/null >> "${_list}"
	done
	sort -u -o "${_list}" "${_list}"
	while IFS= read -r _f; do
		printf '@@FILE\t%s\n' "${_f}"
		grep -In -i 'opnsense' "${_f}" 2>/dev/null
	done < "${_list}" \
		| awk -v scope="${_scope}" -v strip="${ISO_ROOT}" -f "${WORK}/classify.awk" \
		>> "${B}/branding/occurrences.tsv"
	for _root in "$@"; do
		[ -e "${_root}" ] || continue
		find "${_root}" -name .git -prune -o -iname '*opnsense*' -print 2>/dev/null
	done | iso_rel | sed "s#^#${_scope}${TAB}#" >> "${B}/branding/names-containing-opnsense.tsv"
	say "   ${_scope}: $(wc -l < "${_list}" | tr -d ' ') file(s) mention opnsense"
}

# url_scan <scope> <path>... - every absolute http(s) URL
url_scan() {
	_scope="$1"; shift
	for _root in "$@"; do
		[ -e "${_root}" ] || continue
		grep -rIno -E 'https?://[A-Za-z0-9._~:/?#@!$&+,;=%-]+' \
			--exclude-dir=.git --exclude-dir=work "${_root}" 2>/dev/null
	done | awk -v scope="${_scope}" -v strip="${ISO_ROOT}" 'BEGIN { OFS = "\t" }
		{
			i = index($0, ":"); f = substr($0, 1, i - 1); r = substr($0, i + 1)
			j = index(r, ":"); ln = substr(r, 1, j - 1); u = substr(r, j + 1)
			if (strip != "" && index(f, strip) == 1) f = "<ISO>" substr(f, length(strip) + 1)
			print scope, f, ln, u
		}' >> "${B}/links/urls.tsv"
}

# ---------------------------------------------------------------------
# Start
# ---------------------------------------------------------------------
say "DURG-FW branding audit (read-only). This can take several minutes."
{
	echo "DURG-FW branding audit"
	echo "Created : $(date)"
	echo "Host    : $(hostname)"
	echo
	echo "Occurrence categories (branding/occurrences.tsv, column 2):"
	echo "  1 = user-visible branding            -> replace"
	echo "  2 = internal identifier/code/comment -> keep"
	echo "  3 = legal or licence notice          -> keep"
	echo "  4 = unused/obsolete                  -> decided manually, never automatic"
	echo "  5 = unclear                          -> manual review"
	echo "Categories are a pattern-based first pass; every entry is still reviewed."
} > "${S}"

IS_BUILD=0
if [ -d "${TOOLSDIR}/.git" ] || [ -d "${COREDIR}/.git" ]; then IS_BUILD=1; fi
IS_FW=0
if [ -f /usr/local/opnsense/version/core ]; then IS_FW=1; fi

hdr "System"
{
	echo "date: $(date)"
	echo "hostname: $(hostname)"
	uname -a
	if have freebsd-version; then freebsd-version -ku; fi
	echo "pkg: $(pkg -v 2>/dev/null || echo n/a)"
	df -h / /usr 2>/dev/null
} > "${B}/system.txt" 2>&1
note "OS         : $(freebsd-version -u 2>/dev/null || uname -sr)"
if [ "${IS_BUILD}" = "1" ]; then
	note "Build host : yes (repositories under ${ROOTDIR})"
else
	note "Build host : no opnsense/tools repositories under ${ROOTDIR}"
fi
if [ "${IS_FW}" = "1" ]; then note "Firewall   : yes (installed system)"; else note "Firewall   : no"; fi
note "ISO        : ${ISO:-not given (use -i to inspect the image itself)}"

# ---------------------------------------------------------------------
# Attach the ISO read-only
# ---------------------------------------------------------------------
if [ -n "${ISO}" ]; then
	hdr "ISO image"
	ISO_ROOT="${WORK}/iso"
	mkdir -p "${ISO_ROOT}"
	MD_UNIT="$(mdconfig -a -t vnode -o readonly -f "${ISO}")" || die "mdconfig could not attach ${ISO}"
	if ! mount_cd9660 -o ro "/dev/${MD_UNIT}" "${ISO_ROOT}" 2>/dev/null; then
		mount -t ufs -o ro "/dev/${MD_UNIT}" "${ISO_ROOT}" 2>/dev/null || die "Cannot mount ${ISO}"
	fi
	{
		ls -l "${ISO}"
		echo "sha256: $(sha "${ISO}")"
	} > "${B}/iso-info.txt"
	mkdir -p "${B}/iso"
	cp "${ISO_ROOT}"/usr/local/opnsense/version/* "${B}/iso/" 2>/dev/null
	for _f in etc/motd etc/motd.template etc/issue boot/loader.conf boot/loader.conf.local; do
		if [ -f "${ISO_ROOT}/${_f}" ]; then
			cp "${ISO_ROOT}/${_f}" "${B}/iso/$(echo "${_f}" | tr '/' '_')"
		fi
	done
	ls -la "${ISO_ROOT}" > "${B}/iso/root-listing.txt" 2>&1
	note "Mounted ${ISO} (${MD_UNIT}), sha256 $(sha "${ISO}")"
	if [ -f "${ISO_ROOT}/usr/local/opnsense/version/core" ]; then
		note "Version file in image: $(tr -d '\n' < "${ISO_ROOT}/usr/local/opnsense/version/core" | cut -c1-400)"
	fi
fi

# ---------------------------------------------------------------------
# Build pipeline and existing customisations
# ---------------------------------------------------------------------
hdr "Build pipeline"
REPOS=""
for _r in "${TOOLSDIR}" "${COREDIR}" "${PLUGINSDIR}" "${PORTSDIR}" "${SRCDIR}"; do
	if [ -d "${_r}/.git" ]; then REPOS="${REPOS} ${_r}"; fi
done
for _g in $(find /root /home /opt /build ${EXTRA_DIRS} -maxdepth 3 -type d -name .git 2>/dev/null); do
	_r="${_g%/.git}"
	case " ${REPOS} " in *" ${_r} "*) ;; *) REPOS="${REPOS} ${_r}" ;; esac
done
for _r in ${REPOS}; do repo_info "${_r}"; done > "${B}/pipeline/repositories.txt" 2>&1
for _r in ${REPOS}; do
	note "repo ${_r}: $(git -C "${_r}" rev-parse --abbrev-ref HEAD 2>/dev/null) @ $(git -C "${_r}" describe --tags --always 2>/dev/null)"
done
[ -n "${REPOS}" ] || note "No git repositories found."

if [ -d "${COREDIR}/.git" ]; then
	CORE_BASE="$(base_tag "${COREDIR}")"
	_n="?"
	if [ -n "${CORE_BASE}" ]; then
		git -C "${COREDIR}" diff --stat "${CORE_BASE}" HEAD > "${B}/pipeline/core-committed-changes.stat" 2>&1
		git -C "${COREDIR}" diff "${CORE_BASE}" HEAD > "${B}/pipeline/core-committed-changes.diff" 2>&1
		_n="$(git -C "${COREDIR}" diff --name-only "${CORE_BASE}" HEAD 2>/dev/null | wc -l | tr -d ' ')"
	fi
	git -C "${COREDIR}" status --short > "${B}/pipeline/core-uncommitted.status" 2>&1
	git -C "${COREDIR}" diff HEAD > "${B}/pipeline/core-uncommitted.diff" 2>&1
	git -C "${COREDIR}" log --oneline -n 30 > "${B}/pipeline/core-log.txt" 2>&1
	grep -n -E '^CORE_[A-Z_]+\?=' "${COREDIR}/Makefile" "${COREDIR}"/Mk/*.mk \
		> "${B}/pipeline/core-identity-variables.txt" 2>/dev/null
	note "core: upstream base ${CORE_BASE:-unknown}, ${_n} file(s) changed in commits," \
		"$(grep -c '' < "${B}/pipeline/core-uncommitted.status") uncommitted"
	for _v in CORE_PRODUCT CORE_WWW CORE_PACKAGESITE CORE_COPYRIGHT_HOLDER CORE_NAME; do
		_l="$(grep -h -E "^${_v}\\?=" "${COREDIR}/Makefile" "${COREDIR}"/Mk/*.mk 2>/dev/null | head -n 1)"
		if [ -n "${_l}" ]; then note "  ${_l}"; fi
	done
fi

if [ -d "${TOOLSDIR}/.git" ]; then
	git -C "${TOOLSDIR}" status --short > "${B}/pipeline/tools-uncommitted.status" 2>&1
	git -C "${TOOLSDIR}" diff HEAD > "${B}/pipeline/tools-uncommitted.diff" 2>&1
	ls -la "${TOOLSDIR}/config" > "${B}/pipeline/tools-config-dirs.txt" 2>&1
	for _c in "${TOOLSDIR}"/config/*/build.conf*; do keep "${_c}" "pipeline/tools-config"; done
fi
for _r in "${PLUGINSDIR}" "${PORTSDIR}"; do
	if [ -d "${_r}/.git" ]; then
		_bn="$(basename "${_r}")"
		git -C "${_r}" status --short -uno > "${B}/pipeline/${_bn}-uncommitted.status" 2>&1
		git -C "${_r}" diff HEAD > "${B}/pipeline/${_bn}-uncommitted.diff" 2>&1
	fi
done
if [ -d "${SRCDIR}/.git" ]; then
	_sb="$(base_tag "${SRCDIR}")"
	git -C "${SRCDIR}" diff --stat "${_sb:-HEAD}" -- stand > "${B}/boot/src-stand-changes.stat" 2>&1
	git -C "${SRCDIR}" diff "${_sb:-HEAD}" -- stand > "${B}/boot/src-stand-changes.diff" 2>&1
	note "src/stand (boot loader sources): $(git -C "${SRCDIR}" diff --name-only "${_sb:-HEAD}" -- stand 2>/dev/null | wc -l | tr -d ' ') file(s) changed vs ${_sb:-HEAD}"
fi

# ---- scripts, settings, logs, build artefacts
_found=0
for _f in $(find /root /home ${EXTRA_DIRS} -maxdepth 3 -type f \( -name '*.sh' -o -name '*.conf' \
	-o -name '*.sample' -o -name '*.cfg' -o -name 'Makefile' -o -name '*.mk' \) -size -512k 2>/dev/null); do
	keep "${_f}" "scripts"
	_found=$((_found + 1))
done
note "Collected ${_found} script/settings file(s) from /root, /home${EXTRA_DIRS:+,${EXTRA_DIRS}} (secrets skipped)"

if [ -f "${DURG_CONF}" ]; then
	note "Settings in ${DURG_CONF}:"
	grep -E '^[[:space:]]*(OPN_RELEASE|CORE_TAG|DURG_REVISION|NEW_NAME|NEW_NAME_NOSPACE|DURG_COMPANY|DURG_WEBSITE|DURG_DOCS_URL|DURG_FORUM_URL|REPLACE_UPSTREAM_LINKS|PLUGIN_STRATEGY|PLUGINS_SCOPE|EXTRA_PLUGINS|PKG_MIRROR_HOST|BUILD_BASE|RENAME_THEME|RENAME_CORE_PACKAGE|PACKAGES_SOURCE)=' \
		"${DURG_CONF}" | sed 's/^/  /' >> "${S}"
	if ! grep -qE '^[[:space:]]*BUILD_BASE="?1' "${DURG_CONF}"; then
		note "  -> BUILD_BASE is not 1: base and boot loader come from upstream's prefetched sets"
	fi
	if grep -qi 'durg\.internal' "${DURG_CONF}"; then
		note "  -> durg.internal is set in this settings file"
	fi
else
	note "No settings file at ${DURG_CONF}"
fi

_log="$(ls -t /var/log/durg-fw-build-*.log 2>/dev/null | head -n 1)"
if [ -n "${_log}" ]; then
	gzip -c "${_log}" > "${B}/pipeline/$(basename "${_log}").gz"
	ls -l /var/log/durg-fw-build-*.log > "${B}/pipeline/build-logs.txt" 2>/dev/null
	grep -E 'Boot brand|DVD ISO|ships:|  OK  |  --  |WARNING|still mentioning' "${_log}" \
		| head -n 80 > "${B}/pipeline/build-log-highlights.txt"
	note "Latest build log: ${_log}"
	note "  result    : $(grep -E 'BUILD (COMPLETED|FAILED)' "${_log}" | tail -n 1 | sed 's/^[# ]*//')"
	note "  last stage: $(grep '^========' "${_log}" | tail -n 1)"
fi
if [ -d /usr/local/opnsense/build ]; then
	find /usr/local/opnsense/build -maxdepth 5 -type f \( -name '*.iso*' -o -name '*.img*' \
		-o -name '*.txz' -o -name '*.tar' \) -exec ls -l {} + > "${B}/pipeline/build-artifacts.txt" 2>/dev/null
fi

# ---------------------------------------------------------------------
# Branding occurrences
# ---------------------------------------------------------------------
hdr "Branding occurrences (case-insensitive 'opnsense')"
printf 'scope\tcategory\treason\tfile\tline\ttext\n' > "${B}/branding/occurrences.tsv"
printf 'scope\tpath\n' > "${B}/branding/names-containing-opnsense.tsv"

if [ -d "${COREDIR}" ]; then scan core "${COREDIR}"; fi
if [ -d "${SRCDIR}/stand" ]; then scan boot-src "${SRCDIR}/stand/lua" "${SRCDIR}/stand/defaults"; fi
if [ -d "${TOOLSDIR}" ]; then scan tools "${TOOLSDIR}"; fi
if [ -f "${DURG_CONF}" ] && [ -d "${PLUGINSDIR}" ]; then
	for _p in $(sed -n -E 's/^[[:space:]]*EXTRA_PLUGINS="?([^"]*)"?.*/\1/p' "${DURG_CONF}" | tail -n 1); do
		_mk="$(grep -lE "^PLUGIN_NAME=[[:space:]]*${_p#os-}[[:space:]]*\$" "${PLUGINSDIR}"/*/*/Makefile 2>/dev/null | head -n 1)"
		if [ -n "${_mk}" ]; then PLUGIN_DIRS="${PLUGIN_DIRS} ${_mk%/Makefile}"; fi
	done
fi
if [ -n "${PLUGIN_DIRS}" ]; then scan plugins ${PLUGIN_DIRS}; fi
for _d in ${EXTRA_DIRS}; do scan extra "${_d}"; done
if [ -n "${ISO_ROOT}" ]; then scan iso "${ISO_ROOT}"; fi
if [ "${IS_FW}" = "1" ]; then
	scan runtime /usr/local/opnsense /usr/local/www /usr/local/etc /usr/local/sbin \
		/boot/lua /boot/loader.conf /boot/loader.conf.local /etc/motd /etc/motd.template
fi

_tsv="${B}/branding/occurrences.tsv"
{
	echo "Occurrences per scope and category:"
	awk -F'\t' 'NR > 1 { n[$1 "  category " $2]++ } END { for (k in n) printf "  %-30s %7d\n", k, n[k] }' "${_tsv}" | sort
	echo
	echo "Files with the most user-visible branding (category 1):"
	awk -F'\t' 'NR > 1 && $2 == 1 { c[$1 "  " $4]++ } END { for (k in c) printf "%7d  %s\n", c[k], k }' "${_tsv}" \
		| sort -rn | head -n 40
} > "${B}/branding/summary.txt"
cat "${B}/branding/summary.txt" >> "${S}"

# ---------------------------------------------------------------------
# Links: durg.internal, hostname/domain, URLs, menus
# ---------------------------------------------------------------------
hdr "Where durg.internal appears"
_di="${B}/links/durg-internal.txt"
for _root in "${COREDIR}" "${PLUGINSDIR}" "${TOOLSDIR}" "${SRCDIR}/stand" /root /home ${EXTRA_DIRS} \
	${ISO_ROOT:+"${ISO_ROOT}"}; do
	[ -e "${_root}" ] || continue
	grep -rIn -i 'durg\.internal' --exclude-dir=.git "${_root}" 2>/dev/null
done | iso_rel > "${_di}"
if [ "${IS_FW}" = "1" ]; then
	for _root in /usr/local/opnsense /usr/local/www /usr/local/etc /boot /etc; do
		grep -rIn -i 'durg\.internal' "${_root}" 2>/dev/null
	done >> "${_di}"
	grep -n -i 'durg\.internal' /conf/config.xml 2>/dev/null | sed 's#^#/conf/config.xml:#' >> "${_di}"
fi
note "$(grep -c '' < "${_di}") line(s) mention durg.internal (links/durg-internal.txt):"
head -n 15 "${_di}" | cut -c1-200 | sed 's/^/  /' >> "${S}"
if [ -d "${COREDIR}/.git" ] && [ -n "${CORE_BASE}" ]; then
	_intro="$(git -C "${COREDIR}" diff "${CORE_BASE}" HEAD 2>/dev/null | grep -c '^+.*durg\.internal')"
	note "  added by your core commits: ${_intro} line(s)"
fi

{
	echo "# Default hostname and domain (hostname 'durg' + domain 'internal' = durg.internal)"
	if [ -f "${COREDIR}/src/etc/config.xml.sample" ]; then
		grep -n -E '<hostname>|<domain>' "${COREDIR}/src/etc/config.xml.sample" | head -n 4 \
			| sed 's#^#core src/etc/config.xml.sample:#'
	fi
	if [ -n "${ISO_ROOT}" ]; then
		for _c in $(find "${ISO_ROOT}/usr/local/etc" "${ISO_ROOT}/conf" -maxdepth 2 -name 'config.xml*' 2>/dev/null); do
			grep -n -E '<hostname>|<domain>' "${_c}" | head -n 4 | sed "s#^#${_c}:#" | iso_rel
		done
	fi
	if [ -f /conf/config.xml ]; then
		grep -n -m 1 '<hostname>' /conf/config.xml | sed 's#^#/conf/config.xml:#'
		grep -n -m 1 '<domain>' /conf/config.xml | sed 's#^#/conf/config.xml:#'
	fi
} > "${B}/links/hostname-domain.txt" 2>/dev/null
sed 's/^/  /' "${B}/links/hostname-domain.txt" >> "${S}"

hdr "Links"
printf 'scope\tfile\tline\turl\n' > "${B}/links/urls.tsv"
if [ -d "${COREDIR}/src" ]; then url_scan core "${COREDIR}/src"; fi
if [ -n "${PLUGIN_DIRS}" ]; then url_scan plugins ${PLUGIN_DIRS}; fi
if [ -n "${ISO_ROOT}" ]; then url_scan iso "${ISO_ROOT}/usr/local/opnsense" "${ISO_ROOT}/usr/local/www"; fi
if [ "${IS_FW}" = "1" ]; then url_scan runtime /usr/local/opnsense /usr/local/www; fi
{
	echo "Hosts referenced by absolute URLs (count, scope, host):"
	awk -F'\t' 'NR > 1 { split($4, a, "/"); h[$1 "\t" a[3]]++ } END { for (k in h) print h[k] "\t" k }' \
		"${B}/links/urls.tsv" | sort -rn
} > "${B}/links/url-hosts.txt"
note "Upstream or DURG hosts in URLs (count, scope, host):"
grep -i -E 'opnsense|durg' "${B}/links/url-hosts.txt" | head -n 25 | sed 's/^/  /' >> "${S}"

for _m in $(find "${COREDIR}/src" ${PLUGIN_DIRS} ${ISO_ROOT:+"${ISO_ROOT}/usr/local/opnsense/mvc"} \
	-name 'Menu.xml' 2>/dev/null); do
	_hits="$(grep -n -i -E 'licen|help|docu|manual|support|forum|url="https?:' "${_m}")"
	if [ -n "${_hits}" ]; then
		echo "### ${_m}" | iso_rel
		echo "${_hits}"
	fi
done > "${B}/links/menu-entries.txt" 2>/dev/null
if [ -d "${COREDIR}/src" ]; then
	grep -rn -E 'product_website|product_copyright_url|CORE_WWW|CORE_COPYRIGHT_WWW' --exclude-dir=.git \
		"${COREDIR}/src" > "${B}/links/website-variable-usage.txt" 2>/dev/null
fi
note "Menu entries for help/licence/docs: links/menu-entries.txt ($(grep -c '^###' "${B}/links/menu-entries.txt") menu file(s))"

# ---------------------------------------------------------------------
# Theme images and favicons
# ---------------------------------------------------------------------
hdr "Theme images"
if [ -d "${COREDIR}/src/opnsense/www/themes" ]; then
	find "${COREDIR}/src/opnsense/www/themes" -path '*/build/images/*' -type f -exec ls -l {} + \
		> "${B}/images/theme-images-source.txt" 2>/dev/null
	if [ -n "${CORE_BASE}" ]; then
		git -C "${COREDIR}" diff --name-status "${CORE_BASE}" HEAD -- src/opnsense/www/themes \
			> "${B}/images/theme-changes-vs-upstream.txt" 2>/dev/null
		note "Theme files changed vs ${CORE_BASE}: $(grep -c '' < "${B}/images/theme-changes-vs-upstream.txt")"
		head -n 30 "${B}/images/theme-changes-vs-upstream.txt" | sed 's/^/  /' >> "${S}"
	fi
fi
find "${COREDIR}/src" ${ISO_ROOT:+"${ISO_ROOT}/usr/local"} -iname '*favicon*' -type f 2>/dev/null \
	| iso_rel > "${B}/images/favicons.txt"
if [ -d /root/durg-assets ]; then
	find /root/durg-assets -type f -exec ls -l {} + > "${B}/images/your-assets.txt" 2>/dev/null
fi
if [ -n "${ISO_ROOT}" ] && [ -d "${ISO_ROOT}/usr/local/opnsense/www/themes" ]; then
	find "${ISO_ROOT}/usr/local/opnsense/www/themes" -type f \( -name '*.svg' -o -name '*.png' \
		-o -name '*.ico' -o -name '*.jpg' \) -exec ls -l {} + 2>/dev/null | iso_rel > "${B}/images/theme-images-iso.txt"
	if [ -d /root/durg-assets ]; then
		for _a in $(find /root/durg-assets -type f 2>/dev/null); do
			_h="$(sha "${_a}")"
			_where=""
			for _i in $(find "${ISO_ROOT}/usr/local/opnsense/www/themes" -type f -name "$(basename "${_a}")" 2>/dev/null); do
				if [ "$(sha "${_i}")" = "${_h}" ]; then _where="${_where} ${_i#${ISO_ROOT}}"; fi
			done
			echo "${_a}:${_where:- NOT FOUND in the image}"
		done > "${B}/images/your-assets-in-iso.txt"
		note "Your artwork found in the image:"
		sed 's/^/  /' "${B}/images/your-assets-in-iso.txt" >> "${S}"
	fi
fi

# ---------------------------------------------------------------------
# Boot loader
# ---------------------------------------------------------------------
hdr "Boot loader"
_fw_boot=""
if [ "${IS_FW}" = "1" ]; then _fw_boot="/boot"; fi
for _root in "${SRCDIR}/stand" ${ISO_ROOT:+"${ISO_ROOT}/boot"} ${_fw_boot}; do
	[ -d "${_root}" ] || continue
	echo "### ${_root}" | iso_rel
	ls -l "${_root}/lua" "${_root}/images" 2>/dev/null
	grep -n -E 'addBrand|addLogo|loader_brand|loader_logo|loader_menu_title|brand-|logo-' \
		"${_root}"/lua/*.lua 2>/dev/null | iso_rel
	for _c in "${_root}/defaults/loader.conf" "${_root}/loader.conf" "${_root}/loader.conf.local"; do
		[ -f "${_c}" ] || continue
		grep -n -E '^[[:space:]]*(loader_brand|loader_logo|loader_menu_title|loader_color|autoboot_delay|beastie_disable|boot_mute|splash|console)=' "${_c}" \
			| sed "s#^#${_c}:#" | iso_rel
	done
	echo
done > "${B}/boot/loader-inventory.txt" 2>/dev/null
if have strings; then
	for _root in ${ISO_ROOT:+"${ISO_ROOT}/boot"} ${_fw_boot}; do
		for _b in loader loader.efi loader_lua loader_lua.efi kernel/kernel; do
			[ -f "${_root}/${_b}" ] || continue
			echo "### ${_root}/${_b}" | iso_rel
			strings -a "${_root}/${_b}" | grep -i -E 'opnsense|freebsd [0-9]|loader' \
				| sort | uniq -c | sort -rn | head -n 15
		done
	done > "${B}/boot/binary-strings.txt" 2>/dev/null
fi
grep -rIn 'efibootmgr' ${ISO_ROOT:+"${ISO_ROOT}/usr"} "${COREDIR}/src" 2>/dev/null | iso_rel \
	> "${B}/boot/efibootmgr-usage.txt"
note "Brand/logo definitions found: $(grep -c -E 'addBrand|addLogo' "${B}/boot/loader-inventory.txt") (boot/loader-inventory.txt)"
grep -E 'loader_brand|loader_logo|loader_menu_title|autoboot_delay' "${B}/boot/loader-inventory.txt" \
	| head -n 12 | sed 's/^/  /' >> "${S}"

# ---------------------------------------------------------------------
# Installer and packages
# ---------------------------------------------------------------------
hdr "Installer and packages"
PKGQ=""
_pref=""
if [ -n "${ISO_ROOT}" ] && [ -f "${ISO_ROOT}/var/db/pkg/local.sqlite" ]; then
	mkdir -p "${WORK}/pkgdb"
	cp "${ISO_ROOT}/var/db/pkg/local.sqlite" "${WORK}/pkgdb/"
	PKGQ="env PKG_DBDIR=${WORK}/pkgdb pkg"
	_pref="${ISO_ROOT}"
elif [ "${IS_FW}" = "1" ]; then
	PKGQ="pkg"
fi
if [ -n "${PKGQ}" ]; then
	${PKGQ} query -a "%n${TAB}%v${TAB}%o${TAB}%c" > "${B}/installer/packages.tsv" 2>/dev/null
	_core="$(${PKGQ} which -q /usr/local/opnsense/version/core 2>/dev/null)"
	if [ -n "${_core}" ]; then
		${PKGQ} query "name: %n${TAB}version: %v${TAB}origin: %o${TAB}www: %w${TAB}maintainer: %m${TAB}comment: %c" \
			"${_core%-*}" | tr "${TAB}" '\n' > "${B}/pipeline/core-package.txt" 2>/dev/null
	fi
	note "Core package in the image: ${_core:-unknown}"
	for _p in $(awk -F'\t' 'tolower($1 " " $4) ~ /install/ { print $1 }' "${B}/installer/packages.tsv"); do
		echo "### ${_p}"
		${PKGQ} query '%Fp' "${_p}" 2>/dev/null | while IFS= read -r _file; do
			[ -f "${_pref}${_file}" ] || continue
			grep -In -i 'opnsense' "${_pref}${_file}" 2>/dev/null | head -n 40 | sed "s#^#${_file}:#"
		done
	done > "${B}/installer/installer-branding.txt"
	note "Installer package(s): $(awk -F'\t' 'tolower($1 " " $4) ~ /install/ { printf "%s-%s (%s)  ", $1, $2, $3 }' "${B}/installer/packages.tsv")"
	note "  lines mentioning opnsense in installer files: $(grep -vc '^###' "${B}/installer/installer-branding.txt")"
elif [ -d "${PORTSDIR}" ]; then
	ls -d "${PORTSDIR}"/*/*install* > "${B}/installer/ports-candidates.txt" 2>/dev/null
	note "Installer: run again with -i <ISO> to identify the installer package"
fi

# ---------------------------------------------------------------------
# Installed firewall extras
# ---------------------------------------------------------------------
if [ "${IS_FW}" = "1" ]; then
	hdr "Installed firewall"
	mkdir -p "${B}/runtime"
	cp /usr/local/opnsense/version/* "${B}/runtime/" 2>/dev/null
	opnsense-version > "${B}/runtime/opnsense-version.txt" 2>&1
	cp /usr/local/etc/pkg/repos/*.conf "${B}/runtime/" 2>/dev/null
	ls -lR /usr/local/etc/pkg/fingerprints > "${B}/runtime/fingerprints.txt" 2>/dev/null
	note "opnsense-version: $(opnsense-version 2>/dev/null)"
fi

# ---------------------------------------------------------------------
# Bundle
# ---------------------------------------------------------------------
tar -czf "${OUT_DIR}/${NAME}.tar.gz" -C "${WORK}" "${NAME}" || die "Could not write ${OUT_DIR}/${NAME}.tar.gz"
say ""
cat "${S}"
say ""
say "Bundle: ${OUT_DIR}/${NAME}.tar.gz ($(du -h "${OUT_DIR}/${NAME}.tar.gz" | cut -f1))"
say "It holds your build scripts, settings, diffs and listings - no private keys."
say "Look through it if you like, then upload it."
exit 0
