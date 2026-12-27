#!/bin/sh
# -----------------------------------------------------------------------------
# durg-export-source.sh - package the complete DURG-FW (modified OPNsense)
# source tree for offline keeping / offline rebuilds.
#
# Run as root on the FreeBSD 15.1 build VM AFTER build-durg-fw.sh has finished
# successfully. The kit edits the upstream trees in place, so at that point
# /usr/tools, /usr/core, /usr/plugins, /usr/ports and /usr/src ARE the modified
# DURG-FW source. This script only reads them; it changes nothing.
#
# Usage: sh durg-export-source.sh [-o OUTDIR] [-k KITDIR] [-c CONF] [-a AIDIR]
#                                 [-D] [-G] [-h]
#   -o OUTDIR  where to write the export   (default /usr/durg-export)
#   -k KITDIR  the unpacked kit directory  (default: this script's directory)
#   -c CONF    settings file used to build (default /root/durg-fw.conf)
#   -a AIDIR   unpacked os-durg-ai directory (optional)
#   -D         also fetch every port distfile first (make distfiles in
#              /usr/tools; needs internet, takes long, needs many GB)
#   -G         leave out the .git directories (smaller, but no history and
#              the kit cannot restore/re-apply its edits from it)
#   -h         help
#
# Output: OUTDIR/DURG-FW-src-<release>-<date>/
#   tools.tar.gz core.tar.gz plugins.tar.gz ports.tar.gz src.tar.gz
#   distfiles.tar         (if /usr/ports/distfiles has files)
#   kit/                  the kit (+ os-durg-ai) and the settings file
#   changes/              every DURG-FW change as patches + file lists
#   MANIFEST.txt          versions, commits, sizes
#   SHA256SUMS            checksums of everything above
# -----------------------------------------------------------------------------
set -eu

OUTBASE="/usr/durg-export"
KITDIR="$(cd "$(dirname "$0")" && pwd)"
CONF="/root/durg-fw.conf"
AIDIR=""
FETCH_DIST=0
NO_GIT=0

# Overridable for testing; the kit uses these fixed paths
: "${TOOLSDIR=/usr/tools}"
: "${COREDIR=/usr/core}"
: "${PLUGINSDIR=/usr/plugins}"
: "${PORTSDIR=/usr/ports}"
: "${SRCDIR=/usr/src}"
: "${CACHE_DIR=/var/cache/durg-fw}"
: "${ARCHIVE_DIR=/usr/durg-releases}"
: "${DURG_EXPORT_SKIP_ROOT=0}"

usage() { sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'; }
die() { echo "ERROR: $*" >&2; exit 1; }
log() { echo "[$(date +%H:%M:%S)] $*"; }

while getopts "o:k:c:a:DGh" _o; do
	case "${_o}" in
	o) OUTBASE="${OPTARG}" ;;
	k) KITDIR="${OPTARG}" ;;
	c) CONF="${OPTARG}" ;;
	a) AIDIR="${OPTARG}" ;;
	D) FETCH_DIST=1 ;;
	G) NO_GIT=1 ;;
	h) usage; exit 0 ;;
	*) usage; exit 2 ;;
	esac
done

[ "${DURG_EXPORT_SKIP_ROOT}" = "1" ] || [ "$(id -u)" = "0" ] || die "run as root"
command -v git >/dev/null 2>&1 || die "git not found"
for _d in "${TOOLSDIR}" "${COREDIR}" "${PLUGINSDIR}" "${PORTSDIR}" "${SRCDIR}"; do
	[ -d "${_d}" ] || die "${_d} missing - run build-durg-fw.sh first"
done
[ -f "${KITDIR}/build-durg-fw.sh" ] || die "no build-durg-fw.sh in ${KITDIR} (use -k)"

# checksum tool: FreeBSD sha256 -r, else sha256sum
if command -v sha256 >/dev/null 2>&1; then
	sumf() { sha256 -r "$@"; }
elif command -v sha256sum >/dev/null 2>&1; then
	sumf() { sha256sum "$@"; }
else
	die "no sha256 / sha256sum"
fi

KIT_VER="$(sed -n 's/^DURG_KIT_VERSION="\(.*\)"/\1/p' "${KITDIR}/build-durg-fw.sh" | head -1)"
REL="$(git -C "${COREDIR}" describe --tags --abbrev=0 2>/dev/null || echo unknown)"
OUT="${OUTBASE}/DURG-FW-src-${REL}-kit${KIT_VER##*.}-$(date +%Y%m%d-%H%M)"
[ -e "${OUT}" ] && die "${OUT} exists"
mkdir -p "${OUT}/kit" "${OUT}/changes"
log "Exporting to ${OUT}"

# ---- optional: fetch every distfile so ports build without internet
if [ "${FETCH_DIST}" = "1" ]; then
	log "make distfiles in ${TOOLSDIR} (long; needs internet)"
	if ! make -C "${TOOLSDIR}" distfiles; then
		echo "WARNING: make distfiles failed - the export will only hold distfiles already present" >&2
	fi
fi

# ---- free space check (rough: sum of the trees)
_need_kb=0
for _d in "${TOOLSDIR}" "${COREDIR}" "${PLUGINSDIR}" "${PORTSDIR}" "${SRCDIR}"; do
	_need_kb=$((_need_kb + $(du -sk "${_d}" | awk '{print $1}')))
done
_free_kb="$(df -k "${OUTBASE}" | awk 'NR==2{print $4}')"
log "Trees: $((_need_kb / 1024)) MB; free in ${OUTBASE}: $((_free_kb / 1024)) MB"
[ "${_free_kb}" -gt "$((_need_kb / 2))" ] || die "not enough free space in ${OUTBASE}"

# ---- the changes: committed and uncommitted, per repository
MAN="${OUT}/MANIFEST.txt"
{
	echo "DURG-FW source export - $(date)"
	echo "Host: $(hostname)  $(uname -sr)"
	echo "Kit: ${KIT_VER}"
	echo
} > "${MAN}"
for _r in tools core plugins ports src; do
	eval _d="\${$(echo "${_r}" | tr a-z A-Z)DIR}"
	_desc="$(git -C "${_d}" describe --tags --always 2>/dev/null || echo unknown)"
	_head="$(git -C "${_d}" rev-parse HEAD 2>/dev/null || echo unknown)"
	_tag="$(git -C "${_d}" describe --tags --abbrev=0 2>/dev/null || true)"
	echo "${_r}: ${_d}  describe=${_desc}  head=${_head}" >> "${MAN}"
	mkdir -p "${OUT}/changes/${_r}"
	# uncommitted edits (plugins, ports, tools are edited in place)
	git -C "${_d}" status --porcelain > "${OUT}/changes/${_r}/status.txt" 2>/dev/null || true
	git -C "${_d}" diff HEAD > "${OUT}/changes/${_r}/uncommitted.diff" 2>/dev/null || true
	# new, untracked files the kit added (listed; their content is in the tarball)
	git -C "${_d}" ls-files --others --exclude-standard > "${OUT}/changes/${_r}/untracked.txt" 2>/dev/null || true
	# commits on top of the release tag (core: DURG-FW commits); src is
	# committed on top of the upstream head the kit records in src.upstream-head
	if [ "${_r}" = "src" ] && [ -s "${CACHE_DIR}/src.upstream-head" ]; then
		git -C "${_d}" format-patch -q -o "${OUT}/changes/src/commits" "$(cat "${CACHE_DIR}/src.upstream-head")..HEAD" 2>/dev/null \
			|| echo "WARNING: format-patch failed in ${_d}" >&2
	elif [ -n "${_tag}" ] && [ "${_head}" != "$(git -C "${_d}" rev-parse "${_tag}^{commit}" 2>/dev/null)" ]; then
		git -C "${_d}" format-patch -q -o "${OUT}/changes/${_r}/commits" "${_tag}..HEAD" 2>/dev/null \
			|| echo "WARNING: format-patch failed in ${_d}" >&2
	fi
	for _f in "${OUT}/changes/${_r}"/*; do
		[ -f "${_f}" ] && [ ! -s "${_f}" ] && rm -f "${_f}"
	done
	_n="$(wc -l < "${OUT}/changes/${_r}/status.txt" 2>/dev/null || echo 0)"
	echo "    changed or new paths: $(echo ${_n})" >> "${MAN}"
done
# src: the kit stores the upstream head it committed on top of
if [ -f "${CACHE_DIR}/src.upstream-head" ]; then
	cp -p "${CACHE_DIR}/src.upstream-head" "${OUT}/changes/src/"
fi
# the kit's own lists of edited files
for _f in "${CACHE_DIR}"/*-modified.txt "${CACHE_DIR}"/*-files.txt; do
	[ -f "${_f}" ] && cp -p "${_f}" "${OUT}/changes/"
done
# the newest build archive from the kit (core-patches, port patches, ROLLBACK.txt)
_arch="$(ls -1dt "${ARCHIVE_DIR}"/*/ 2>/dev/null | head -1 || true)"
if [ -n "${_arch}" ]; then
	log "Copying the last build archive's patches from ${_arch}"
	mkdir -p "${OUT}/changes/build-archive"
	for _f in "${_arch}"ROLLBACK.txt "${_arch}"patch-* "${_arch}"*.txt "${_arch}"kernel-*.conf; do
		[ -f "${_f}" ] && cp -p "${_f}" "${OUT}/changes/build-archive/"
	done
	for _d in core-patches src-patches rules; do
		[ -d "${_arch}${_d}" ] && cp -Rp "${_arch}${_d}" "${OUT}/changes/build-archive/"
	done
	echo "Build archive: ${_arch}" >> "${MAN}"
else
	echo "WARNING: no build archive in ${ARCHIVE_DIR} - did build-durg-fw.sh finish?" >&2
	echo "Build archive: none found (build not finished?)" >> "${MAN}"
fi

# ---- the kit, the AI plugin and the settings
log "Copying the kit"
cp -Rp "${KITDIR}/." "${OUT}/kit/kit/"
[ -n "${AIDIR}" ] && [ -d "${AIDIR}" ] && cp -Rp "${AIDIR}" "${OUT}/kit/os-durg-ai"
if [ -f "${CONF}" ]; then
	cp -p "${CONF}" "${OUT}/kit/durg-fw.conf"
	# the settings file names key files; only the PUBLIC ones belong here
	if grep -qE '^[[:space:]]*SIGNING_PRIVKEY=[^[:space:]#]' "${CONF}"; then
		echo "NOTE: ${CONF} names SIGNING_PRIVKEY - the key file itself is NOT exported (keep it offline)" >&2
	fi
fi

# ---- the trees
EXCL=""
[ "${NO_GIT}" = "1" ] && EXCL="--exclude .git"
for _r in tools core plugins src; do
	eval _d="\${$(echo "${_r}" | tr a-z A-Z)DIR}"
	log "Packing ${_d} -> ${_r}.tar.gz"
	# shellcheck disable=SC2086
	tar -C "$(dirname "${_d}")" ${EXCL} -czf "${OUT}/${_r}.tar.gz" "$(basename "${_d}")"
done
log "Packing ${PORTSDIR} -> ports.tar.gz (without distfiles and work dirs)"
# shellcheck disable=SC2086
tar -C "$(dirname "${PORTSDIR}")" ${EXCL} --exclude "$(basename "${PORTSDIR}")/distfiles" \
	--exclude 'work' --exclude 'work-*' -czf "${OUT}/ports.tar.gz" "$(basename "${PORTSDIR}")"
if [ -d "${PORTSDIR}/distfiles" ] && [ -n "$(ls -A "${PORTSDIR}/distfiles" 2>/dev/null)" ]; then
	log "Packing distfiles (already compressed: plain tar)"
	tar -C "${PORTSDIR}" -cf "${OUT}/distfiles.tar" distfiles
else
	echo "NOTE: ${PORTSDIR}/distfiles is empty - an offline build of ports will need them (use -D)" >&2
fi

# ---- restore instructions
cat > "${OUT}/README-RESTORE.txt" <<EOF
DURG-FW source export (kit ${KIT_VER}, OPNsense ${REL})

On the offline FreeBSD 15.1 build host, as root:
  sha256 -c SHA256SUMS            # or: sha256sum -c SHA256SUMS
  for t in tools core plugins src ports; do tar -C /usr -xzf \$t.tar.gz; done
  [ -f distfiles.tar ] && tar -C /usr/ports -xf distfiles.tar

/usr/tools, /usr/core, /usr/plugins, /usr/ports and /usr/src are then the
modified DURG-FW tree exactly as built. changes/ holds every DURG-FW change:
  changes/<repo>/commits/*.patch   commits on top of the release tag
  changes/<repo>/uncommitted.diff  in-place edits
  changes/<repo>/untracked.txt     files the kit added
  changes/build-archive/           the kit's own rollback archive
kit/ holds the kit, the settings file used, and os-durg-ai (if given).

Note: build-durg-fw.sh starts with 'make update-*' (git fetch) and resets the
files it changed last time. Offline, that fetch fails; build from the restored
trees with the tools' make targets, or give the build host a local git mirror.
EOF

# ---- checksums
log "Writing SHA256SUMS"
( cd "${OUT}" && find . -type f ! -name SHA256SUMS | sort | while IFS= read -r _f; do sumf "${_f#./}"; done ) > "${OUT}/SHA256SUMS"
echo >> "${MAN}"
( cd "${OUT}" && du -sh ./*.tar* 2>/dev/null ) >> "${MAN}" || true
log "Done: ${OUT}"
cat "${MAN}"
