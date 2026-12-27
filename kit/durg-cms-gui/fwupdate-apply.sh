#!/bin/sh
# DURG-FW kit .56: install an OFFLINE FIRMWARE UPDATE PACK (durg-updatepack.sh) that DURG-CMS uploaded through
# api/durgcms/fwupdate (configd "durgcms fwupdate apply ID REBOOT FORCE", started detached by the finish call),
# or one copied to the unit by hand (configd "durgcms fwupdate apply-local /path/pack.tar").
#
# Checks, in this order, before anything is changed:
#   1. the tar holds only UPDATE-INFO, SHA256SUMS[.sig] and sets/{base,kernel,packages}-*.{txz,tar}[.sig],
#      plain files and directories, no links, absolute or ".." paths
#   2. SHA256SUMS.sig with /usr/local/etc/durg/update-signing.pub, when that key is installed (then REQUIRED);
#      checked on the two small files BEFORE the multi-GB sets are unpacked
#   3. every file against SHA256SUMS; an unlisted file is refused
#   4. UPDATE-INFO: product DURG-FW, the unit's architecture and FreeBSD major, a core release NEWER than the
#      installed one (the same release only with FORCE=1; an older one never)
#   5. free disk space
# Then durgfw-update -u -f -l <sets> stages the upgrade exactly as an online one: every set signature is verified
# against the repository fingerprints the unit trusts, kernel and base are installed, the packages follow after
# the reboot. REBOOT=1 reboots at once; otherwise the upgrade completes at the next reboot.
# The result stays in the upload directory for api/durgcms/fwupdate/status.

PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
ROOTDIR="${DURG_FWUPDATE_ROOT:-/var/db/durg-fwupdate}"          # overrides for tests only; configd passes no environment
PUB="${DURG_UPDATE_PUB:-/usr/local/etc/durg/update-signing.pub}"

log() { logger -t durg-fwupdate -p daemon.notice "$*" 2>/dev/null; echo "fwupdate: $*"; }
finish() {   # rc message
	echo "fwupdate: $2"
	rm -f "${d}/pack.tar" "${d}/state"
	[ "$1" -eq 0 ] || rm -rf "${d}/x"
	echo "$1" > "${d}/rc.tmp" && mv "${d}/rc.tmp" "${d}/rc"
	logger -t durg-fwupdate -p daemon.notice "pack ${id}: $2 (exit $1)" 2>/dev/null
	exit "$1"
}

# kit 138/139 (TR-137-01 F3): the unpacked sets of an installed pack stayed in its directory (3.4 GB each), so a 30 GB
# unit refused its fourth update. prune_done drops the sets (x/) and the upload (pack.tar) of every pack whose release
# is installed (or older) and that is not in progress; the result files stay for the status of DURG-CMS.
# Called before each new pack is unpacked and at every boot (rc.syshook.d/start/93-durg-fwprune: --prune).
prune_done() {
	_cur="$(pkg-static query %v durg-fw 2>/dev/null)"
	[ -n "${_cur}" ] || return 0
	for _o in "${ROOTDIR}"/*; do
		[ -d "${_o}" ] || continue
		[ "${_o}" = "${d:-}" ] && continue
		# in progress: "state" is written when the upload starts and removed by finish(); the reboot path exits
		# without finish(), so a pack installed with a reboot keeps "state" - its "rc" result marks it as done
		# (kit 139, TR-138-01: 138 skipped every rebooted pack)
		[ -f "${_o}/state" ] && [ ! -f "${_o}/rc" ] && continue
		# an upload in progress has meta.json and pack.tar but no state, target or rc yet: keep it (kit 141,
		# TR-140-01 F5: the boot hook removed a pack that DURG-CMS was uploading while the unit was starting).
		# Abandoned uploads are purged by the API after 2 hours (FwupdateController STALE).
		[ -f "${_o}/meta.json" ] && [ ! -f "${_o}/rc" ] && [ ! -f "${_o}/state" ] && continue
		[ -d "${_o}/x" ] || [ -f "${_o}/pack.tar" ] || continue
		_t="$(cat "${_o}/target" 2>/dev/null)"
		if [ -z "${_t}" ] || [ "$(pkg-static version -t "${_t}" "${_cur}")" != ">" ]; then
			rm -rf "${_o:?}/x" "${_o:?}/pack.tar"
			logger -t durg-fwupdate -p daemon.notice "pack $(basename "${_o}"): unpacked sets removed (release ${_t:-unknown} installed or superseded by ${_cur})" 2>/dev/null
		fi
	done
}

if [ "${1:-}" = "--prune" ]; then      # boot hook and DURG-CMS: drop the sets of completed updates
	prune_done; exit 0
fi
if [ "${1:-}" = "--clean" ]; then      # configd "durgcms fwupdate clean ID": delete one upload/result directory
	c="${2:-}"; case "${c}" in ''|*[!0-9a-f]*) exit 2 ;; esac; [ "${#c}" -eq 32 ] || exit 2
	rm -rf "${ROOTDIR:?}/${c}"; exit 0
fi
if [ "${1:-}" = "--local" ]; then
	src="${2:-}"; [ -f "${src}" ] || { echo "fwupdate: no such pack ${src}" >&2; exit 2; }
	id="$(openssl rand -hex 16)"; REBOOT="${3:-0}"; FORCE="${4:-0}"
	mkdir -p "${ROOTDIR}/${id}" && chmod 700 "${ROOTDIR}" "${ROOTDIR}/${id}" && cp "${src}" "${ROOTDIR}/${id}/pack.tar" || exit 2
else
	id="${1:-}"; REBOOT="${2:-0}"; FORCE="${3:-0}"
fi
case "${id}" in ''|*[!0-9a-f]*) echo "fwupdate: bad id" >&2; exit 2 ;; esac
[ "${#id}" -eq 32 ] || { echo "fwupdate: bad id" >&2; exit 2; }
case "${REBOOT}${FORCE}" in [01][01]) ;; *) echo "fwupdate: bad flags" >&2; exit 2 ;; esac
d="${ROOTDIR}/${id}"
[ -f "${d}/pack.tar" ] || { echo "fwupdate: no pack for ${id}" >&2; exit 2; }
prune_done                              # kit 138: room for this pack - drop the sets of completed updates
exec > "${d}/result.txt" 2>&1

# ---- 1. the archive itself
tar -tf "${d}/pack.tar" > "${d}/list" 2>/dev/null || finish 1 "not a readable tar"
tar -tvf "${d}/pack.tar" 2>/dev/null | cut -c1 | grep -qvE '^[-d]$' && finish 1 "the pack holds links or special files - refused"
if grep -vE '^(\./|(\./)?(UPDATE-INFO|SHA256SUMS|SHA256SUMS\.sig|sets/?|sets/(base|kernel)-[0-9A-Za-z._-]+\.txz(\.sig)?|sets/packages-[0-9A-Za-z._-]+\.tar(\.sig)?))$' "${d}/list" | grep -q .; then
	finish 1 "the pack holds unexpected files: $(grep -vE '^(\./)?(UPDATE-INFO|SHA256SUMS|SHA256SUMS\.sig|sets/?|sets/.*)$' "${d}/list" | head -3 | tr '\n' ' ')"
fi
sed 's#^\./##' "${d}/list" | sort | uniq -d | grep -q . && finish 1 "the pack holds a name twice - refused"
_sums="$(grep -E '^(\./)?SHA256SUMS$' "${d}/list" | head -1)"
[ -n "${_sums}" ] || finish 1 "the pack has no SHA256SUMS - refused"
rm -rf "${d}/x"; mkdir "${d}/x" || finish 1 "cannot create ${d}/x"
X="${d}/x"

# ---- 2. signature of the whole pack (on SHA256SUMS + its signature only; nothing large is unpacked yet)
if [ -f "${PUB}" ]; then
	_ssig="$(grep -E '^(\./)?SHA256SUMS\.sig$' "${d}/list" | head -1)"
	[ -n "${_ssig}" ] || finish 1 "this unit requires signed update packs (SHA256SUMS.sig missing) - refused"
	tar -xf "${d}/pack.tar" -C "${X}" "${_sums}" "${_ssig}" || finish 1 "cannot read SHA256SUMS from the pack"
	openssl dgst -sha256 -verify "${PUB}" -signature "${X}/SHA256SUMS.sig" "${X}/SHA256SUMS" >/dev/null 2>&1 \
		|| finish 1 "SHA256SUMS.sig does not verify with ${PUB} - refused"
	log "pack signature verified"
else
	log "no ${PUB} on this unit: pack signature not checked (set signatures are)"
fi
tar -xf "${d}/pack.tar" -C "${X}" || finish 1 "cannot unpack the pack (disk full?)"
rm -f "${d}/pack.tar"

# ---- 3. every file
n=0
while IFS= read -r l; do
	[ -n "${l}" ] || continue
	h="${l%%  *}"; f="${l#*  }"
	case "${f}" in /*|*..*) finish 1 "bad path in SHA256SUMS: ${f}" ;; esac
	[ -f "${X}/${f}" ] || finish 1 "listed file missing: ${f}"
	[ "$(sha256 -q "${X}/${f}")" = "${h}" ] || finish 1 "${f}: checksum does not match - the pack is damaged or altered"
	n=$((n + 1))
done < "${X}/SHA256SUMS"
for f in $(cd "${X}" && find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig | sed 's#^\./##'); do
	grep -q "  ${f}\$" "${X}/SHA256SUMS" || finish 1 "${f} is not listed in SHA256SUMS - refused"
done
log "${n} files match SHA256SUMS"

# ---- 4. is this pack for this unit, and newer?
info() { sed -n "s/^$1=//p" "${X}/UPDATE-INFO" | head -1; }
[ "$(info product)" = "DURG-FW" ] || finish 1 "not a DURG-FW update pack"
[ "$(info arch)" = "$(uname -m)" ] || finish 1 "pack is for $(info arch), this unit is $(uname -m)"
[ "$(info abi | cut -d: -f2)" = "$(uname -r | cut -d. -f1)" ] || finish 1 "pack is for $(info abi), this unit runs FreeBSD $(uname -r | cut -d. -f1)"
NEW="$(info core_release)"; SETREL="$(info set_release)"
CUR="$(pkg-static query %v durg-fw 2>/dev/null)"
[ -n "${NEW}" ] && [ -n "${SETREL}" ] && [ -n "${CUR}" ] || finish 1 "cannot read the releases (pack ${NEW:-?}, unit ${CUR:-?})"
for s in base kernel; do [ -f "${X}/sets/${s}-${SETREL}-$(info arch).txz.sig" ] || finish 1 "${s} set or its signature missing"; done
[ -f "${X}/sets/packages-${SETREL}-$(info arch).tar.sig" ] || finish 1 "packages set or its signature missing"
cmp="$(pkg-static version -t "${CUR}" "${NEW}")"
case "${cmp}" in
'<') ;;
'=') [ "${FORCE}" = "1" ] || finish 1 "${NEW} is already installed (reinstall needs force)" ;;
*)   finish 1 "${NEW} is older than the installed ${CUR}; a downgrade is not done - reinstall from the image instead" ;;
esac
echo "${NEW}" > "${d}/target"
log "update ${CUR} -> ${NEW} (sets ${SETREL})"

# ---- 5. space for the staged upgrade (packages are unpacked once more)
need=$(( $(info packages_size) * 2 / 1048576 + 1024 ))
free=$(df -m /var/cache | awk 'NR==2 {print $4}')
[ "${free:-0}" -ge "${need}" ] || finish 1 "not enough disk space: ${free} MB free, ${need} MB needed"

# ---- stage it the way an online upgrade is staged (set signatures verified by durgfw-verify)
durgfw-update -u -f -l "${X}/sets" -r "${SETREL}" || finish 1 "durgfw-update failed (see durgfw-update -G)"
if [ "${REBOOT}" = "1" ]; then
	echo "rebooting" > "${d}/state.after"
	echo 0 > "${d}/rc.tmp" && mv "${d}/rc.tmp" "${d}/rc"
	log "pack ${id}: staged ${NEW}; rebooting"
	sleep 5
	/usr/local/etc/rc.reboot >/dev/null 2>&1 &
	exit 0
fi
finish 0 "staged ${NEW}; it is installed at the next reboot"
