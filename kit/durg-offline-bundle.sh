#!/bin/sh
# -----------------------------------------------------------------------------
# durg-offline-bundle.sh - make the bundle for an OFFLINE DURG-FW build
# DURG-FW kit 2026-11-16.46 (offline mode, 2026-11-22)
#
# Run as root on a CONNECTED FreeBSD 15.1 build VM, after build-durg-fw.sh has
# completed there with the same settings file. It collects everything the
# build downloads, so that build-durg-fw.sh with OFFLINE=1 needs no internet:
#
#   git/        bare mirrors of tools, core, plugins, ports, src (branches, tags)
#   sets/       upstream packages set (and base/kernel sets with BUILD_BASE=0),
#               and the distfiles set: every port source archive, including the
#               ones the kit adds (nDPI, pkg port patch, PHP, llama-cpp)
#   mint/       the MINT package snapshot, when the build used one
#   distfiles/  /usr/ports/distfiles of this host (ports built on the host)
#   hostpkgs/   FreeBSD packages for the build host: pkg, git, gettext-tools,
#               xmlstarlet, libxml2, npm (node), php85, rsync - with dependencies;
#               Dart Sass as installed by npm
#   signatures/ Suricata, abuse.ch and ClamAV files of the last build
#   vuln.xml    pkg audit database, refreshed now
#   kit/        the kit and the settings file
#   files/      LOGO_SOURCE_DIR and the PUBLIC keys/certificates the settings
#               name, under their absolute paths (install-files.sh puts them back)
#   BUNDLE-INFO, SHA256SUMS, README-OFFLINE.txt
#
# The bundle tree is kept in WORKDIR, so the next run only fetches what changed
# (git mirrors are updated, not cloned again). The result to carry across is
# one tar file plus its .sha256.
#
# Usage: sh durg-offline-bundle.sh [options]
#   -c FILE   settings file used for the build     (default /root/durg-fw.conf)
#   -w DIR    bundle work tree (kept between runs)  (default /usr/durg-offline-work)
#   -o DIR    where the .tar goes                   (default /usr/durg-offline-out)
#   -k DIR    the kit directory              (default: this script's directory)
#   -P LIST   more host packages, space-separated (e.g. "vim tmux")
#   -d        do not run 'make distfiles' (use the distfiles set already built)
#   -T        no final .tar (leave the bundle tree in WORKDIR only)
#   -h        help
#
# On the OFFLINE build host:
#   sha256 -c "$(cat durg-offline-*.tar.sha256 | cut -d' ' -f1)" durg-offline-*.tar
#   mkdir -p /usr/durg-offline && tar -C /usr/durg-offline -xf durg-offline-*.tar
#   sh /usr/durg-offline/install-files.sh      # logos, public keys, kit, settings
#   then in /root/durg-fw.conf:  OFFLINE=1  (OFFLINE_DIR=/usr/durg-offline)
#   sh build-durg-fw.sh
#
# Never in the bundle: private keys (SIGNING_PRIVKEY and any file holding
# "PRIVATE KEY"), the abuse.ch token, passwords other than what the settings
# file itself holds - check the settings file before you carry it.
# -----------------------------------------------------------------------------
set -eu
KIT_VERSION="2026-11-16.46"
BUNDLE_FORMAT="durg-offline/1"

CONF="/root/durg-fw.conf"
WORK="/usr/durg-offline-work"
OUTDIR="/usr/durg-offline-out"
KITDIR="$(cd "$(dirname "$0")" && pwd)"
EXTRA_PKGS=""
RUN_DISTFILES=1
MAKE_TAR=1

# the kit's fixed tree locations (overridable for testing only)
: "${TOOLSDIR=/usr/tools}"
: "${COREDIR=/usr/core}"
: "${PLUGINSDIR=/usr/plugins}"
: "${PORTSDIR=/usr/ports}"
: "${SRCDIR=/usr/src}"
: "${DURG_BUNDLE_TEST=0}"     # 1 = test harness: no root/FreeBSD checks, no pkg/make calls

usage() { sed -n '2,52p' "$0" | sed 's/^# \{0,1\}//'; }
log()  { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
warn() { printf '[%s] WARNING: %s\n' "$(date '+%H:%M:%S')" "$*" >&2; }
die()  { printf '[%s] ERROR: %s\n' "$(date '+%H:%M:%S')" "$*" >&2; exit 1; }
step() { printf '\n======== %s ========\n' "$*"; }

while getopts "c:w:o:k:P:dTh" _o; do
	case "${_o}" in
	c) CONF="${OPTARG}" ;;
	w) WORK="${OPTARG}" ;;
	o) OUTDIR="${OPTARG}" ;;
	k) KITDIR="${OPTARG}" ;;
	P) EXTRA_PKGS="${OPTARG}" ;;
	d) RUN_DISTFILES=0 ;;
	T) MAKE_TAR=0 ;;
	h) usage; exit 0 ;;
	*) usage; exit 2 ;;
	esac
done
for _p in "${WORK}" "${OUTDIR}"; do
	case "${_p}" in /?*) ;; *) die "paths must be absolute: ${_p}" ;; esac
done

# ---- checksum helper: FreeBSD sha256 -q, else sha256sum
if command -v sha256 >/dev/null 2>&1; then
	sum1() { sha256 -q "$1"; }
else
	sum1() { sha256sum "$1" | cut -d' ' -f1; }
fi

# ---- host checks
if [ "${DURG_BUNDLE_TEST}" != "1" ]; then
	[ "$(id -u)" = "0" ] || die "run as root"
	[ "$(uname -s)" = "FreeBSD" ] || die "run on the FreeBSD build VM"
fi
command -v git >/dev/null 2>&1 || die "git not found"
[ -f "${KITDIR}/build-durg-fw.sh" ] || die "no build-durg-fw.sh in ${KITDIR} (use -k)"
_kv="$(sed -n 's/^DURG_KIT_VERSION="\(.*\)"$/\1/p' "${KITDIR}/build-durg-fw.sh" | head -n 1)"
[ "${_kv}" = "${KIT_VERSION}" ] || die "${KITDIR}/build-durg-fw.sh is kit ${_kv:-unknown}, this script is ${KIT_VERSION}"
grep -q 'OFFLINE_DIR' "${KITDIR}/build-durg-fw.sh" || die "${KITDIR}/build-durg-fw.sh has no offline mode - use the build script from this kit"
[ -f "${CONF}" ] || die "settings file ${CONF} not found (-c)"
for _d in "${TOOLSDIR}" "${COREDIR}" "${PLUGINSDIR}" "${PORTSDIR}" "${SRCDIR}"; do
	[ -d "${_d}/.git" ] || die "${_d} is not a git tree - run build-durg-fw.sh on this host first"
done

# ---- settings: read in a subshell (the file is shell); defaults as in the kit
_settings="$(
	# shellcheck disable=SC1090
	. "${CONF}" >/dev/null 2>&1
	printf 'OPN_RELEASE=%s\n' "${OPN_RELEASE:-26.7.4}"
	printf 'CACHE_DIR=%s\n' "${CACHE_DIR:-/var/cache/durg-fw}"
	printf 'BUILD_BASE=%s\n' "${BUILD_BASE:-1}"
	printf 'PACKAGES_SOURCE=%s\n' "${PACKAGES_SOURCE:-auto}"
	printf 'LOGO_SOURCE_DIR=%s\n' "${LOGO_SOURCE_DIR:-}"
	printf 'PUBFILES=%s\n' "${SIGNING_PUBKEY:-} ${CMS_ENROLL_CERT:-} ${AI_MODEL_SIGNING_PUBKEY:-} ${AI_PLUGIN_SRC:-}"
	printf 'PRIVFILES=%s\n' "${SIGNING_PRIVKEY:-} ${ABUSE_CH_TOKEN_FILE:-}"
)"
cfg() { printf '%s\n' "${_settings}" | sed -n "s/^$1=//p" | head -n 1; }
OPN_RELEASE="$(cfg OPN_RELEASE)"
CACHE_DIR="$(cfg CACHE_DIR)"
BUILD_BASE="$(cfg BUILD_BASE)"
LOGO_SOURCE_DIR="$(cfg LOGO_SOURCE_DIR)"
ARCH="$(uname -p 2>/dev/null || uname -m)"
[ "${ARCH}" != "x86_64" ] || ARCH="amd64"

log "Bundle for OPNsense ${OPN_RELEASE} / kit ${KIT_VERSION} in ${WORK}"
mkdir -p "${WORK}" "${OUTDIR}"
_free_kb="$(df -k "${WORK}" | awk 'NR==2{print $4}')"
log "Free space in ${WORK}: $((_free_kb / 1048576)) GB (a first bundle takes roughly 15-30 GB, the tar as much again)"

# apply_distinfo_overrides FILE - the kit's distinfo-overrides.txt (see there):
# applied only while a port still lists the old values; changed distinfo files
# are listed in DO_RESTORE and put back after the distfiles step.
DO_RESTORE=""
apply_distinfo_overrides()
{
	[ -f "$1" ] || { warn "$1 not found - no distinfo overrides applied"; return 0; }
	while read -r _do_port _do_name _do_osz _do_osha _do_nsz _do_nsha _do_ev; do
		case "${_do_port}" in ''|'#'*) continue ;; esac
		_do_di="${PORTSDIR}/${_do_port}/distinfo"
		[ -f "${_do_di}" ] || continue
		_do_cur="$(awk -v f="(${_do_name})" '$1=="SHA256" && $2==f {print $4}' "${_do_di}")"
		[ "${_do_cur}" = "${_do_nsha}" ] && continue
		if [ "${_do_cur}" != "${_do_osha}" ]; then
			log "distinfo override for ${_do_name} not applied: ${_do_port} lists ${_do_cur:-no such file}"
			continue
		fi
		sed -i '' -e "s#^SHA256 (${_do_name}) = .*#SHA256 (${_do_name}) = ${_do_nsha}#" \
			-e "s#^SIZE (${_do_name}) = .*#SIZE (${_do_name}) = ${_do_nsz}#" "${_do_di}"
		DO_RESTORE="${DO_RESTORE} ${_do_port}/distinfo"
		log "distinfo override: ${_do_port} ${_do_name} ${_do_osz} -> ${_do_nsz} bytes (${_do_ev})"
	done < "$1"
}

# pkg_patch_refresh PORT DISTDIR - fetch PORT's <40-hex>.patch PATCHFILES into
# DISTDIR when missing or not matching distinfo; accept a changed patch only if
# it starts "From <commit>" for the commit in its name, then update distinfo.
pkg_patch_refresh()
{
	_pp_port="$1"; _pp_dist="$2"
	[ -f "${_pp_port}/distinfo" ] || return 0
	_pp_site="$(make -C "${_pp_port}" -V PATCH_SITES 2>/dev/null | awk '{print $1}' || true)"
	_pp_files="$(make -C "${_pp_port}" -V PATCHFILES 2>/dev/null | tr ' ' '\n' | sed 's/:.*//' | grep -E '^[0-9a-f]{40}\.patch$' || true)"
	[ -n "${_pp_site}" ] && [ -n "${_pp_files}" ] || return 0
	for _pf in ${_pp_files}; do
		_pshaw="$(awk -v f="(${_pf})" '$1=="SHA256" && $2==f {print $4}' "${_pp_port}/distinfo")"
		if [ ! -f "${_pp_dist}/${_pf}" ]; then
			fetch -q -o "${_pp_dist}/${_pf}" "${_pp_site}${_pf}" 2>/dev/null \
				|| { rm -f "${_pp_dist}/${_pf}"; warn "could not fetch ${_pp_site}${_pf}"; continue; }
		fi
		[ "$(sum1 "${_pp_dist}/${_pf}")" = "${_pshaw}" ] && continue
		if [ "$(head -c 46 "${_pp_dist}/${_pf}")" != "From ${_pf%.patch} " ]; then
			rm -f "${_pp_dist}/${_pf}"
			die "${_pf} is not the patch for commit ${_pf%.patch} - not accepting it"
		fi
		_pnsz="$(wc -c < "${_pp_dist}/${_pf}" | tr -d ' ')"; _pnsha="$(sum1 "${_pp_dist}/${_pf}")"
		warn "${_pf}: GitHub now serves ${_pnsz} bytes; distinfo of ${_pp_port##*/ports/} updated (sha256 ${_pnsha})"
		sed -i '' -e "s#^SHA256 (${_pf}) = .*#SHA256 (${_pf}) = ${_pnsha}#" -e "s#^SIZE (${_pf}) = .*#SIZE (${_pf}) = ${_pnsz}#" "${_pp_port}/distinfo"
	done
}

# =============================================================================
step "Git mirrors"
# Bare clones with branches and tags only (a GitHub --mirror also drags in
# every pull-request ref). Updated in place on later runs.
mkdir -p "${WORK}/git"
: > "${WORK}/git/remotes.txt.new"
for _r in tools core plugins ports src; do
	eval _d="\${$(echo "${_r}" | tr 'a-z' 'A-Z')DIR}"
	_url="$(git -C "${_d}" config --get remote.origin.url 2>/dev/null || true)"
	case "${_url}" in
	https://*|http://*) ;;
	file://*|/*) die "${_d}: origin is ${_url} - this host already builds from local mirrors; make the bundle on the connected build VM" ;;
	*) die "${_d}: cannot read the origin URL" ;;
	esac
	_m="${WORK}/git/${_r}"
	if [ ! -d "${_m}" ]; then
		log "${_r}: cloning ${_url} (first run: this is the big download)"
		git init -q --bare "${_m}"
		git -C "${_m}" remote add origin "${_url}"
		git -C "${_m}" config --replace-all remote.origin.fetch '+refs/heads/*:refs/heads/*'
		git -C "${_m}" config --add remote.origin.fetch '+refs/tags/*:refs/tags/*'
		git -C "${_m}" config uploadpack.allowFilter true
		git -C "${_m}" config uploadpack.allowAnySHA1InWant true
	else
		log "${_r}: updating the mirror from ${_url}"
		git -C "${_m}" remote set-url origin "${_url}"
	fi
	git -C "${_m}" fetch -q --prune --prune-tags origin || die "git fetch failed for ${_url}"
	# the commit the build used must be in the mirror (the kit pins to tags/heads)
	_used="$(git -C "${_d}" rev-parse HEAD)"
	if [ "${_r}" = "core" ] || [ "${_r}" = "src" ]; then
		# core and src carry the kit's own commit: check the upstream base instead
		_used="$(git -C "${_d}" describe --tags --abbrev=0 2>/dev/null || echo "")"
		[ -z "${_used}" ] || git -C "${_m}" rev-parse -q --verify "refs/tags/${_used}" >/dev/null \
			|| warn "${_r}: tag ${_used} is not in the mirror"
	elif ! git -C "${_m}" cat-file -e "${_used}^{commit}" 2>/dev/null; then
		warn "${_r}: the commit this host built from (${_used}) is not in the mirror"
	fi
	git -C "${_m}" rev-parse -q --verify "refs/tags/${OPN_RELEASE}" >/dev/null \
		&& log "  tag ${OPN_RELEASE}: present" || log "  tag ${OPN_RELEASE}: none (the build uses the branch head, as online)"
	git -C "${_m}" gc -q --auto || true
	printf '%s %s\n' "${_r}" "${_url}" >> "${WORK}/git/remotes.txt.new"
done
mv -f "${WORK}/git/remotes.txt.new" "${WORK}/git/remotes.txt"

# =============================================================================
step "Sets"
rm -rf "${WORK}/sets"
mkdir -p "${WORK}/sets"
# SETSDIR as the tools report it, else the usual place
SETSDIR="${SETSDIR:-$(make -C "${TOOLSDIR}" -V SETSDIR 2>/dev/null || true)}"
case "${SETSDIR}" in /*) ;; *) SETSDIR="$(ls -1d /usr/local/opnsense/build/*/"${ARCH}"/sets 2>/dev/null | tail -n 1 || true)" ;; esac
log "SETSDIR: ${SETSDIR:-not found}"
_n=0
for _f in "${CACHE_DIR}"/sets/packages-*; do
	[ -f "${_f}" ] || continue
	cp -p "${_f}" "${WORK}/sets/"; _n=$((_n + 1))
done
log "Upstream packages set files: ${_n}"
if [ "${BUILD_BASE}" != "1" ] && [ -n "${SETSDIR}" ]; then
	for _set in base kernel; do
		_got=0
		for _f in "${SETSDIR}/${_set}-"*"-${ARCH}.txz"*; do
			[ -f "${_f}" ] || continue
			cp -p "${_f}" "${WORK}/sets/"; _got=1
		done
		[ "${_got}" = "1" ] || warn "BUILD_BASE=0 but no ${_set} set in ${SETSDIR}"
	done
fi
# distfiles set: every port source archive, after the kit's edits to the ports
# tree, plus whatever this host fetched itself (pkg patch, nDPI)
# The tools' distfiles step empties ${PORTSDIR}/distfiles (setup_stage), so keep
# this host's own archives (pkg patch, installer, nDPI) aside first.
_hostdist="${WORK}/.hostdist"
rm -rf "${_hostdist}"
mkdir -p "${_hostdist}"
[ -d "${PORTSDIR}/distfiles" ] && cp -Rp "${PORTSDIR}/distfiles/." "${_hostdist}/"
# kit 125: the build fetches host-side sources into ${CACHE_DIR}/host-distfiles (not /usr/ports)
[ -d "${CACHE_DIR}/host-distfiles" ] && cp -Rp "${CACHE_DIR}/host-distfiles/." "${_hostdist}/"
if [ "${RUN_DISTFILES}" = "1" ] && [ "${DURG_BUNDLE_TEST}" != "1" ]; then
	# GitHub regenerates commit patches, so a patch in distinfo can change size
	# although the commit is the same (pkg port: "expected 2827, actual 2831").
	# The chroot sees ${PORTSDIR} through unionfs: refresh such a patch and its
	# distinfo entry here, with the same checks build-durg-fw.sh uses.
	apply_distinfo_overrides "${KITDIR}/distinfo-overrides.txt"
	pkg_patch_refresh "${PORTSDIR}/ports-mgmt/pkg" "${_hostdist}"
	log "make distfiles (fetches every port source archive; long)"
	(cd "${TOOLSDIR}" && make distfiles) || warn "make distfiles failed - the bundle gets only the archives already present"
	# the ports tree stays as the build left it: distinfo edits made here are undone
	if [ -d "${PORTSDIR}/.git" ]; then
		for _r in ${DO_RESTORE} ports-mgmt/pkg/distinfo; do
			git -C "${PORTSDIR}" checkout -q -- "${_r}" 2>/dev/null || true
		done
	fi
fi
mkdir -p "${PORTSDIR}/distfiles"
for _f in "${_hostdist}"/*; do
	[ -e "${_f}" ] || continue
	[ -e "${PORTSDIR}/distfiles/${_f##*/}" ] || cp -Rp "${_f}" "${PORTSDIR}/distfiles/"
done
_ds="$(ls -t "${SETSDIR}"/distfiles-*.tar 2>/dev/null | head -n 1 || true)"
_dtmp="${WORK}/.distfiles-merge"
rm -rf "${_dtmp}"
mkdir -p "${_dtmp}/distfiles"
if [ -n "${_ds}" ]; then
	tar -C "${_dtmp}" -xf "${_ds}"
	_dname="${_ds##*/}"
else
	warn "no distfiles set in ${SETSDIR} - making one from ${PORTSDIR}/distfiles only"
	_dname="distfiles-${OPN_RELEASE}.tar"
fi
_add=0
for _f in "${PORTSDIR}"/distfiles/* "${_hostdist}"/* "${CACHE_DIR}"/ndpi/*.tar.gz; do
	[ -e "${_f}" ] || continue
	if [ ! -e "${_dtmp}/distfiles/${_f##*/}" ]; then
		cp -Rp "${_f}" "${_dtmp}/distfiles/"; _add=$((_add + 1))
	fi
done
tar -C "${_dtmp}" -cf "${WORK}/sets/${_dname}" distfiles
rm -rf "${_dtmp}" "${_hostdist}"
log "Distfiles set ${_dname}: $(tar -tf "${WORK}/sets/${_dname}" | grep -c '[^/]$') files (${_add} added from this host)"

# =============================================================================
step "MINT snapshot and host distfiles"
rm -rf "${WORK}/mint" "${WORK}/distfiles"
if [ -n "$(ls -A "${CACHE_DIR}/mint/${OPN_RELEASE}/latest" 2>/dev/null)" ]; then
	mkdir -p "${WORK}/mint/${OPN_RELEASE}"
	cp -Rp "${CACHE_DIR}/mint/${OPN_RELEASE}/latest" "${WORK}/mint/${OPN_RELEASE}/"
	log "MINT ${OPN_RELEASE}: included"
else
	log "MINT ${OPN_RELEASE}: none in ${CACHE_DIR}/mint (the build used a packages set)"
fi
mkdir -p "${WORK}/distfiles"
if [ -d "${PORTSDIR}/distfiles" ]; then
	cp -Rp "${PORTSDIR}/distfiles/." "${WORK}/distfiles/"
fi
[ -d "${CACHE_DIR}/host-distfiles" ] && cp -Rp "${CACHE_DIR}/host-distfiles/." "${WORK}/distfiles/"
log "Host distfiles: $(find "${WORK}/distfiles" -type f | wc -l | tr -d ' ') files"
[ -n "$(ls -A "${WORK}/sets" 2>/dev/null)" ] || warn "the bundle holds no sets at all"

# =============================================================================
step "Signatures and vulnerability database"
rm -rf "${WORK}/signatures"
mkdir -p "${WORK}/signatures"
_sigepoch=""
if [ -n "$(ls -A "${CACHE_DIR}/sigbundle/raw" 2>/dev/null)" ]; then
	cp -p "${CACHE_DIR}/sigbundle/raw/"* "${WORK}/signatures/"
	_sigepoch="$(stat -f %m "${CACHE_DIR}/sigbundle/raw" 2>/dev/null || true)"
	case "${_sigepoch}" in ''|*[!0-9]*) _sigepoch="$(stat -c %Y "${CACHE_DIR}/sigbundle/raw" 2>/dev/null || true)" ;; esac
	log "Signatures from the last build: $(ls "${WORK}/signatures" | wc -l | tr -d ' ') files"
else
	warn "no ${CACHE_DIR}/sigbundle/raw - the offline build needs BUNDLE_SIGNATURES=0 or its own SIGNATURE_SRC_DIR"
fi

# =============================================================================
step "Host packages"
# The kit leaves OPNsense's pkg on this host; FreeBSD's pkg is put back first
# (as the kit itself does before installing host tools; the next build
# aligns it again). The offline host is a fresh FreeBSD 15.1 that needs these.
HOST_PKGS="pkg git rsync gettext-tools xmlstarlet libxml2 npm php85 ${EXTRA_PKGS}"
rm -rf "${WORK}/hostpkgs"
mkdir -p "${WORK}/hostpkgs/All"
: > "${WORK}/hostpkgs/map.txt"
if [ "${DURG_BUNDLE_TEST}" != "1" ]; then
	env ASSUME_ALWAYS_YES=yes /usr/sbin/pkg bootstrap -f -y >/dev/null
	env ASSUME_ALWAYS_YES=yes /usr/local/sbin/pkg-static update -f -q
	_ft="${WORK}/.pkgfetch"
	rm -rf "${_ft}"
	# shellcheck disable=SC2086
	env ASSUME_ALWAYS_YES=yes /usr/local/sbin/pkg-static fetch -q -y -d -o "${_ft}" ${HOST_PKGS} \
		|| die "pkg fetch failed for: ${HOST_PKGS}"
	# flat All/<name>-<version>.pkg: pkg add finds dependencies by that name
	find "${_ft}" -type f -name '*.pkg' | while IFS= read -r _f; do
		_nv="$(/usr/local/sbin/pkg-static query -F "${_f}" '%n-%v')"
		cp -p "${_f}" "${WORK}/hostpkgs/All/${_nv}.pkg"
	done
	rm -rf "${_ft}"
	for _p in ${HOST_PKGS}; do
		_nv="$(/usr/local/sbin/pkg-static rquery '%n-%v' "${_p}" | head -n 1)"
		[ -f "${WORK}/hostpkgs/All/${_nv}.pkg" ] || die "host package ${_p} (${_nv}) was not fetched"
		printf '%s %s\n' "${_p}" "${_nv}.pkg" >> "${WORK}/hostpkgs/map.txt"
	done
	log "Host packages: $(ls "${WORK}/hostpkgs/All" | wc -l | tr -d ' ') files for: ${HOST_PKGS}"
	# vuln.xml now, with FreeBSD's pkg
	if /usr/local/sbin/pkg-static audit -F -q >/dev/null 2>&1 || [ -s /var/db/pkg/vuln.xml ]; then
		cp -p /var/db/pkg/vuln.xml "${WORK}/vuln.xml" && log "vuln.xml: $(date -r "$(stat -f %m "${WORK}/vuln.xml")" '+%Y-%m-%d')"
	else
		warn "could not refresh vuln.xml - the offline build's vulnerability report will say 'no database'"
	fi
fi
if [ -d /usr/local/lib/node_modules/sass ]; then
	tar -C /usr/local/lib/node_modules -czf "${WORK}/hostpkgs/sass.tar.gz" sass
	readlink /usr/local/bin/sass > "${WORK}/hostpkgs/sass.link" 2>/dev/null || echo "../lib/node_modules/sass/sass.js" > "${WORK}/hostpkgs/sass.link"
	log "Dart Sass: $(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' /usr/local/lib/node_modules/sass/package.json | head -n 1)"
else
	warn "no Dart Sass in /usr/local/lib/node_modules - the offline build cannot compile the theme"
fi

# =============================================================================
step "Kit, settings, logos and public keys"
rm -rf "${WORK}/kit" "${WORK}/files"
mkdir -p "${WORK}/kit" "${WORK}/files"
cp -Rp "${KITDIR}/." "${WORK}/kit/"
cp -p "${CONF}" "${WORK}/kit/durg-fw.conf"
grep -qE '^[[:space:]]*OFFLINE=' "${WORK}/kit/durg-fw.conf" \
	|| printf '\n# added by durg-offline-bundle.sh: build from the bundle\nOFFLINE=1\nOFFLINE_DIR=/usr/durg-offline\n' >> "${WORK}/kit/durg-fw.conf"
_private="$(cfg PRIVFILES)"
copy_public() {
	# copy_public PATH: a file or directory, under files/<absolute path>
	_src="$1"
	case "${_src}" in /*) ;; *) return 0 ;; esac
	[ -e "${_src}" ] || { warn "named in the settings but missing: ${_src}"; return 0; }
	for _pv in ${_private}; do
		[ "${_pv}" != "${_src}" ] || { warn "not bundled (private): ${_src}"; return 0; }
	done
	mkdir -p "${WORK}/files$(dirname "${_src}")"
	cp -Rp "${_src}" "${WORK}/files$(dirname "${_src}")/"
}
[ -n "${LOGO_SOURCE_DIR}" ] && copy_public "${LOGO_SOURCE_DIR}"
for _pf in $(cfg PUBFILES); do copy_public "${_pf}"; done
# never a private key, wherever it came from
_leak="$(grep -rlE -- '-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----' "${WORK}/files" "${WORK}/kit" 2>/dev/null | grep -vE '\.(sh|php|md|sample)$' || true)"
if [ -n "${_leak}" ]; then
	printf '%s\n' "${_leak}" | while IFS= read -r _f; do rm -f "${_f}"; warn "removed from the bundle (holds a private key): ${_f#${WORK}/}"; done
fi
cat > "${WORK}/install-files.sh" <<'EOF'
#!/bin/sh
# Put the bundle's logos, public keys and kit in place on the offline build
# host. Existing files are left alone (shown as "kept").
set -eu
B="$(cd "$(dirname "$0")" && pwd)"
cd "${B}/files"
find . -type f | while IFS= read -r f; do
	t="/${f#./}"
	if [ -e "${t}" ]; then echo "kept     ${t}"; continue; fi
	mkdir -p "$(dirname "${t}")"
	cp -p "${f}" "${t}" && echo "copied   ${t}"
done
mkdir -p /root/durg-fw-kit
cp -Rp "${B}/kit/." /root/durg-fw-kit/
if [ -e /root/durg-fw.conf ]; then
	echo "kept     /root/durg-fw.conf (the bundle's copy is ${B}/kit/durg-fw.conf)"
else
	cp -p "${B}/kit/durg-fw.conf" /root/durg-fw.conf && echo "copied   /root/durg-fw.conf (OFFLINE=1)"
fi
echo "Kit in /root/durg-fw-kit. Build: cd /root/durg-fw-kit && sh build-durg-fw.sh"
EOF
chmod 0755 "${WORK}/install-files.sh"

cat > "${WORK}/README-OFFLINE.txt" <<EOF
DURG-FW offline build bundle - OPNsense ${OPN_RELEASE}, kit ${KIT_VERSION}

1. Check and unpack (as root, on a FreeBSD 15.1 amd64 build host):
     mkdir -p /usr/durg-offline && tar -C /usr/durg-offline -xf durg-offline-*.tar
2. Logos, public keys, kit and settings into place:
     sh /usr/durg-offline/install-files.sh
3. In /root/durg-fw.conf: OFFLINE=1 and OFFLINE_DIR=/usr/durg-offline
   (added to the bundled copy already).
4. Build:  cd /root/durg-fw-kit && sh build-durg-fw.sh
   The build checks every bundle file against SHA256SUMS first
   (OFFLINE_VERIFY=0 skips that on a re-run).

Signatures date from the last online build (see BUNDLE-INFO); make a new
bundle when they are too old to ship.
EOF

# =============================================================================
step "BUNDLE-INFO and SHA256SUMS"
{
	echo "format=${BUNDLE_FORMAT}"
	echo "kit=${KIT_VERSION}"
	echo "release=${OPN_RELEASE}"
	echo "arch=${ARCH}"
	echo "freebsd=$(uname -r)"
	echo "host=$(hostname)"
	echo "created=$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
	echo "build_base=${BUILD_BASE}"
	echo "packages_source=$(cfg PACKAGES_SOURCE)"
	echo "signatures_epoch=${_sigepoch}"
	[ -z "${_sigepoch}" ] || echo "signatures_date=$(date -u -r "${_sigepoch}" '+%Y-%m-%d' 2>/dev/null || date -u -d "@${_sigepoch}" '+%Y-%m-%d')"
	for _r in tools core plugins ports src; do
		eval _d="\${$(echo "${_r}" | tr 'a-z' 'A-Z')DIR}"
		echo "built_${_r}=$(git -C "${_d}" describe --tags --always 2>/dev/null || echo unknown)"
	done
} > "${WORK}/BUNDLE-INFO"
( cd "${WORK}" && find . -type f ! -name SHA256SUMS ! -path './.*' | sed 's|^\./||' | sort | while IFS= read -r _f; do
	printf '%s  %s\n' "$(sum1 "${_f}")" "${_f}"
done ) > "${WORK}/SHA256SUMS"
log "SHA256SUMS: $(wc -l < "${WORK}/SHA256SUMS" | tr -d ' ') files; bundle size $(du -sh "${WORK}" | cut -f1)"

if [ "${MAKE_TAR}" = "1" ]; then
	step "Packing"
	_tar="${OUTDIR}/durg-offline-${OPN_RELEASE}-$(date +%Y%m%d-%H%M).tar"
	# uncompressed: git packs, sets and distfiles are compressed already
	# './.?*' and not './.*': bsdtar matches './.*' against the top entry './'
	# itself and the archive comes out empty
	tar -C "${WORK}" --exclude './.?*' -cf "${_tar}" .
	[ "$(tar -tf "${_tar}" | grep -c '^./SHA256SUMS$')" = "1" ] || die "${_tar} is incomplete (no SHA256SUMS inside)"
	printf '%s  %s\n' "$(sum1 "${_tar}")" "${_tar##*/}" > "${_tar}.sha256"
	log "Carry these two files to the offline build host:"
	log "  ${_tar} ($(du -h "${_tar}" | cut -f1))"
	log "  ${_tar}.sha256"
fi
log "Done"
