#!/bin/sh
# DURG-FW kit .56: make an OFFLINE FIRMWARE UPDATE PACK for air-gapped units (pushed by DURG-CMS, or copied to a
# unit and installed with: configctl durgcms fwupdate apply-local /path/pack.tar).
#
#   sh durg-updatepack.sh [-s SETSDIR] [-o OUTDIR] [-k repo.key -c repo.pub] [-i update-sign.key] [-P update-sign.pub]
#   sh durg-updatepack.sh -s SIGNED-SETS -m PACKMETA [-o OUTDIR] [-P update-sign.pub]    (after durg-packsign.sh)
#
# The pack is a plain tar of:
#   UPDATE-INFO                                 product, core release, set release, ABI, sizes, created
#   sets/base-<rel>-<arch>.txz      + .sig      the signed sets of this build, exactly as the mirror serves them
#   sets/kernel-<rel>-<arch>.txz    + .sig
#   sets/packages-<rel>-<arch>.tar  + .sig
#   SHA256SUMS  [+ SHA256SUMS.sig]              every file above; SHA256SUMS.sig is the update-signing key's signature:
#                                               -i signs it here, -m takes the one durg-packsign.sh got from the signing host
#
# Trust on the unit: durgfw-update verifies every set signature against the repository fingerprints the unit
# already trusts (the same check as an online update), so a pack can only carry sets signed with YOUR repository
# key. SHA256SUMS catches damage; SHA256SUMS.sig proves the whole pack, UPDATE-INFO (the release) included.
# Units built with UPDATE_SIGN_PUBKEY REQUIRE SHA256SUMS.sig: without it, an old signed set could be presented as a
# newer release (UPDATE-INFO is what the unit's "newer only" rule reads). -P (default: UPDATE_SIGN_PUBKEY of
# /root/durg-fw.conf) checks the pack signature here before the pack is written.
#
# The repository key normally stays OFF the build host: sign the sets on the signing host first
#   durgfw-sign -k repo.key -c repo.pub <set>      (or run this script there with -k/-c)
# and keep the .sig files next to the sets. This script refuses unsigned sets.

set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
SETSDIR=""; OUTDIR="/usr/durg-releases/update-packs"; KEY=""; CERT=""; IKEY=""; META=""; UPUB=""
while getopts s:o:k:c:i:m:P:h o; do
	case "${o}" in
	s) SETSDIR="${OPTARG}" ;;
	o) OUTDIR="${OPTARG}" ;;
	k) KEY="${OPTARG}" ;;
	c) CERT="${OPTARG}" ;;
	i) IKEY="${OPTARG}" ;;
	m) META="${OPTARG}" ;;
	P) UPUB="${OPTARG}" ;;
	*) sed -n '2,27p' "$0"; exit 2 ;;
	esac
done
die() { echo "durg-updatepack: ERROR: $*" >&2; exit 1; }
say() { echo "durg-updatepack: $*"; }

if [ -z "${SETSDIR}" ]; then
	SETSDIR="$(ls -d /usr/local/opnsense/build/*/*/sets 2>/dev/null | tail -1 || true)"
fi
[ -d "${SETSDIR}" ] || die "no sets directory (use -s)"
command -v openssl >/dev/null || die "openssl not found"
{ [ -z "${KEY}" ] && [ -z "${CERT}" ]; } || { [ -r "${KEY}" ] && [ -r "${CERT}" ]; } || die "-k and -c go together and must be readable"
[ -z "${IKEY}" ] || [ -r "${IKEY}" ] || die "cannot read ${IKEY}"
if [ -n "${META}" ]; then
	[ -z "${KEY}${IKEY}" ] || die "-m (a pack signed by durg-packsign.sh) goes without -k and -i"
	for f in UPDATE-INFO SHA256SUMS SHA256SUMS.sig; do [ -s "${META}/${f}" ] || die "missing ${META}/${f}"; done
fi
if [ -z "${UPUB}" ]; then
	UPUB="$(sed -nE 's/^UPDATE_SIGN_PUBKEY="?([^" #]*)"?.*/\1/p' /root/durg-fw.conf 2>/dev/null | tail -1)"
	[ -z "${UPUB}" ] || [ -r "${UPUB}" ] || die "UPDATE_SIGN_PUBKEY ${UPUB} (durg-fw.conf) is not readable; pass -P"
fi
[ -z "${UPUB}" ] || grep -q 'PUBLIC KEY' "${UPUB}" || die "${UPUB} is not a PEM public key"
case "${KEY}" in ""|/*) ;; *) KEY="$(pwd)/${KEY}" ;; esac      # pkg repo runs the signing command elsewhere
case "${CERT}" in ""|/*) ;; *) CERT="$(pwd)/${CERT}" ;; esac

PKGS="$(ls "${SETSDIR}"/packages-*-*.tar 2>/dev/null | grep -v '\.sig$' | tail -1 || true)"
[ -n "${PKGS}" ] || die "no packages set in ${SETSDIR}"
_b="${PKGS##*/}"; _b="${_b#packages-}"; _b="${_b%.tar}"         # <rel>-<arch>
ARCH="${_b##*-}"; SETREL="${_b%-*}"
BASE="${SETSDIR}/base-${SETREL}-${ARCH}.txz"
KERN="${SETSDIR}/kernel-${SETREL}-${ARCH}.txz"
[ -f "${BASE}" ] || die "missing ${BASE}"
[ -f "${KERN}" ] || die "missing ${KERN}"

# the core package in the packages set names the release this pack installs (e.g. 26.7.4_129)
_list="$(tar -tf "${PKGS}")"                             # read the 3.6 GB index once
CORE="$(printf '%s\n' "${_list}" | sed -nE 's#^(\./)?All/durg-fw-([0-9][^/]*)\.pkg$#\2#p' | sort | tail -1)"
[ -n "${CORE}" ] || die "no durg-fw core package in ${PKGS##*/}"
ABI="FreeBSD:$(uname -r | cut -d. -f1):${ARCH}"     # the build host runs the FreeBSD major of the image
PV=""
# work directory next to the output, so the sets can be hard-linked (a mktemp in /tmp - often tmpfs - copied
# 3.6 GB of packages into memory, and build 129 took 45 minutes)
mkdir -p "${OUTDIR}"
_m="$(mktemp -d "${OUTDIR}/.durg-updatepack.XXXXXX")"; trap 'rm -rf "${_m}"' EXIT
_cp="$(printf '%s\n' "${_list}" | grep -E "All/durg-fw-${CORE}\.pkg$" | head -1)"
if tar -xf "${PKGS}" -C "${_m}" "${_cp}" 2>/dev/null && tar -xf "${_m}/${_cp}" -C "${_m}" +MANIFEST 2>/dev/null; then
	# +MANIFEST is one long JSON line: a leading ".*" in sed backtracks for 40+ minutes on it; grep -o is instant
	PV="$(grep -oE '"product_version" *: *"[^"]+"' "${_m}/+MANIFEST" | head -1 | sed -E 's/.*"([^"]+)"$/\1/')"
fi

W="${_m}/pack"; mkdir -p "${W}/sets"
# The package catalogue inside the packages set must be signed with the repository key too: the unit's pkg
# trusts only fingerprinted catalogues, and with an unsigned one ("No signature found") the boot-time upgrade
# installs no packages at all. With -k/-c: re-sign it here, the same way the build tools do (pkg repo with a
# signing command). Without: refuse a set whose catalogue is unsigned.
_catsigned() { tar -xOf "$1" ./data.pkg 2>/dev/null | tar -tf - 2>/dev/null | grep -qvx data; }
if [ -n "${KEY}" ]; then
	say "signing the package catalogue in ${PKGS##*/}"
	_r="${_m}/repo"; mkdir -p "${_r}"
	tar -xf "${PKGS}" -C "${_r}"
	cat > "${_m}/pkgsign.sh" <<EOS
#!/bin/sh
read -r SUM; [ -n "\${SUM}" ] || exit 1
echo SIGNATURE; printf %s "\${SUM}" | openssl dgst -sign "${KEY}" -sha256 -binary; echo; echo CERT; cat "${CERT}"; echo END
EOS
	pkg repo -q "${_r}/" signing_command: /bin/sh "${_m}/pkgsign.sh" >/dev/null || die "pkg repo could not sign the catalogue"
	tar -C "${_r}" -cf "${_m}/${PKGS##*/}" .
	rm -rf "${_r}"
	PKGS="${_m}/${PKGS##*/}"
	_catsigned "${PKGS}" || die "the package catalogue is still unsigned after pkg repo"
else
	_catsigned "${PKGS}" || die "the package catalogue in ${PKGS##*/} is not signed: run this script on the signing host with -k repo.key -c repo.pub (it signs the catalogue and the sets)"
fi
for f in "${BASE}" "${KERN}" "${PKGS}"; do
	if [ -n "${KEY}" ]; then
		say "signing ${f##*/}"
		_h="$(sha256 -q "${f}")"; echo "${_h}" > "${_m}/${f##*/}.sum"
		{ echo SIGNATURE; printf %s "${_h}" | openssl dgst -sign "${KEY}" -sha256 -binary; echo; echo CERT; cat "${CERT}"; echo END; } > "${W}/sets/${f##*/}.sig"
	else
		[ -s "${f}.sig" ] || die "${f##*/} is not signed: sign it on the signing host (durgfw-sign -k repo.key -c repo.pub ${f##*/}) or pass -k/-c"
		cp "${f}.sig" "${W}/sets/"
	fi
	grep -q '^SIGNATURE$' "${W}/sets/${f##*/}.sig" || die "${f##*/}.sig is not a set signature"
	ln "${f}" "${W}/sets/${f##*/}" 2>/dev/null || cp "${f}" "${W}/sets/${f##*/}"
done

if [ -n "${META}" ]; then            # UPDATE-INFO exactly as the signing host saw and signed it
	cp "${META}/UPDATE-INFO" "${W}/UPDATE-INFO"
	_mi() { sed -n "s/^$1=//p" "${W}/UPDATE-INFO" | head -1; }
	[ "$(_mi product)" = "DURG-FW" ] && [ "$(_mi core_release)" = "${CORE}" ] && [ "$(_mi set_release)" = "${SETREL}" ] \
		&& [ "$(_mi arch)" = "${ARCH}" ] && [ "$(_mi packages_size)" = "$(stat -f %z "${PKGS}")" ] \
		|| die "${META}/UPDATE-INFO does not describe these sets (core ${CORE}, sets ${SETREL}-${ARCH})"
else
{
	echo "product=DURG-FW"
	echo "core_release=${CORE}"
	[ -n "${PV}" ] && echo "product_version=${PV}"
	echo "set_release=${SETREL}"
	echo "arch=${ARCH}"
	echo "abi=${ABI}"
	echo "created=$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
	echo "base_size=$(stat -f %z "${BASE}")"
	echo "kernel_size=$(stat -f %z "${KERN}")"
	echo "packages_size=$(stat -f %z "${PKGS}")"
} > "${W}/UPDATE-INFO"
fi

if [ -n "${META}" ]; then            # SHA256SUMS + signature from durg-packsign.sh: they must cover exactly this pack
	cp "${META}/SHA256SUMS" "${META}/SHA256SUMS.sig" "${W}/"
	( cd "${W}" && find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig | sed 's#^\./##' | sort ) > "${_m}/have"
	awk '{ print $2 }' "${W}/SHA256SUMS" | sort > "${_m}/listed"
	cmp -s "${_m}/have" "${_m}/listed" || die "${META}/SHA256SUMS does not list exactly the files of this pack"
	while read -r h f; do
		[ "$(sha256 -q "${W}/${f}")" = "${h}" ] || die "${f} does not match ${META}/SHA256SUMS"
	done < "${W}/SHA256SUMS"
	say "every file matches the signed SHA256SUMS"
else
( cd "${W}" && find . -type f ! -name SHA256SUMS | sed 's#^\./##' | sort | while read -r f; do
	_s="${_m}/${f##*/}.sum"; if [ -s "${_s}" ]; then echo "$(cat "${_s}")  ${f}"; else echo "$(sha256 -q "${f}")  ${f}"; fi; done ) > "${W}/SHA256SUMS"
if [ -n "${IKEY}" ]; then
	openssl dgst -sha256 -sign "${IKEY}" -out "${W}/SHA256SUMS.sig" "${W}/SHA256SUMS"
	say "SHA256SUMS signed with ${IKEY##*/}"
fi
fi
if [ -f "${W}/SHA256SUMS.sig" ]; then
	if [ -n "${UPUB}" ]; then          # the same check a unit makes (fwupdate-apply.sh)
		openssl dgst -sha256 -verify "${UPUB}" -signature "${W}/SHA256SUMS.sig" "${W}/SHA256SUMS" >/dev/null 2>&1 \
			|| die "SHA256SUMS.sig does not verify with ${UPUB}: units with that key would refuse this pack"
		say "pack signature verified with ${UPUB}"
	else
		say "WARNING: pack signature not checked here (no -P / UPDATE_SIGN_PUBKEY)"
	fi
else
	say "WARNING: unsigned pack - units built with UPDATE_SIGN_PUBKEY refuse it (sign with durg-packsign.sh, or -i)"
fi

OUT="${OUTDIR}/DURG-FW-${CORE}-update-${ARCH}.tar"
( cd "${W}" && tar -cf "${OUT}" UPDATE-INFO SHA256SUMS $( [ -f SHA256SUMS.sig ] && echo SHA256SUMS.sig ) sets )
sha256 -q "${OUT}" | awk -v f="${OUT##*/}" '{print $1 "  " f}' > "${OUT}.sha256"
say "pack: ${OUT} ($(stat -f %z "${OUT}") bytes)"
say "      $(cat "${OUT}.sha256")"
say "core release ${CORE}${PV:+, product version ${PV}}, sets ${SETREL}-${ARCH}"
say "Import on the DURG-CMS host: sudo durgctl fwpack-import ${OUT##*/}"
