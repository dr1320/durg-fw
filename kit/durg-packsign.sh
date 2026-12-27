#!/bin/sh
# durg-packsign.sh - sign a build's sets AND its package catalogue with the repository key WITHOUT bringing the key
# or the sets together: only short SHA-256 hashes go to the signing host (sign-hashes.sh there), in two rounds.
#
#   1. sh durg-packsign.sh request [-s SETSDIR] [-w WORKDIR]      -> WORKDIR/REQUEST-1.txt   (4 hashes)
#                                                                    and WORKDIR/CATALOGUE-1.tar (the package list)
#        on the signing host: sh sign-hashes.sh -k repo.key -c repo.pub -p CATALOGUE-1.tar REQUEST-1.txt > RESPONSE-1.txt
#   2. sh durg-packsign.sh apply1 [-w WORKDIR] RESPONSE-1.txt      -> WORKDIR/REQUEST-2.txt   (1 hash)
#        on the signing host: sh sign-hashes.sh -k repo.key -c repo.pub -u update-sign.key REQUEST-2.txt > RESPONSE-2.txt
#   3. sh durg-packsign.sh apply2 [-w WORKDIR] RESPONSE-2.txt      -> WORKDIR/sets (signed sets) and WORKDIR/pack
#        (UPDATE-INFO, SHA256SUMS, SHA256SUMS.sig), ready for:  sh durg-updatepack.sh -s WORKDIR/sets -m WORKDIR/pack
#
# Why two rounds: the packages set contains the catalogue signatures, so its own hash exists only after round 1.
# Round 1 signs the catalogue (data, packagesite.yaml - pkg checks each against the repository fingerprints)
# and the base and kernel sets; round 2 signs the packages set rebuilt with the signed catalogue.
# With an update-signing key (-u update-sign.pub, default UPDATE_SIGN_PUBKEY of /root/durg-fw.conf) round 2 also
# carries the pack's UPDATE-INFO (readable: the signer sees the release) and its SHA256SUMS with one line left
# open - the hash of the packages set's .sig, which the signing host makes itself (RSA PKCS#1 v1.5 signatures
# are deterministic) - and returns the update key's signature of the finished SHA256SUMS: no third round.
# request also checks that the packages set holds exactly the package files its catalogue lists, each with the
# catalogue's checksum, so the package list reviewed on the signing host is what units install.
# Every returned signature is checked here against the PUBLIC keys (-c repository, default SIGNING_PUBKEY of
# /root/durg-fw.conf; -u update) before it is used. The original sets are never changed.
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
die() { echo "durg-packsign: ERROR: $*" >&2; exit 1; }
say() { echo "durg-packsign: $*"; }

CMD="${1:-}"; [ $# -gt 0 ] && shift
SETSDIR=""; WD=""; PUB=""; UPUB=""; KOPT=""
while getopts s:w:c:u: o; do
	case "${o}" in
	s) SETSDIR="${OPTARG}" ;;
	w) WD="${OPTARG}" ;;
	c) PUB="${OPTARG}"; KOPT="${KOPT} -c ${OPTARG}" ;;
	u) UPUB="${OPTARG}"; KOPT="${KOPT} -u ${OPTARG}" ;;
	*) sed -n '2,/^set -eu$/p' "$0" | sed '$d'; exit 2 ;;
	esac
done
shift $((OPTIND - 1))
case "${CMD}" in request|apply1|apply2) ;; *) sed -n '2,/^set -eu$/p' "$0" | sed '$d'; exit 2 ;; esac
if [ -z "${PUB}" ]; then
	PUB="$(sed -nE 's/^SIGNING_PUBKEY="?([^"#]*)"?.*/\1/p' /root/durg-fw.conf 2>/dev/null | tail -1)"
	PUB="${PUB%% }"
fi
[ -r "${PUB}" ] && grep -q 'PUBLIC KEY' "${PUB}" || die "no repository public key (-c repo.pub)"
if [ -z "${UPUB}" ]; then
	UPUB="$(sed -nE 's/^UPDATE_SIGN_PUBKEY="?([^" #]*)"?.*/\1/p' /root/durg-fw.conf 2>/dev/null | tail -1)"
fi
[ -z "${UPUB}" ] || { [ -r "${UPUB}" ] && grep -q 'PUBLIC KEY' "${UPUB}"; } || die "update-signing public key ${UPUB} is not readable"
derfp() { openssl pkey -pubin -in "$1" -outform DER 2>/dev/null | sha256 -q; }    # key fingerprint, whatever the PEM layout
[ -n "${SETSDIR}" ] || SETSDIR="$(ls -d /usr/local/opnsense/build/*/*/sets 2>/dev/null | tail -1 || true)"
[ -n "${WD}" ] || WD="/usr/durg-releases/packsign"
CAT="${WD}/catalogue"; SETS="${WD}/sets"
CATS="data packagesite.yaml"
_arch() { case "$1" in data) echo data ;; packagesite.yaml) echo packagesite ;; esac; }

# verify a response file: every name of the request present, each signature valid for its hash; writes <name>.bin
check_response() {      # $1 request  $2 response
	head -1 "$2" | grep -q "^# DURG-FW hash signing response for: $(head -1 "$1" | sed 's/^# //')\$" \
		|| die "${2##*/} does not answer ${1##*/} (first lines differ)"
	mkdir -p "${WD}/sig"
	grep -v '^#' "$1" | while read -r h f; do
		[ -n "${h}" ] || continue
		b="$(awk -v f="${f}" '$1 == f { print $2; exit }' "$2")"
		[ -n "${b}" ] || die "${2##*/} has no signature for ${f}"
		s="${WD}/sig/$(echo "${f}" | tr / _).bin"
		printf '%s' "${b}" | openssl base64 -d -A > "${s}" || die "bad base64 for ${f}"
		printf %s "${h}" | openssl dgst -sha256 -verify "${PUB}" -signature "${s}" >/dev/null 2>&1 \
			|| die "the signature for ${f} does not verify against ${PUB}"
		say "signature OK: ${f}"
	done
}
# the package list of a catalogue file: "name version origin sum repopath", sorted (same as sign-hashes.sh)
pkglist() {
	grep -oE '"name":"[^"]*","origin":"[^"]*","version":"[^"]*"|"sum":"[0-9a-f]{64}"|"repopath":"[^"]*"' "$1" | awk '
	function out() { if (n != "") { if (s == "" || r == "") bad = 1; print n, v, o, s, r } }
	/^"name":/     { out(); split($0, a, "\""); n = a[4]; o = a[8]; v = a[12]; s = ""; r = ""; next }
	/^"sum":/      { if (n == "" || s != "") bad = 1; split($0, a, "\""); s = a[4]; next }
	/^"repopath":/ { if (n == "" || r != "") bad = 1; split($0, a, "\""); r = a[4]; next }
	END { out(); if (bad) print "~BAD" }' | sort
}
setsig() {              # $1 set file  $2 binary signature -> $1.sig (the durgfw-verify format)
	{ echo SIGNATURE; cat "$2"; echo; echo CERT; cat "${PUB}"; echo END; } > "$1.sig"
}

case "${CMD}" in
request)
	[ -d "${SETSDIR}" ] || die "no sets directory (use -s)"
	PKGS="$(ls "${SETSDIR}"/packages-*-*.tar 2>/dev/null | tail -1 || true)"; [ -n "${PKGS}" ] || die "no packages set in ${SETSDIR}"
	_b="${PKGS##*/}"; _b="${_b#packages-}"; _b="${_b%.tar}"; ARCH="${_b##*-}"; SETREL="${_b%-*}"
	BASE="${SETSDIR}/base-${SETREL}-${ARCH}.txz"; KERN="${SETSDIR}/kernel-${SETREL}-${ARCH}.txz"
	[ -f "${BASE}" ] && [ -f "${KERN}" ] || die "base or kernel set missing in ${SETSDIR}"
	CORE="$(tar -tf "${PKGS}" | sed -nE 's#^(\./)?All/durg-fw-([0-9][^/]*)\.pkg$#\2#p' | sort | tail -1)"
	[ -n "${CORE}" ] || die "no durg-fw core package in ${PKGS##*/}"
	rm -rf "${WD}"; mkdir -p "${CAT}" "${SETS}"; chmod 0700 "${WD}"
	echo "${PKGS}" > "${WD}/SOURCE"
	tar -xf "${PKGS}" -C "${CAT}" ./data.pkg ./packagesite.pkg || die "no catalogue (data.pkg, packagesite.pkg) in ${PKGS##*/}"
	tar -xf "${CAT}/data.pkg" -C "${CAT}" data
	tar -xf "${CAT}/packagesite.pkg" -C "${CAT}" packagesite.yaml
	# the package list: both catalogue files agree, and the set holds exactly those package files, unchanged
	pkglist "${CAT}/packagesite.yaml" > "${WD}/packages.list"; pkglist "${CAT}/data" > "${WD}/chk.list"
	! grep -q '^~BAD$' "${WD}/packages.list" "${WD}/chk.list" || die "the catalogue has a package without exactly one sum and repopath"
	[ -s "${WD}/packages.list" ] && cmp -s "${WD}/packages.list" "${WD}/chk.list" || die "the catalogue files data and packagesite.yaml list different packages"
	[ "$(wc -l < "${WD}/packages.list")" -eq "$(grep -c . "${CAT}/packagesite.yaml")" ] || die "not every package of packagesite.yaml could be read"
	awk '{ print $5 }' "${WD}/packages.list" | sort > "${WD}/chk.cat"
	tar -tvf "${PKGS}" | awk '$1 !~ /^l/ { print $NF }' | sed 's#^\./##' | grep -E '^All/.+\.pkg$' | sort > "${WD}/chk.set"
	cmp -s "${WD}/chk.cat" "${WD}/chk.set" \
		|| die "the packages set and its catalogue list different package files: $(comm -3 "${WD}/chk.cat" "${WD}/chk.set" | head -3 | tr -d '\t' | tr '\n' ' ')"
	tar -tvf "${PKGS}" | awk '$1 ~ /^l/ { print $NF }' | sed -E 's#^\.\./##' | grep -vxE 'data\.pkg|packagesite\.pkg' | sort -u | comm -23 - "${WD}/chk.cat" | grep -q . \
		&& die "a link in ${PKGS##*/} points outside the catalogued package files"
	say "checking the $(wc -l < "${WD}/packages.list" | tr -d ' ') package files of ${PKGS##*/} against the catalogue"
	t="${WD}/chk"; rm -rf "${t}"; mkdir "${t}"
	tar -xf "${PKGS}" -C "${t}" --include './All/*.pkg' || die "cannot unpack the package files"
	while read -r n v o h r; do
		[ -f "${t}/${r}" ] && [ ! -L "${t}/${r}" ] || die "${r} missing in ${PKGS##*/}"
		[ "$(sha256 -q "${t}/${r}")" = "${h}" ] || die "${r} does not match its catalogue checksum"
	done < "${WD}/packages.list"
	rm -rf "${t}" "${WD}/chk.list" "${WD}/chk.cat" "${WD}/chk.set"
	say "package files OK: every one matches the catalogue"
	tar --uid 0 --gid 0 --uname root --gname wheel -cf "${WD}/CATALOGUE-1.tar" -C "${CAT}" data packagesite.yaml
	for f in "${BASE}" "${KERN}"; do ln "${f}" "${SETS}/" 2>/dev/null || cp "${f}" "${SETS}/"; done
	{
		echo "# DURG-FW hash signing request 1 of 2 - release ${CORE} - $(date -u +%Y-%m-%dT%H:%M:%SZ)"
		echo "# repository key fingerprint (sha256 of repo.pub): $(sha256 -q "${PUB}")"
		for c in ${CATS}; do echo "$(sha256 -q "${CAT}/${c}")  catalogue/${c}"; done
		for f in "${BASE}" "${KERN}"; do echo "$(sha256 -q "${f}")  sets/${f##*/}"; done
	} > "${WD}/REQUEST-1.txt"
	cat "${WD}/REQUEST-1.txt"
	say "next: carry ${WD}/REQUEST-1.txt and ${WD}/CATALOGUE-1.tar to the signing host:"
	say "      sh sign-hashes.sh -k repo.key -c repo.pub -p CATALOGUE-1.tar REQUEST-1.txt > RESPONSE-1.txt"
	say "then: sh $0 apply1 -w ${WD}${KOPT} RESPONSE-1.txt"
	;;
apply1)
	R="${1:-}"; [ -r "${R}" ] || die "usage: $0 apply1 [-w WORKDIR] RESPONSE-1.txt"
	[ -r "${WD}/REQUEST-1.txt" ] || die "no ${WD}/REQUEST-1.txt (run: $0 request)"
	PKGS="$(cat "${WD}/SOURCE")"; [ -f "${PKGS}" ] || die "the packages set ${PKGS} is gone"
	check_response "${WD}/REQUEST-1.txt" "${R}"
	# the catalogue archives as pkg repo writes them: <file>.sig, <file>.pub, <file> in a zstd tar
	mkdir -p "${CAT}/new"
	for c in ${CATS}; do
		a="$(_arch "${c}")"
		cp "${WD}/sig/catalogue_${c}.bin" "${CAT}/${c}.sig"; cp "${PUB}" "${CAT}/${c}.pub"
		( cd "${CAT}" && tar --zstd --uid 0 --gid 0 --uname root --gname wheel -cf "new/${a}.pkg" "${c}.sig" "${c}.pub" "${c}" )
		cp "${CAT}/new/${a}.pkg" "${CAT}/new/${a}.tzst"
	done
	for f in "${SETS}"/base-*.txz "${SETS}"/kernel-*.txz; do setsig "${f}" "${WD}/sig/sets_${f##*/}.bin"; done
	# the packages set rebuilt: every entry of the original except the four catalogue archives, then the signed ones
	NEW="${SETS}/${PKGS##*/}"; rm -f "${NEW}" "${NEW}.sig"
	tar -cf "${NEW}" --exclude ./data.pkg --exclude ./data.tzst --exclude ./packagesite.pkg --exclude ./packagesite.tzst "@${PKGS}"
	tar -rf "${NEW}" -C "${CAT}/new" ./data.pkg ./data.tzst ./packagesite.pkg ./packagesite.tzst
	[ "$(tar -tf "${NEW}" | wc -l)" -eq "$(tar -tf "${PKGS}" | wc -l)" ] || die "the rebuilt packages set has a different number of entries"
	for c in ${CATS}; do             # the signed catalogue, read back from the new set
		a="$(_arch "${c}")"; t="${WD}/chk"; rm -rf "${t}"; mkdir "${t}"
		tar -xOf "${NEW}" "./${a}.pkg" | tar -xf - -C "${t}"
		printf %s "$(sha256 -q "${t}/${c}")" | openssl dgst -sha256 -verify "${PUB}" -signature "${t}/${c}.sig" >/dev/null 2>&1 \
			|| die "catalogue ${c} in the rebuilt set does not verify"
		rm -rf "${t}"
	done
	say "catalogue signed and checked; base and kernel set signatures written"
	REL="$(head -1 "${WD}/REQUEST-1.txt" | sed -nE 's/.* - release ([^ ]+) - .*/\1/p')"
	{
		echo "# DURG-FW hash signing request 2 of 2 - release ${REL} - $(date -u +%Y-%m-%dT%H:%M:%SZ)"
		echo "# repository key fingerprint (sha256 of repo.pub): $(sha256 -q "${PUB}")"
		echo "$(sha256 -q "${NEW}")  sets/${NEW##*/}"
	} > "${WD}/REQUEST-2.txt"
	rm -rf "${WD}/pack"
	if [ -n "${UPUB}" ]; then           # the pack's UPDATE-INFO and SHA256SUMS (the packages .sig line left open)
		mkdir -p "${WD}/pack"
		_b="${NEW##*/}"; _b="${_b#packages-}"; _b="${_b%.tar}"; ARCH="${_b##*-}"; SETREL="${_b%-*}"
		_cp="$(tar -tf "${NEW}" | grep -E "All/durg-fw-${REL}\.pkg$" | head -1)"
		[ -n "${_cp}" ] || die "no durg-fw-${REL}.pkg in ${NEW##*/}"
		t="${WD}/chk"; rm -rf "${t}"; mkdir "${t}"
		tar -xf "${NEW}" -C "${t}" "${_cp}" && tar -xf "${t}/${_cp}" -C "${t}" +MANIFEST || die "cannot read the core package manifest"
		PV="$(grep -oE '"product_version" *: *"[^"]+"' "${t}/+MANIFEST" | head -1 | sed -E 's/.*"([^"]+)"$/\1/')"
		rm -rf "${t}"
		{
			echo "product=DURG-FW"
			echo "core_release=${REL}"
			[ -n "${PV}" ] && echo "product_version=${PV}"
			echo "set_release=${SETREL}"
			echo "arch=${ARCH}"
			echo "abi=FreeBSD:$(uname -r | cut -d. -f1):${ARCH}"
			echo "created=$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
			echo "base_size=$(stat -f %z "${SETS}/base-${SETREL}-${ARCH}.txz")"
			echo "kernel_size=$(stat -f %z "${SETS}/kernel-${SETREL}-${ARCH}.txz")"
			echo "packages_size=$(stat -f %z "${NEW}")"
		} > "${WD}/pack/UPDATE-INFO"
		{
			echo "$(sha256 -q "${WD}/pack/UPDATE-INFO")  UPDATE-INFO"
			for f in "base-${SETREL}-${ARCH}.txz" "kernel-${SETREL}-${ARCH}.txz"; do
				echo "$(sha256 -q "${SETS}/${f}")  sets/${f}"
				echo "$(sha256 -q "${SETS}/${f}.sig")  sets/${f}.sig"
			done
			echo "$(sha256 -q "${NEW}")  sets/${NEW##*/}"
			echo "@PKGSIG@  sets/${NEW##*/}.sig"
		} > "${WD}/pack/SHA256SUMS.in"
		{
			echo "# update-signing key fingerprint (sha256 of its DER public key): $(derfp "${UPUB}")"
			echo "#[UPDATE-INFO]"; sed 's/^/#| /' "${WD}/pack/UPDATE-INFO"
			echo "#[SHA256SUMS]"; sed 's/^/#| /' "${WD}/pack/SHA256SUMS.in"
		} >> "${WD}/REQUEST-2.txt"
	else
		say "WARNING: no update-signing key (-u / UPDATE_SIGN_PUBKEY): the pack will be unsigned, and units built with UPDATE_SIGN_PUBKEY refuse it"
	fi
	cat "${WD}/REQUEST-2.txt"
	say "next: carry ${WD}/REQUEST-2.txt to the signing host:  sh sign-hashes.sh -k repo.key -c repo.pub${UPUB:+ -u update-sign.key} REQUEST-2.txt > RESPONSE-2.txt"
	say "then: sh $0 apply2 -w ${WD}${KOPT} RESPONSE-2.txt"
	;;
apply2)
	R="${1:-}"; [ -r "${R}" ] || die "usage: $0 apply2 [-w WORKDIR] RESPONSE-2.txt"
	[ -r "${WD}/REQUEST-2.txt" ] || die "no ${WD}/REQUEST-2.txt (run: $0 apply1)"
	check_response "${WD}/REQUEST-2.txt" "${R}"
	NEW="$(ls "${SETS}"/packages-*.tar | grep -v '\.sig$' | tail -1)"
	[ "$(sha256 -q "${NEW}")" = "$(grep -v '^#' "${WD}/REQUEST-2.txt" | awk '{print $1; exit}')" ] || die "${NEW##*/} changed since REQUEST-2"
	setsig "${NEW}" "${WD}/sig/sets_${NEW##*/}.bin"
	if [ -f "${WD}/pack/SHA256SUMS.in" ]; then
		[ -n "${UPUB}" ] || die "the request carried a pack, but no update-signing public key is given (-u)"
		b="$(awk '$1 == "pack/SHA256SUMS" { print $2; exit }' "${R}")"
		[ -n "${b}" ] || die "${R##*/} has no pack signature (pack/SHA256SUMS): sign with sign-hashes.sh -u update-sign.key"
		sed "s/^@PKGSIG@/$(sha256 -q "${NEW}.sig")/" "${WD}/pack/SHA256SUMS.in" > "${WD}/pack/SHA256SUMS"
		printf '%s' "${b}" | openssl base64 -d -A > "${WD}/pack/SHA256SUMS.sig" || die "bad base64 for the pack signature"
		openssl dgst -sha256 -verify "${UPUB}" -signature "${WD}/pack/SHA256SUMS.sig" "${WD}/pack/SHA256SUMS" >/dev/null 2>&1 \
			|| die "the pack signature does not verify against ${UPUB} (did the signing host make the same packages .sig? repo.pub must be byte-identical on both hosts)"
		say "pack signature OK (update-signing key)"
	fi
	for f in "${SETS}"/*.txz "${NEW}"; do     # final check, exactly as a unit reads a .sig
		s="${WD}/chk.bin"; L="$(openssl rsa -pubin -in "${PUB}" -noout -text 2>/dev/null | sed -nE 's/.*\(([0-9]+) bit\).*/\1/p')"
		[ -n "${L}" ] || die "cannot read the key size of ${PUB}"
		head -1 "${f}.sig" | grep -qx SIGNATURE || die "${f##*/}.sig is not a set signature"
		tail -c +11 "${f}.sig" | head -c $((L / 8)) > "${s}"     # the raw signature right after "SIGNATURE\n"
		printf %s "$(sha256 -q "${f}")" | openssl dgst -sha256 -verify "${PUB}" -signature "${s}" >/dev/null 2>&1 || die "${f##*/}.sig does not verify"
		rm -f "${s}"; say "set signature OK: ${f##*/}"
	done
	if [ -f "${WD}/pack/SHA256SUMS.sig" ]; then
		say "done. Make the pack:  sh durg-updatepack.sh -s ${SETS} -m ${WD}/pack"
	else
		say "done (no pack signature). Make the pack:  sh durg-updatepack.sh -s ${SETS}"
	fi
	;;
esac
