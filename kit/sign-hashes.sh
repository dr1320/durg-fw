#!/bin/sh
# sign-hashes.sh - runs on the SIGNING HOST (where the private keys live). Any system with openssl and a POSIX sh.
# Signs a DURG-FW hash request (REQUEST-1.txt or REQUEST-2.txt from durg-packsign.sh on the build host). Only
# hashes and small files travel: the 3.8 GB sets never come here, and the keys never leave.
#
#   sh sign-hashes.sh -k repo.key -c repo.pub -p CATALOGUE-1.tar REQUEST-1.txt > RESPONSE-1.txt
#   sh sign-hashes.sh -k repo.key -c repo.pub -u update-sign.key REQUEST-2.txt > RESPONSE-2.txt
#
#   -k/-c   the repository key: signs the set and catalogue hashes (as the build tools and pkg repo do)
#   -u      the update-signing key: signs the update pack's SHA256SUMS (round 2), so units built with
#           UPDATE_SIGN_PUBKEY accept the pack - and only with the release shown in its UPDATE-INFO
#   -p      round 1: the package catalogue from the build host. Its two files must be the ones whose hashes are
#           signed; the package list is compared with the list approved for the previous release, and the
#           changes (added, removed, upgraded, rebuilt) are shown and must be approved before anything is signed
#   -y      approve a changed package list without the question (only after reading the changes yourself)
#   -d DIR  the signing record: DIR/signing.log (every signing, appended) and DIR/packages/ (approved package
#           lists). Default ${HOME}/durg-signing-state. Keep it with the keys.
#   A key with a passphrase (ENCRYPTED PRIVATE KEY) is asked for once, on the terminal.
#
# Hash lines:      <sha256-hex>  <name>          (lines starting with # are comments or pack data)
# Response lines:  <name> <base64 RSA-SHA256 signature>
# READ what this prints before carrying the response back: the release, the package changes (round 1) and the
# pack's UPDATE-INFO (round 2).
set -eu
die() { echo "sign-hashes: ERROR: $*" >&2; exit 1; }
usage() { sed -n '2,/^set -eu$/p' "$0" | sed '$d' >&2; exit 2; }
KEY=""; PUB=""; UKEY=""; CATTAR=""; YES=""; SD="${HOME:-/root}/durg-signing-state"
while getopts k:c:u:p:d:y o; do
	case "${o}" in
	k) KEY="${OPTARG}" ;;
	c) PUB="${OPTARG}" ;;
	u) UKEY="${OPTARG}" ;;
	p) CATTAR="${OPTARG}" ;;
	d) SD="${OPTARG}" ;;
	y) YES=1 ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] && [ -n "${KEY}" ] && [ -n "${PUB}" ] || usage
REQ="$1"
[ -r "${KEY}" ] && [ -r "${PUB}" ] && [ -r "${REQ}" ] || die "cannot read the key, the public key or the request"
[ -z "${UKEY}" ] || [ -r "${UKEY}" ] || die "cannot read ${UKEY}"
[ -z "${CATTAR}" ] || [ -r "${CATTAR}" ] || die "cannot read ${CATTAR}"
# a passphrase is read once per key from the terminal and handed to openssl in the environment (this process only)
askpass() {   # VAR keyfile
	grep -q '^-----BEGIN ENCRYPTED PRIVATE KEY-----$' "$2" || return 0
	( : < /dev/tty ) 2>/dev/null || die "$2 has a passphrase and there is no terminal to ask for it"
	printf 'passphrase for %s: ' "$2" > /dev/tty
	stty -echo < /dev/tty; IFS= read -r _pp < /dev/tty || _pp=""; stty echo < /dev/tty; echo > /dev/tty
	export "$1=${_pp}"; _pp=""
}
askpass DURG_KEYPASS "${KEY}"; KP=""; [ -z "${DURG_KEYPASS+x}" ] || KP="-passin env:DURG_KEYPASS"
UP=""; if [ -n "${UKEY}" ]; then askpass DURG_UKEYPASS "${UKEY}"; [ -z "${DURG_UKEYPASS+x}" ] || UP="-passin env:DURG_UKEYPASS"; fi
sha() { openssl dgst -sha256 -r "$@" | cut -c1-64; }           # portable: no sha256/sha256sum needed
derfp() { openssl pkey -pubin -in "$1" -outform DER 2>/dev/null | sha; }
T="$(mktemp -d)"; trap 'rm -rf "${T}"' EXIT

# the package list of a catalogue file (packagesite.yaml or data): "name version origin sum repopath", sorted.
# JSON escapes quotes inside strings, so these patterns only match real keys; dependencies carry no "name" key.
pkglist() {
	grep -oE '"name":"[^"]*","origin":"[^"]*","version":"[^"]*"|"sum":"[0-9a-f]{64}"|"repopath":"[^"]*"' "$1" | awk '
	function out() { if (n != "") { if (s == "" || r == "") bad = 1; print n, v, o, s, r } }
	/^"name":/     { out(); split($0, a, "\""); n = a[4]; o = a[8]; v = a[12]; s = ""; r = ""; next }
	/^"sum":/      { if (n == "" || s != "") bad = 1; split($0, a, "\""); s = a[4]; next }
	/^"repopath":/ { if (n == "" || r != "") bad = 1; split($0, a, "\""); r = a[4]; next }
	END { out(); if (bad) print "~BAD" }' | sort
}

# the repository key: private matches public, and repo.pub is the very file the build host uses (byte for byte:
# it is copied into every set signature, and round 2 rebuilds one)
openssl pkey -in "${KEY}" ${KP} -pubout -out "${T}/k.pub" 2>/dev/null || die "${KEY} is not a private key (or wrong passphrase)"
[ "$(derfp "${T}/k.pub")" = "$(derfp "${PUB}")" ] || die "repo.key does not match repo.pub"
head -1 "${REQ}" | grep -q '^# DURG-FW hash signing request [12] of 2 - release [0-9A-Za-z._-]* - ' || die "not a DURG-FW hash signing request"
want="$(sed -nE 's/^# repository key fingerprint \(sha256 of repo\.pub\): ([0-9a-f]{64})$/\1/p' "${REQ}")"
[ "${want}" = "$(sha < "${PUB}")" ] || die "this request is for another repo.pub (or a differently formatted copy): ${want:-none}"
ROUND="$(head -1 "${REQ}" | sed -E 's/^# DURG-FW hash signing request ([12]) .*/\1/')"
REL="$(head -1 "${REQ}" | sed -E 's/.* - release ([^ ]+) - .*/\1/')"

# the hash lines: round 1 exactly catalogue/data, catalogue/packagesite.yaml, sets/base-*, sets/kernel-*;
# round 2 exactly one sets/packages-*.tar
grep -v '^#' "${REQ}" | grep -v '^$' > "${T}/h" || true
while read -r h f; do
	case "${h}" in *[!0-9a-f]*) die "bad hash: ${h}" ;; esac
	[ ${#h} -eq 64 ] || die "bad hash length: ${f}"
	case "${f}" in ''|*[!A-Za-z0-9._/-]*|*..*) die "bad name: ${f}" ;; esac
	[ -z "$(printf '%s\n' "${f}" | awk 'NF != 1')" ] || die "bad line for ${f}"
done < "${T}/h"
awk '{ print $2 }' "${T}/h" | sed -E 's#^sets/(base|kernel|packages)-[0-9A-Za-z._-]+\.(txz|tar)$#sets/\1#' | sort > "${T}/names"
case "${ROUND}" in
1) printf '%s\n' catalogue/data catalogue/packagesite.yaml sets/base sets/kernel | sort > "${T}/expect" ;;
2) echo sets/packages > "${T}/expect" ;;
esac
cmp -s "${T}/names" "${T}/expect" || die "round ${ROUND} must sign exactly: $(tr '\n' ' ' < "${T}/expect")- this request has: $(awk '{print $2}' "${T}/h" | tr '\n' ' ')"
[ "$(awk '{print $2}' "${T}/h" | grep -c '^sets/' )" -eq "$(awk '{print $2}' "${T}/h" | grep '^sets/' | grep -c -- "-$(echo "${REL}" | sed -E 's/_[0-9]+$//')-")" ] \
	|| die "a set name does not carry the release series of ${REL}"

# the signing record: refuse to sign anything that cannot be recorded
umask 077
mkdir -p "${SD}/packages" || die "cannot create the signing record ${SD}"
chmod 700 "${SD}" "${SD}/packages"
LOG="${SD}/signing.log"
touch "${LOG}" && [ -w "${LOG}" ] || die "cannot write ${LOG}"

# round 1: review the package list BEFORE anything is signed
if [ "${ROUND}" = 1 ]; then
	[ -n "${CATTAR}" ] || die "round 1 needs the catalogue from the build host for the package review: -p CATALOGUE-1.tar"
	[ "$(wc -c < "${CATTAR}")" -le 134217728 ] || die "${CATTAR} is too large for a catalogue"
	tar -tf "${CATTAR}" > "${T}/ct" 2>/dev/null || die "${CATTAR} is not a readable tar"
	[ "$(sed 's#^\./##' "${T}/ct" | grep -v '^$' | grep -vx '\.\{0,1\}' | sort | tr '\n' ' ')" = "data packagesite.yaml " ] \
		|| die "${CATTAR} must hold exactly data and packagesite.yaml"
	tar -tvf "${CATTAR}" 2>/dev/null | cut -c1 | grep -qv '^[-d]$' && die "${CATTAR} holds links or special files"
	mkdir "${T}/cat"; tar -xf "${CATTAR}" -C "${T}/cat" || die "cannot unpack ${CATTAR}"
	for c in data packagesite.yaml; do
		[ -f "${T}/cat/${c}" ] && [ ! -L "${T}/cat/${c}" ] || die "${c} missing in ${CATTAR}"
		[ "$(sha < "${T}/cat/${c}")" = "$(awk -v f="catalogue/${c}" '$2 == f {print $1}' "${T}/h")" ] \
			|| die "${c} in ${CATTAR} is not the catalogue file this request signs (hash differs)"
	done
	pkglist "${T}/cat/packagesite.yaml" > "${T}/pl.site"; pkglist "${T}/cat/data" > "${T}/pl.data"
	grep -q '^~BAD$' "${T}/pl.site" "${T}/pl.data" && die "the catalogue has a package without exactly one sum and repopath"
	[ -s "${T}/pl.site" ] || die "no packages found in the catalogue"
	cmp -s "${T}/pl.site" "${T}/pl.data" || die "the two catalogue files (data, packagesite.yaml) list different packages"
	[ "$(wc -l < "${T}/pl.site")" -eq "$(grep -c . "${T}/cat/packagesite.yaml")" ] || die "not every package of packagesite.yaml could be read"
	awk 'NF != 5 || $1 !~ /^[A-Za-z0-9._+-]+$/ || $2 !~ /^[A-Za-z0-9._,+-]+$/ || $3 !~ /^[A-Za-z0-9._+\/-]+$/ || $5 != "All/" $1 "-" $2 ".pkg" { print; exit 1 }' \
		"${T}/pl.site" > "${T}/odd" || die "unexpected package entry: $(cat "${T}/odd")"
	[ -z "$(awk '{print $1}' "${T}/pl.site" | uniq -d | head -1)" ] || die "a package name is listed twice: $(awk '{print $1}' "${T}/pl.site" | uniq -d | head -3 | tr '\n' ' ')"
	NPKG="$(wc -l < "${T}/pl.site" | tr -d ' ')"
	core="$(awk '$1 == "durg-fw" {print $2}' "${T}/pl.site")"
	[ "${core}" = "${REL}" ] || die "the catalogue's durg-fw package is ${core:-missing}, the request names release ${REL}"
	PREVREL=""; [ ! -f "${SD}/packages/LAST" ] || PREVREL="$(cat "${SD}/packages/LAST")"
	if [ -n "${PREVREL}" ] && [ -f "${SD}/packages/${PREVREL}.list" ]; then
		awk 'NR == FNR { pv[$1] = $2; ps[$1] = $4; next }
		     { seen[$1] = 1
		       if (!($1 in pv))        print "added    " $1 " " $2
		       else if (pv[$1] != $2)  print "upgraded " $1 " " pv[$1] " -> " $2
		       else if (ps[$1] != $4)  print "rebuilt  " $1 " " $2 " (same version, new checksum)" }
		     END { for (n in pv) if (!(n in seen)) print "removed  " n " " pv[n] }' \
			"${SD}/packages/${PREVREL}.list" "${T}/pl.site" | sort -k1,1 -k2,2 > "${T}/changes"
		NCH="$(wc -l < "${T}/changes" | tr -d ' ')"
		SUMMARY="${NPKG} packages; since ${PREVREL}: $(for k in added removed upgraded rebuilt; do printf '%s %s, ' "$(grep -c "^${k} " "${T}/changes" || true)" "${k}"; done | sed 's/, $//')"
	else
		PREVREL=""; NCH="${NPKG}"
		awk '{ print "new      " $1 " " $2 }' "${T}/pl.site" > "${T}/changes"
		SUMMARY="${NPKG} packages; no approved list on this signing host yet (first review: all of them are new)"
	fi
	cp "${T}/changes" "${SD}/packages/${REL}.review"
	echo "== package review for release ${REL}: ${SUMMARY}" >&2
	if [ "${NCH}" -gt 0 ]; then
		if [ -n "${PREVREL}" ]; then sed 's/^/   /' "${T}/changes" >&2
		else echo "   the full list is in ${SD}/packages/${REL}.review - read it" >&2; fi
		if [ -n "${YES}" ]; then
			APPROVED="with -y"
		else
			( : < /dev/tty ) 2>/dev/null || die "the package list changed and there is no terminal to approve it (read the changes, then use -y)"
			printf 'Sign this package list? Type the release (%s) to approve: ' "${REL}" > /dev/tty
			IFS= read -r _a < /dev/tty || _a=""
			[ "${_a}" = "${REL}" ] || die "not approved - nothing signed"
			APPROVED="on the terminal"
		fi
	else
		APPROVED="unchanged since ${PREVREL}"
	fi
fi

# round 2 with a pack: check it all BEFORE anything is signed (a refused request leaves no partial response)
PACK=""
if grep -q '^#\[SHA256SUMS\]$' "${REQ}"; then
	PACK=1
	[ "${ROUND}" = 2 ] || die "a pack section belongs in round 2"
	[ -n "${UKEY}" ] || die "this request carries an update pack: give the update-signing key (-u update-sign.key)"
	openssl pkey -in "${UKEY}" ${UP} -pubout -out "${T}/u.pub" 2>/dev/null || die "${UKEY} is not a private key (or wrong passphrase)"
	uw="$(sed -nE 's/^# update-signing key fingerprint \(sha256 of its DER public key\): ([0-9a-f]{64})$/\1/p' "${REQ}")"
	[ "${uw}" = "$(derfp "${T}/u.pub")" ] || die "the build host expects another update-signing key (${uw:-none}); this one is $(derfp "${T}/u.pub")"
	awk '/^#\[UPDATE-INFO\]$/{on=1; next} /^#\[/{on=0} on && /^#\| /{ sub(/^#\| /, ""); print }' "${REQ}" > "${T}/UPDATE-INFO"
	awk '/^#\[SHA256SUMS\]$/{on=1; next} /^#\[/{on=0} on && /^#\| /{ sub(/^#\| /, ""); print }' "${REQ}" > "${T}/SHA256SUMS.in"
	ui() { sed -n "s/^$1=//p" "${T}/UPDATE-INFO" | head -1; }
	[ "$(ui product)" = "DURG-FW" ] || die "UPDATE-INFO: not a DURG-FW pack"
	[ "$(ui core_release)" = "${REL}" ] || die "UPDATE-INFO names release $(ui core_release), the request ${REL}"
	grep -qvE '^[a-z_]+=[0-9A-Za-z.:_-]+$' "${T}/UPDATE-INFO" && die "UPDATE-INFO has an unexpected line"
	[ "$(grep -c '  UPDATE-INFO$' "${T}/SHA256SUMS.in")" -eq 1 ] && [ "$(awk '$2 == "UPDATE-INFO" {print $1}' "${T}/SHA256SUMS.in")" = "$(sha < "${T}/UPDATE-INFO")" ] \
		|| die "SHA256SUMS does not list the UPDATE-INFO shown"
	ph="$(awk '{print $1}' "${T}/h")"; pf="$(awk '{print $2}' "${T}/h")"
	[ "$(awk -v f="${pf}" '$2 == f {print $1}' "${T}/SHA256SUMS.in")" = "${ph}" ] || die "SHA256SUMS does not list the packages set being signed"
	[ "$(grep -c '^@PKGSIG@  ' "${T}/SHA256SUMS.in")" -eq 1 ] && grep -q "^@PKGSIG@  ${pf}\.sig\$" "${T}/SHA256SUMS.in" \
		|| die "SHA256SUMS: the packages .sig line is not the one open line"
	[ "$(wc -l < "${T}/SHA256SUMS.in")" -eq 7 ] || die "SHA256SUMS must have 7 lines (UPDATE-INFO, 3 sets, 3 .sig)"
	grep -vE '^([0-9a-f]{64}|@PKGSIG@)  (UPDATE-INFO|sets/(base|kernel|packages)-[0-9A-Za-z._-]+\.(txz|tar)(\.sig)?)$' "${T}/SHA256SUMS.in" | grep -q . \
		&& die "SHA256SUMS has an unexpected line"
fi

# record what is about to be signed (if this fails, nothing is signed)
{
	echo "==== $(date -u +%Y-%m-%dT%H:%M:%SZ)  round ${ROUND} of 2  release ${REL}  on $(uname -n)"
	echo "request     $(sha < "${REQ}")  $(head -1 "${REQ}" | sed 's/^# //')"
	echo "repo key    $(derfp "${PUB}")  (sha256 of the DER public key)"
	[ -z "${PACK}" ] || echo "update key  $(derfp "${T}/u.pub")"
	sed 's/^/signing     /' "${T}/h"
	if [ "${ROUND}" = 1 ]; then
		echo "packages    ${SUMMARY}; approved ${APPROVED}; list sha256 $(sha < "${T}/pl.site")"
		[ -z "${PREVREL}" ] || sed 's/^/  change    /' "${T}/changes"
	fi
	[ -z "${PACK}" ] || sed 's/^/UPDATE-INFO /' "${T}/UPDATE-INFO"
} >> "${LOG}" || die "cannot write ${LOG} - nothing signed"

echo "== DURG-FW signing request ${ROUND} of 2, release ${REL}" >&2
{
	echo "# DURG-FW hash signing response for: $(head -1 "${REQ}" | sed 's/^# //')"
	while read -r h f; do
		echo "${f} $(printf %s "${h}" | openssl dgst -sha256 -sign "${KEY}" ${KP} -binary | openssl base64 -A)"
		echo "   signed ${f}  ${h}" >&2
	done < "${T}/h"
	# the pack: make the packages .sig exactly as the build host will (deterministic), finish SHA256SUMS, sign it
	if [ -n "${PACK}" ]; then
		{ echo SIGNATURE; printf %s "${ph}" | openssl dgst -sha256 -sign "${KEY}" ${KP} -binary; echo; echo CERT; cat "${PUB}"; echo END; } > "${T}/p.sig"
		sed "s/^@PKGSIG@/$(sha < "${T}/p.sig")/" "${T}/SHA256SUMS.in" > "${T}/SHA256SUMS"
		echo "pack/SHA256SUMS $(openssl dgst -sha256 -sign "${UKEY}" ${UP} -binary "${T}/SHA256SUMS" | openssl base64 -A)"
	fi
} > "${T}/resp"
[ "$(grep -vc '^#' "${T}/resp")" -eq "$(( $(wc -l < "${T}/h") + ${PACK:-0} ))" ] && ! grep -qE '^[^#][^ ]* $' "${T}/resp" \
	|| { echo "FAILED (a signature could not be made)" >> "${LOG}"; die "a signature could not be made - no response written"; }
cat "${T}/resp"
echo "response    $(sha < "${T}/resp")  done" >> "${LOG}"
if [ "${ROUND}" = 1 ]; then
	cp "${T}/pl.site" "${SD}/packages/${REL}.list" && echo "${REL}" > "${SD}/packages/LAST" \
		|| echo "sign-hashes: WARNING: could not save the approved package list in ${SD}/packages" >&2
fi
if [ -n "${PACK}" ]; then
	echo "== update pack signed - UPDATE-INFO (units install this pack ONLY as this release):" >&2
	sed 's/^/   /' "${T}/UPDATE-INFO" >&2
fi
echo "== recorded in ${LOG}" >&2
