#!/bin/sh
# durg-sbom.sh - Software Bill of Materials (CycloneDX 1.5 JSON) of a DURG-FW image (kit 143)
#
#   durg-sbom.sh ROOT OUT.cdx.json PRODUCT-VERSION [RELEASE-NAME]
#
# Reads the package database of the image tree ROOT with pkg(8) - every installed package with name, version,
# origin, licences and description - and writes one CycloneDX 1.5 document. The build calls it for each image
# (next to the vulnerability report) and ships the DVD image's SBOM, signed in the release SHA256SUMS.
# Plain sh + awk (the build host has no python or jq). Exit 0 = written, 1 = failed (the build only warns).
set -u
ROOT="${1:?image root}"; OUT="${2:?output file}"; PVER="${3:?product version}"; REL="${4:-DURG-FW}"
[ -d "${ROOT}/var/db/pkg" ] || { echo "durg-sbom: no package database in ${ROOT}" >&2; exit 1; }
TMP="$(mktemp -d /tmp/durg-sbom.XXXXXX)" || exit 1
trap 'rm -rf "${TMP}"' EXIT
pkg -r "${ROOT}" query '%n\t%v\t%o\t%c' 2>/dev/null | sort > "${TMP}/pkgs" || exit 1
pkg -r "${ROOT}" query '%n\t%L' 2>/dev/null | sort > "${TMP}/lic" || true
[ -s "${TMP}/pkgs" ] || { echo "durg-sbom: pkg query returned nothing" >&2; exit 1; }
OSREL="$(sed -n 's/^USERLAND_VERSION="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "${ROOT}/bin/freebsd-version" 2>/dev/null | head -n 1)"
# the base system is not a package in the image: name its parts that scanners look for (read from the image itself;
# a part the hardened image does not have, e.g. base OpenSSH, is left out)
KREL="$(chroot "${ROOT}" /bin/freebsd-version -k 2>/dev/null | tail -n 1)"
SSLV="$(chroot "${ROOT}" /usr/bin/openssl version 2>/dev/null | awk '{print $2}')"
SSHV="$(chroot "${ROOT}" /usr/bin/ssh -V 2>&1 | sed -n 's/^OpenSSH_\([^ ,]*\).*/\1/p')"
{
	printf 'FreeBSD-base\t%s\tbase/system\tFreeBSD base system (userland) of the image\n' "${OSREL:-unknown}"
	[ -z "${KREL}" ] || printf 'FreeBSD-kernel\t%s\tbase/kernel\tFreeBSD kernel of the image\n' "${KREL}"
	[ -z "${SSLV}" ] || printf 'openssl-base\t%s\tbase/openssl\tOpenSSL of the base system (/usr/bin/openssl, libcrypto, libssl)\n' "${SSLV}"
	[ -z "${SSHV}" ] || printf 'openssh-base\t%s\tbase/openssh\tOpenSSH of the base system (sshd)\n' "${SSHV}"
} >> "${TMP}/pkgs"
printf 'FreeBSD-base\tBSD2CLAUSE\nFreeBSD-kernel\tBSD2CLAUSE\nopenssl-base\tAPACHE20\nopenssh-base\tBSD2CLAUSE\n' >> "${TMP}/lic"
SERIAL="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n' | sed 's/^\(........\)\(....\)\(....\)\(....\)\(............\)$/\1-\2-4\3-\4-\5/' | cut -c1-36)"
NOW="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
awk -F '\t' -v pver="${PVER}" -v rel="${REL}" -v now="${NOW}" -v serial="${SERIAL}" -v osrel="${OSREL:-unknown}" -v licf="${TMP}/lic" '
function esc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); gsub(/\t/, " ", s); gsub(/[\001-\037]/, "", s); return s }
function purlesc(s) { gsub(/%/, "%25", s); gsub(/@/, "%40", s); gsub(/\?/, "%3F", s); gsub(/#/, "%23", s); gsub(/ /, "%20", s); return s }
BEGIN {
    while ((getline l < licf) > 0) { split(l, a, "\t"); if (a[2] != "") lic[a[1]] = (a[1] in lic) ? lic[a[1]] SUBSEP a[2] : a[2] }
    printf "{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.5\",\n  \"serialNumber\": \"urn:uuid:%s\",\n  \"version\": 1,\n", serial
    printf "  \"metadata\": {\n    \"timestamp\": \"%s\",\n", now
    printf "    \"tools\": [{\"vendor\": \"DURG\", \"name\": \"durg-sbom.sh\", \"version\": \"kit 143\"}],\n"
    printf "    \"component\": {\"type\": \"operating-system\", \"bom-ref\": \"durg-fw\", \"name\": \"DURG-FW\", \"version\": \"%s\",\n", esc(pver)
    printf "      \"description\": \"DURG-FW firewall %s, base system FreeBSD %s\"}\n  },\n  \"components\": [", esc(rel), esc(osrel)
    n = 0
}
{
    name = $1; ver = $2; origin = $3; descr = $4
    if (name == "") next
    printf "%s\n    {\"type\": \"%s\", \"bom-ref\": \"pkg:%s@%s\", \"name\": \"%s\", \"version\": \"%s\",", (n++ ? "," : ""), (origin ~ /^base\//) ? "operating-system" : "library", esc(name), esc(ver), esc(name), esc(ver)
    printf " \"description\": \"%s\",", esc(descr)
    printf " \"purl\": \"pkg:generic/freebsd/%s@%s?origin=%s\",", purlesc(name), purlesc(ver), purlesc(origin)
    printf " \"properties\": [{\"name\": \"freebsd:origin\", \"value\": \"%s\"}]", esc(origin)
    if (name in lic) {
        k = split(lic[name], L, SUBSEP); printf ", \"licenses\": ["
        for (i = 1; i <= k; i++) printf "%s{\"license\": {\"name\": \"%s\"}}", (i > 1 ? ", " : ""), esc(L[i])
        printf "]"
    }
    printf "}"
}
END { printf "\n  ]\n}\n"; if (n == 0) exit 1 }
' "${TMP}/pkgs" > "${OUT}.tmp" || { rm -f "${OUT}.tmp"; echo "durg-sbom: writing failed" >&2; exit 1; }
mv -f "${OUT}.tmp" "${OUT}"
echo "durg-sbom: ${OUT} ($(wc -l < "${TMP}/pkgs" | tr -d ' ') components incl. base system, CycloneDX 1.5)"
