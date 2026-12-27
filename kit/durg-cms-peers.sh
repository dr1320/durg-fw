#!/bin/sh
#
# durg-cms-peers.sh - print the hub-side WireGuard peer list for the DURG-CMS tunnel (kit .46)
#
#   sh durg-cms-peers.sh MANIFEST [--keys FILE] [--all]
#
# MANIFEST  the sites file (site_id,name,location,mgmt_url,api_user_expires,hostname,tunnel_ip,site_type)
# --keys    a file of "site_id,wg_pubkey" lines taken from the decrypted enrollment records
#           (wg_pubkey= field). Sites without a key are printed as comments, never as peers.
# --all     also list isolated sites (default: only closed sites have a tunnel)
#
# Output is a wg(8) configuration fragment, one [Peer] per site, AllowedIPs = the site's tunnel address /32.
# It prints to stdout and changes nothing. Runs on any host with POSIX sh and awk (the hub, or a workstation).

KIT_VERSION="2026-11-16.46"
set -u
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH

die() { printf 'durg-cms-peers: %s\n' "$*" >&2; exit 1; }

MAN=""; KEYS=""; ALL=0
while [ $# -gt 0 ]; do
	case "$1" in
	--keys) [ $# -ge 2 ] || die "--keys needs a file"; KEYS="$2"; shift 2 ;;
	--all)  ALL=1; shift ;;
	-h|--help) sed -n '3,14p' "$0"; exit 0 ;;
	-*) die "unknown option $1" ;;
	*)  [ -z "${MAN}" ] || die "one manifest only"; MAN="$1"; shift ;;
	esac
done
[ -n "${MAN}" ] || die "usage: durg-cms-peers.sh MANIFEST [--keys FILE] [--all]"
[ -r "${MAN}" ] || die "cannot read ${MAN}"
[ -z "${KEYS}" ] || [ -r "${KEYS}" ] || die "cannot read ${KEYS}"

# the same validation the unit uses; the enroll tool sits next to this script or is installed
CHK=""
for c in "$(dirname "$0")/durg-cms-enroll.sh" /usr/local/sbin/durg-cms-enroll; do
	[ -r "$c" ] && CHK="$c" && break
done
[ -n "${CHK}" ] || die "durg-cms-enroll.sh not found next to this script"
sh "${CHK}" --manifest-check "${MAN}" >/dev/null || { sh "${CHK}" --manifest-check "${MAN}" >&2; die "manifest is not valid"; }

# a key file line must be site_id,key with a 44-character base64 WireGuard key
if [ -n "${KEYS}" ]; then
	tr -d '\r' < "${KEYS}" | awk -F, '/^[ \t]*#/ || /^[ \t]*$/ { next }
		NF != 2 || $2 !~ /^[A-Za-z0-9+\/]{43}=$/ { printf "keys line %d: expected site_id,<44-character WireGuard public key>\n", NR; bad = 1 }
		END { exit bad }' >&2 || die "key file is not valid"
fi

printf '# DURG-CMS hub peers, generated %s from %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(basename "${MAN}")"
tr -d '\r' < "${MAN}" | awk -F, -v all="${ALL}" -v keys="${KEYS}" '
	BEGIN {
		if (keys != "") while ((getline line < keys) > 0) {
			if (line ~ /^[ \t]*#/ || line ~ /^[ \t]*$/) continue
			split(line, k, ","); pub[k[1]] = k[2]
		}
	}
	/^[ \t]*#/ || /^[ \t]*$/ { next }
	!h { h = 1; next }
	{
		if ($8 != "closed" && !all) { skipped++; next }
		if ($1 in pub) {
			printf "\n# %s - %s (%s)\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n", $1, $2, $3, pub[$1], $7
			n++
		} else {
			printf "\n# %s - %s (%s): no public key yet, not added (tunnel %s)\n", $1, $2, $3, $7
			missing++
		}
	}
	END { printf "\n# %d peer(s), %d without a key, %d isolated site(s) skipped\n", n, missing, skipped }'
