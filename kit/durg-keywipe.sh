#!/bin/sh
# DURG-FW kit 137 (EAL4 FCS_CKM.4 / FDP_RIP): destroy the private keys of this unit that live OUTSIDE /conf, as part of
# "Reset to factory defaults" (system.inc reset_factory_defaults runs it just before /conf is wiped and the unit powers
# off). The reset itself removes /conf (configuration with every private key, its backups, the SSH host keys); this
# script removes the runtime copies the services were given: web GUI certificate key, IPsec, OpenVPN, syslog TLS client
# and trust directories, FreeRADIUS certificates, unbound control keys, WireGuard and any other key file a service wrote.
#
# Each file is overwritten once with random data of its own size, then deleted. On ZFS (the default file system of
# DURG-FW) a rewrite goes to new blocks (copy on write): the overwrite does not reach the old blocks on the disk. For a
# unit that leaves the operator's control, wipe the whole disk as described in the administrator manual.
#
# Files a package installed (pkg which) are never touched: they are the same on every unit (examples, test data).
#
# usage: durg-keywipe --reset     destroy (only from the factory reset)
#        durg-keywipe --dry-run   list what --reset would destroy
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin

case "$1" in
--reset) DRY=0 ;;
--dry-run) DRY=1 ;;
*) echo "usage: durg-keywipe --reset | --dry-run" >&2; exit 2 ;;
esac

LIST=$(mktemp -t durg-keywipe) || exit 1
trap 'rm -f "${LIST}"' EXIT

# 1. directories that hold only key material and certificates written from the configuration
for d in /usr/local/etc/lighttpd_webgui /usr/local/etc/swanctl/private /usr/local/etc/swanctl/x509 \
	/usr/local/etc/swanctl/x509ca /usr/local/etc/swanctl/x509crl /usr/local/etc/swanctl/pubkey \
	/usr/local/etc/swanctl/rsa /usr/local/etc/swanctl/ecdsa /usr/local/etc/swanctl/pkcs8 \
	/usr/local/etc/swanctl/pkcs12 /var/etc/openvpn /usr/local/etc/syslog-ng/cert.d /usr/local/etc/syslog-ng/ca.d; do
	[ -d "${d}" ] && find "${d}" -type f >> "${LIST}"
done
# 2. FreeRADIUS certificates made on this unit (the configuration files of the certs directory stay)
if [ -d /usr/local/etc/raddb/certs ]; then
	find /usr/local/etc/raddb/certs -type f ! -name '*.cnf' ! -name Makefile ! -name README.md ! -name bootstrap \
		! -name xpextensions ! -name passwords.mk >> "${LIST}"
fi
# 3. any other file under the service configuration trees that holds a private key and that no package installed
#    (a PEM header on a line of its own, or a WireGuard "PrivateKey = <44 base64 characters>" line; files over 1 MB
#    are not key files)
find /usr/local/etc /var/etc /etc/ssl /root -type f -size -1024k 2>/dev/null | while IFS= read -r f; do
	grep -qIE -- '^-----BEGIN [A-Z ]*PRIVATE KEY-----[[:space:]]*$|^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*[A-Za-z0-9+/]{43}=[[:space:]]*$' \
		"${f}" 2>/dev/null && echo "${f}"
done >> "${LIST}"

DONE=$(mktemp -t durg-keywipe) || exit 1
trap 'rm -f "${LIST}" "${DONE}"' EXIT
sort -u "${LIST}" | while IFS= read -r f; do
	[ -f "${f}" ] || continue
	[ -n "$(pkg which -q "${f}" 2>/dev/null)" ] && continue      # package file: the same on every unit
	echo "${f}" >> "${DONE}"
	if [ "${DRY}" = "1" ]; then
		echo "would destroy: ${f}"
		continue
	fi
	s=$(stat -f %z "${f}" 2>/dev/null || echo 0)
	[ "${s}" -gt 0 ] && dd if=/dev/random of="${f}" bs="${s}" count=1 conv=notrunc 2>/dev/null
	rm -f "${f}"
done
n=$(grep -c . "${DONE}")
# kit 138: "rm -fr /conf/*" of the reset keeps dot files; the FreeRADIUS marker must go with the certificates so that
# they are made anew at the next boot (TR-137-01: after a reset RADIUS EAP had no certificates)
[ "${DRY}" = "1" ] || rm -f /conf/.durg-unit-raddb-certs
if [ "${DRY}" = "1" ]; then
	echo "durg-keywipe: ${n} file(s) would be destroyed"
else
	sync
	logger -t durg-keywipe "factory reset: ${n} key and certificate file(s) outside /conf overwritten and deleted"
	echo "durg-keywipe: ${n} key and certificate file(s) outside /conf overwritten and deleted"
fi
exit 0
