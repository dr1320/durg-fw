#!/bin/sh
# DURG-FW kit 137 (EAL4 FCS_CKM.1 / AVA): the FreeRADIUS package makes its certificates when it is installed, which is
# during the image build - so every unit installed from one image had the same RADIUS EAP server and CA keys. Once per
# unit (also after an update from an older release and after a factory reset, which wipes the marker in /conf) they are
# made anew ON THIS UNIT: in a copy of the certs directory, in the background, then swapped in; the old files are
# overwritten and deleted. A RADIUS server that is running keeps working and is restarted on the new certificates.
C=/usr/local/etc/raddb/certs
M=/conf/.durg-unit-raddb-certs
[ -d "${C}" ] || exit 0
[ -f "${M}" ] && exit 0
# never on the live installer media (read-only root)
[ "$(mount -p | awk '$2 == "/" { print $3; exit }')" = "cd9660" ] && exit 0
(
	L=/var/log/durg-unit-raddb-certs.log
	N="${C}.durg-new"
	O="${C}.durg-old"
	rm -rf "${N}" "${O}"
	cp -Rp "${C}" "${N}" || exit 1
	cd "${N}" || exit 1
	find . -maxdepth 1 \( -type f -o -type l \) ! -name '*.cnf' ! -name Makefile ! -name README.md ! -name bootstrap \
		! -name xpextensions -delete
	if ! nice -n 10 sh ./bootstrap > "${L}" 2>&1 || [ ! -s server.pem ] || [ ! -s ca.pem ]; then
		rm -rf "${N}"
		echo "durg-unitcerts: FreeRADIUS certificates could not be made for this unit; the old ones stay" >> "${L}"
		logger -t durg-unitcerts "FreeRADIUS certificates could not be made for this unit (see ${L}); the old ones stay"
		exit 1
	fi
	chown -R freeradius:freeradius "${N}"
	chmod -R g-w,o-rwx "${N}"
	mv "${C}" "${O}" && mv "${N}" "${C}" || { [ -d "${C}" ] || mv "${O}" "${C}"; exit 1; }
	find "${O}" -type f | while IFS= read -r f; do
		s=$(stat -f %z "${f}" 2>/dev/null || echo 0)
		[ "${s}" -gt 0 ] && dd if=/dev/random of="${f}" bs="${s}" count=1 conv=notrunc 2>/dev/null
		rm -f "${f}"
	done
	rm -rf "${O}"
	touch "${M}"
	# early boot: syslog is not running yet, so the result is also kept in the hook's own log (kit 138)
	echo "durg-unitcerts: $(date -u +%FT%TZ) FreeRADIUS certificates made for this unit; the image-wide ones are destroyed" >> "${L}"
	logger -t durg-unitcerts "FreeRADIUS certificates made for this unit; the image-wide ones are destroyed"
	pgrep -q radiusd && /usr/local/sbin/configctl freeradius restart > /dev/null 2>&1
	exit 0
) > /dev/null 2>&1 < /dev/null &
exit 0
