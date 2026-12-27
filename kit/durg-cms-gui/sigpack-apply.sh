#!/bin/sh
# DURG-FW kit .56: install a signature pack that DURG-CMS uploaded through api/durgcms/sigpack
# (configd "durgcms sigpack apply ID", started detached by the finish call). sigload.sh checks the pack
# (SHA256SUMS, no links or unlisted files) and reloads IDS and antivirus. The result stays in the upload
# directory for api/durgcms/sigpack/status?id=ID; the pack itself is deleted.
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
id="${1:-}"
case "${id}" in ''|*[!0-9a-f]*) echo "sigpack-apply: bad id" >&2; exit 2 ;; esac
[ "${#id}" -eq 32 ] || { echo "sigpack-apply: bad id" >&2; exit 2; }
d="/var/tmp/durg-sigpack/${id}"
[ -f "${d}/pack.tgz" ] || { echo "sigpack-apply: no pack for ${id}" >&2; exit 2; }
/usr/local/opnsense/scripts/durg/sigload.sh "${d}/pack.tgz" > "${d}/result.txt" 2>&1
rc=$?
rm -f "${d}/pack.tgz" "${d}/state"
echo "${rc}" > "${d}/rc.tmp" && mv "${d}/rc.tmp" "${d}/rc"
logger -t durg-sigpack -p daemon.notice "pack ${id} from DURG-CMS: sigload exit ${rc}" 2>/dev/null
exit "${rc}"
