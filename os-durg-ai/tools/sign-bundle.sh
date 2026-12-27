#!/bin/sh
#
# Copyright (C) 2026 DURG Networks
# All rights reserved. BSD 2-Clause.
#
# For the DURG AI server: sign a suggestions bundle before publishing it.
#
#   sh sign-bundle.sh -k bundle-signing.key bundle.json <publish dir>
#
# Publishes <dir>/v1/bundle.json and <dir>/v1/bundle.json.sig, which the
# firewalls fetch over mutual TLS. The firewall rejects a bundle whose
# "issued" is not newer than the last one it accepted, so set "issued" to
# the current time on every publish, and "expires" a little after the next
# expected publish (e.g. issued + 1800).
#
# Key pair (the public key goes into Services: DURG AI: Settings):
#   openssl ecparam -name secp384r1 -genkey -noout -out bundle-signing.key
#   openssl ec -in bundle-signing.key -pubout -out bundle-signing.pub
# Prefer an HSM or a separate signing host over a key file on the AI server.

set -eu
KEY=""
while getopts k: o; do case "$o" in k) KEY="$OPTARG" ;; *) exit 1 ;; esac; done
shift $((OPTIND - 1))
[ $# -eq 2 ] && [ -n "${KEY}" ] || { echo "usage: $0 -k key bundle.json publish-dir" >&2; exit 1; }
BUNDLE="$1"; DIR="$2/v1"
python3 -c 'import json,sys; b=json.load(open(sys.argv[1])); assert b.get("version")==1' "${BUNDLE}" \
	|| { echo "not a version 1 bundle" >&2; exit 1; }
mkdir -p "${DIR}"
cp "${BUNDLE}" "${DIR}/bundle.json.new"
openssl dgst -sha256 -sign "${KEY}" -out "${DIR}/bundle.json.sig.new" "${DIR}/bundle.json.new"
# publish the signature first: a firewall that reads the new json with the
# old signature just rejects it once and retries on the next poll
mv "${DIR}/bundle.json.sig.new" "${DIR}/bundle.json.sig"
mv "${DIR}/bundle.json.new" "${DIR}/bundle.json"
echo "published ${DIR}/bundle.json"
