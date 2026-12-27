#!/bin/sh
#
# Copyright (C) 2026 DURG Networks
# All rights reserved. BSD 2-Clause.
#
# Run OFFLINE, on the machine that holds the model-signing private key.
#
#   sh make-model-pack.sh [-t gguf|scorer] -k model-signing.key -n <name> -v <version> -o <pack.tar> <file>
#
# -t gguf (default): a language model, model.gguf
# -t scorer: the phase-2 anomaly scorer from train-anomaly.py, scorer.json
#
# One-time key pair (keep the private key offline, like image-signing.key):
#   openssl ecparam -name secp384r1 -genkey -noout -out model-signing.key
#   openssl ec -in model-signing.key -pubout -out model-signing.pub
# Give model-signing.pub to the build kit (AI_MODEL_SIGNING_PUBKEY).
#
# Choose the model before packing it: an instruct model in GGUF format,
# 4-bit quantised (Q4_K_M), 1-4B parameters for a firewall, with a licence
# your organisation has cleared. Benchmark it on the target unit under full
# IPS load first.

set -eu
KEY=""; NAME=""; VER=""; OUT=""; TYPE=gguf
usage() { echo "usage: $0 [-t gguf|scorer] -k key -n name -v version -o pack.tar file" >&2; exit 1; }
while getopts t:k:n:v:o: o; do
	case "$o" in t) TYPE="$OPTARG" ;; k) KEY="$OPTARG" ;; n) NAME="$OPTARG" ;; v) VER="$OPTARG" ;; o) OUT="$OPTARG" ;; *) usage ;; esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] && [ -n "${KEY}" ] && [ -n "${NAME}" ] && [ -n "${VER}" ] && [ -n "${OUT}" ] || usage
MODEL="$1"
echo "${NAME}${VER}" | grep -qE '^[A-Za-z0-9._-]+$' || { echo "name/version: letters, digits, . _ - only" >&2; exit 1; }
case "${TYPE}" in
gguf)   PAYLOAD=model.gguf
	[ "$(head -c 4 "${MODEL}")" = "GGUF" ] || { echo "${MODEL} is not a GGUF file" >&2; exit 1; } ;;
scorer) PAYLOAD=scorer.json
	python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(d.get("type")!="iforest")' "${MODEL}" \
		|| { echo "${MODEL} is not an iforest scorer (train-anomaly.py)" >&2; exit 1; } ;;
*)      usage ;;
esac

if command -v sha256 >/dev/null 2>&1; then SHA="$(sha256 -q "${MODEL}")"; else SHA="$(sha256sum "${MODEL}" | cut -d' ' -f1)"; fi
SIZE="$(wc -c < "${MODEL}" | tr -d ' ')"

TMP="$(mktemp -d)"; trap 'rm -rf "${TMP}"' EXIT
cp "${MODEL}" "${TMP}/${PAYLOAD}"
printf 'type=%s\nname=%s\nversion=%s\nsha256=%s\nsize=%s\ncreated=%s\n' \
	"${TYPE}" "${NAME}" "${VER}" "${SHA}" "${SIZE}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "${TMP}/MANIFEST"
openssl dgst -sha256 -sign "${KEY}" -out "${TMP}/MANIFEST.sig" "${TMP}/MANIFEST"
tar -cf "${OUT}" -C "${TMP}" MANIFEST MANIFEST.sig "${PAYLOAD}"
echo "pack: ${OUT}"
echo "sha256 of ${PAYLOAD}: ${SHA}"
echo "on the firewall: copy the pack to /var/db/durg-ai/incoming/ and run"
echo "  configctl durgai model load /var/db/durg-ai/incoming/$(basename "${OUT}")"
