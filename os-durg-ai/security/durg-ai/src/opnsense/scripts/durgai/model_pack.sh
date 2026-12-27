#!/bin/sh
#
# Copyright (C) 2026 DURG Networks
# All rights reserved. BSD 2-Clause.
#
# Signed packs for the two things a unit can load: the language model (GGUF)
# and the trained anomaly scorer (phase 2, Isolation Forest JSON). Neither is
# in the installer image; they are copied to the unit (scp, USB) and loaded
# here.
#
#   model_pack.sh load /var/db/durg-ai/incoming/<pack>.tar
#   model_pack.sh status
#
# A pack is a tar with exactly three members:
#   model.gguf | scorer.json   the payload
#   MANIFEST                   type=gguf|scorer, name=, version=, sha256=, size=
#   MANIFEST.sig               openssl dgst -sha256 -sign signature of MANIFEST
# made offline with tools/make-model-pack.sh. The signing key is pinned at
# /usr/local/etc/durgai/model-signing.pub (installed by the DURG-FW kit).

set -u
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export LC_ALL=C

STATE=/var/db/durg-ai
MODELS=${STATE}/models
INCOMING=${STATE}/incoming
PUBKEY=/usr/local/etc/durgai/model-signing.pub
SCRIPTS=/usr/local/opnsense/scripts/durgai

say()  { logger -t durg-ai -p auth.notice -- "model: $*"; echo "$*"; }
fail() { logger -t durg-ai -p auth.warning -- "model: REFUSED: $*"; echo "ERROR: $*"; [ -n "${TMP:-}" ] && rm -rf "${TMP}"; exit 1; }

manifest_get() { sed -n "s/^$1=//p" "$2" | head -n 1; }

do_load() {
	_pack="$1"
	case "${_pack}" in
	*..*|*[!A-Za-z0-9._/-]*|"") fail "bad pack path" ;;
	/*) ;;
	*) fail "pack path must be absolute" ;;
	esac
	[ -f "${_pack}" ] && [ ! -L "${_pack}" ] || fail "${_pack} is not a regular file"
	[ -f "${PUBKEY}" ] || fail "no pinned model-signing key at ${PUBKEY}"

	_members="$(tar -tf "${_pack}" 2>/dev/null | sort | tr '\n' ' ')"
	case "${_members}" in
	"MANIFEST MANIFEST.sig model.gguf ") _payload=model.gguf ;;
	"MANIFEST MANIFEST.sig scorer.json ") _payload=scorer.json ;;
	*) fail "pack must contain exactly MANIFEST, MANIFEST.sig and model.gguf or scorer.json (found: ${_members})" ;;
	esac

	mkdir -p "${INCOMING}" "${MODELS}"
	TMP="$(mktemp -d "${INCOMING}/.load.XXXXXX")" || fail "mktemp failed"
	tar -xf "${_pack}" -C "${TMP}" MANIFEST MANIFEST.sig "${_payload}" || fail "could not unpack"
	for _f in MANIFEST MANIFEST.sig "${_payload}"; do
		[ -f "${TMP}/${_f}" ] && [ ! -L "${TMP}/${_f}" ] || fail "${_f} is not a regular file"
	done

	openssl dgst -sha256 -verify "${PUBKEY}" -signature "${TMP}/MANIFEST.sig" "${TMP}/MANIFEST" >/dev/null 2>&1 \
		|| fail "MANIFEST signature does not verify against ${PUBKEY}"

	_type="$(manifest_get type "${TMP}/MANIFEST")"
	_name="$(manifest_get name "${TMP}/MANIFEST")"
	_ver="$(manifest_get version "${TMP}/MANIFEST")"
	_sha="$(manifest_get sha256 "${TMP}/MANIFEST")"
	_size="$(manifest_get size "${TMP}/MANIFEST")"
	[ -n "${_type}" ] || _type=gguf     # 0.1 packs had no type line
	case "${_type}:${_payload}" in
	gguf:model.gguf|scorer:scorer.json) ;;
	*) fail "MANIFEST type ${_type} does not match the payload ${_payload}" ;;
	esac
	echo "${_sha}" | grep -qE '^[a-f0-9]{64}$' || fail "MANIFEST has no valid sha256"
	[ "$(stat -f %z "${TMP}/${_payload}")" = "${_size}" ] || fail "size does not match MANIFEST"
	[ "$(sha256 -q "${TMP}/${_payload}")" = "${_sha}" ] || fail "sha256 does not match MANIFEST"

	if [ "${_type}" = "scorer" ]; then
		/usr/local/bin/python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(d.get("type")!="iforest")' \
			"${TMP}/scorer.json" || fail "scorer.json is not an iforest scorer"
		mv "${TMP}/scorer.json" "${MODELS}/scorer.json.new"
		mv "${TMP}/MANIFEST" "${MODELS}/scorer.manifest"
		chmod 0644 "${MODELS}/scorer.json.new" "${MODELS}/scorer.manifest"
		echo "${_sha}" > "${MODELS}/scorer.sha256.new"
		mv "${MODELS}/scorer.json.new" "${MODELS}/scorer.json"
		mv "${MODELS}/scorer.sha256.new" "${MODELS}/scorer.sha256"
		rm -rf "${TMP}"; TMP=""
		say "loaded anomaly scorer ${_name} ${_ver} (sha256 ${_sha})"
		return 0
	fi

	[ "$(head -c 4 "${TMP}/model.gguf")" = "GGUF" ] || fail "model.gguf is not a GGUF file"
	_old="$(cat "${MODELS}/active.sha256" 2>/dev/null || true)"
	mv "${TMP}/model.gguf" "${MODELS}/${_sha}.gguf"
	mv "${TMP}/MANIFEST" "${MODELS}/${_sha}.manifest"
	chmod 0644 "${MODELS}/${_sha}.gguf" "${MODELS}/${_sha}.manifest"
	ln -sfh "${_sha}.gguf" "${MODELS}/active.gguf"
	echo "${_sha}" > "${MODELS}/active.sha256.new" && mv "${MODELS}/active.sha256.new" "${MODELS}/active.sha256"
	rm -rf "${TMP}"; TMP=""

	# keep the active and the previous model (rollback), drop the rest
	if [ -n "${_old}" ] && [ "${_old}" != "${_sha}" ]; then
		echo "${_old}" > "${MODELS}/previous.sha256"
	fi
	_prev="$(cat "${MODELS}/previous.sha256" 2>/dev/null || true)"
	for _m in "${MODELS}"/*.gguf; do
		_b="$(basename "${_m}" .gguf)"
		case "${_b}" in active|"${_sha}"|"${_prev}") ;; *) rm -f "${_m}" "${MODELS}/${_b}.manifest" ;; esac
	done

	say "loaded ${_name} ${_ver} (sha256 ${_sha})"
	if "${SCRIPTS}/service.sh" status | grep -q 'is running$'; then
		"${SCRIPTS}/service.sh" restart
	fi
}

do_status() {
	if [ -f "${MODELS}/active.sha256" ]; then
		_sha="$(cat "${MODELS}/active.sha256")"
		echo "language model: $(manifest_get name "${MODELS}/${_sha}.manifest" 2>/dev/null) $(manifest_get version "${MODELS}/${_sha}.manifest" 2>/dev/null)"
		echo "sha256:  ${_sha}"
	else
		echo "language model: none loaded"
	fi
	echo "service: $("${SCRIPTS}/service.sh" status)"
	if [ -f "${MODELS}/scorer.manifest" ]; then
		echo "anomaly scorer: $(manifest_get name "${MODELS}/scorer.manifest") $(manifest_get version "${MODELS}/scorer.manifest")"
	else
		echo "anomaly scorer: none (deterministic detectors only)"
	fi
}

TMP=""
case "${1:-}" in
load)   [ $# -eq 2 ] || fail "usage: $0 load /path/pack.tar"; do_load "$2" ;;
status) do_status ;;
*)      echo "usage: $0 load <pack.tar> | status"; exit 1 ;;
esac
