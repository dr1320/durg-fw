# -----------------------------------------------------------------------------
# DURG-FW kit: os-durg-ai integration (AI_ASSIST).
#
# Not a standalone script: paste the three parts into build-durg-fw.sh at the
# places named below. They use the kit's own helpers (step, log, warn, die,
# run, set_loader_var) and variables (PLUGINSDIR, COREDIR, TOOLSDIR,
# OPN_SERIES, LOGO_SOURCE_DIR, EXTRA_PLUGINS, PLUGINS_MODIFIED, TOOLS_MODIFIED).
# -----------------------------------------------------------------------------

# === PART 1: section 1 defaults (next to the other ": ${VAR=...}" lines) =====
: "${AI_ASSIST=0}"                 # 1 = ship os-durg-ai 0.2 (installed, DISABLED): triage, anomaly detection, rule assistant, config audit; see durg-fw.conf.ai-assist
: "${AI_PLUGIN_SRC=}"              # unpacked os-durg-ai/security/durg-ai; default LOGO_SOURCE_DIR/ai/durg-ai
: "${AI_MODEL_SIGNING_PUBKEY=}"    # model-signing.pub (public key only); required with AI_ASSIST=1
: "${AI_RACCT=1}"                  # 1 = kern.racct.enable=1 in rc.loader.d (the jail's memory cap needs it)


# === PART 2: pre-flight (after the EXTRA_PLUGINS name loop, ~line 1822) =======
if [ "${AI_ASSIST}" = "1" ]; then
	: "${AI_PLUGIN_SRC:=${LOGO_SOURCE_DIR}/ai/durg-ai}"
	[ -f "${AI_PLUGIN_SRC}/Makefile" ] \
		|| die $LINENO "AI_ASSIST=1: no plugin at ${AI_PLUGIN_SRC} (copy os-durg-ai/security/durg-ai there)"
	grep -qE '^PLUGIN_NAME=[[:space:]]*durg-ai[[:space:]]*$' "${AI_PLUGIN_SRC}/Makefile" \
		|| die $LINENO "AI_ASSIST=1: ${AI_PLUGIN_SRC}/Makefile is not the durg-ai plugin"
	[ "${PLUGIN_STRATEGY}" = "A" ] \
		|| die $LINENO "AI_ASSIST=1 needs PLUGIN_STRATEGY=A (os-durg-ai and llama-cpp come from your mirror)"
	[ -n "${AI_MODEL_SIGNING_PUBKEY}" ] && [ -f "${AI_MODEL_SIGNING_PUBKEY}" ] \
		|| die $LINENO "AI_ASSIST=1: AI_MODEL_SIGNING_PUBKEY must name the model-signing PUBLIC key"
	openssl pkey -pubin -in "${AI_MODEL_SIGNING_PUBKEY}" -noout 2>/dev/null \
		|| die $LINENO "AI_MODEL_SIGNING_PUBKEY is not a PEM public key"
	if grep -q 'PRIVATE KEY' "${AI_MODEL_SIGNING_PUBKEY}"; then
		die $LINENO "AI_MODEL_SIGNING_PUBKEY contains a PRIVATE key - keep it offline"
	fi
	case " ${EXTRA_PLUGINS} " in
	*" os-durg-ai "*) ;;
	*) EXTRA_PLUGINS="${EXTRA_PLUGINS} os-durg-ai" ;;
	esac
fi


# === PART 3: build step (after "Extended security hardening", ~line 3570) =====
if [ "${AI_ASSIST}" = "1" ]; then
	step "AI assistant: os-durg-ai (shipped disabled)"
	_aidst="${PLUGINSDIR}/security/durg-ai"
	run $LINENO rm -rf "${_aidst}"
	run $LINENO mkdir -p "${_aidst}"
	run $LINENO cp -R "${AI_PLUGIN_SRC}/" "${_aidst}/"
	run $LINENO mkdir -p "${_aidst}/src/etc/durgai"
	run $LINENO install -m 0444 "${AI_MODEL_SIGNING_PUBKEY}" "${_aidst}/src/etc/durgai/model-signing.pub"
	echo "${_aidst}" >> "${PLUGINS_MODIFIED}"
	log "  plugin: security/durg-ai, model-signing key pinned at /usr/local/etc/durgai/model-signing.pub"

	# llama.cpp must be in the packages set your mirror serves. CPU-only:
	# turn its GPU options off in the ports tree (make -C misc/llama-cpp config).
	_aipc="${TOOLSDIR}/config/${OPN_SERIES}/ports.conf"
	if ! sed -e 's/#.*//' "${_aipc}" | grep -qE '^[[:space:]]*misc/llama-cpp([[:space:]]|$)'; then
		printf 'misc/llama-cpp\n' >> "${_aipc}"
		echo "${_aipc}" >> "${TOOLS_MODIFIED}"
		log "  ports.conf: misc/llama-cpp added (rebuild the packages set: PACKAGES_SOURCE=build)"
	fi

	if [ "${AI_RACCT}" = "1" ]; then
		set_loader_var $LINENO "${COREDIR}/src/etc/rc.loader.d/20-misc" kern.racct.enable "1"
	else
		warn "AI_RACCT=0: the local model will refuse to start (no enforceable memory cap)"
	fi

	# Phase 2 (anomaly detection) reads eve flow, dns and tls events. JA4 in
	# the tls event is SURICATA_JA4=1; flow and dns must be logged too. Report
	# only - the operator turns them on in Services: Intrusion Detection, and
	# the plugin's status line says when they are missing.
	_aiy="${COREDIR}/src/opnsense/service/templates/OPNsense/IDS/suricata.yaml"
	for _t in flow dns tls; do
		if ! grep -qE "^[[:space:]]+- ${_t}([:[:space:]]|\$)" "${_aiy}" 2>/dev/null; then
			warn "AI_ASSIST: eve-log type '${_t}' not found in ${_aiy#${COREDIR}/} - anomaly detection needs it (check the IDS template)"
		fi
	done
	[ "${SURICATA_JA4}" = "1" ] || warn "AI_ASSIST: SURICATA_JA4=0 - the new-TLS-fingerprint detector will see no JA4"

	# The shipped config has no <durgai> section, so the model default
	# (enabled=0) applies: nothing runs until an operator turns it on.
	if grep -q '<durgai>' "${COREDIR}/src/etc/config.xml.sample" 2>/dev/null; then
		die $LINENO "AI_ASSIST: the shipped config must not pre-enable DURG AI"
	fi
fi
