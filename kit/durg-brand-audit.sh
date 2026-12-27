#!/bin/sh
# ---------------------------------------------------------------------------
# durg-brand-audit.sh - list GENUINELY user-visible "OPNsense" strings in the
# DURG-FW web GUI, so you can rebrand the real tail in one pass instead of
# hunting the GUI screen by screen.
#
# It filters by the MATCHED TEXT (not the file path, which is itself full of
# .../OPNsense/... module directories) and drops things that must NOT change:
#   - internal identifiers : view paths ('OPNsense/Mod'), namespaces (OPNsense\),
#                            config mounts (//OPNsense/), <source>, element IDs
#                            (OPNsenseStdWaitDialog), the gettext text-domain
#   - required attribution : the License/About page (based on OPNsense/FreeBSD/
#                            pfSense) - keep it, or drop the page entirely
#   - test fixtures        : */tests/*  (never shipped)
#
# Usage:
#   sh durg-brand-audit.sh                 # audit the running system
#   sh durg-brand-audit.sh /path/to/root   # audit an unpacked image / chroot
# Exit status: 0 always (this is a report, not a gate).
# ---------------------------------------------------------------------------
R="${1:-}"
MVC="${R}/usr/local/opnsense/mvc/app"
WWW1="${R}/usr/local/www"
WWW2="${R}/usr/local/opnsense/www"

# Noise filter, applied to the matched LINE CONTENT only (identifiers +
# attribution + tests). Exported so awk reads it verbatim via ENVIRON.
NOISE='<mount>|<source>|OPNsense\\|OPNsense\.[A-Za-z]|['\''"/]OPNsense/|view->pick|template reload|Std(Wait)?Dialog|id="OPNsense|="OPNsense[A-Z]|defaultDomain|bind_textdomain|@package|@subpackage|Copyright|based on|is a fork|thank all contributors|OPNsense \(HTTPS'
export NOISE

# reads `path:lineno:content`, drops lines whose CONTENT matches NOISE,
# strips the root prefix for readable output
_cfilter() {
	awk -F: 'BEGIN{n=ENVIRON["NOISE"]; r=ENVIRON["AR"]}
		{ c=$0; sub(/^[^:]*:[0-9]+:/,"",c);
		  if (c !~ n) { if (r!="" && index($0,r)==1) $0=substr($0,length(r)+1); print } }'
}
AR="${R}"; export AR

echo "=============================================================="
echo " DURG-FW brand audit  (visible 'OPNsense' only; ${R:-running system})"
echo "=============================================================="

echo
echo "## 1. XML label / description / option text  (models, forms, menus)"
echo "##    These render in the GUI. Rebrand the label TEXT; keep value= codes."
if [ -d "${MVC}/models" ] || [ -d "${MVC}/controllers" ]; then
	grep -RnE ">[^<]*OPNsense[^<]*<" --exclude-dir=tests --exclude-dir=contrib --exclude-dir=vendor "${MVC}/models" "${MVC}/controllers" 2>/dev/null | _cfilter
else
	echo "   (mvc tree not found under ${R:-/})"
fi

echo
echo "## 2. Page template visible text  (.volt)"
echo "##    Visible page/body text. headTitle fallback lives here too (License/About page excluded: keep its attribution)."
grep -RnI "OPNsense" --exclude='license.volt' --exclude-dir=tests "${MVC}/views" 2>/dev/null | _cfilter

echo
echo "## 3. JavaScript user-facing strings"
echo "##    Ignore element IDs/selectors; look for quoted UI text / titles."
grep -RnI "OPNsense" "${WWW1}/js" "${WWW2}/js" 2>/dev/null \
	| grep -vE "^[^:]*:[0-9]+:[[:space:]]*(//|\*)" | _cfilter

echo
echo "## 4. Theme folder names  (cosmetic; controlled by RENAME_THEME in build)"
for _d in "${WWW2}/themes" "${WWW1}/themes"; do
	[ -d "${_d}" ] && ls -1 "${_d}" 2>/dev/null | grep -i opnsense | sed "s#^#   theme: #"
done

echo
echo "--------------------------------------------------------------"
echo "Guidance:"
echo " * Section 1 labels  -> rebrand text only (build: targeted edit; HA done)."
echo " * Section 2 title fallback -> set the product name instead of OPNsense."
echo " * Section 4 themes  -> set RENAME_THEME=1 in durg-fw.conf and rebuild."
echo " * License/About attribution is intentionally NOT listed - keep it,"
echo "   or remove the page with GUI_REMOVE_LICENSE=1."
echo " * Anything like OPNsense/... , OPNsense\\... , //OPNsense/... or an"
echo "   element ID is an identifier - do NOT change it."
echo "--------------------------------------------------------------"
