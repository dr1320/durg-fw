#!/bin/sh
# Installer step "rootpass" (DURG-FW, kit .53): set the root password - REQUIRED.
# Replaces the upstream opnsense-rootpass script in the installer package. The
# password is checked by the new installation itself (opnsense-shell password
# root -h 0, which applies the password policy of the shipped configuration),
# so the rules are exactly those of the web login: a password accepted here is
# not forced to change again at the first login. The step repeats until a
# password is accepted; Cancel does not keep the factory default password.
# @@RULES@@ is filled in by build-durg-fw.sh from GUI_PW_MIN_LENGTH/GUI_PW_COMPLEXITY.

BT="DURG-FW Installer"
TITLE="Set root password (required)"
RULES="@@RULES@@"
PASS1=$(mktemp /tmp/passwd.XXXXXX) || exit 1
PASS2=$(mktemp /tmp/passwd.XXXXXX) || exit 1
trap 'rm -f "${PASS1}" "${PASS2}"' EXIT

note() {
	bsddialog --backtitle "${BT}" --title "${TITLE}" --ok-label "Back" --msgbox "$1" 0 0
}

while :; do
	: > "${PASS1}"; : > "${PASS2}"
	if ! bsddialog --backtitle "${BT}" --title "${TITLE}" --clear --insecure "${@}" \
	    --passwordbox "Choose the password of the system management account (root).\n\n${RULES}" 13 64 2> "${PASS1}"; then
		note "A root password is required to complete the installation.\nThe factory default password is not kept."
		continue
	fi
	[ -s "${PASS1}" ] || { note "The password cannot be empty."; continue; }
	if ! bsddialog --backtitle "${BT}" --title "${TITLE}" --clear --insecure "${@}" \
	    --passwordbox "Confirm the password of the system management account (root):" 9 64 2> "${PASS2}"; then
		continue
	fi
	if ! cmp -s "${PASS1}" "${PASS2}"; then
		note "The entered passwords did not match."
		continue
	fi
	_out=$( (cat "${PASS1}"; echo) | chroot "${BSDINSTALL_CHROOT}" /usr/local/sbin/opnsense-shell password root -h 0 2>&1)
	_rc=$?
	if [ ${_rc} -eq 0 ]; then
		exit 0
	fi
	# kit 128: one reason per line - bsddialog joins real newlines, so pass them as "\n" (125-127 finding)
	_why=$(printf '%s\n' "${_out}" | sed -n 's/^ - /- /p' | awk 'NR > 1 { printf "\\n" } { printf "%s", $0 }')
	note "Password not accepted:\n${_why:-the password could not be set}\n\n${RULES}"
done
