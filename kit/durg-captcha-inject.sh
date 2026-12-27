# ---------------------------------------------------------------------------
# inject_local_captcha() - add a 100% local math CAPTCHA to the DURG-FW
# (OPNsense) web GUI login page. No external services, no GD dependency.
#
# Append this function to build-durg-fw.sh (it reuses that script's existing
# replace_exact()/log()/die() helpers) and call it on the pinned core tree,
# e.g.  inject_local_captcha "${COREDIR}/src/www/authgui.inc"
#
# It makes two exact-match, idempotent edits to src/www/authgui.inc:
#   (1) a one-time CAPTCHA check guarding authenticate() in the POST handler
#       (verified BEFORE credential validation -> saves cycles; the upstream
#        ~2s failed-login penalty in Auth/Base.php still applies on bad creds);
#   (2) the challenge + input field rendered just before the Login button in
#       display_login_form(), matching the existing Bootstrap form styling.
#
# Security properties: answer stored server-side in $_SESSION only; regenerated
# per render with random_int(); strict (int)=== comparison + ctype_digit guard;
# unset on every attempt (anti-replay); session_regenerate_id() on success is
# already done by upstream authgui.inc.
#
# NOTE (read before enabling):
#  * authgui.inc is core login code. A bad patch locks EVERY admin out of the
#    GUI. The function die()s if an anchor is not found exactly once, so the
#    build FAILS LOUD rather than silently shipping without the control.
#  * TEST IN A VM before any deployment, and keep console access (menu option 3
#    resets the root password) as your recovery path.
#  * A math CAPTCHA is scriptable; it is NOT a substitute for MFA. For OWASP A07
#    / CERT-In 5.6.5, enable TOTP MFA as the primary control. This only blunts
#    naive automated login floods, on top of the existing 2s penalty.
#  * Applies to the web GUI local/LDAP login form only - not the API, SSH or
#    console. API automation is unaffected.
# ---------------------------------------------------------------------------
inject_local_captcha() {
	_ag="$1"
	[ -f "${_ag}" ] || die "${_ag:-authgui.inc} not found - cannot inject login CAPTCHA"
	if grep -q 'durg_captcha_sum' "${_ag}"; then
		log "login CAPTCHA already injected (${_ag})"
		return 0
	fi

	# (1) Authentication validation: verify the one-time math CAPTCHA before any
	#     credential check. && short-circuits, so authenticate() is skipped on a
	#     bad CAPTCHA (saves cycles, as requested).
	_val_old='        $is_authenticated = $authFactory->authenticate("WebGui", $_POST['"'"'usernamefld'"'"'], $_POST['"'"'passwordfld'"'"']);'
	_val_new='        /* DURG-FW: verify local math CAPTCHA before credential check (one-time, anti-replay) */
        $durg_captcha_ok = isset($_SESSION['"'"'durg_captcha_sum'"'"'])
            && isset($_POST['"'"'captchafld'"'"']) && ctype_digit((string)$_POST['"'"'captchafld'"'"'])
            && (int)$_POST['"'"'captchafld'"'"'] === (int)$_SESSION['"'"'durg_captcha_sum'"'"'];
        unset($_SESSION['"'"'durg_captcha_sum'"'"']);
        if (!$durg_captcha_ok) {
            auth_log("Web GUI CAPTCHA failed for '"'"'{$_POST['"'"'usernamefld'"'"']}'"'"' from {$_SERVER['"'"'REMOTE_ADDR'"'"']}");
        }
        $is_authenticated = $durg_captcha_ok && $authFactory->authenticate("WebGui", $_POST['"'"'usernamefld'"'"'], $_POST['"'"'passwordfld'"'"']);'
	replace_exact "${_ag}" 1 "${_val_old}" "${_val_new}" \
		|| die "CAPTCHA: authenticate() anchor not found exactly once in ${_ag} (upstream changed) - review before shipping"

	# (2) Login page: generate the challenge and render the field before the
	#     Login button. Matches the existing form-group / form-control styling.
	_btn='        <button type="submit" name="login" value="1" class="btn btn-primary pull-right"><?=gettext("Login"); ?></button>'
	_fld='        <div class="form-group">
          <?php
            /* DURG-FW local math CAPTCHA: answer kept server-side, regenerated per render */
            if (session_status() !== PHP_SESSION_ACTIVE) { @session_start(); }
            $durg_a = random_int(1, 9);
            $durg_b = random_int(1, 9);
            $_SESSION['"'"'durg_captcha_sum'"'"'] = $durg_a + $durg_b;
          ?>
          <label for="captchafld"><?= sprintf(gettext("Verification: what is %d + %d?"), $durg_a, $durg_b) ?></label>
          <input id="captchafld" type="text" name="captchafld" class="form-control" tabindex="3" autocomplete="off" inputmode="numeric" pattern="[0-9]*" required="required" />
        </div>

'"${_btn}"''
	replace_exact "${_ag}" 1 "${_btn}" "${_fld}" \
		|| die "CAPTCHA: Login-button anchor not found exactly once in ${_ag} (upstream changed) - review before shipping"

	log "login CAPTCHA injected into ${_ag}"
}
