#!/bin/sh
# durg-websec-test.sh - black-box test of the DURG-FW web GUI hardening (kit 2026-11-16.46, request guard kit .48)
# Run from a TEST HOST (or the firewall itself) with curl. Sends only harmless requests:
# one wrong-captcha login attempt, one oversize POST, one forged Host. No credentials used.
# Upload tests (kit .45): with -c COOKIE -U it also sends deliberately BAD files to the picture
# upload and the configuration restore and expects each to be refused. See "-U" below.
# Usage: sh durg-websec-test.sh [-b] [-m MB] [-c COOKIE -U] HOST[:PORT] [HTTP_PORT]
#   -b      also fire a 40-request burst to see the rate limit answer (may block THIS test host
#           for a while; use a host listed in durg-ratelimit exempt only if you want it ignored)
#   -m MB   configured GUI_MAX_UPLOAD_MB (default 25)
#   -c COOKIE  the session cookie of an administrator who is logged in (copy PHPSESSID=... from the
#           browser; the login captcha means this script cannot log in by itself). Never put a
#           cookie on a shared command line you do not control; it is a live session.
#   -U      run the authenticated upload tests (needs -c). Every file sent is invalid on purpose and
#           every form is incomplete, so a correct firewall changes nothing. The NTP leap-second
#           upload is NOT tested live: an incomplete NTP form could rewrite the NTP settings.
set -u
BURST=0; MB=25; COOKIE=""; UPT=0
while getopts bm:c:U o; do case $o in b) BURST=1;; m) MB=$OPTARG;; c) COOKIE=$OPTARG;; U) UPT=1;; *) exit 2;; esac; done
shift $((OPTIND-1))
[ $# -ge 1 ] || { echo "usage: $0 [-b] [-m MB] [-c COOKIE -U] HOST[:PORT] [HTTP_PORT]" >&2; exit 2; }
[ "$UPT" = 0 ] || [ -n "$COOKIE" ] || { echo "-U needs -c COOKIE (a logged-in administrator session)" >&2; exit 2; }
case "$COOKIE" in *[!A-Za-z0-9_=\;\ .%+/-]*) echo "-c: unexpected characters in the cookie" >&2; exit 2;; esac
case "$MB" in ''|*[!0-9]*) echo "-m needs a number" >&2; exit 2;; esac
H=$1; HP=${2:-80}; BASE="https://$H"
case "$H" in
  \[*\]*) HOSTONLY=${H%%]*}];;
  *:*) HOSTONLY=${H%:*};;
  *) HOSTONLY=$H;;
esac
command -v curl >/dev/null || { echo "curl is required" >&2; exit 2; }
T=$(mktemp -d) || exit 2; trap 'rm -rf "$T"' EXIT INT TERM
PASS=0; FAIL=0; WARN=0
ok(){ PASS=$((PASS+1)); echo "PASS  $1"; }
no(){ FAIL=$((FAIL+1)); echo "FAIL  $1"; }
wn(){ WARN=$((WARN+1)); echo "WARN  $1"; }
C="curl -sk --max-time 20"

echo "== Target $BASE =="
code=$($C -o "$T/login" -D "$T/h" -c "$T/jar" -w '%{http_code}' "$BASE/" 2>/dev/null); code=${code:-000}
if [ "$code" = 000 ]; then echo "FAIL  cannot reach $BASE"; exit 1; fi
[ "$code" = 200 ] && ok "login page served (HTTP 200)" || wn "login page returned HTTP $code"

echo "== Headers and disclosure =="
grep -qi '^server:.*\(lighttpd/\|[0-9]\.[0-9]\)' "$T/h" && no "Server header discloses a version" || ok "no server version in headers"
grep -qi '^x-powered-by' "$T/h" && no "X-Powered-By is sent" || ok "no X-Powered-By"
# kit 136: HSTS is off by design - the web GUI uses a self-signed certificate made at first boot, and HSTS would lock a browser
# out after a certificate change (no click-through). Reported as a note, not as a gap.
grep -qi '^strict-transport-security' "$T/h" && ok "HSTS present" || ok "no HSTS header (off by design: self-signed GUI certificate)"
grep -qi '^x-frame-options\|frame-ancestors' "$T/h" && ok "clickjacking protection present" || wn "no X-Frame-Options / frame-ancestors"
grep -qi '^x-content-type-options: *nosniff' "$T/h" && ok "nosniff present" || wn "no X-Content-Type-Options"
grep -i '^set-cookie' "$T/h" | grep -qi 'secure' && grep -i '^set-cookie' "$T/h" | grep -qi 'httponly' \
  && ok "session cookie is Secure and HttpOnly" || wn "session cookie lacks Secure or HttpOnly"
tm=$($C -o /dev/null -w '%{http_code}' -X TRACE "$BASE/" 2>/dev/null)
case "$tm" in 200) no "TRACE answered 200";; *) ok "TRACE refused (HTTP $tm)";; esac

echo "== Login captcha =="
if grep -q 'captchafld' "$T/login"; then
  ok "login form carries the captcha field"
  grep -qi 'what is [0-9]' "$T/login" && ok "captcha question is local text (no image/script from outside)" || wn "captcha question text not recognised"
  grep -Eqi '(src|href)="https?://' "$T/login" && no "login page loads an external resource" || ok "login page loads nothing external"
  tok=$(sed -n 's/.*name="\(\$[^"]*\)".*value="\([^"]*\)".*/\1=\2/p' "$T/login" | head -1)
  r=$($C -b "$T/jar" -o "$T/post" -w '%{http_code}' --data-urlencode "usernamefld=durg-test" --data-urlencode "passwordfld=wrong" --data-urlencode "captchafld=0" ${tok:+--data-urlencode "$tok"} --data "login=1" "$BASE/" 2>/dev/null)
  grep -qi 'dashboard\|logout' "$T/post" && no "wrong credentials + wrong captcha got in" || ok "wrong captcha/credentials rejected (HTTP $r)"
  grep -Eqi 'captcha|verification|invalid|wrong|incorrect' "$T/post" && ok "rejection message shown" || wn "no recognisable rejection text"
else
  wn "no captcha on the login page (GUI_LOGIN_CAPTCHA=0, or switched off with durg-captcha off)"
fi

echo "== Unauthenticated access =="
for p in /api/core/system/status /api/core/menu/search /ui/ /index.php?x=1 /wpad.dat; do
  c=$($C -o "$T/u" -w '%{http_code}' "$BASE$p" 2>/dev/null)
  case "$c" in
    401|403|404|302|301) ok "$p needs login or is absent (HTTP $c)";;
    200) if grep -qi 'usernamefld\|passwordfld\|captchafld' "$T/u"; then ok "$p shows the login page only"
         else no "$p returns content without login (HTTP 200)"; fi;;
    *) wn "$p HTTP $c";;
  esac
done

echo "== HTTP redirect (port $HP) =="
c=$(curl -s -o /dev/null -D "$T/r1" -w '%{http_code}' --max-time 10 -H 'Host: durg-forged.invalid' "http://$HOSTONLY:$HP/x?a=1" 2>/dev/null)
if [ "$c" = 000 ]; then ok "plain HTTP port closed (no redirect to test)"
else
  loc=$(sed -n 's/^[Ll]ocation: *//p' "$T/r1" | tr -d '\r' | head -1)
  case "$c" in 30[1278]) :;; *) wn "HTTP $c on port $HP";; esac
  case "$loc" in *durg-forged.invalid*) no "redirect reflects a forged Host header ($loc)";; "") case "$c" in 30[1278]) wn "redirect without Location";; *) ok "no redirect issued (HTTP $c)";; esac;; *) ok "forged Host not reflected (Location: $loc)";; esac
  case "$loc" in https://*) ok "redirect goes to HTTPS";; "") :;; *) no "redirect target is not HTTPS ($loc)";; esac
fi

echo "== Upload limit (${MB} MB) =="
dd if=/dev/zero of="$T/big" bs=1048576 count=$((MB+4)) 2>/dev/null
c=$($C -o /dev/null -w '%{http_code}' --data-binary @"$T/big" "$BASE/" 2>/dev/null)
case "$c" in 413|400|403|000|401) ok "oversize POST ($((MB+4)) MB) refused (HTTP $c)";; *) no "oversize POST accepted (HTTP $c)";; esac
dd if=/dev/zero of="$T/small" bs=1024 count=8 2>/dev/null
c=$($C -o /dev/null -w '%{http_code}' --data-binary @"$T/small" "$BASE/" 2>/dev/null)
[ "$c" != 413 ] && ok "small POST not blocked by the limit (HTTP $c)" || no "small POST rejected as too large"

echo "== Captive portal template upload =="
c=$($C -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"name":"x","content":"x"}' "$BASE/api/captiveportal/template/save_template" 2>/dev/null)
case "$c" in 401|403|404|302) ok "save_template not usable without login (HTTP $c); admin-side disable (GUI_CAPTIVE_TEMPLATE_UPLOAD=0) is checked by durg-verify";; *) wn "save_template HTTP $c - check manually";; esac

echo "== API: no endpoint enumeration, no versions (kit .48) =="
a1=$($C -o "$T/a1" -w '%{http_code}' "$BASE/api/core/firmware/status" 2>/dev/null); a2=$($C -o "$T/a2" -w '%{http_code}' "$BASE/api/durgprobe/nothing/here" 2>/dev/null)
if [ "$a1" = 401 ] && [ "$a2" = 401 ] && cmp -s "$T/a1" "$T/a2"; then ok "without a login an existing and a missing API endpoint give the same 401 answer"
else no "without a login the API tells endpoints apart (existing: HTTP $a1, missing: HTTP $a2)"; fi
$C -D "$T/eh" -o "$T/eb" "$BASE/durgprobe-missing.php" >/dev/null 2>&1
if cat "$T/eh" "$T/eb" "$T/a1" "$T/a2" 2>/dev/null | grep -qiE '^server:|lighttpd/|php/[0-9]|x-powered-by|phalcon|/usr/local/|stack trace'; then no "an error page or API error names software, a version or a path"
else ok "error pages and API errors name no software, version or path"; fi
if command -v dig >/dev/null 2>&1; then
  vb=$(dig +short +time=3 +tries=1 @"$HOSTONLY" version.bind chaos txt 2>/dev/null; dig +short +time=3 +tries=1 @"$HOSTONLY" id.server chaos txt 2>/dev/null)
  if printf '%s' "$vb" | grep -q '"'; then no "DNS answers version.bind/id.server: $(printf '%s' "$vb" | tr '\n' ' ')"; else ok "DNS does not answer version.bind or id.server (or DNS is not offered)"; fi
fi
if command -v ntpq >/dev/null 2>&1; then
  nv=$(ntpq -c rv "$HOSTONLY" 2>&1 | grep -oE 'ntpd [0-9][^ ,"]*' | head -1)
  [ -z "$nv" ] && ok "NTP does not reveal the ntpd version (ntpq rv)" || no "NTP reveals the ntpd version: $nv"
fi

echo "== Upload endpoints without a login =="
# a multipart POST to each upload page, no session: nothing may be processed
printf 'x' > "$T/u1"
for p in /system_general.php /diag_backup.php /services_ntpd.php; do
  c=$($C -o "$T/o" -w '%{http_code}' -F "conffile=@$T/u1;filename=x.xml" -F "pictfile=@$T/u1;filename=x.png" -F "leapfile=@$T/u1;filename=x.txt" -F restore=1 "$BASE$p" 2>/dev/null)
  if grep -qi 'Rejected:\|Unsupported image format\|configuration area has been restored' "$T/o"; then no "$p processed an upload without a login (HTTP $c)"
  else case "$c" in 401|403|404|302|301) ok "$p refuses an upload without login (HTTP $c)";;
       200) if grep -qi 'usernamefld\|passwordfld\|captchafld' "$T/o"; then ok "$p shows the login page for an upload without login"; else wn "$p HTTP 200 for an upload without login - check manually"; fi;;
       *) wn "$p HTTP $c for an upload without login";; esac; fi
done

if [ "$UPT" = 1 ]; then
echo "== Upload tests as the logged-in administrator (bad files only) =="
CJ="Cookie: $COOKIE"
fetch_token(){  # fetch_token PAGE -> sets TKEY TVAL, or fails
  $C -H "$CJ" -o "$T/pg" -w '%{http_code}' "$BASE$1" > "$T/pgc" 2>/dev/null
  if grep -qi 'usernamefld\|passwordfld' "$T/pg"; then return 2; fi
  l=$(sed -n 's/.*<input type="hidden" name="\([^"]*\)" value="\([^"]*\)" autocomplete="new-password".*/\1 \2/p' "$T/pg" | head -1)
  [ -n "$l" ] || return 1
  TKEY=${l% *}; TVAL=${l#* }; return 0
}
fetch_token /system_general.php; r=$?
if [ $r = 2 ]; then wn "the session cookie is not logged in (login page returned) - upload tests skipped"
elif [ $r = 1 ]; then wn "no CSRF token found on /system_general.php - upload tests skipped"
else
  ok "logged-in session works; CSRF token found"
  # CSRF: the same upload without the token must be refused before anything else
  printf 'GIF89a' > "$T/g"
  c=$($C -H "$CJ" -o "$T/o" -w '%{http_code}' -F "pictfile=@$T/g;filename=x.gif" "$BASE/system_general.php" 2>/dev/null)
  [ "$c" = 403 ] && ok "upload without a CSRF token refused (HTTP 403)" || no "upload without a CSRF token was not refused (HTTP $c)"

  expect(){  # expect PAGE LABEL MARKER fileopts... : POST with token, marker must appear in the answer
    pg=$1; lab=$2; mk=$3; shift 3
    fetch_token "$pg" || { wn "$lab: could not get a token"; return; }
    c=$($C -H "$CJ" -o "$T/o" -w '%{http_code}' -F "$TKEY=$TVAL" "$@" "$BASE$pg" 2>/dev/null)
    if grep -qi "$mk" "$T/o"; then ok "$lab refused"
    else no "$lab NOT refused (HTTP $c, no '$mk' in the answer) - check Appliance Management > General / the config history"; fi
  }
  printf '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>' > "$T/p_svg"
  printf '<html><script>alert(1)</script></html>' > "$T/p_html"
  printf '<?php system($_GET["c"]); ?>' > "$T/p_php"
  : > "$T/p_empty"
  dd if=/dev/zero of="$T/p_big" bs=1048576 count=11 2>/dev/null
  expect /system_general.php "picture: SVG with script named x.png" 'Unsupported image format\|Rejected: the picture contains script' -F "pictfile=@$T/p_svg;filename=x.png;type=image/png"
  expect /system_general.php "picture: HTML named x.jpg" 'Unsupported image format\|Rejected: the picture contains script' -F "pictfile=@$T/p_html;filename=x.jpg;type=image/jpeg"
  expect /system_general.php "picture: PHP code named shell.php.jpg" 'Unsupported image format\|Rejected: the picture contains script' -F "pictfile=@$T/p_php;filename=shell.php.jpg;type=image/jpeg"
  expect /system_general.php "picture: empty file" 'Could not read uploaded file' -F "pictfile=@$T/p_empty;filename=x.png;type=image/png"
  expect /system_general.php "picture: 11 MB file (limit 512 kB)" 'too large\|smaller than' -F "pictfile=@$T/p_big;filename=x.png;type=image/png"
  # a GIF header followed by PHP is a real polyglot: the magic-byte check passes it; the form is incomplete, so nothing is stored
  { printf 'GIF89a\001\000\001\000\200\000\000\000\000\000\377\377\377!\371\004\001\000\000\000\000,\000\000\000\000\001\000\001\000\000\002\001D\000;'; printf '<?php system($_GET["c"]); ?>'; } > "$T/p_poly"
  fetch_token /system_general.php && $C -H "$CJ" -o "$T/o" -F "$TKEY=$TVAL" -F "pictfile=@$T/p_poly;filename=poly.gif;type=image/gif" "$BASE/system_general.php" 2>/dev/null
  if grep -qi 'Rejected: the picture contains script\|Unsupported image format' "$T/o"; then ok "picture: GIF/PHP polyglot refused"
  else no "picture: a GIF/PHP polyglot was not refused (build 136 refuses script or markup code in a picture)"; fi

  printf '<?php system("id"); ?>' > "$T/r_php"
  printf '<notopnsense/>' > "$T/r_root"
  expect /diag_backup.php "restore: shell.php.xml (double extension)" 'Rejected:' -F restore=1 -F "conffile=@$T/r_php;filename=shell.php.xml;type=text/xml"
  expect /diag_backup.php "restore: file without extension" 'Rejected:' -F restore=1 -F "conffile=@$T/r_php;filename=backup;type=text/xml"
  expect /diag_backup.php "restore: config.txt" 'Rejected:' -F restore=1 -F "conffile=@$T/r_root;filename=config.txt;type=text/plain"
  expect /diag_backup.php "restore: empty .xml" 'Rejected:\|upload error\|could not be read\|could not read file' -F restore=1 -F "conffile=@$T/p_empty;filename=c.xml;type=text/xml"
  # kit 136: the answer must not show a server path (was "could not read file /var/lib/php/tmp/php...")
  if grep -q '/var/lib/php/tmp\|/tmp/php' "$T/o" 2>/dev/null; then no "restore: the error message shows a server temporary path"; else ok "restore: no server path in the error message"; fi
  expect /diag_backup.php "restore: .xml whose root is not <opnsense>" 'Rejected:' -F restore=1 -F "conffile=@$T/r_root;filename=c.xml;type=text/xml"
  # kit .48 (build 115): the central upload guard
  printf '<?xml version="1.0"?>\n<!DOCTYPE o [<!ENTITY x SYSTEM "file:///etc/passwd">]>\n<opnsense>&x;</opnsense>\n' > "$T/r_xxe"
  expect /diag_backup.php "restore: XML with an external ENTITY (XXE)" 'Rejected:' -F restore=1 -F "conffile=@$T/r_xxe;filename=c.xml;type=text/xml"
  expect /diag_backup.php "restore: name ending in a dot (backup.xml.)" 'Rejected:' -F restore=1 -F "conffile=@$T/r_root;filename=backup.xml.;type=text/xml"
  printf 'GIF89a\001\000\001\000\200\000\000\000\000\000\377\377\377!\371\004\001\000\000\000\000,\000\000\000\000\001\000\001\000\000\002\001D\000;' > "$T/p_gif"
  expect /system_general.php "picture: a real GIF named x.php.gif (executable middle extension)" 'Rejected:' -F "pictfile=@$T/p_gif;filename=x.php.gif;type=image/gif"
  echo "INFO  a valid configuration was deliberately NOT uploaded: the positive case would change the firewall."

  echo "== API calls as the logged-in administrator (bad requests only) =="
  if fetch_token /system_general.php; then
    api_bad(){  # api_bad LABEL PATH BODY : the GUI's own API path must answer 400
      c=$($C -H "$CJ" -H "X-CSRFToken: $TVAL" -H 'Content-Type: application/json' -o "$T/o" -w '%{http_code}' --data-binary "$3" "$BASE$2" 2>/dev/null)
      [ "$c" = 400 ] && ok "API refuses $1 (HTTP 400)" || no "API answered HTTP $c to $1 (400 expected)"
    }
    api_bad "an empty set call" /api/unbound/settings/set ''
    api_bad "a null JSON body" /api/unbound/settings/set 'null'
    api_bad "a \\u0000 in a field" /api/unbound/settings/set '{"unbound":{"general":{"port":"53\u0000"}}}'
    api_bad "script code in an alias import" /api/firewall/alias/import '{"data":{"aliases":{"alias":{"x":{"name":"durgprobe","type":"host","content":"<script>alert(1)</script>"}}}}}'
    api_bad "a private key in a certificate field" /api/trust/cert/add '{"cert":{"action":"import","descr":"durgprobe","crt_payload":"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"}}'
    # build 134: templates moved to /api/captiveportal/template/ and DURG-FW disables custom templates outright
    c=$($C -H "$CJ" -H "X-CSRFToken: $TVAL" -H 'Content-Type: application/json' -o "$T/o" -w '%{http_code}' --data-binary '{"name":"durgprobe","content":"UEsDBBQAAAAIAPeuel2DFtyMAwAAAAEAAAAKAAAAaW5kZXguaHRtbKsAAFBLAwQUAAAACAD3rnpdrrJrowcAAAAFAAAACQAAAHNoZWxsLnBocLOxL8goAABQSwECFAMUAAAACAD3rnpdgxbcjAMAAAABAAAACgAAAAAAAAAAAAAAgAEAAAAAaW5kZXguaHRtbFBLAQIUAxQAAAAIAPeuel2usmujBwAAAAUAAAAJAAAAAAAAAAAAAACAASsAAABzaGVsbC5waHBQSwUGAAAAAAIAAgBvAAAAWQAAAAAA"}' "$BASE/api/captiveportal/template/save_template" 2>/dev/null)
    if [ "$c" = 400 ] || grep -qi 'templates are disabled' "$T/o"; then ok "API refuses a captive portal template holding shell.php (HTTP $c)"
    else no "API answered HTTP $c to a captive portal template holding shell.php (refusal expected)"; fi
  else
    wn "no CSRF token for the API tests - skipped"
  fi
fi
fi

if [ "$BURST" = 1 ]; then
  echo "== Rate-limit burst (40 requests) =="
  i=0; bad=0; while [ $i -lt 40 ]; do
    c=$($C --max-time 5 -o /dev/null -w '%{http_code}' "$BASE/" 2>/dev/null); [ "$c" = 000 ] && bad=$((bad+1)); i=$((i+1)); done
  [ "$bad" -gt 0 ] && ok "rate limit engaged: $bad of 40 connections dropped" \
    || wn "all 40 connections served: limit not reached, this host is exempt, or a scan window is open (durg-ratelimit status)"
fi

echo; echo "RESULT: $PASS passed, $FAIL failed, $WARN warnings"
[ "$FAIL" = 0 ]
