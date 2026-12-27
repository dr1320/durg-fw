# DURG-FW kit 2026-10-27.36: web GUI input and redirect hardening (Phase 1b)

Files: `build-durg-fw.sh`, `durg-verify.sh`, `durg-sigpack.sh`, `durg-fw.conf.sample` (all .36, keep together).

## What was wrong (26.7.4 source) and what changed

| # | Finding | Change | Setting |
|---|---|---|---|
| 1 | Anyone, before login, can send a 200 MB body: lighttpd `server.max-request-size = 209715` kB, PHP `upload_max_filesize` and `post_max_size` 200M. Same limit on the captive portal API dispatcher. | All four set to 16 MB (16384 kB). The edits are pattern based, so the number can be changed on a later build. lighttpd refuses a larger body with 413 before PHP sees it. | `GUI_MAX_UPLOAD_MB=16` |
| 2 | The port-80 redirect target is built from the client's Host header (`https://%1...`), is a cacheable 301, and a request with no Host header gets no redirect (the GUI is then served over HTTP). | A new function `durg_gui_redirect_host()` picks the host from the setting, else the listener address, else `hostname.domain`, else `hostname`, else `localhost`. Only host names and IP addresses pass its check (trailing newline rejected). The redirect no longer depends on a Host header and is a 302. | `GUI_HTTP_REDIRECT=1`, `GUI_HTTP_REDIRECT_HOST` |
| 3 | The captive portal template upload takes a ZIP with no extension, size or member-name limits. | `save_template` returns an error for every POST. Only the built-in default template exists. Existing templates in a restored configuration are not removed. | `GUI_CAPTIVE_TEMPLATE_UPLOAD=0` |

Checked and left alone: the post-login `?url=` redirect (rejects hosts, schemes, backslashes, `..`); session cookies (HttpOnly, Secure over HTTPS, SameSite Lax); the captive portal zone redirect (its target is the interface address, and `redirurl` is the original URL by design).

## Lines for `durg-fw.conf` (I did not edit your file)

```
GUI_MAX_UPLOAD_MB=16
GUI_HTTP_REDIRECT=1
GUI_HTTP_REDIRECT_HOST="<name or address operators use, e.g. 192.168.1.1>"
GUI_CAPTIVE_TEMPLATE_UPLOAD=0
```
The first, second and fourth are the defaults, so only the host line is a real decision. If you leave it empty, a GUI listening on all interfaces redirects to `hostname.domain`, which must resolve for the clients.

## Why the self-signed certificate still matters

The redirect cannot protect a first visit: whoever sits between the browser and the firewall can answer port 80 themselves. The fixed target only removes the Host-header and caching problems. HSTS stays off (`GUI_HSTS=0`) until a DRDO CA certificate is installed, because HSTS on a self-signed certificate locks users out of the warning page.

## Tested here

- All three edits applied to copies of the real 26.7.4 files: each anchor occurs exactly once, `php -l` passes on `webgui.inc` and `TemplateController.php`, a second run changes nothing, changing the MB value or the host on a later run works, and with all three settings off the files stay identical to upstream.
- Three deliberately changed upstream files (host condition, `post_max_size`, controller guard) each stop the build with a clear message.
- `durg_gui_redirect_host()` run with 11 inputs: forged or malformed values (`evil.com/x"y`, a name with CR/LF, a trailing newline) fall through to the firewall's own name; IPv6 is bracketed; empty configuration gives `localhost`.
- Settings validation: 200 limit, non-numbers, bad host names, IPv6, host without redirect.
- `durg-verify.sh --root` on a root built that way: 13 new checks pass; five breakages (limit back to 209715, 301, `%1` target, php.ini back to 200M, upload guard removed) are each caught.
- New runtime checks (run with `--runtime` on the firewall): a forged Host header does not reach `Location`, a request without Host is redirected, and a body just over the limit gets 413.

## Not verified (needs your VM)

- Real lighttpd behaviour. No lighttpd exists in my sandbox, so the generated configuration was not loaded. The one construct to watch is `url.redirect-code = 302` inside the redirect block; if lighttpd rejects it, the GUI does not start. Check `lighttpd -tt -f /usr/local/etc/lighttpd_webgui/lighttpd.conf` and `curl -sI -H 'Host: x.invalid' http://<ip>/` after install.
- Whether any legitimate GUI upload on your units exceeds 16 MB (restore of a very large configuration). Raise `GUI_MAX_UPLOAD_MB` if so.
- The captive portal pages in a browser (the Templates tab shows the new message when someone tries to upload).
