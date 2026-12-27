# DURG-FW kit 2026-10-27.35: scan window, runtime rate control, login captcha

Files: `build-durg-fw.sh`, `durg-verify.sh`, `durg-sigpack.sh`, `durg-fw.conf.sample` (all .35, keep them together).

## What changed

| Area | Change |
|---|---|
| Rate limit | The anti-lockout rule no longer has fixed numbers. `MGMT_CONN_RATE` (default `60/10`) is only the default; the live state is read from `config.xml` (`system/durg/ratelimit`) each time the ruleset is generated. |
| `durg-ratelimit` | New root command (console or SSH): scan windows, runtime rate, permanent exempt sources, unlock, why, status. |
| Scan window | `scan-window --for 4h --reason "..."` lifts the limit for all sources (or `--net lan`, `--from CIDR,...`), clears current lockouts and ends by itself. `--for` and `--reason` are required, 5 minutes minimum, `MGMT_SCAN_MAX_HOURS` (12) maximum. The end time is in the configuration, so a reboot cannot leave it open; a one-minute cron job (`durg ratelimit expire`) closes it. `extend` adds time but never beyond the maximum from now. |
| Captcha | `GUI_LOGIN_CAPTCHA` is now **on by default**. Single use, valid 5 minutes, add / subtract / multiply (never negative), usernames in the log line are filtered. |
| Break-glass | `durg-captcha off --for 2h --reason "..."` switches the captcha off for a limited time (file `/conf/durg-captcha-off` holding a future epoch time; stale or malformed files are ignored). `durg-captcha on` ends it. |
| Verify | New checks for the helper functions, the tool, the cron entry, the exempt seed, the maximum, and the captcha (marker, expiry, break-glass, `php -l`). Runtime: `durg-ratelimit status` and a WARN while a window is open. |
| Bug fix | The daily integrity check cron job was named `durg integrity check`, but the configd actions were `integrity.check`, so configd never found it (the boot-time check was unaffected). The sections are now `[durg.integrity.baseline]` and `[durg.integrity.check]`. |
| Correction (kit .49, build 120) | The fix above was wrong. configd names an action `<file topic> <section>`: `[durg.integrity.check]` in `actions_durg.conf` registered `durg durg integrity check` and `[durg.ratelimit.expire]` in `actions_durg-ratelimit.conf` registered `durg-ratelimit durg ratelimit expire`, so neither cron job (`durg integrity check`, `durg ratelimit expire`) ran up to 26.7.4_119 (audit log: "action durg.ratelimit.expire not found" every minute). From build 120 both are sections `[integrity.*]` and `[ratelimit.expire]` of `actions_durg.conf`; `durg-verify --runtime` checks that each cron command is a configd action. |

## New settings (all optional)

```sh
MGMT_RATE_TOOL=1            # durg-ratelimit + config-driven limit (needs 1 while GUI_LOGIN_CAPTCHA=1)
MGMT_SCAN_MAX_HOURS=12      # 1-72
MGMT_RATE_EXEMPT=""         # permanent exempt addresses/networks; leave empty (the scanner moves)
GUI_LOGIN_CAPTCHA=1         # set 0 to build without it
```

## Using it

```sh
durg-ratelimit status
durg-ratelimit scan-window --for 4h --reason "Nessus Nov scan"
durg-ratelimit why 192.168.1.50          # is it locked out, is it exempt
durg-ratelimit scan-window end
durg-captcha off --for 2h --reason "login scan"
```

The exempt rule sits ahead of the rated rule, so exempt sources are never counted. They still face login, the captcha and the SSH failed-login lockout, which uses the same `sshlockout` table (`unlock` clears it; `exempt add` and window start also remove the address from the table).

## Upgrading an existing build tree

- The fixed rate-limit edit of kits .27 to .34 is removed automatically before the new code is added.
- A tree that already carries the older captcha edit stops with the command to restore `authgui.inc` (`git checkout -- src/www/authgui.inc`). Your tree should not have it, because the old default was off.

## Tested here

- `durg-ratelimit` against the real 26.7.4 `util.inc` functions with a stand-in `pfctl`: all commands, limits (13 h, missing `--for` or `--reason`, rate 5/10), extend cap, expiry, exempt add/del, captcha switch.
- The `filter.lib.inc` helper and its three exact-match edits on the real 26.7.4 file: each anchor occurs once, `php -l` passes, the rate parameters and the exempt rule's source list are correct for default, runtime rate, exempt, open window (all or `--from`), ended window and garbage input. State written by the tool is read correctly by the helper.
- The captcha edit on the real 26.7.4 `authgui.inc`: both anchors occur once, `php -l` passes, 17 behaviour checks (correct, wrong, replay, junk, array input, expiry at 301 s and 299 s, no challenge, log injection, break-glass on, expired, garbage and empty files).
- The build blocks (rate limit, tool files, cron seed with and without the integrity cron, exempt seed, the migration of the old edit, settings validation) in a harness: second run changes nothing, config sample stays well-formed XML with one `<cron>` element.
- `durg-verify.sh` on a root built that way: all new checks pass; seven deliberate breakages are each caught.

## Not verified (needs your FreeBSD VM)

- The generated pf rule text on a real unit (`pfctl -sr | grep -i 'anti-lockout\|exempt'`). I confirmed from the 26.7.4 source that the keys are the ones `FilterRule` already renders and that a comma list in `from` becomes `{ a, b }`, but did not render it.
- That the new `src/sbin` commands land executable in the core package (the build now checks the package lists them).
- That the cron entry fires (`configctl durg ratelimit expire` should print nothing and succeed) and that the Cron GUI page accepts the seeded job.
- The captcha in a real browser, including the login error text (a wrong captcha shows the normal "wrong username or password" message).
- Whether the SSH failed-login lockout (`sshlockout_pf`, outside the core source) has its own whitelist.
- Cost: one short PHP run per minute for the expiry check.

## First test on the VM

1. Build, install, open the login page: a question appears; a wrong answer fails; a right one logs in.
2. `durg-captcha off --for 5m --reason test`: the field disappears; `durg-captcha on`.
3. `durg-ratelimit scan-window --for 10m --reason test`, then `pfctl -sr | grep anti-lockout`: no `max-src-conn-rate`. `scan-window end`: it is back.
4. `configctl durg ratelimit expire` runs without error.
