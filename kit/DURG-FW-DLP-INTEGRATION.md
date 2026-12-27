# DURG-FW kit 2026-10-27.31: DLP kit integration

Files: `build-durg-fw.sh`, `durg-verify.sh`, `durg-sigpack.sh`, `durg-fw.conf.sample` (all kit .31, they must stay together).
Unified diffs against .30 are in `dlp-integration-diffs/`. With `DLP_RULES=0` and `DLP_CLAMAV=0` nothing in the image changes
(the shipped `sigload.sh` is byte-identical to .30; this was compared).

## Changelog

- **New settings** (defaults keep today's build): `DLP_RULES=0`, `DLP_CLAMAV=0`, `DLP_KIT_DIR`, `DLP_RULES_URL`, `DLP_SECRET_NET`, `DLP_RESTRICTED_NET`,
  `DLP_UNCLASS_NET`, `DLP_HTTP_BODY_LIMIT=32mb`, `DLP_STREAM_DEPTH=32mb`, `DLP_TEST=1`.
- **Fail-closed checks** (before anything is built): the three zones must be non-empty IPv4/IPv6 CIDR lists; the kit must hold the rules; `lint-rules.py` must pass;
  every rule must be `alert`; every sid in 1900001-1900999; the rules may name only `filesha256:durg-registered-docs.sha256`; `DLP_CLAMAV=1` needs `os-clamav`
  in `EXTRA_PLUGINS` and `BUNDLE_SIGNATURES=1`.
- **Ruleset `durg/dlp`**: `durg-dlp.xml` beside `durg-appcontrol.xml` (prefix `durg`, file `durg-dlp.rules`, description `dlp`), xmllint-checked.
  Rules copied as bytes and SHA-256 compared after every copy.
- **IDS `suricata.yaml` template** (never a generated file): `SECRET_NET`, `RESTRICTED_NET`, `UNCLASS_NET` in address-groups; `request-body-limit` 100kb to `DLP_HTTP_BODY_LIMIT`;
  SMTP `content-limit` 100000 to 1mb (the kit's value, no setting); `reassembly.depth` 1mb to `DLP_STREAM_DEPTH` (an upstream value that is larger is kept; the kit's 32kb/4kb
  inspect size/window equal upstream, so they stay); MIME decoding checked on; eve alert `payload`, `payload-printable`, `packet` forced **no** in both eve outputs, even with
  the GUI option "log package payload" ticked (the build logs it).
- **Hash list** `durg-registered-docs.sha256`, shipped with a comment header only. It sits beside the rules in `/usr/local/etc/suricata/rules/` and in `opnsense.rules/`
  (Suricata's `default-rule-path`), never as a `*.rules` file. A 6-line patch to `installRules.py` copies `*.sha256` from `rules/` to `opnsense.rules/` on every install and creates
  an empty list if the unit has none (otherwise a missing list would stop the whole ruleset loading).
- **Signature bundle / offline updates**: `durg-sigpack.sh` has `--add-hashlist FILE` and `--add-yara FILE`; `sigload.sh` installs both. A list that holds hashes is never replaced by an
  empty one (`.bak` kept, `--force` overrides). The `.yar` goes to `/var/db/clamav` and clamd is told to reload.
- **Selectable, not enabled**: `durg-dlp.rules` is ticked in the shipped rule-set list (an unticked file is deleted by the next rule download), and a policy
  "DURG-FW DLP (shipped disabled)" (prio 900, action Disable) switches all 58 rules off. Intrusion detection stays off. To start: Services: Intrusion Detection: Policy,
  switch that policy off.
- **Manual**: new "Data loss prevention" section and menu link (marker `<!-- durg-dlp -->` if your manual has one, else before Troubleshooting).
- **durg-verify.sh**: new `DV_DLP_*` variables, 24 checks (see below).
- **Tests**: lint always; `run-tests.sh` if Suricata 8.0.x is on the build host; `run-clamav-tests.sh` if `clamscan` is; plus a load test of the ruleset with the **shipped empty
  hash list**. `DLP_TEST=1` dies on a failure, `warn` reports, `0` skips.
- **Fixed** (my own bug from the abuse.ch step): two `rm -rf publish/rules` deleted the app-control files published earlier. Removed.

## Lines for durg-fw.conf

```sh
DLP_RULES=1
DLP_CLAMAV=1                                   # only if os-clamav is in EXTRA_PLUGINS and BUNDLE_SIGNATURES=1
DLP_KIT_DIR=/root/durg-assets/dlp              # the unpacked durg-dlp-kit (default is LOGO_SOURCE_DIR/dlp)
DLP_RULES_URL=https://mirror.example.mil/rules/dlp/    # or leave empty: DPI_RULES_URL + dlp/
DLP_SECRET_NET="10.10.0.0/16"                  # your real zones; all three are required
DLP_RESTRICTED_NET="10.20.0.0/16"
DLP_UNCLASS_NET="10.30.0.0/16"
DLP_TEST=1
```

Keep Services: Intrusion Detection: Settings: Home networks set to all internal networks: 15 rules read from `$HOME_NET`.

## Publish on the mirror

- `$CACHE_DIR/publish/rules/dlp/durg-dlp.rules` at `DLP_RULES_URL` (units download it from there).
- Nothing for the hash list or the `.yar`: they travel in the signature bundle and in packs (`durg-sigpack.sh --add-hashlist ... --add-yara ... --push`).
- A copy of the rules and the shipped list is in the release archive under `rules/dlp/`.

## Findings that shaped the design (26.7.4 sources)

1. Template: `address-groups` at the top of `suricata.yaml`, libhtp under `app-layer: protocols: http`, SMTP under `smtp: mime` / `inspected-tracker`, `stream: reassembly: depth`.
   Payload logging: two `{% if not helpers.empty('...LogPayload') %}` blocks (file and syslog eve output).
2. Downloader: every `<file>` in a metadata XML is downloaded into `rules/` whatever its extension, but a ruleset that is not ticked is deleted at the next download. Only `*.rules`
   are listed, installed and loaded. A file that is not in any metadata XML survives. So the hash list is not put in the XML; it is delivered by the bundle.
3. `default-rule-path: /usr/local/etc/suricata/opnsense.rules`, the folder `installRules.py` fills.
4. ClamAV: `DatabaseDirectory /var/db/clamav` (clamd and freshclam). freshclam manages only its own database files; no script in the plugin deletes other files there.
5. Every `*.rules` file present is loaded whether or not its rule set is ticked; hence the disable policy.
6. **Encrypted files:** the os-clamav `clamd.conf` template writes `AlertEncryptedArchive yes` only when "block encrypted archives" is ticked, and has no `AlertEncryptedDoc` at all. ClamAV does
   not alert on encrypted Office/PDF documents here, and the kit's `run-clamav-tests.sh` passes `--alert-encrypted-doc=yes` to clamscan, which clamd will not do. I did not change this.
   (The Suricata rules 1900020-1900025 cover encrypted ZIP/PDF in clear-text traffic.) I did not look at the c-icap/Rspamd configuration.
7. `rules/durg-dlp.rules` is pure ASCII (the Hindi is written as `|E0 A4 ..|` hex), so no UTF-8 handling is needed; I added none.
   `tools/lint-rules.py` reads the file with the locale's encoding; the build runs it with `python3 -X utf8 -I`.

## What was tested here, and how

| Check | Result |
|---|---|
| `dash -n` on the three scripts | pass |
| `tools/lint-rules.py` on the kit rules | 58 rules, 58 unique SIDs, no problems |
| Real OPNsense 26.7.4 `installRules.py` + `rulecache.py` with the shipped policy | 0 active, 58 `#alert` lines; hash list copied; no policy: 58 `alert`; missing list created |
| Real 26.7.4 `suricata.yaml` template, rendered with Jinja2 and parsed as YAML | zones, limits correct; alert `payload`/`payload-printable`/`packet` all false in both eve outputs, with the GUI option on or off |
| Second run of the DLP step | no change (idempotent) |
| 21 validation scenarios (bad CIDR, empty zone, drop rule, sid out of range, other list name, missing os-clamav ...) | each dies with its own message |
| `durg-verify.sh` DLP section on a built root | 24 PASS + 1 INFO; 6 FAIL when I broke the rules, the list, the policy, the template and the .yar |
| Pack with rules + list + .yar, install, update with an empty list, `--force`, damaged pack | as designed; rules identical byte for byte |
| `run-tests.sh` / `run-clamav-tests.sh` with stand-in `suricata` / `clamscan` | only proves the wiring (49/49 and 14/14 pass, failure dies or warns by `DLP_TEST`) |

## NOT verified (needs your FreeBSD VM)

- **Real Suricata and ClamAV were not run** (not installable here). All four README adjustment cases are still open: p03/k04 mail text, HTTP file uploads, p20 size limits,
  untested SMB/NFS rules, and ClamAV's partial YARA support. The build prints the full table when Suricata 8.0.x / clamscan are on the build host.
- **An empty hash list** (comment header only): I do not know whether Suricata 8.0 loads `filesha256` with no entries. The build tests exactly this when Suricata is present.
  If it fails, put one all-zero hash line in the shipped list instead.
- `filesha256:` resolving through `default-rule-path` (the kit's tests set it explicitly).
- freshclam leaving the `.yar` alone, clamd loading it, c-icap/Rspamd using it.
- That the installer image carries `/usr/local/etc/suricata/rules/*.sha256` and `/var/db/clamav/*.yar` like it carries the other bundle files (same mechanism, one more file type).
- Memory: 32mb HTTP body and stream depth on the R470 under real load.
- Whether the GUI "Apply" runs `installRules.py` for a hand-edited list: the manual only describes the pack route, which is the one I tested.
