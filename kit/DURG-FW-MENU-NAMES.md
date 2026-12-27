# DURG-FW kit 2026-10-27.42 - menu names (en_US gettext catalog)

## Final names
| Upstream | DURG-FW |
|---|---|
| Lobby | Command Center |
| Reporting | Telemetry and Reports |
| System | Appliance Management |
| Interfaces | Network Interfaces |
| Firewall | Security Policies |
| Services | Infrastructure Services |
| VPN | Secure Tunnels (VPN) |
| Power | Power Control |

Favorites and Help are unchanged. The list lives in `durg-assets/gui/menu-names.map` (copy `durg-assets/gui/` to `LOGO_SOURCE_DIR/gui/`). To change a name later, edit the map and rebuild.

## How it works
- The menu shows `gettext(<tag name in Menu.xml>)`. OPNsense's language package (`opnsense-lang`) builds catalogs only for translated languages, never for en_US, so a new en_US catalog cannot collide with it.
- The build writes `src/locale/en_US/LC_MESSAGES/OPNsense.mo` (via `msgfmt`) and adds a `locale` tree to core's `src/Makefile` (two exact-match edits), so the file installs to `/usr/local/share/locale/en_US/LC_MESSAGES/OPNsense.mo`. No upstream XML is edited, so there is nothing to conflict on merge.
- Plugins keep working: they attach by tag name, and only the displayed name changes.

## Switches and safeguards
- `GUI_MENU_NAMES=1` (default). Needs `GUI_ENGLISH_ONLY=1` (otherwise other languages would keep the old names) and `msgfmt` on the build host (`pkg install gettext-tools`).
- The build stops, with a message, if: the map is missing or empty, a name is not a top-level menu tag, a name has characters other than letters, digits, spaces, ( ) and -, a name is repeated, `msgfmt` fails, or the Makefile lines are not as expected.
- Worst case at run time is that the old names show. Nothing else can break, because no code is changed.

## What changes besides the menu
The override replaces the exact word wherever it is shown alone: page titles and breadcrumbs ("Appliance Management: Settings: General"), tabs, column headers (for example "Interfaces"), the Firewall status label and widget titles. Longer sentences are unchanged, so body text still says "firewall rules".
The user manager's privilege names ("System: Settings: General") are not translated upstream, so they keep the old wording.
The local manual (`durg-assets/help/index.html`) now uses the new names; it assumes the default map.

## Tested here
- Generator on the real 26.7.4 tree and on current core master: catalog written, rebuild identical, Makefile edits exact and idempotent, all 8 names read back correctly.
- Eight failure modes stop the build (bad character, unknown tag, duplicate, too short, empty map, missing map, changed Makefile lines, no `msgfmt`).
- `durg-verify.sh --root` passes the new checks and fails when a name or the file is changed or removed.

## NOT verified
1. `msgfmt` here was a small stand-in; the real one runs on your build host.
2. PHP gettext with the GUI's own locale calls: in this Linux sandbox the catalog loaded only when the codeset was set to UTF-8, not with the upstream call (`bind_textdomain_codeset('OPNsense', 'en_US.UTF-8')`). OPNsense's translated languages work with that call on FreeBSD, so en_US should too, but I could not run it there. First check on a real unit: the left menu shows the new names. `durg-verify.sh --runtime` has a WARN check for this.
3. Whether plist generation (`make plist-fix`) picks up the new file: run it after the first build.
4. Long names in the icon-only sidebar fly-outs were not seen in a browser.

## Language removal (kit .43)
`GUI_PRUNE_LANGUAGES=1` (default) deletes every non-English catalog under `/usr/local/share/locale` from each image tree. It is a function added to the tools' `common.sh` and called from `setup_extras()`, which runs on the image tree before the file-system summary and before the image is made. `durg-verify.sh` checks that none remain (WARN if the folder is not visible, for example with `--iso`).
Left in place on purpose: the date library `moment-with-locales.min.js` (about 350 KB of inert vendor data, not selectable), the base system's own locale definitions (needed for en_US sorting and character handling), and keyboard layouts (not languages).
Side effect: the firmware health check may list the removed translation files of the language package as missing.
