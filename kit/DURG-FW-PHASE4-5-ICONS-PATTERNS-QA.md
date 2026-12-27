# DURG-FW kit 2026-10-27.39 - Phases 4 and 5: icons, console patterns, QA

## What was built
**Phase 4 - icons (GUI_THEME_ICONS=1).** About 134 Font Awesome classes used by the core GUI are redrawn as one consistent outline set (Material Design Icons, Apache 2.0). They are CSS masks with the SVG embedded in the stylesheet, so nothing is fetched and the air gap is respected. Class names are unchanged, so no page or plugin is edited. The build lists any core icon class that has no replacement (this run: none). The top-level menu uses firewall-style glyphs (wall-fire, lan, vpn, monitor-dashboard).

**Phase 4 - console patterns (GUI_THEME_PATTERNS=1)**, taken from Palo Alto / Cisco style consoles:
- breadcrumb above the page title (the only template change: one Volt block in `layouts/default.volt`)
- flat tabs with an orange underline on the active tab
- tinted status pills
- banner alerts with a left colour band (danger alerts untouched)
- table and grid header, hover and selected-row styling
- outlined default buttons, capitalised widget titles
- visible keyboard focus rings

**Phase 5 - QA.** New checks in `durg-verify.sh`: at least 100 icon masks, no network URL in the CSS, icon licence installed, breadcrumb and tab rules compiled, the breadcrumb block present exactly once in `default.volt`, Volt if/for balanced. Both themes are covered.

## Switches (durg-fw.conf)
```
GUI_THEME_ICONS=1
GUI_THEME_PATTERNS=1
```
Both need GUI_THEME_DURGFW=1. Sample entries are in `durg-fw.conf.sample`.

## Tested here
- Build step on a copy of the real 26.7.4 source, with a stub sassc: idempotent, both switches off, missing icon asset (dies), changed Volt anchor (dies), external URL in the CSS (dies).
- verify `--root` on that build: all new checks pass; removing the breadcrumb block makes it FAIL.
- 134 icons rendered in Chromium (`sheet_new.png`).
- Light and dark mock pages (`mock_light.png`, `mock_dark.png`) built from upstream CSS, recoloured.
- Contrast: all pill, alert, table and tab pairs at least 6.4:1.

## NOT verified (no FreeBSD, no real sassc, no running OPNsense GUI here)
1. The SCSS has never been compiled by real sassc. Run the build, then `durg-verify.sh`.
2. The breadcrumb Volt block has not been compiled by the real Volt engine. It is the highest-risk change: a Volt error would break every page. If any page shows an error, set `GUI_THEME_PATTERNS=0` and rebuild.
3. The screenshots are approximations, not the real GUI.
4. Inter width effects on dense pages, hard-coded widget and chart colours, and plist inclusion of the new font and icon files (run `make plist-fix`).

## Files
Scripts: `build-durg-fw.sh`, `durg-verify.sh`, `durg-sigpack.sh`, `durg-fw.conf.sample`. New assets in `durg-assets/theme/`: `icons.scss`, `overlay-patterns.scss`, `overlay-patterns-dark.scss`, `LICENSE.MaterialDesignIcons.txt`.
