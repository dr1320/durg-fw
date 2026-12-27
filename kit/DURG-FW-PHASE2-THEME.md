# DURG-FW kit 2026-10-27.37: DURGFW theme (Phase 2: colours, font, accents)

Files: `build-durg-fw.sh`, `durg-verify.sh`, `durg-sigpack.sh`, `durg-fw.conf.sample` (all .37) and the new folder `durg-assets/theme/`.
Copy `durg-assets/theme/` next to your other assets, so that `/root/durg-assets/theme/light-colors.scss` exists (that is `LOGO_SOURCE_DIR/theme/`).

## What it does

| Part | Change |
|---|---|
| Colours | The colour map `assets/stylesheets/config/colors.scss` is replaced in the light and the dark theme. All 16 keys are kept, so no upstream stylesheet needs touching. Every stylesheet that has a compiled counterpart is compiled again with Dart Sass (`sass`, installed by the build with npm if missing; `sassc` cannot evaluate the upstream calc() around variables) (4 in light, 6 in dark). The auto theme has no stylesheets of its own; it switches between the two. |
| Font | Inter Regular, SemiBold and Bold (Latin subset, WOFF, 68 kB together) in `build/fonts/Inter/`, with its SIL OFL licence text and a credit in `LEGAL-NOTICES.txt`. Source Sans Pro stays installed. |
| Accents | An orange 3 px line under the header and orange markers for the open menu entry. |
| Dark theme | Primary buttons, active pagination and primary labels use dark text, because the primary colour is light there. |
| Self-check | After compiling, the build stops if any of the four main stylesheets in either theme still holds the upstream brand colour `#C03E14`, if the primary colour or the font rules are missing from `main.css`, or if a source file has moved upstream. |

Settings (both default to 1): `GUI_THEME_DURGFW`, `GUI_THEME_FONT` (needs the first). Lines for your `durg-fw.conf` (the defaults, so nothing is needed unless you want to turn one off):

```
GUI_THEME_DURGFW=1
GUI_THEME_FONT=1
```

## Palette

| Role | Light | Dark |
|---|---|---|
| Primary (links, primary buttons, active page) | #1A5FE0 | #5B9BFF |
| Page / content background | #FFFFFF / #F2F5FA | #0B1626 / #112038 |
| Header | #FFFFFF, navy text #0B2D5B | #0B1626, text #E6ECF5 |
| Body text | #1B2432 | #E6ECF5 |
| Borders | #D5DDEA | #D0D8E6 |
| Accent (lines and markers only) | #FF8A00 | #FF8A00 |

Contrast, calculated: light text on page 15.6:1; blue links on white 5.6:1 and on the content grey 5.1:1; white on the blue button 5.6:1; dark theme text on page 15.3:1, links (#5B9BFF) 6.6:1 on the page, 5.9:1 on the content panel and 5.5:1 on striped table rows, dark text on the dark-theme primary button 6.6:1. Orange has only 2.4:1 on white, so it is never used for text.

## Not in this step

The left sidebar layout (Phase 3), the new icon set (Phase 4) and a visual QA pass (Phase 5). The login page keeps the brand board from the earlier kits (`GUI_LOGIN_BRANDING`). Logos still come from `LOGO_SOURCE_DIR` as before: the light theme keeps a white header, so a logo designed for a white background stays legible; the dark theme takes the file you place in its folder.

## Tested here

- All four SCSS files parse (prettier, SCSS mode); a deliberately broken file is rejected by the same check. The colour map has exactly the upstream keys in both themes.
- The build step against copies of the real 26.7.4 light and dark theme folders, with a stand-in for `sassc`: replaces both maps, appends the import once (a second run changes nothing), writes the overlay with the right theme folder name (renamed and not renamed), switches the font off cleanly, and stops on a missing asset, a changed upstream layout, or a compiler that did nothing.
- `durg-verify.sh --root` on the result: 26 new checks pass; five breakages (stale CSS, missing font, wrong colour map, double import, a non-font file) are each caught.

## Not verified (needs your build host and a browser)

- **No SCSS compiler was available in my sandbox**, so the real `sassc` output has not been seen. The overlay is plain CSS and the map is hex values only, to keep the risk small, and the build checks the compiled result. If `sassc` rejects anything, the build stops with its message.
- **How it looks.** I could not render the GUI. Inter is wider than Source Sans Pro, so table columns and forms may need adjustments; this is what Phase 5 is for. If a page looks cramped, set `GUI_THEME_FONT=0` to keep the new colours with the old font.
- The dashboard widgets, charts and bootgrid tables have a few hard-coded colours of their own in the compiled upstream CSS and in JavaScript (for example chart series colours); those are not changed.
- That the packaged core carries the new font files (the build regenerates the file list; confirm with `durg-verify.sh --runtime`, which fetches the font from the GUI).
