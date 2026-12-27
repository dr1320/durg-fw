# DURG-FW kit 2026-10-27.38: layout (Phase 3, left sidebar)

Files: `build-durg-fw.sh`, `durg-verify.sh`, `durg-sigpack.sh`, `durg-fw.conf.sample` (all .38) and two new files in `durg-assets/theme/`: `overlay-layout.scss` and `overlay-layout-dark.scss`.

## What I found in the 26.7.4 layout

OPNsense already has a left sidebar. It has two modes: the expanded panel (the default, `#navigation` as a normal column) and an icon-only rail (class `col-sidebar-left`, switched with the chevron button and remembered in the browser), whose menus open as white fly-outs. So Phase 3 restyles the sidebar, header and page frame; it does not move anything.

## What changes (CSS only)

| Part | Change |
|---|---|
| Sidebar, expanded mode | Navy panel (#0B2D5B light theme, #07101D dark theme), light text, darker navy sub-menus, a hover tint, and a highlighted open entry with the orange marker from Phase 2. |
| Header | Soft shadow under the white header, together with the orange line from Phase 2. |
| Page | Page titles 22 px; panels and dialogs with 6 px corners; buttons and fields with 4 px corners; fields get a blue focus ring. |
| Not touched | The icon-only rail and its fly-outs, all templates and scripts, the bootgrid tables, dashboard widgets. |

Setting: `GUI_THEME_LAYOUT=1` (default; needs `GUI_THEME_DURGFW=1`). Lines for `durg-fw.conf`, the defaults, so nothing is needed:

```
GUI_THEME_LAYOUT=1
```
If you turn the whole theme off with `GUI_THEME_DURGFW=0`, also set `GUI_THEME_FONT=0` and `GUI_THEME_LAYOUT=0`; the build refuses the mixed case.

I did not patch any header or footer template. The brand name in the footer and header already comes from the rebranding step, and a template change would add risk for no visible gain. If you want something specific there (for example the hostname beside the logo), tell me.

## Contrast (calculated)

Light sidebar: item text 10.2:1, sub-menu text 10.2:1, hover and active text on their tints 10.2:1 and 9.0:1. Dark sidebar: item text 12.8:1, sub-menu 11.0:1, hover 14.8:1.

## Tested here

- Both new SCSS files parse. Colour contrast calculated as above.
- The build step on copies of the real 26.7.4 theme folders with a stand-in compiler: the layout part is added to both themes (the dark colours only in the dark one), a second run changes nothing, switching it off removes it, and the build checks that the compiled `main.css` carries the sidebar rules.
- `durg-verify.sh --root`: 4 new checks pass (30 in the theme section); removing the rules from the dark theme is caught. The setting combination check was tried for four combinations.

## Not verified

- **The look.** No SCSS compiler and no browser view of the GUI here. The selectors come from the real 26.7.4 sidebar markup (`base_menu_system.volt`) and stylesheet, and they are written with an ID selector so they win over the upstream rules, but whether sub-menus, the favourites entry and the collapsed fly-outs look right needs your eyes. Send me screenshots of the expanded sidebar (light and dark), a page with a table, and the icon-only rail, and I will adjust.
- Mobile width: the sidebar behaves as before (hidden on narrow screens, opened with the header button); the colours apply there too.
