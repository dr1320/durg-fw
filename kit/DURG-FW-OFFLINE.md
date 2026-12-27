# DURG-FW kit .46: full offline build (OFFLINE=1)

Added 2026-11-22 to kit 2026-11-16.46. New files: `durg-offline-bundle.sh` (makes the bundle) and this note.
Changed: `build-durg-fw.sh` (OFFLINE, OFFLINE_DIR, OFFLINE_VERIFY) and `durg-fw.conf.sample`.
With `OFFLINE=0` (the default) the build behaves exactly as before.

## 1. How it works

```
 CONNECTED build VM (FreeBSD 15.1)                OFFLINE build host (FreeBSD 15.1, no internet)
 1. sh build-durg-fw.sh          (online build)
 2. sh durg-offline-bundle.sh    -> durg-offline-26.7.4-<date>.tar + .sha256
                     ---- USB / courier ---->     3. check, unpack to /usr/durg-offline
                                                  4. sh /usr/durg-offline/install-files.sh
                                                  5. OFFLINE=1 sh build-durg-fw.sh   -> ISO, images, sets
```

Step 1 is needed because the bundle takes what that build fetched: the upstream packages set, the signatures,
the distfiles the kit's edits pull in (nDPI and the pkg port patch), and Dart Sass. Make the bundle with the
**same settings file** you will use offline.

## 2. What is in the bundle

| Path | Content | The offline build uses it for |
|---|---|---|
| `git/tools core plugins ports src` | bare mirrors, all branches and tags | `git clone` / `make update-*` / `git fetch` (core tags, PHP overlay) |
| `git/remotes.txt` | `name url` | maps each upstream URL to its mirror (`GIT_CONFIG_COUNT` + `url.<mirror>.insteadOf`, for the build process only; the host's git configuration is not changed) |
| `sets/packages-*` | upstream packages set (PACKAGES_SOURCE auto/prefetch) | packages set |
| `sets/base-*`, `kernel-*` | only with `BUILD_BASE=0` | prefetched base and kernel |
| `sets/distfiles-*.tar` | every port source archive (`make distfiles`) plus the host's `/usr/ports/distfiles` and the nDPI archive | ports compiled in the tools' chroot (PHP, llama-cpp, Suricata+nDPI, opnsense-update, installer, `PACKAGES_SOURCE=build`) |
| `mint/<release>/latest` | MINT snapshot, if the online build used one | `PACKAGES_SOURCE=mint` |
| `distfiles/` | the host's `/usr/ports/distfiles` | ports built on the host (the pkg alignment, nDPI `makesum`) |
| `hostpkgs/All`, `map.txt` | FreeBSD packages with dependencies: pkg, git, rsync, gettext-tools, xmlstarlet, libxml2, npm (node), php85 (+ `-P` extras) | host prerequisites (`pkg add`) |
| `hostpkgs/sass.tar.gz`, `sass.link` | Dart Sass as npm installed it | theme compile |
| `signatures/` | raw files of the last build's `durg-sigpack.sh` run | `SIGNATURE_SRC_DIR` (when empty) |
| `vuln.xml` | refreshed with `pkg audit -F` at bundle time | `VULN_DB` (when empty) |
| `kit/` | the kit and the settings file, with `OFFLINE=1` appended | `install-files.sh` copies it to `/root/durg-fw-kit` |
| `files/<absolute path>` | `LOGO_SOURCE_DIR`, `SIGNING_PUBKEY`, `CMS_ENROLL_CERT`, `AI_MODEL_SIGNING_PUBKEY`, `AI_PLUGIN_SRC` | `install-files.sh` puts them back where the settings expect them (existing files are kept) |
| `BUNDLE-INFO`, `SHA256SUMS` | format, kit, release, arch, FreeBSD, dates; checksum of every file | pre-flight checks |

Never bundled: `SIGNING_PRIVKEY`, `ABUSE_CH_TOKEN_FILE`, and any file containing a PEM private key block (removed with a warning).
The settings file itself is copied as it is: if it holds a password (for example `DURG_DEFAULT_PASSWORD`), treat the bundle as you treat the settings file.

## 3. Making the bundle (connected VM, as root)

    sh build-durg-fw.sh -c /root/durg-fw.conf          # online build first
    sh durg-offline-bundle.sh -c /root/durg-fw.conf    # then the bundle

Options: `-w DIR` work tree (default `/usr/durg-offline-work`, kept so the next run only updates the git mirrors), `-o DIR`
output (default `/usr/durg-offline-out`), `-P "pkg1 pkg2"` extra host packages, `-d` skip `make distfiles`, `-T` no tar.

Size: the first run downloads the full git history of the five repositories (src is the largest) and every port source
archive. Plan for 15–30 GB in the work tree and as much again for the tar. Later runs fetch only what changed.

The bundle step runs `/usr/sbin/pkg bootstrap -f` to fetch FreeBSD's packages with FreeBSD's pkg (the kit does the same
before installing host tools); the next online build aligns pkg with the OPNsense ports tree again.

## 4. Building offline (as root)

    sha256 -c "$(cut -d' ' -f1 durg-offline-26.7.4-*.tar.sha256)" durg-offline-26.7.4-*.tar
    mkdir -p /usr/durg-offline && tar -C /usr/durg-offline -xf durg-offline-26.7.4-*.tar
    sh /usr/durg-offline/install-files.sh
    cd /root/durg-fw-kit && sh build-durg-fw.sh        # the copied settings have OFFLINE=1

`sh build-durg-fw.sh -p` runs the pre-flight only, including the bundle check.

## 5. What OFFLINE=1 changes in build-durg-fw.sh

| Step | Online | Offline |
|---|---|---|
| Pre-flight | `fetch https://github.com/opnsense/tools` | bundle format, release, arch, FreeBSD major, kit version (warning), every file against `SHA256SUMS` (`OFFLINE_VERIFY=0` skips), the sets the settings need; git URLs mapped to mirrors |
| Host prerequisites | `pkg bootstrap` + `pkg install` | `pkg add` from `hostpkgs/` (pkg itself first, on a fresh host) |
| Dart Sass | `npm install -g sass` | unpacked from `hostpkgs/sass.tar.gz` |
| `git clone tools`, `make update-*`, `git fetch` | GitHub | the bundle mirrors (needs git ≥ 2.31 on the host; the bundled git is newer) |
| After `make update` | — | caches staged: packages set → `CACHE_DIR/sets`, MINT → `CACHE_DIR/mint`, `distfiles/` → `/usr/ports/distfiles` (only what is missing) |
| pkg port patch | fetched from GitHub, checked | must already be in distfiles, else stop |
| Sets index | `fetch` from `SETS_MIRROR` | the file names in `sets/`; the distfiles set is copied to SETSDIR |
| base/kernel (BUILD_BASE=0) | `make prefetch-*` | copied from `sets/` |
| Packages set | `make prefetch-packages` or rsync MINT | the cached copy from the bundle, else stop with the missing name |
| Signatures | `durg-sigpack.sh` downloads | `--src` the bundle's `signatures/` (warning when older than 14 days) |
| Vulnerability report | host `vuln.xml` | the bundle's `vuln.xml` when `VULN_DB` is empty |

An upstream URL that is not in `git/remotes.txt` fails at once (`GIT_TERMINAL_PROMPT=0`), and a missing port source archive
fails the port build: nothing waits on a network that is not there.

## 6. Tested here

On a Linux container with mock repositories (FreeBSD tools mocked; no real OPNsense build):

* `dash -n` / `sh -n` of `build-durg-fw.sh` and `durg-offline-bundle.sh`.
* Bundle: five mirrors made from `https://github.com/opnsense/*` origins (redirected to local repositories), branches and
  tags present, a second run updates a mirror with a new upstream commit; packages set, signatures, host distfiles and nDPI
  merged into the distfiles set; a PEM private key under `LOGO_SOURCE_DIR` removed; `SIGNING_PRIVKEY` not copied; settings
  copy gets `OFFLINE=1`; tar, `SHA256SUMS`.
* Offline helpers taken from `build-durg-fw.sh` against the unpacked bundle: checksum pass; one changed file stops the build;
  wrong release stops it; `git clone https://github.com/opnsense/core` and `.../tools.git` come from the mirrors with
  tags; signatures default; caches and distfiles staged; distfiles set copied to SETSDIR; missing host package stops with its name.

## 7. Not verified

Only a real FreeBSD 15.1 build host shows these. Do one complete offline build on a test VM before relying on it.

* `make -C /usr/tools -V SETSDIR`, `make distfiles` and its set name; that the tools' chroot port builds find every archive
  in the distfiles set and never fetch (in particular the nDPI archive the kit adds to the Suricata port).
* Clones by the tools (`make update-*` on a fresh host, `--filter=blob:none` against a local mirror) through the mapped URLs.
* `pkg fetch -d -o` layout, `pkg query -F` names, `pkg add` resolving dependencies from the same directory, and `/usr/sbin/pkg add`
  bootstrapping pkg from a local file on a fresh 15.1 host.
* Dart Sass from the tar on a host where npm installed `node` from the bundle.
* `durg-sigpack.sh --src` with the raw files of a previous run (documented by the kit; the bundle copies `CACHE_DIR/sigbundle/raw`).
* A full offline build ending in "BUILD COMPLETED", followed by `durg-verify.sh` on the image.
