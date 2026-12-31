# DURG FW — Build Operator Guide

Step-by-step instructions for building the **DURG FW** firewall installer (ISO) on a FreeBSD 15.1 virtual machine with `build-durg-fw.sh`.

| | |
|---|---|
| **Product** | DURG FW (`DURG-FW`), a rebranded OPNsense® firewall |
| **Based on** | OPNsense 26.7.x on FreeBSD 15.1, amd64 |
| **Output** | Bootable DVD image (`.iso`) plus update sets for your mirror |
| **Build host** | A dedicated FreeBSD 15.1-RELEASE amd64 virtual machine |
| **Runs as** | `root` |

> **Before you begin:** DURG FW is built from OPNsense with the written consent of the OPNsense developers. Keep that consent on file and follow any conditions it sets. The build keeps all upstream licence files and copyright notices — do not remove them.


**Kit 144:** safe apply (changes from DURG-CMS that go back unless confirmed), time-limited blocks and the privilege update
after an upgrade: `DURG-FW-SAFE-APPLY.md`.

## Contents

1. [What you get](#1-what-you-get)
2. [Before you start](#2-before-you-start)
3. [Create the build VM](#3-create-the-build-vm)
4. [First boot preparation](#4-first-boot-preparation)
5. [Create the signing key](#5-create-the-signing-key)
6. [Prepare the artwork](#6-prepare-the-artwork)
7. [Copy the kit to the VM](#7-copy-the-kit-to-the-vm)
8. [Fill in the settings file](#8-fill-in-the-settings-file)
9. [Run the pre-flight check](#9-run-the-pre-flight-check)
10. [Run the build](#10-run-the-build)
11. [Collect and verify the ISO](#11-collect-and-verify-the-iso)
12. [Test the ISO](#12-test-the-iso)
13. [Publish updates (Strategy A)](#13-publish-updates-strategy-a)
14. [Rebuilds and new releases](#14-rebuilds-and-new-releases)
15. [Troubleshooting](#15-troubleshooting)
16. [Security and compliance](#16-security-and-compliance)
17. [Known limitations](#17-known-limitations)
18. [Quick reference](#18-quick-reference)

---

## 1. What you get

### The kit

| File | Purpose |
|---|---|
| `build-durg-fw.sh` | The build script. Runs every step and logs everything. |
| `durg-fw.conf.sample` | Settings template. Copy it to `/root/durg-fw.conf` and edit it. |
| `README.md` | This guide. |

### The result

After a successful build you have:

- a bootable **DVD image** (`.iso`) with a `.sha256` checksum file next to it;
- **base, kernel and packages sets** for your update mirror (Strategy A);
- a **build log** in `/var/log/durg-fw-build-<date>-<time>.log`.

A firewall installed from the ISO shows:

- the product name **DURG-FW** / **DURG FW** in the web GUI, the console and page titles;
- your logos in the GUI and on the login page;
- the footer *"DURG FW is based on OPNsense, Copyright … &lt;your company&gt; and Deciso B.V."*;
- the default hostname **DURG-FW**;
- a version such as **26.7.4_101** (upstream 26.7.4, DURG build 1);
- your selected plugins, already installed.

---

## 2. Before you start

### Checklist

- [ ] Hypervisor capacity for a VM with **4 or more vCPUs, 16 GB RAM and 60 GB or more of disk**.
- [ ] Internet access from the VM:
  - HTTPS (TCP 443) to `github.com`, `pkg.opnsense.org` and the FreeBSD package mirrors
  - **rsync (TCP 873)** to `mirror.level66.network`, or to the mirror you set in `RSYNC_MIRROR`
  - DNS and NTP
- [ ] Your logo files (see [section 6](#6-prepare-the-artwork)).
- [ ] A repository signing key pair — Strategy A only (see [section 5](#5-create-the-signing-key)).
- [ ] Values for the settings file: company name, support e-mail, website, update-mirror host name, plugin list.
- [ ] A second VM, or spare hardware, with **two network interfaces** for testing the ISO.

### Choose the update strategy

| | **Strategy A** (default) | **Strategy B** |
|---|---|---|
| Firmware updates and plugins come from | Your mirror, e.g. `https://pkg.durg-fw.com` | Upstream `pkg.opnsense.org` |
| Extra work for you | Run a package mirror and sign it | None |
| Branding after upstream updates | Stays | The next upstream core update replaces the branded core |
| Plugins your customers can install | Only those you build and publish | All official plugins |

Set it with `PLUGIN_STRATEGY="A"` or `PLUGIN_STRATEGY="B"` in the settings file.

---

## 3. Create the build VM

1. Download **FreeBSD 15.1-RELEASE for amd64** from <https://download.freebsd.org/> — either the installer ISO or a ready-made VM image.
2. Create the VM:

   | Setting | Value |
   |---|---|
   | vCPUs | 4 or more (more is faster) |
   | RAM | 16 GB |
   | Disk | 60 GB or more; considerably more if you set `BUILD_BASE=1` or `PACKAGES_SOURCE=build` |
   | Firmware | BIOS or UEFI, with **Secure Boot turned off** |
   | Network | NAT or bridged, with internet access |

3. **Installer ISO:** install normally; UFS and ZFS both work. **VM image:** enlarge the virtual disk to 60 GB *before* the first boot (`qemu-img resize`, `Resize-VHD`, or your hypervisor's disk settings), then confirm the space with `df -h /` after booting.
4. Use this VM **only** for DURG FW builds. The build replaces `/usr/src` and `/usr/ports` with OPNsense's versions.

---

## 4. First boot preparation

Log in on the console as `root` and run:

```sh
passwd                  # set a root password
date                    # must show the correct date and time
pkg upgrade             # answer "y" to the prompts
pkg install tmux        # keeps the build running if your SSH session drops
shutdown -r now
```

Keep the FreeBSD base system patched as well: `freebsd-update fetch install` on a classic install, or `pkg upgrade` if the system was installed with base-system packages.

**If the clock is wrong, fix it first** — HTTPS downloads fail otherwise:

```sh
ntpdate -b pool.ntp.org     # if available, or enable your hypervisor's time sync
date 202609251530           # or set it by hand: YYYYMMDDhhmm
```

**Optional — SSH access with a key:**

```sh
sysrc sshd_enable=YES
echo 'PermitRootLogin prohibit-password' >> /etc/ssh/sshd_config
mkdir -p /root/.ssh && chmod 700 /root/.ssh
# paste your SSH public key into /root/.ssh/authorized_keys
service sshd start
```

> **Install every tool you want now** (editor, tmux, …). During the build the script replaces `pkg(8)` with the version OPNsense uses. Installing packages later upgrades it again. The script repairs this on its next run, but never install packages while a build is running.

Take a **hypervisor snapshot** now, for example `freebsd-ready`. It is the fastest way back to a clean state.

---

## 5. Create the signing key

*Strategy A only.* Firewalls installed from your ISO trust only packages signed with this key.

On a **separate, trusted machine** — not the build VM:

```sh
mkdir durg-keys && cd durg-keys
openssl genrsa -out repo.key 4096
chmod 0400 repo.key
openssl rsa -in repo.key -out repo.pub -pubout
```

| File | Where it goes |
|---|---|
| `repo.pub` (public) | Build VM: `/root/durg-keys/repo.pub`. Its fingerprint is built into every ISO. |
| `repo.key` (private) | Stays offline, backed up in two safe places. |

- If `repo.key` is **lost**, firewalls in the field cannot accept your future updates until their trusted key is replaced by hand (for example by reinstalling from a new ISO).
- If `repo.key` **leaks**, anyone can publish updates your firewalls will trust.
- To see the fingerprint: `sha256 -q repo.pub` (FreeBSD) or `sha256sum repo.pub` (Linux). The build log prints the same value.

Create the key **before your first release** — every ISO carries its fingerprint.

---

## 6. Prepare the artwork

### Folder layout

```text
/root/durg-assets/
├── default-logo.svg     main logo
├── icon-logo.svg        small square icon (icon.svg is accepted too)
├── favicon.png          browser tab icon, if the theme has one
├── <theme-name>/        optional: overrides for one theme only
├── scss/                optional: colour changes (*.scss), compiled by the build
└── boot/                optional: boot menu art (*.lua), only with BUILD_BASE=1
```

### Rules

1. **Use exactly the upstream file names.** A file replaces the upstream file of the same name; files with other names are skipped. The build log lists the names for every theme, for example:

   ```text
   Theme 'opnsense' ships: default-logo.svg icon-logo.svg ...
     OK  opnsense/default-logo.svg  <-  /root/durg-assets/default-logo.svg
     --  banner.svg: no file of that name in theme 'opnsense' (skipped)
   ```

   After the first build you can also list them with `ls /usr/core/src/opnsense/www/themes/*/build/images`.
2. Files in the top folder apply to **every** theme. A sub-folder named after a theme overrides them for that theme only — useful for a light logo on a dark theme.
3. Keep the **size and aspect ratio** close to the upstream images so the layout stays intact. SVG is preferred.
4. `scss/` is only needed for colour changes. Files there overwrite upstream stylesheets of the same name, and the build recompiles the CSS.

---

## 7. Copy the kit to the VM

From your workstation (replace `<vm-ip>`):

```sh
scp build-durg-fw.sh durg-fw.conf.sample root@<vm-ip>:/root/
scp -r durg-assets root@<vm-ip>:/root/
ssh root@<vm-ip> mkdir -p /root/durg-keys
scp repo.pub root@<vm-ip>:/root/durg-keys/
```

On the VM:

```sh
cp /root/durg-fw.conf.sample /root/durg-fw.conf
```

If any file was edited on Windows, remove the Windows line endings — they break `/bin/sh`:

```sh
sed -i '' 's/\r$//' /root/build-durg-fw.sh /root/durg-fw.conf
```

Expected layout:

| Path on the VM | Content |
|---|---|
| `/root/build-durg-fw.sh` | Build script |
| `/root/durg-fw.conf` | Your settings |
| `/root/durg-assets/` | Logos and optional theme files |
| `/root/durg-keys/repo.pub` | Public signing key (Strategy A) |

## Kit .46: air-gapped fleet and DURG-CMS enrollment

New in this kit (see `DURG-FW-AIRGAP-46.md`):

* `DURG_AIRGAP=1` profile: every outbound destination must be empty or internal; the build lists what is not. Audit it with `durg-verify.sh --airgap`.
* `CMS_GROUP=1`: the `durg-cms` group (54 or 6 privileges, from `durg-cms-privileges.csv`) and the `durg-cms-enroll` command.
* `CMS_ENROLL_CERT` / `CMS_ENROLL_CERT_SHA256`: enrollment files are encrypted to the DURG-CMS certificate.
* `MGMT_WG=1`: management tunnel parameters; each unit makes its own key at enrollment. `durg-cms-peers.sh` prints the hub's peer list.

Copy these next to `build-durg-fw.sh`: `durg-cms-enroll.sh`, `durg-cms-enroll.php`, `durg-cms-peers.sh`, `durg-cms-privileges.csv`, and the new `durg-verify.sh`,
`durg-sigpack.sh`, `durg-aslr-audit.sh` (all carry kit 2026-11-16.46; the build refuses a mix). New settings are at the end of `durg-fw.conf.sample`; your own `durg-fw.conf` is not changed.

## After kit .47: re-checking a build, same-version guard

* **Verify only:** `sh build-durg-fw.sh -V` checks the newest archived build again (`-a DIR` names
  one in `/usr/durg-releases`). It uses the current `durg-verify.sh` and the exact expected values
  that build used, which the build now saves as `<name>-verify.env` next to the report and in the
  archive. Nothing is built or changed; the result is `<name>-verify-recheck-<date>.txt` in the
  archive folder. Use it when only the checker changed: no rebuild is needed.
* **Same version:** the build stops in pre-flight when the version it would make (release +
  `DURG_REVISION`) is already archived. Raise `DURG_REVISION` for a new release, or set
  `ALLOW_SAME_VERSION=1` to rebuild it on purpose.
* **Earlier images:** before the image steps, the build takes any earlier ISO/.img out of the images
  folder (unlinked when also in a release archive, otherwise moved to
  `/usr/durg-releases/unarchived-images`), because the OPNsense tools would otherwise reuse them.
* **Hardened package cache** (`HARDEN_PKG_CACHE=1`): the hardened rebuild of the network-facing
  packages (about 2.5 h) is skipped for every package whose inputs did not change since an earlier
  build: port files, ports framework, compiler/hardening flags, FreeBSD source commit and the package
  versions in the set. Cached packages pass the PIE/RELRO/BIND_NOW check again before use, and the
  build trace records each one with its SHA-256. The first build after a change compiles and fills it.
