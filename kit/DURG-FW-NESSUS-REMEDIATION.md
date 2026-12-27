# DURG-FW: Nessus scan "DurgBuild9" (192.168.1.1, 4 Nov 2026) - remediation

Kit 2026-10-27.32 (`build-durg-fw.sh`, `durg-verify.sh`, `durg-sigpack.sh`, `durg-fw.conf.sample` must stay together).

74 findings: 3 critical, 6 high, 5 medium, 60 info. Most of the serious ones are **package CVEs in the upstream package set at tag 26.7.4**. A script
in the kit cannot patch those; they go away when the image is rebuilt from newer upstream packages. I could not check the fixed versions here
(no access to pkg.opnsense.org / pkg.freebsd.org / vuxml), so the table names the component, not a target version.

## A. Fixed in the kit (.32)

| Nessus | Finding | Change |
|---|---|---|
| 10114 (Medium) | ICMP Timestamp Request Remote Date Disclosure | `net.inet.icmp.tstamprepl 0` added to the security-baseline sysctls (HARDENING=1). |
| 35371, 72779, 87872 (Info) | DNS `hostname.bind` / Unbound version disclosure | New `DNS_HIDE_IDENTITY=1` (default on): `hideidentity` + `hideversion` seeded in `config.xml.sample` (Unbound model 1.0.15; template writes `hide-identity: yes`, `hide-version: yes`). |
| 153588 (Info) | SSH SHA-1 HMAC enabled | The drop-in `10-durg-hardening.conf` (SSH_HARDEN=1) already offers only `hmac-sha2-*` MACs, and sshd reads the drop-in first. If the scan still shows SHA-1, the scanned image did not carry the drop-in or SSH_HARDEN was 0. `durg-verify.sh` now checks the file and, with `--runtime`, `sshd -T`. |
| - | Visibility of vulnerable packages | `durg-verify.sh --runtime`: `pkg audit -q` check (WARN with the list; INFO if the unit has no vulnerability database). |

New verify checks: `net.inet.icmp.tstamprepl`, Unbound seed, sshd MAC list (file + effective). `dash -n` passes on all scripts.

## B. Needs a rebuild on newer upstream packages (cannot be fixed by the kit)

| Nessus | Severity | Component | Where it comes from |
|---|---|---|---|
| 370453 | Critical | PHP (FreeBSD advisory) | `php85` in the packages set; already has `REBUILD_PHP=1` / `PHP_PORTS_REF` / `PHP_MIN_VERSION` (set `PHP_MIN_VERSION` to the fixed version) |
| 370455 | Critical | brotli (OOB write) | dependency package |
| 365567 | Critical | curl | dependency package |
| 374530 | High | MySQL 8.4 | most likely a dependency of `os-freeradius` (see decision below) |
| 374537 | High | sqlite3 | dependency package |
| 362911 | High | libexpat | dependency package |
| 370456 | Medium | Unbound | `unbound` package |
| 371699 | High | ca_root_nss (eMudhra root distrusted) | `ca_root_nss` package; check that nothing you rely on chains to that root |
| 364698, 364285 | High | OpenSSH (base, FreeBSD) | FreeBSD base: needs a newer patch level of the 15.1 base sets (not an OPNsense package) |

Steps:
1. Check whether upstream has a newer hotfix: set `CORE_TAG` (for example `26.7.4_1`) or a newer `OPN_RELEASE`, keep the matching sets.
2. Refresh the package set from upstream, rebuild, re-sign the repository (`SIGNING_PUBKEY`), bump `DURG_REVISION` (now 7 -> 8).
3. Take the newer FreeBSD base/kernel sets so OpenSSH is current.
4. Run `pkg audit -F` on the build host against the rebuilt set before publishing. Note `PORTS_DISABLE_VULN_CHECK=1` means a ports build never stops on a vulnerable package.
5. Re-run `durg-verify.sh --runtime` on the image and re-scan.

**Decision for you (MySQL):** if MySQL is only there for FreeRADIUS and you do not use RADIUS on this unit, remove `os-freeradius` from `EXTRA_PLUGINS`; the MySQL finding then disappears with the package. I did not change your config.

## C. Operational (no code change)

| Nessus | Finding | Action |
|---|---|---|
| 51192, 57582, 15901 | Certificate not trusted / self-signed / expiry | Issue a GUI certificate from the DRDO internal CA (System: Trust), select it in System: Settings: Administration, and install the CA root on the scanner and clients. |
| 84502 | HSTS missing | After the CA certificate is in place set `GUI_HSTS=1`. Not before: HSTS on a self-signed certificate locks browsers out. |
| 149334 | SSH password authentication accepted | The kit leaves password login off unless it is ticked in System: Settings: Administration, so on the scanned unit it was ticked. Untick "Permit password login" once keys are loaded. |
| other Info | Service/OS/port detection | Informational; no action. |

## Not verified

- No re-scan was possible here. The fixed versions in section B were not looked up (no network).
- Real FreeBSD was not available, so the sysctl and Unbound seed are checked against the 26.7.4 sources and a rendered config sample, not on a running unit.
