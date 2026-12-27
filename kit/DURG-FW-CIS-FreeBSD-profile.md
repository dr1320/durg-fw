# DURG-FW: CIS-style FreeBSD hardening profile (kit 2026-10-27.30)

This is a **profile by topic**, not a CIS certification. The CIS FreeBSD Benchmark text is licensed and was not available to the build, so control numbers are not quoted. Score the unit with your CIS-CAT / auditor's copy; `durg-verify.sh` (image and `--runtime`) checks everything marked **A** or **C** below.

Legend: **A** = applied by the kit, **K** = already in the kit before .30, **D** = FreeBSD/OPNsense default, checked at runtime, **N** = deliberately not applied.

## 1. Boot and kernel
| Topic | State | How |
|---|---|---|
| Boot menu / loader interruption, single-user mode | K | `BOOT_LOCKDOWN`, `SINGLE_USER_PASSWORD` |
| ASLR (PIE too), stack guard, no map at page zero | K | baseline hook `05-durg-baseline` |
| No core dumps (user and set-uid) | K + A | `kern.coredump 0`; `kern.sugid_coredump 0` (.30) |
| Console keyboard cannot reboot/halt/debug | K | `kern.vt.kbd_*` |
| Destructive DTrace off, module blacklist | K | loader chunk `25-durg-hardening` |
| Users cannot mount filesystems | A | `vfs.usermount 0` |
| Kernel `securelevel` > 0 | **N** | at 1+ the loader modules, pf/ipfw table changes and interface hot-plug used by the firewall stop working (3 blocks pf). Boot lockdown plus image signing cover the same threat. |

## 2. Services
| Topic | State | How |
|---|---|---|
| inetd, telnet, ftp, rsh, rpcbind, NFS, tftp, sendmail not running | D, checked | verify FAILs if any runs |
| Only expected ports listen | checked | verify lists `sockstat -l` for review |
| One time daemon, no public pool | A | kit .29 (air-gapped NTP) |
| `at` for root only | A | `/var/at/at.allow` |
| `cron.allow` | **N** | the GUI Cron page and plugins write jobs for several users; an allow list can silently stop them |

## 3. Network parameters
| Topic | State | How |
|---|---|---|
| No source routing, no ICMP/IPv6 redirects, no bcast echo / mask reply, drop SYN+FIN, SYN cookies, blackhole | K | baseline hook |
| Blind-reset protection (RFC 5961), no ICMPv6 node info | A | `net.inet.tcp.restrict_rst 1`, `net.inet6.icmp6.nodeinfo 0` |
| IP forwarding, router advertisements | **N** | the product's job; set by OPNsense |

## 4. Host firewall
Handled by the product itself (pf). Default-deny inbound, anti-lockout rule with management-port rate limit (`MGMT_CONN_RATE`).

## 5. Access, authentication
| Topic | State | How |
|---|---|---|
| sshd: key-only, no root, MaxAuthTries 3, no agent/tunnel/remote forwarding, strong ciphers/MACs, LogLevel VERBOSE, idle timeout | K | `10-durg-hardening.conf` |
| sshd: no X11, no host-based auth, rhosts ignored, StrictModes, login banner | A | `20-durg-cis.conf`, `20-durg-banner.txt` |
| `su` only for wheel | D, checked | `pam_group` in `/etc/pam.d/su` |
| Only root has UID 0, no empty passwords, no duplicate UIDs/names | checked | verify (runtime) |
| No `.rhosts`/`.shosts`/`.netrc` | checked | verify (runtime) |
| Password length / complexity, first-login change, MFA option | K | `GUI_PW_*`, `GUI_FORCE_PW_CHANGE`, `GUI_MFA_TOTP` |
| Session / console idle timeouts | K | `GUI_SESSION_TIMEOUT`, `CONSOLE_IDLE_TIMEOUT` |
| Default umask 027 for all logins | **N** | root-created files in `/var/etc`, `/usr/local/etc` must stay readable by `www` and other service users; 027 breaks the GUI. Files that matter carry explicit modes. |
| Password ageing for root | **N** | an expired root password locks out the only recovery account on an unattended unit |

## 6. Logging and auditing
| Topic | State | How |
|---|---|---|
| Kernel audit (login, auth, admin), never halts | K | `06-durg-audit` |
| Remote logging over TLS | K | `SYSLOG_TLS_HOST` |
| File-integrity baseline of the core package | K | `INTEGRITY_BASELINE` |

## 7. System maintenance
| Topic | State | How |
|---|---|---|
| Permissions of `master.passwd`, `passwd`, `group`, `crontab`, `fstab`, `ttys`, loader.conf, SSH host keys | A | enforced at every boot by `07-durg-cis` |
| `/var/crash` private | A | mode 0700 |
| No world-writable files in `/etc`, `/usr/local/etc`, `/boot` | checked | verify (runtime) |
| Set-uid/set-gid inventory | checked | count and command printed for review |
| Separate partitions, `noexec`/`nosuid` on `/tmp` and `/var` | **N** | `/tmp` is used by PHP uploads and pkg; `noexec` breaks firmware and plugin scripts. Choose the layout at install time (ZFS datasets) if the auditor requires it. |
| Signed packages and images | K | `PKG_PIN_STRICT`, `IMAGE_SIGN` |

## Known gaps to tell your auditor
Not applied on purpose: securelevel, `noexec /tmp`, global umask 027, `cron.allow`, root password ageing. Each trades a CIS item for a working firewall; document them as accepted risks with the compensating control in the right-hand column.
