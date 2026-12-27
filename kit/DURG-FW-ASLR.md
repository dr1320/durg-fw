# DURG-FW kit 2026-10-27.45 - ASLR and exploit-mitigation audit

## Where ASLR stands
- FreeBSD randomises, for 64-bit programs, the program's own code (if built as PIE), libraries, heap and stack. It has been on by default since FreeBSD 13 (main branch Nov 2021, stable/13 Jul 2022). 32-bit programs are not randomised.
- The kit's boot baseline (`rc.syshook.d/early/05-durg-baseline`) already sets `kern.elf64.aslr.enable=1`, `kern.elf64.aslr.pie_enable=1`, `security.bsd.stack_guard_page=1` and `security.bsd.map_at_zero=0`.
- The gap is the programs. FreeBSD's own programs are PIE by default; add-on packages built from ports are not guaranteed to be. A non-PIE program keeps its own code at a fixed address, and one without RELRO + BIND_NOW keeps a writable relocation table.

## What was added
1. **`durg-aslr-audit.sh`** (read-only). For every ELF program it reports PIE, RELRO, BIND_NOW, non-executable stack (NX) and stack protector (SSP), and classes it GOOD (PIE + RELRO + BIND_NOW + NX), PARTIAL (PIE + NX only) or WEAK. Programs that face the network or parse untrusted data (web server, PHP, proxy, IPS, VPN, DNS, routing, SNMP, ...) are marked "exposed" and listed first.
   `sh aslr-audit.sh [-r ROOT] [-o FILE] [-a] [-l] [-s] [-q]`: `-a` list all, `-l` include libraries, `-s` exit 1 on a non-GOOD exposed program.
2. **Shipped in the image** at `/usr/local/opnsense/scripts/durg/aslr-audit.sh` (`ASLR_AUDIT=1`), so a unit can audit itself.
3. **Image-stage audit** (hook in the tools' `common.sh`, as for the signature and language hooks): every image tree gets a summary in the build log and a full report in `CACHE_DIR/aslr-audit-<type>.txt`. Report only, unless `ASLR_AUDIT_STRICT=1`, which fails the build when an exposed program is not GOOD.
4. **`durg-verify.sh`**: the four baseline lines are present; at runtime both ASLR sysctls are 1 and a new `/bin/sh` starts at a different address on repeated runs; the tool is shipped; the tree's exposed programs are all GOOD (a WARN, not a FAIL, with the count).

## Tested here
- The audit on programs compiled with different flags: it separated GOOD, PARTIAL and WEAK correctly, flagged exposed ones, honoured `-s`, and refused a missing or empty tree (exit 2).
- The build hook inserted into the real OPNsense tools `common.sh` (same on a second run, still parses); the generated function ran against a test tree in both modes (non-strict continues, strict stops the build, a failed audit is reported).
- `durg-verify.sh --root` passed the new checks and failed when the `pie_enable` line was removed.

## NOT verified
1. Everything was run with GNU readelf on Linux programs. FreeBSD's readelf (elftoolchain) prints the same fields, but the first run on FreeBSD may show differences in the BIND_NOW or stack-flag parsing. Check the first report against `readelf -d` and `readelf -l` on one program.
2. The runtime check that a new shell starts at a different address uses `procstat -v` output I could only simulate; it is a WARN, never a FAIL.
3. The audit reads file headers. It cannot prove the kernel randomises memory; the sysctl checks cover that.
4. The kernel's own address is not randomised by FreeBSD as far as I know (not confirmed for 15.1). That is a limit of the platform, not of the kit.

## What to do with the first report
Rebuild only the exposed packages that come out WEAK or PARTIAL with PIE, RELRO and BIND_NOW flags, and track them across updates. Rebuilding is a separate step; it was not done here.
