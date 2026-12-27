# DURG-FW: enrolling a unit with DURG-CMS (kit .47)

A DURG-FW unit is generic: it is not built for one network. Everything that differs
from site to site is entered **at enrollment**, on the web GUI page **System › DURG-CMS**
or with the console command `durg-cms-enroll`. Both do exactly the same thing (the page
runs the command through configd).

| Chosen at enrollment | Where it goes |
|---|---|
| Privilege tier: **manage** (54) or **monitor** (6) | group `durg-cms` |
| DURG-CMS address(es): IPv4/IPv6 addresses, networks, **host names** | firewall alias `durg_cms` (+ `durg_cms_hosts` for host names) |
| Interfaces and ports (web GUI/API, optionally SSH) DURG-CMS may use | automatic rule "DURG-CMS access", ahead of your own rules |
| Management tunnel to the DURG-CMS WireGuard hub (optional per site) | WireGuard instance `durg-mgmt` |
| Enrollment certificate + SHA-256 fingerprint of **your** DURG-CMS | `/usr/local/etc/durg/cms-enroll.crt` |

The build ships no address, no certificate, no key and no open port for DURG-CMS.

## Steps

1. **On the DURG-CMS host:** `durgctl enroll-keygen` (once), then `durgctl enroll-keygen --show`
   prints `cms-enroll.crt` and its SHA-256 fingerprint.
2. **On the firewall, System › DURG-CMS, section 1:** upload `cms-enroll.crt` (or paste it) and
   type the fingerprint you read on the DURG-CMS host. A certificate that does not match, is
   not RSA ≥ 2048, is a CA, lacks keyEncipherment or expires within 90 days is refused. A file
   containing a private key is refused.
3. **Section 2, Enroll:** the management address of this unit (IPv4 that DURG-CMS uses to reach
   it; with a tunnel, its address inside the tunnel network), tier, site type, DURG-CMS
   address(es), interfaces, ports, and optionally the tunnel (hub public key, hub host:port,
   tunnel network). The web GUI certificate must name the management address, or tick
   "Enroll even if ..." when DURG-CMS pins the key.
4. The page creates the API user `durg-cms` (no shell, no password login, member of `durg-cms`
   only, expiring), one API key, the alias and the access rule, and writes the
   **enrollment file** (`.p7m`, encrypted to the DURG-CMS certificate). The browser downloads
   it once; then it is deleted from the firewall. A file not downloaded is deleted after 24 h.
5. **On the DURG-CMS host:** `durgctl enroll-import durg-cms-enroll-<site>-<date>.p7m`, then
   `durgctl sites`, then add the firewall in DURG-CMS with the key from `keys/<site>.txt`.
   With a tunnel: add the unit's WireGuard public key (shown after enrollment, and in
   `wg-keys.csv` on DURG-CMS) to the hub (`durg-cms-peers.sh`).

## Later

* **DURG-CMS moved** (new network, new address): section 3 changes only the alias and the
  rule. The API key stays. Host names in the alias are re-resolved automatically.
* **Renew** (section 4): new API key and new file; the old key stops working when the new
  file exists. The tunnel and its key stay.
* **Revoke** (section 4): the API user is disabled, its keys deleted, the alias, the access
  rule and the management-guard entries removed, the tunnel switched off, and a waiting
  enrollment file deleted.

## Console equivalent

```sh
durg-cms-enroll --enroll-cert /media/cms-enroll.crt --fingerprint <sha256>
durg-cms-enroll --tunnel-ip 10.255.0.37 --tier monitor --site-type closed \
    --cms-address "203.0.113.10, cms.example.org" --cms-interfaces wan,opt2 --cms-ports gui+ssh \
    [--wg-hub-key KEY --wg-endpoint hub.example.org:51820 --wg-net 10.255.0.0/23 | --no-wg]
durg-cms-enroll --update-access --cms-address 198.51.100.0/24
durg-cms-enroll --renew
durg-cms-enroll --revoke
durg-cms-enroll --status        # --kv for machine-readable output
```

Every action is logged to syslog (facility auth) with who did it (GUI user and address, or
console/SSH user) and the optional reason.

## Who can use the page

The page has its own privilege **System: DURG-CMS** (`page-system-durgcms`). Administrators
have it; give it to other users or groups as needed. The `durg-cms` API group never has it,
so DURG-CMS cannot re-enroll or widen its own access.

## Compatibility with DURG-CMS

The enrollment record is unchanged (`format=durg-cms-enroll/1`); DURG-CMS 2.5 and later import
it. A monitor-tier record and a record without a WireGuard key are accepted. `mgmt_url`
carries the port when the web GUI does not listen on 443 (`https://IP:PORT`), which DURG-CMS
accepts. DURG-CMS 2.6 also records the tier per site (`sites/tiers.csv`).

**Release pair (2026-11-30): DURG-FW 26.7.4_124 (4.0.24) with DURG-CMS 3.0.0** (3.0.0 shows and compares the
product version 4.0.24; baseline `durgctl baseline 4.0.24`). **Use DURG-CMS 2.6.3 or later with DURG-FW 26.7.4_114 and later** (complete rename): these
units write the configuration root `<durgfw>`, and DURG-CMS 2.6.1 and older mark every
configuration backup of such a unit as failed. DURG-CMS 2.6.2 and older also cannot add a
DURG-FW on the Add Firewall page with the `durg-cms` key (HTTP 403 on the connection test).
Tested end to end through the DURG-CMS web application with DURG-FW 26.7.4_117 and DURG-CMS 2.6.3.

**From DURG-FW 26.7.4_119 (kit .49)** the enrollment (first enrollment and `--renew`, console
and *System › DURG-CMS*) replaces the firewall's own self-signed web GUI certificate, which names
only the host name, with a new self-signed one that also names the tunnel address
(`IP Address:<tunnel IP>`). The pin in the enrollment file is that of the new certificate; the web
GUI restarts with it a few seconds after the run, and the old certificate stays in
*System › Trust › Certificates*. `--ignore-cert-mismatch` is only needed for a certificate issued
by your own CA that does not name the address. A revoke deletes the enrollment files left in
`/root` and the status then shows no DURG-CMS address; a renewal deletes the older files.
Tested 2026-11-28 on 26.7.4_118 with the kit .49 tool: renew without the option, DURG-CMS 2.8.1
refused the unit until the new file was imported (pin), then status, backup, aliases, states and
WireGuard worked; revoke and re-enroll the same way.

**From DURG-FW 26.7.4_121 (4.0.21, kit .50)** the unit answers one read-only call for the DURG-CMS
dashboard: `GET api/durgcms/status/summary` (backend `configctl durgcms status summary`, script
`scripts/durg/status-summary.php`, cached 4 minutes in `/var/run/durg-status-summary.json`, mode 0600).
It returns counts and top-5 lists only: IDS/IPS state, mode and alerts of the last 24 hours (by
severity, per hour, top signatures and sources), rule-set date, ClamAV and c-icap state, database date
and detections, the file-integrity result with up to 20 changed paths, failed logins (web GUI, SSH,
console) with top sources, web GUI certificate expiry, disk use and the block counter. No log lines,
configuration, keys or passwords. Access needs the new privilege **DURG-CMS: Status summary**
(`api-durgcms-status`, pattern `api/durgcms/status/summary` only), held by both tiers; units enrolled
before 4.0.21 get it with the next enrollment or `--renew`. DURG-CMS 2.9.0 collects it every 5 minutes;
on older units it reads only the IDS alerts (IDS API, manage tier). Release pair: DURG-FW 4.0.24 with
DURG-CMS 3.0.0.

Up to 26.7.4_118, `--renew` needs `--ignore-cert-mismatch` as well when the web GUI certificate
does not name the tunnel address (the same as the first enrollment).
