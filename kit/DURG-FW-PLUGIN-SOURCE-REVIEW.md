# DURG-FW plugin source triage (kit 2026-10-27.40)

Scope: github.com/opnsense/plugins (master, commit 5cca317 of 2026-11-12) - www/squid, www/c-icap, security/clamav, net/frr, security/wazuh-agent, net/freeradius, net-mgmt/net-snmp, net-mgmt/lldpd.
Method: static pattern scan of the plugin glue code (PHP controllers, configd actions, shell and Python scripts) plus manual reading of every hit. **This is a triage, not a security audit.** Nothing was run, and the upstream daemons themselves (Squid, c-icap, ClamAV, FRR, FreeRADIUS, net-snmp, lldpd, Wazuh) were not source-reviewed; their risk is tracked through CVEs in the packages you ship (see the CVE item below).

## Results
| Check | Result |
|---|---|
| PHP shell execution with request data (exec/system/popen/backticks) | none found in squid, c-icap, clamav, wazuh-agent, freeradius controllers |
| Python `shell=True`, `os.system`, `eval` | none |
| World-writable files (777) | none |
| configd actions that take a request value (`%s`) | clamav `freshclam` (1) and ~24 FRR diagnostics actions; see below |
| Secrets files | freeradius certs 0600, wazuh authd pass 0640 root, freeradius dir 750 - reasonable |
| Plain `http://` URLs in code | 1 in squid (not exploitable, informational) |

## Items worth a human look
1. **FRR diagnostics** pass a user-supplied filter into `vtysh -c 'show ... %s'`. configd quotes the value, so shell injection is not indicated, but the text reaches vtysh as a command line. Admin-only API. Risk: low. If FRR is not needed, do not install it.
2. **ClamAV freshclam action** takes one argument that the script only tests for empty (it is never executed), so it is not an injection path. On an air-gapped box, signature updates must come from your own mirror; the stock job would try the internet.
3. **Wazuh agent** enrolment password file is set to mode 0640 owned by root. Acceptable; check its group on the installed system.
4. **Squid** ssl-bump / CA handling, c-icap and ClamAV scanning of untrusted content are the real exposure on a firewall: they parse attacker-controlled data. Disable what you do not use.
5. net-snmp and lldpd: keep SNMP on v3 only, bind to the management interface, and leave lldpd off on untrusted ports.

## Not covered
Authorisation logic in each controller, XSS in plugin pages, template-generated daemon configs, and the daemons themselves. A real audit needs a day per plugin with a running lab.
