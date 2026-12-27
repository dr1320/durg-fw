# DURG-FW NGFW acceptance tests (kit .53) - LAB USE ONLY

The test suite of report DURG-FW-TR-124-01: 73 functional and security test cases in 13 areas
(firewall/NAT, IDS/IPS and application control, web proxy and antivirus, VPN, DNS/DHCP, routing and
shaping, users and authentication, hardening, logging, backup/firmware, DURG-CMS, AI, indicative
performance). Run it against every new build on a **test unit** before release. It changes the unit's
configuration (and cleans up after itself); never run it against a production firewall.

## Lab
- KVM host (Linux) with the firewall VM: NIC 1 on the LAN bridge (default `virbr1`), NIC 2 on the
  isolated network `durg-wan` created by `lab.sh up`.
- On the firewall: WAN = vtnet1 203.0.113.2/24, gateway `LAB_WAN_GW` 203.0.113.10 set as the WAN
  upstream gateway; LAN 192.168.1.1/24; optionally a lab IP alias for the admin workstation.
  WAN "Block bogon networks" off: the lab internet 203.0.113.0/24 is a documentation range on the
  bogon list, so a new installation (bogons blocked, as it should be) drops the VPN peers and test traffic.
- A temporary administrator (default user `labadmin`, password in a file) and, for the screenshots,
  the login CAPTCHA switched off for a limited time on the console:
  `durg-captcha off --for 2h --reason "acceptance test"`.
- Root SSH by key from the test host (several checks read state on the unit).
- Tools on the host: python3 (requests), google-chrome (screenshots), curl, openssl, nmap, hping3,
  iperf3, ab, dig, dhclient, snmpwalk, wireguard-tools, libreswan, frr. For the CMS checks, the
  DURG-CMS containers on the same host (`cms_e2e.php`).

## Run
```sh
sh lab.sh up
export DURG_TEST_UNIT=192.168.100.50 DURG_TEST_USER=labadmin DURG_TEST_PWFILE=/root/labadmin.pw DURG_TEST_RELEASE=26.7.4_125
export DURG_TEST_REPORT=$PWD/ngfw-report
for t in t01_fw t02_ids t03_web t04_vpn t05_dns t06_route t07_users t08_hard t09_logbk t12_ai t14_net t15_route2 t16_svc t13_perf; do
    python3 $t.py
done
python3 sweep.py          # GUI screenshots for the manual
sh lab.sh down
```
Results: `$DURG_TEST_REPORT/results.json` (one entry per case: steps, expected, actual, verdict,
evidence), `shots/` and `logs/`. A single case can be repeated with
`python3 run_block.py t01_fw "    # FW-03" "    # FW-04"`.

## Safety
`ngfw.api()` refuses every delete of an object whose own name/description does not carry a lab mark
(`NGFWTEST`, `ngfwtest`, `lab...`), so a clean-up can never remove the unit's own rules or users.
Test objects carry these marks. Undo the lab set-up on the unit after the run (temporary user, WAN
NIC, gateway, IP alias, CAPTCHA break-glass).
