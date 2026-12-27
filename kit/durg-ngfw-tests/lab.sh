#!/bin/sh
# lab.sh up|down - DURG-FW NGFW acceptance-test lab on a Linux KVM host (kit .53).
# LAB USE ONLY. Creates an isolated "WAN" bridge and two network namespaces:
#   lanc 192.168.1.100/24 (LAN client, on the bridge of the firewall's LAN NIC)
#   inet 203.0.113.10/24  ("internet" host: web/TLS/iperf3 servers, VPN peer, BGP neighbour, attacker)
# The firewall VM needs a second NIC on the "durg-wan" libvirt network (see README.md).
# Settings: LAN_BRIDGE (default virbr1), REPORT (default ./ngfw-report).
set -eu
LAN_BRIDGE="${LAN_BRIDGE:-virbr1}"
REPORT="${REPORT:-$(pwd)/ngfw-report}"
LAB="${REPORT}/lab"

up() {
	command -v iperf3 hping3 nmap wg dig ab >/dev/null || echo "note: install iperf3 hping3 nmap wireguard-tools bind-utils httpd-tools (+ libreswan, frr for VPN/BGP tests)"
	if ! virsh net-info durg-wan >/dev/null 2>&1; then
		printf '<network><name>durg-wan</name><bridge name="virbr-dwan" stp="off" delay="0"/></network>\n' > /tmp/durg-wan.xml
		virsh net-define /tmp/durg-wan.xml >/dev/null && rm -f /tmp/durg-wan.xml
	fi
	virsh net-start durg-wan >/dev/null 2>&1 || true
	ip netns add lanc 2>/dev/null || true
	ip netns add inet 2>/dev/null || true
	if ! ip link show lanc-br >/dev/null 2>&1; then
		ip link add lanc0 type veth peer name lanc-br
		ip link set lanc0 netns lanc
		ip link set lanc-br master "${LAN_BRIDGE}" up
		ip -n lanc addr add 192.168.1.100/24 dev lanc0
		ip -n lanc link set lanc0 up; ip -n lanc link set lo up
		ip -n lanc route add default via 192.168.1.1
	fi
	if ! ip link show inet-br >/dev/null 2>&1; then
		ip link add inet0 type veth peer name inet-br
		ip link set inet0 netns inet
		ip link set inet-br master virbr-dwan up
		ip -n inet addr add 203.0.113.10/24 dev inet0
		ip -n inet link set inet0 up; ip -n inet link set lo up
		ip -n inet route add 192.168.1.0/24 via 203.0.113.2
	fi
	mkdir -p /etc/netns/lanc /etc/netns/inet "${LAB}/www" "${LAB}/lanwww"
	echo "nameserver 192.168.1.1" > /etc/netns/lanc/resolv.conf
	echo "nameserver 203.0.113.10" > /etc/netns/inet/resolv.conf
	ip netns exec lanc sysctl -qw net.ipv4.ip_local_port_range="1024 65000"
	echo "DURG-LAB internet web server 203.0.113.10" > "${LAB}/www/index.html"
	echo "DURG-LAB LAN web server 192.168.1.100" > "${LAB}/lanwww/index.html"
	# EICAR standard antivirus test file (harmless by design)
	printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "${LAB}/www/eicar.com"
	[ -f "${LAB}/www/big.bin" ] || head -c 20000000 /dev/urandom > "${LAB}/www/big.bin"
	# kit 126: stop lab servers left from an earlier run (they keep the ports and serve that run's files)
	for _ns in inet lanc; do
		for _p in $(ip netns pids "${_ns}" 2>/dev/null); do
			case "$(tr '\0' ' ' < /proc/${_p}/cmdline 2>/dev/null)" in
			*http.server*|*iperf3*|*s_server*) kill "${_p}" 2>/dev/null ;;
			esac
		done
	done
	sleep 1
	for p in 80 8080; do
		(cd "${LAB}/www" && setsid ip netns exec inet python3 -m http.server $p >/dev/null 2>&1 </dev/null &)
	done
	(cd "${LAB}/lanwww" && setsid ip netns exec lanc python3 -m http.server 8000 >/dev/null 2>&1 </dev/null &)
	ip netns exec inet iperf3 -s -D
	# kit 126: lab CA and the TLS syslog collector certificate (LG-01), made once per report folder
	if [ ! -f "${LAB}/labca.pem" ]; then
		( cd "${LAB}" && umask 077 &&
		  openssl req -x509 -newkey rsa:2048 -nodes -keyout labca.key -out labca.pem -days 30 -subj "/CN=DURG LAB test CA" 2>/dev/null &&
		  openssl req -newkey rsa:2048 -nodes -keyout coll.key -out coll.csr -subj "/CN=203.0.113.10" 2>/dev/null &&
		  printf 'subjectAltName=IP:203.0.113.10\nextendedKeyUsage=serverAuth\n' > coll.ext &&
		  openssl x509 -req -in coll.csr -CA labca.pem -CAkey labca.key -CAcreateserial -out coll.pem -days 30 -extfile coll.ext 2>/dev/null &&
		  chmod 644 labca.pem coll.pem ) || echo "note: could not create the lab CA in ${LAB}"
	fi
	echo "lab up: lanc 192.168.1.100 (bridge ${LAN_BRIDGE}), inet 203.0.113.10 (bridge virbr-dwan); files in ${LAB}"
}

down() {
	for ns in lanc inet dhcpc; do
		for pid in $(ip netns pids "${ns}" 2>/dev/null); do kill "${pid}" 2>/dev/null || true; done
		ip netns del "${ns}" 2>/dev/null || true
	done
	ip link del lanc-br 2>/dev/null || true
	ip link del inet-br 2>/dev/null || true
	rm -rf /etc/netns/lanc /etc/netns/inet
	virsh net-destroy durg-wan >/dev/null 2>&1 || true
	virsh net-undefine durg-wan >/dev/null 2>&1 || true
	echo "lab down (namespaces, bridge network durg-wan removed; detach the firewall's WAN NIC yourself)"
}

case "${1:-}" in
up) up ;;
down) down ;;
*) echo "usage: $0 up|down" >&2; exit 1 ;;
esac
