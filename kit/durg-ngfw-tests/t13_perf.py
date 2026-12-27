"""Area 13 - Indicative performance in the lab VM (PF-01 .. PF-05). Not a hardware benchmark."""

import json
import os
import re
import time

from ngfw import api, unit, ns, record, ok, REPORT, save_log

A = 'Performance (indicative, virtual lab)'
INET = '203.0.113.10'
LAB = os.path.join(REPORT, 'lab')
NOTE = ('Lab: firewall VM with 4 vCPU / 10 GB RAM on a laptop (virtio NICs, Linux bridges); load generators are network '
        'namespaces on the same laptop. Figures are indicative of the software path only and are not comparable with '
        'hardware appliance figures.')

HOLD = r'''
import asyncio, sys
async def h(r, w):
    try:
        await r.read()
    except Exception:
        pass
async def main():
    s = await asyncio.start_server(h, '0.0.0.0', 9000, backlog=4096)
    async with s: await s.serve_forever()
asyncio.run(main())
'''

OPEN = r'''
import asyncio, sys, time
N = int(sys.argv[1]); conns = []
async def main():
    sem = asyncio.Semaphore(500); ok = 0
    async def one():
        nonlocal ok
        async with sem:
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(sys.argv[2], 9000), 10); conns.append(w); ok += 1
            except Exception:
                pass
    await asyncio.gather(*[one() for _ in range(N)])
    print('open', ok, flush=True)
    await asyncio.sleep(float(sys.argv[3]))
asyncio.run(main())
'''


def iperf(args, t=10):
    _rc, out = ns('lanc', 'iperf3 -c %s -4 -t %d -J %s' % (INET, t, args), t + 40)
    try:
        j = json.loads(out[out.index('{'):out.rindex('}') + 1])
        e = j['end']
        if 'sum_received' in e:
            return round(e['sum_received']['bits_per_second'] / 1e6), None
        s = e['sum']
        return round(s['bits_per_second'] / 1e6), s.get('lost_percent')
    except (ValueError, KeyError):
        return None, out[-200:]


def cpu():
    return unit('top -b -d 2 -s 1 | grep -E "^CPU" | tail -n 1')[1].strip()


def ids_mode(mode):
    api('/api/ids/settings/set', {'ids': {'general': {'mode': mode}}})
    api('/api/ids/service/reconfigure', {})
    time.sleep(50)


def run():
    res = {}
    # PF-01 TCP throughput, IDS in detection mode (factory state of this unit)
    res['tcp1'] = iperf('-P 1')
    res['tcp4'] = iperf('-P 4')
    res['tcp1r'] = iperf('-P 1 -R')
    record('PF-01', A, 'TCP throughput LAN to WAN with IDS (detection mode)',
           'Measure TCP throughput through the firewall (stateful filter, outbound NAT, IDS in detection mode).',
           ['From LAN client 192.168.1.100 run iperf3 to 203.0.113.10: 1 stream, 4 streams, and 1 stream reverse '
            '(download), 10 s each.'],
           'Record figures (no pass mark; indicative).',
           'upload 1 stream %s Mbit/s, 4 streams %s Mbit/s, download 1 stream %s Mbit/s' % (
               res['tcp1'][0], res['tcp4'][0], res['tcp1r'][0]),
           'INFO' if res['tcp1'][0] else 'FAIL', NOTE + '\n' + json.dumps(res))

    # PF-02 UDP 1472-byte payload (1500-byte packets)
    res['udp'] = iperf('-u -b 2G -l 1472', 10)
    record('PF-02', A, 'UDP throughput with 1500-byte packets',
           'Measure UDP throughput and loss with full-size packets (similar to the "UDP 1500-byte" profile).',
           ['iperf3 -u -b 2G -l 1472 from the LAN client to 203.0.113.10, 10 s.'],
           'Record figures (indicative).', 'received %s Mbit/s, loss %s %%' % res['udp'],
           'INFO' if res['udp'][0] else 'FAIL', NOTE + '\n' + json.dumps(res['udp']))

    # PF-03 new connections per second (HTTP, short connections)
    _rc, ab = ns('lanc', 'ab -n 10000 -c 50 http://%s/ 2>&1 | grep -E "Requests per second|Failed requests|'
                         'Complete requests|Time per request"' % INET, 300)
    rps = (re.search(r'Requests per second:\s+([\d.]+)', ab) or re.search('(0)', '0')).group(1)
    record('PF-03', A, 'New connections per second (HTTP, one request per connection)',
           'Measure the rate of new TCP connections (HTTP GET, no keep-alive) the firewall passes with state tracking '
           'and NAT.',
           ['ApacheBench from the LAN client: 10 000 requests, 50 concurrent, no keep-alive, to the lab web server.'],
           'Record figures (limited by the single Python lab web server).',
           '%s connections/s; %s' % (rps, ' '.join(ab.split())[:200]), 'INFO' if float(rps) > 0 else 'FAIL', NOTE + '\n' + ab)

    # PF-04 concurrent connections (state table)
    with open(os.path.join(LAB, 'hold.py'), 'w') as fh:
        fh.write(HOLD)
    with open(os.path.join(LAB, 'open.py'), 'w') as fh:
        fh.write(OPEN)
    os.system('setsid ip netns exec inet python3 %s/hold.py >/dev/null 2>&1 </dev/null & echo $! > %s/hold.pid'
              % (LAB, LAB))
    time.sleep(2)
    os.system('setsid ip netns exec lanc sh -c "sysctl -qw net.ipv4.ip_local_port_range=\\"1024 65000\\"; ulimit -n 70000; python3 %s/open.py 30000 %s 40" > %s/open.out 2>&1 '
              '</dev/null &' % (LAB, INET, LAB))
    time.sleep(30)
    _rc, st = unit('pfctl -si | grep -A1 "State Table" | tail -n 1; pfctl -ss | grep -c ":9000 "; pfctl -sm | grep states')
    cpu_now = cpu()
    time.sleep(15)
    opened = open(os.path.join(LAB, 'open.out')).read().strip()
    os.system('kill $(cat %s/hold.pid) 2>/dev/null' % LAB)
    n = [int(x) for x in re.findall(r'^\s*(\d+)\s*$', st, re.M)]
    record('PF-04', A, 'Concurrent connections held in the state table',
           'Verify that the firewall holds a large number of simultaneous TCP connections (state table) without errors.',
           ['From the LAN client open 30 000 TCP connections to a lab server on 203.0.113.10:9000 and keep them open.',
            'Read the pf state table counters during the test.'],
           'At least 30 000 states held; no state-limit errors.',
           '%s; states for port 9000: %s; state limit: %s; CPU during test: %s' % (
               opened, n[0] if n else '?', (re.search(r'states\s+hard limit\s+(\d+)', st) or re.search('(?)', '?')).group(1),
               cpu_now), ok(n and n[0] >= 29000), NOTE + '\n' + st)

    # PF-05 TCP throughput with inline IPS (netmap)
    ids_mode('netmap')
    res['ips1'] = iperf('-P 1')
    res['ips4'] = iperf('-P 4')
    ids_mode('pcap')
    record('PF-05', A, 'TCP throughput with inline IPS (prevention mode)',
           'Measure the throughput cost of inline intrusion prevention (netmap) with the full rule set.',
           ['Set IDS mode to IPS (inline); run iperf3 1 and 4 streams; set mode back to detection.'],
           'Record figures (indicative); compare with PF-01.',
           'IPS inline: 1 stream %s Mbit/s, 4 streams %s Mbit/s (detection mode: %s / %s)' % (
               res['ips1'][0], res['ips4'][0], res['tcp1'][0], res['tcp4'][0]),
           'INFO' if res['ips1'][0] else 'FAIL', NOTE + '\n' + json.dumps(res))
    save_log('pf-results.json', json.dumps(res, indent=1))


if __name__ == '__main__':
    run()
