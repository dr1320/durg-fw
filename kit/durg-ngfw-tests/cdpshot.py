"""
cdpshot.py URL OUT.png HEIGHT "cookie=a; c2=b" [WAIT_MS] [CLICK_SELECTOR]
Screenshot a page in headless Chrome with the given session cookies (Chrome DevTools Protocol over a
minimal WebSocket client; no extra Python modules needed).
"""

import base64
import json
import os
import random
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request


class WS:
    def __init__(self, url):
        u = urllib.parse.urlparse(url)
        self.s = socket.create_connection((u.hostname, u.port), timeout=60)
        key = base64.b64encode(os.urandom(16)).decode()
        req = ('GET %s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
               'Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n') % (u.path, u.hostname, u.port, key)
        self.s.sendall(req.encode())
        buf = b''
        while b'\r\n\r\n' not in buf:
            buf += self.s.recv(4096)
        self.rest = buf.split(b'\r\n\r\n', 1)[1]
        self.id = 0

    def _recv_exact(self, n):
        while len(self.rest) < n:
            c = self.s.recv(1 << 20)
            if not c:
                raise EOFError
            self.rest += c
        d, self.rest = self.rest[:n], self.rest[n:]
        return d

    def send(self, obj):
        data = json.dumps(obj).encode()
        hdr = bytearray([0x81])
        n = len(data)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr += struct.pack('>H', n)
        else:
            hdr.append(0x80 | 127)
            hdr += struct.pack('>Q', n)
        mask = os.urandom(4)
        hdr += mask
        self.s.sendall(bytes(hdr) + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv(self):
        msg = b''
        while True:
            b1, b2 = self._recv_exact(2)
            n = b2 & 0x7f
            if n == 126:
                n = struct.unpack('>H', self._recv_exact(2))[0]
            elif n == 127:
                n = struct.unpack('>Q', self._recv_exact(8))[0]
            msg += self._recv_exact(n)
            if b1 & 0x80:
                return json.loads(msg.decode('utf-8', 'replace')) if (b1 & 0x0f) in (0, 1) else None

    def call(self, method, params=None):
        self.id += 1
        mid = self.id
        self.send({'id': mid, 'method': method, 'params': params or {}})
        while True:
            m = self.recv()
            if m and m.get('id') == mid:
                return m.get('result', m)


def main():
    url, out, height, cookies = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
    wait = int(sys.argv[5]) if len(sys.argv) > 5 else 6000
    click = sys.argv[6] if len(sys.argv) > 6 else ''
    port = random.randint(19200, 19900)
    prof = tempfile.mkdtemp(prefix='cdp-')
    # detached from any desktop session: a locked Wayland/D-Bus session makes headless Chrome hang before navigating
    env = {k: v for k, v in os.environ.items() if k not in ('WAYLAND_DISPLAY', 'DISPLAY', 'DBUS_SESSION_BUS_ADDRESS', 'XDG_RUNTIME_DIR')}
    ch = subprocess.Popen(['google-chrome', '--headless=new', '--ozone-platform=headless', '--no-sandbox', '--disable-gpu', '--hide-scrollbars',
                           '--ignore-certificate-errors', '--remote-debugging-port=%d' % port,
                           '--user-data-dir=' + prof, '--window-size=1440,%d' % height, 'about:blank'],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    try:
        tabs = None
        for _ in range(60):
            try:
                tabs = json.load(urllib.request.urlopen('http://127.0.0.1:%d/json' % port, timeout=2))
                if tabs:
                    break
            except OSError:
                time.sleep(0.25)
        ws = WS([t for t in tabs if t.get('type') == 'page'][0]['webSocketDebuggerUrl'])
        ws.call('Network.enable')
        host = urllib.parse.urlparse(url).hostname
        for c in [x.strip() for x in cookies.split(';') if '=' in x]:
            k, v = c.split('=', 1)
            ws.call('Network.setCookie', {'name': k, 'value': v, 'domain': host, 'path': '/', 'secure': True})
        ws.call('Emulation.setDeviceMetricsOverride', {'width': 1440, 'height': height, 'deviceScaleFactor': 1,
                                                       'mobile': False})
        ws.call('Page.enable')
        ws.call('Page.navigate', {'url': url})
        time.sleep(wait / 1000.0)
        if click:
            for sel in click.split('||'):
                ws.call('Runtime.evaluate', {'expression': sel if sel.startswith('js:') is False and '(' in sel
                                             else "document.querySelector(%s) && document.querySelector(%s).click()"
                                             % (json.dumps(sel), json.dumps(sel))})
                time.sleep(2.5)
        r = ws.call('Page.captureScreenshot', {'format': 'png'})
        with open(out, 'wb') as fh:
            fh.write(base64.b64decode(r['data']))
        print(out)
    finally:
        ch.terminate()
        try:
            ch.wait(10)
        except subprocess.TimeoutExpired:
            ch.kill()
        shutil.rmtree(prof, ignore_errors=True)


if __name__ == '__main__':
    main()
