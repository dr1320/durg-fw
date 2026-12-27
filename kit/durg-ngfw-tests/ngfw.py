"""
DURG-FW 26.7.4_124 NGFW functional test harness (lab).

Lab: unit LAN vtnet0 192.168.1.1/24 (+ lab alias 192.168.100.50), WAN vtnet1 203.0.113.2/24
     laptop netns "lanc" 192.168.1.100 (LAN client), "inet" 203.0.113.10 (internet server/attacker)
GUI/API as the temporary user labadmin (captcha break-glass on, lab only).

Each test records: id, area, title, objective, steps, expected, actual, result (PASS/FAIL/NT/INFO),
evidence (text), shots (png names). Results go to results.json (one entry per id, re-runs replace).
"""

import json
import os
import re
import shlex
import subprocess
import sys
import time

import requests
import urllib3

urllib3.disable_warnings()

HERE = os.path.dirname(os.path.abspath(__file__))
REPORT = os.environ.get('DURG_TEST_REPORT') or os.path.join(os.getcwd(), 'ngfw-report')
SHOTS = os.path.join(REPORT, 'shots')
LOGS = os.path.join(REPORT, 'logs')
RESULTS = os.path.join(REPORT, 'results.json')
SCRATCH = os.path.join(REPORT, 'work')
UNIT = os.environ.get('DURG_TEST_UNIT', '192.168.100.50')
BASE = 'https://' + UNIT
SSH = ['ssh', '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=10', '-o', 'LogLevel=ERROR',
       '-i', '/root/.ssh/id_ed25519', 'root@' + UNIT]
os.makedirs(SHOTS, exist_ok=True)
os.makedirs(SCRATCH, exist_ok=True)
os.makedirs(LOGS, exist_ok=True)

_s = None


def session(force=False):
    global _s
    if _s is not None and not force:
        return _s
    s = requests.Session()
    s.verify = False
    r = s.get(BASE + '/', timeout=20)
    m = re.search(r'type="hidden" name="([^"]+)" value="([^"]+)"', r.text)
    pw = open(os.environ.get('DURG_TEST_PWFILE', os.path.join(SCRATCH, 'labadmin.pw'))).read().strip()
    data = {'usernamefld': os.environ.get('DURG_TEST_USER', 'labadmin'), 'passwordfld': pw, 'login': '1'}
    if m:
        data[m.group(1)] = m.group(2)
    s.post(BASE + '/', data=data, timeout=20, allow_redirects=False)
    _s = s
    _csrf(True)
    return s


_tok = None


def _csrf(force=False):
    global _tok
    if _tok and not force:
        return _tok
    r = _s.get(BASE + '/ui/core/dashboard', timeout=20)
    m = re.search(r'X-CSRFToken", "([^"]+)', r.text)
    _tok = m.group(1) if m else ''
    return _tok


LAB_MARKS = ('NGFWTEST', 'ngfwtest', 'labwg', 'labpeer', 'lab-blocked', 'lab-ok', 'LAB_')
CREATED = set()   # uuids of objects this process created (for objects without a description field, e.g. OSPF networks)


def api(path, data=None, method=None, retry=True):
    if re.search(r'/del(_[a-z_]+)?/', path):
        # safety: only ever delete objects this test campaign created (marked NGFWTEST / lab names)
        getp = re.sub(r'/del(_[a-z_]+)?/', lambda m: '/get%s/' % (m.group(1) or ''), path)
        got = api(getp, retry=retry)
        obj = next((v for v in got.values() if isinstance(v, dict)), {}) if isinstance(got, dict) else {}
        label = ' '.join(str(obj.get(k, '')) for k in ('description', 'descr', 'name', 'hostname')
                         if isinstance(obj.get(k, ''), str))
        uid = path.rstrip('/').rsplit('/', 1)[-1]
        if not any(m in label for m in LAB_MARKS) and uid not in CREATED:
            print('REFUSED delete of unmarked object: ' + path, file=sys.stderr)
            return {'result': 'refused', 'path': path}
    s = session()
    h = {'X-CSRFToken': _csrf()}
    try:
        if data is None and method != 'POST':
            r = s.get(BASE + path, headers=h, timeout=120)
        else:
            r = s.post(BASE + path, json=data if data is not None else {}, headers=h, timeout=300)
    except requests.exceptions.ConnectionError:
        if not retry:
            raise
        time.sleep(8)          # the web GUI may restart while a service is applied: try once more
        session(True)
        return api(path, data, method, False)
    if r.status_code in (401, 403) and retry:
        session(True)
        return api(path, data, method, False)
    try:
        res = r.json()
    except ValueError:
        return {'_status': r.status_code, '_text': r.text[:300]}
    if isinstance(res, dict) and res.get('uuid') and re.search(r'/(add|add_[a-z_]+)$', path.split('?')[0]):
        CREATED.add(res['uuid'])
    return res


def page(path):
    return session().get(BASE + path, timeout=60)


def unit(cmd, timeout=180):
    """Run a /bin/sh script on the unit; -> (rc, output)."""
    p = subprocess.run(SSH + ['sh -s'], input=cmd, capture_output=True, text=True, timeout=timeout)
    out = (p.stdout + p.stderr).replace('Authorized use only. All activity is monitored and logged. '
                                        'Unauthorized access is prohibited and will be prosecuted.\n', '')
    return p.returncode, out.strip()


def ns(name, cmd, timeout=120):
    """Run a shell command inside a laptop lab namespace; -> (rc, output)."""
    try:
        p = subprocess.run(['ip', 'netns', 'exec', name, 'sh', '-c', cmd], capture_output=True, text=True,
                           timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except subprocess.TimeoutExpired as e:
        return 124, ((e.stdout or b'').decode() if isinstance(e.stdout, bytes) else (e.stdout or '')) + '\n(timeout)'


def shot(name, path, height=1200, wait_js=6000, click=''):
    """Screenshot a GUI page as labadmin (session cookie passed to headless Chrome)."""
    s = session()
    jar = os.path.join(SCRATCH, 'chrome-prof')
    os.makedirs(jar, exist_ok=True)
    cookie = '; '.join('%s=%s' % (c.name, c.value) for c in s.cookies)
    out = os.path.join(SHOTS, name + '.png')
    # Chrome cannot take a cookie on the command line; use a tiny DevTools script via node-less approach:
    # load a local HTML that sets document.cookie is not possible cross-origin, so use the CDP helper.
    cmd = ['python3', os.path.join(HERE, 'cdpshot.py'), BASE + path, out, str(height), cookie, str(wait_js)] + ([click] if click else [])
    for _try in range(3):
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        except subprocess.TimeoutExpired:
            continue
        if p.returncode == 0:
            break
        time.sleep(3)
    if p.returncode != 0:
        print('shot failed', name, p.stderr[-300:], file=sys.stderr)
        return None
    return name + '.png'


def save_log(name, text):
    with open(os.path.join(LOGS, name), 'w') as fh:
        fh.write(text)
    return name


def load():
    try:
        with open(RESULTS) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def record(tid, area, title, objective, steps, expected, actual, result, evidence='', shots=None):
    res = load()
    res[tid] = {'id': tid, 'area': area, 'title': title, 'objective': objective, 'steps': steps,
                'expected': expected, 'actual': actual, 'result': result, 'evidence': evidence[-6000:],
                'shots': [x for x in (shots or []) if x], 'time': time.strftime('%Y-%m-%d %H:%M:%S')}
    with open(RESULTS + '.tmp', 'w') as fh:
        json.dump(res, fh, indent=1)
    os.replace(RESULTS + '.tmp', RESULTS)
    print('%-8s %-4s %s' % (tid, result, title))
    return result


def ok(cond):
    return 'PASS' if cond else 'FAIL'


def q(s):
    return shlex.quote(s)
