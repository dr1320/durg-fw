"""Run inside the lanc namespace: N real GUI login attempts with a wrong password (with the login form token)."""
import re, ssl, sys, urllib.request, urllib.parse, http.cookiejar
n = int(sys.argv[1]); url = 'https://192.168.1.1/'
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
res = []
for i in range(n):
    try:
        cj = http.cookiejar.CookieJar()
        op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(cj))
        page = op.open(url, timeout=4).read().decode('utf-8', 'replace')
        m = re.search(r'type="hidden" name="([^"]+)" value="([^"]+)"', page)
        d = {'usernamefld': 'ngfwtest_viewer', 'passwordfld': 'wrong-%d' % i, 'login': '1'}
        if m:
            d[m.group(1)] = m.group(2)
        r = op.open(url, data=urllib.parse.urlencode(d).encode(), timeout=4)
        res.append(str(r.status) + ('F' if 'Wrong username or password' in r.read().decode('utf-8', 'replace') else ''))
    except Exception as e:
        res.append('X')
print(' '.join(res))
