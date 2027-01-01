#!/usr/bin/env python3
"""scan.py REPO SRC [BASELINE.json]   Daily self-check of ops-audit, and of the whole repo for anything left in clear. Exit 1 on any FAIL.
scan.py --baseline REPO   prints the hashes to keep OUTSIDE this repo, so a tampered repo cannot vouch for itself.
scan.py --live REPO   does the published link serve HEAD? The run with a baseline asks this too. After a push, give Pages 2 minutes.
With a baseline, run it BEFORE committing: any commit in ops-audit after the baseline commit is a FAIL, and so is any push that was erased from main since."""
import sys
if not getattr(sys.flags, 'safe_path', False): del sys.path[0]  # nothing beside this script is trusted yet: a planted json.py must not load as json
import base64, csv, hashlib, http.client, json, math, os, re, subprocess, time, urllib.error, urllib.request
CODE = ['pub.pem', 'keys.json', 'login.js', 'login.html', 'runtime.js', 'tokens.css', 'build.py', 'newkeys.py', 'scan.py', 'd3.min.js']
OUT = ['index.html', 'app.enc', 'data.enc']; bad, skip = [], []; LIVE = 'https://yasoo-a11.github.io/yasoo-sites/ops-audit'
PUSHES = 'https://api.github.com/repos/yasoo-A11/yasoo-sites/activity?ref=main&per_page=100'
SECRET = r'-----BEGIN [A-Z ]*PRIVATE KEY-----\s+[A-Za-z0-9+/]|\bgh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{30,}|\bAKIA[0-9A-Z]{16}\b|\bsk-[A-Za-z0-9_-]{30,}'
RAW = r'\.(csv|tsv|xlsx?|ods|pdf|docx?|jpe?g|png|webp|gif|heic|sql|sqlite|db|env|key|p12|pfx|zip|rar|7z)$'
MAGIC = (b'\x89PNG', b'\xff\xd8\xff', b'%PDF', b'PK\x03\x04', b'GIF8', b'\x1f\x8b\x08', b'SQLite format', b'\xd0\xcf\x11\xe0', b'Rar!', b'7z\xbc\xaf')
INSIDE = r'data:(?:image/(?:png|jpe?g|webp|gif|heic)|application/pdf);base64,[A-Za-z0-9+/]{2000}'
SENDS = r"""\bfetch\b|XMLHttpRequest|sendBeacon|WebSocket|WebTransport|EventSource|RTC\w*Connection|\bimport\s*\(|importScripts|Worker\b|postMessage|BroadcastChannel|defaultView|dispatchEvent|http-equiv
|\b(?:window|self|globalThis|navigator|opener|parent|frames)\s*[.\[]|\blocation\b(?!\.hash\.slice\(1\))|\bd3\.(?:json|text|[cdt]sv|xml|html|svg|image|blob|buffer)\b
|\.(?:src|srcdoc|action|ping)\s*=(?!=)|\.(?:click|submit|requestSubmit)\s*\(|<(?:iframe|frame|object|embed|form|base)\b|\burl\(\s*["']?(?!\#|data:|["'])|["'`]//"""
h = lambda p: hashlib.sha256(open(p, 'rb').read()).hexdigest()
def mixed(x): n = len(x) or 1; return -sum(c / n * math.log2(c / n) for c in (x.count(i) for i in range(256)) if c)  # entropy: close to 8 when sealed
def ok(c, t): print('PASS' if c else 'FAIL', t); c or bad.append(t)
def git(r, *a): return subprocess.run(['git', '-C', r, *a], capture_output=True, text=True, check=True).stdout
def base(r): return {'head': git(r, 'rev-parse', 'HEAD').strip(), 'files': {f: h(f'{r}/ops-audit/{f}') for f in CODE}}
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a): return None  # a redirect is an answer to judge, not a place to go
def get(u):
    v = '?' + os.urandom(6).hex()  # past the CDN cache
    for i in range(3):
        try:
            with urllib.request.build_opener(Stay).open(u + v, timeout=30) as r: return hashlib.sha256(r.read()).hexdigest()
        except urllib.error.HTTPError as e:
            if e.code < 500 and e.code != 429: return f"{e.code} {(e.headers.get('Location') or '').replace(v, '')}"
            err = e
        except (OSError, http.client.HTTPException) as e: err = e
        time.sleep(3)
    raise ConnectionError(err)
def live(repo):
    # A clean repo does not prove a clean link: another Pages source, a custom domain or an ops-audit.html beside the folder can serve a foreign login page.
    head = lambda f: hashlib.sha256(subprocess.run(['git', '-C', repo, 'show', f'HEAD:ops-audit/{f}'], capture_output=True, check=True).stdout).hexdigest()
    want = {'': f'301 {LIVE}/', '/': head('index.html'), '/app.enc': head('app.enc'), '/data.enc': head('data.enc')}
    try: off = [LIVE + p for p, w in want.items() if get(LIVE + p) != w]
    except ConnectionError as e: skip.append('(the link was NOT checked)'); print('SKIP the published link did not answer:', e); return False
    ok(not off, f'the published link serves the files in HEAD {off}'); return not off
def erased(repo, since):
    # A login page swapped for an hour and then force-pushed back leaves HEAD and the link clean. GitHub's own push log still shows it, and push access cannot edit that log.
    try:
        with urllib.request.urlopen(PUSHES, timeout=30) as r: log = [(x['after'], x['activity_type'], x['timestamp']) for x in json.load(r)]
    except (OSError, http.client.HTTPException, ValueError, TypeError, KeyError) as e: skip.append('(the push log was NOT checked)'); print('SKIP the GitHub push log did not answer:', e); return
    mine = git(repo, 'rev-list', 'HEAD').split(); at = [i for i, x in enumerate(log) if x[0] == since]
    if log and log[0][0] != mine[0]: skip.append('(GitHub has newer pushes: pull, then scan again)'); print('SKIP this clone is not the newest push'); return
    off = [f'{t} {k} {a[:7]}' for a, k, t in log[:at[-1]] if k.startswith(('force', 'branch')) or a not in mine] if at else ['the baseline push is not in the log']
    ok(not off, f'no push was erased from main since the baseline {off}')
def main(repo, src, bl=None):
    d = f'{repo}/ops-audit'; rd = lambda f: open(f'{d}/{f}', encoding='utf8').read()
    names = sorted(os.path.relpath(os.path.join(a, f), d) for a, _, fs in os.walk(d) for f in fs if '__pycache__' not in a)
    ok(names == sorted(CODE + OUT), f'only expected files in ops-audit {sorted(set(names) ^ set(CODE + OUT))}')
    if bl:
        b = json.load(open(bl)); ch = [f for f in CODE if b['files'].get(f) != h(f'{d}/{f}')]; ok(not ch, f'code and keys equal the baseline kept outside the repo {ch}')
        # pub.pem is public, so whoever can push can seal a foreign app.enc or data.enc. Only the baseline commit vouches for the published files.
        q = lambda *a: subprocess.run(['git', '-C', repo, *a, '--', 'ops-audit'], capture_output=True, text=True)
        new, same = q('log', '--full-history', '--format=%h', b['head'] + '..HEAD'), q('diff', '--quiet', b['head'], 'HEAD')
        ok(new.returncode == same.returncode == 0 and not new.stdout, f'published files are the ones in the baseline commit {new.stdout.split()}'); live(repo); erased(repo, b['head'])
    for f in ('app.enc', 'data.enc'):
        x = open(f'{d}/{f}', 'rb').read(); n = len(x); e = mixed(x)
        ok(e > 7.99 and (n - 512 - 12 - 16) % (256 * 1024) == 0, f'{f} is sealed and padded (entropy {e:.4f})')
    html, js = rd('index.html'), re.findall(r'<script>(.*?)</script>', rd('index.html'), re.S)
    csp = re.search(r'Content-Security-Policy" content="([^"]*)"', html); csp = csp.group(1) if csp else ''
    want = rd('login.js').replace('/*KEYS*/{}', json.dumps(json.loads(rd('keys.json')))).replace('/*ROUNDS*/1', re.search(r'ROUNDS = ([\d_]+)', rd('build.py')).group(1).replace('_', ''))
    ok(js == [want], 'login page runs exactly login.js'); ok(html == rd('login.html').replace('{{CSP}}', csp).replace('{{JS}}', want), 'login page equals its template')
    ok("'sha256-" + base64.b64encode(hashlib.sha256(want.encode()).digest()).decode() + "'" in csp, 'CSP allows the login script by hash')
    sc = re.search(r'script-src ([^;]*)', csp); ok(bool(sc) and all(x.startswith("'sha256-") for x in sc.group(1).split()), 'CSP scripts are hashes only')
    ok(all(x in csp for x in ("default-src 'none'", "connect-src 'self'", "base-uri 'none'", "form-action 'none'", "object-src 'none'", "require-trusted-types-for 'script'")), 'CSP strict directives')
    ok(int(re.search(r'ROUNDS = ([\d_]+)', rd('build.py')).group(1).replace('_', '')) >= 1_000_000, 'password rounds'); ok(not re.search(r'https?://', html), 'login page names no outside address')
    page = open(f'{src}/page.html', encoding='utf8').read()
    ok(not re.search(r'innerHTML|outerHTML|insertAdjacentHTML|document\.write|\.html\s*\(|\beval\(|new Function|javascript:|localStorage|sessionStorage|indexedDB|document\.cookie', page), 'app has no risky sinks or browser storage')
    # page.html comes from an artifact that more than one hand writes. CSP stops a request to another site, but not a new window, a change of address or WebRTC.
    # This catches a careless or lazy change, not a clever one: read what changed in page.html too. The app has its own open(), so only a script without it can mean window.open.
    out = {m.group(0).strip() for m in re.finditer(SENDS, page, re.X)} | {'open(' for s in re.findall(r'<script>(.*?)</script>', page, re.S) if re.search(r'(?<![\w.$])open\s*\(', s) and not re.search(r'\bconst open\s*=', s)}
    ok(not out, f'app has no code that could send data out {sorted(out)}')
    hosts = set(re.findall(r'https?://([\w.-]+)', page)) - {'www.w3.org'}; ok(hosts <= {'app.fawaterk.com', 'mdm.iometer.live', 'portal.primeegy.com'}, f'app links go to known hosts {sorted(hosts)}')
    ok(page.count("'_blank'") <= page.count('noopener noreferrer'), 'new tabs are isolated')
    words = set()
    for f in ('amgad', 'fawaterk'):
        for r in csv.DictReader(open(f'{src}/{f}.csv', encoding='utf8', newline='')): words |= {str(r.get(k) or '').strip() for k in ('customer', 'meter', 'unit', 'txn', 'portal_ref')}
    words = {w for w in words if len(w) >= 7}; tracked = git(repo, '-c', 'core.quotepath=off', 'ls-files', '-co', '--exclude-standard').splitlines(); leaks, secret, types = [], [], []
    def look(name, x):
        # Names lie: another job that fails to encrypt can leave a plain photo or sheet under a sealed name.
        if re.search(RAW, name, re.I) or x.startswith(MAGIC) or x[8:12] == b'WEBP' or x[4:8] == b'ftyp': types.append(name)
        t = x.decode('utf-16' if x[:2] in (b'\xff\xfe', b'\xfe\xff') else 'utf8', 'ignore')
        if re.search(SECRET, t): secret.append(name)
        if re.search(INSIDE, t): types.append(f'{name} (a picture or pdf inside it)')
        w = next((w for w in words if w in t), None) if mixed(x) < 7.5 else None
        if w: leaks.append(f'{name} ({w[:2]}…, {len(w)} letters)')
    for f in tracked:
        if os.path.isfile(f'{repo}/{f}'): look(f, open(f'{repo}/{f}', 'rb').read())
    for l in git(repo, '-c', 'core.quotepath=off', 'log', '--raw', '--no-abbrev', '--no-renames', '-m', '--format=', b['head'] + '..HEAD').splitlines() if bl else []:
        m, _, f = l.partition('\t'); o = m.split()[3]  # a file that was pushed and deleted again is still public in the history
        if o.strip('0'): look(f'{f} in the history', subprocess.run(['git', '-C', repo, 'cat-file', 'blob', o], capture_output=True, check=True).stdout)
    ok(not leaks, f'no client, meter or receipt text in clear in the whole repo ({len(words)} values) {leaks}'); ok(not secret, f'no secrets in the whole repo {secret}'); ok(not types, f'no raw data or image files in the whole repo {types}')
    # A script at the repo root can register as a service worker over this folder, and stays in the browser after the file is gone.
    beside = [f for f in tracked if re.fullmatch(r'[^/]+\.m?js|CNAME|ops-audit\.[^/]+', f, re.I)]; ok(not beside, f'nothing beside the folder can take the page over {beside}')
    ok(not [l for l in git(repo, 'status', '--porcelain').splitlines() if l[:2].strip() == 'D'], 'nothing deleted in the working copy')
    print('RESULT', 'FAIL' if bad else 'OK', len(bad), *skip); return bool(bad)
if __name__ == '__main__':
    if sys.argv[1] == '--baseline': print(json.dumps(base(sys.argv[2]))); sys.exit()
    if sys.argv[1] == '--live': sys.exit(not live(sys.argv[2]))
    sys.exit(main(*sys.argv[1:4]))
