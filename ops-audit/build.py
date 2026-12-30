#!/usr/bin/env python3
"""Builds the encrypted page. Only ciphertext, the public key and password-wrapped keys are written here.
build.py SRC OUT   SRC: page.html font.css and *.csv   OUT: folder that holds pub.pem and keys.json"""
import sys
if not getattr(sys.flags, 'safe_path', False): del sys.path[0]  # nothing beside this script is trusted yet: a planted json.py must not load as json
import base64, csv, gzip, hashlib, json, os, re
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
ROUNDS = 1_000_000; BLOCK = 256 * 1024
HERE = os.path.dirname(os.path.abspath(__file__)); SETS = ('fawaterk', 'amgad', 'controls', 'accounts', 'projects', 'notes')
def seal(pub, name, obj):
    z = gzip.compress(json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode(), mtime=0); p = len(z).to_bytes(4, 'big') + z
    p += b'\0' * (-len(p) % BLOCK); k = AESGCM.generate_key(256); iv = os.urandom(12)
    return pub.encrypt(k, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)) + iv + AESGCM(k).encrypt(iv, p, name.encode())
sha = lambda s: "'sha256-" + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() + "'"
def build(src, out):
    rd = lambda n, d=src: open(os.path.join(d, n), encoding='utf8').read()
    pub = serialization.load_pem_public_key(rd('pub.pem', out).encode()); assert pub.key_size == 4096
    page = rd('page.html'); body = re.sub(r'<script>.*?</script>', '', page, flags=re.S); js = re.findall(r'<script>(.*?)</script>', page, re.S)
    body = re.sub(r'<link[^>]*font\.css[^>]*>', '', body); css = re.findall(r'<style>(.*?)</style>', body, re.S); body = re.sub(r'<style>.*?</style>', '', body, flags=re.S)
    assert '<script' not in body and not re.search(r'\son\w+=|javascript:', body), 'inline handler'
    scripts = [rd('d3.min.js', HERE), rd('runtime.js', HERE)] + ['{' + s + '}' for s in js]
    data = {k: [{c: (v if v != '' else None) for c, v in r.items()} for r in csv.DictReader(open(os.path.join(src, k + '.csv'), encoding='utf8', newline=''))] for k in SETS}
    login = rd('login.js', HERE).replace('/*KEYS*/{}', json.dumps(json.loads(rd('keys.json', out)))).replace('/*ROUNDS*/1', str(ROUNDS))
    csp = "default-src 'none'; script-src " + ' '.join(sha(s) for s in [login] + scripts) + "; style-src 'unsafe-inline'; font-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'; require-trusted-types-for 'script'; trusted-types ops"
    html = rd('login.html', HERE).replace('{{CSP}}', csp).replace('{{JS}}', login)
    for n, v in (('app.enc', {'html': body, 'css': [rd('font.css'), rd('tokens.css', HERE)] + css, 'js': scripts}), ('data.enc', data)): open(os.path.join(out, n), 'wb').write(seal(pub, n, v))
    open(os.path.join(out, 'index.html'), 'w', encoding='utf8').write(html)
if __name__ == '__main__': build(sys.argv[1], sys.argv[2])
