#!/usr/bin/env python3
"""newkeys.py OUT USER SECRETFILE: new RSA-4096 pair; private key is kept only wrapped by a random 130-bit password written to SECRETFILE."""
import base64, hashlib, json, os, secrets, sys
from cryptography.hazmat.primitives import serialization as s, hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); from build import ROUNDS
def make(out, user, secret):
    k = rsa.generate_private_key(public_exponent=65537, key_size=4096); p = ''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(26)); salt, iv = os.urandom(32), os.urandom(12)
    w = PBKDF2HMAC(hashes.SHA512(), 32, salt, ROUNDS).derive(f'{user}:{p}'.encode()); b = lambda x: base64.b64encode(x).decode()
    c = AESGCM(w).encrypt(iv, k.private_bytes(s.Encoding.DER, s.PrivateFormat.PKCS8, s.NoEncryption()), None)
    open(f'{out}/pub.pem', 'wb').write(k.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo))
    json.dump({hashlib.sha256(f'ops-audit:{user}'.encode()).hexdigest()[:16]: {'s': b(salt), 'i': b(iv), 'k': b(c)}}, open(f'{out}/keys.json', 'w'))
    fd = os.open(secret, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, '-'.join(p[i:i+5] for i in range(0, 26, 5)).encode()); os.close(fd)
if __name__ == '__main__': make(*sys.argv[1:4])
