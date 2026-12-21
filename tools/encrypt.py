#!/usr/bin/env python3
"""Encrypt a file for the prime-audit page. Usage: encrypt.py PUB.pem INPUT OUTPUT
Format: RSA-OAEP(SHA-256) wrapped AES-256 key (384 bytes) + 12-byte IV + AES-GCM ciphertext."""
import sys, os, gzip
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
def enc(pub, data):
    k = AESGCM.generate_key(256); iv = os.urandom(12)
    w = pub.encrypt(k, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    return w + iv + AESGCM(k).encrypt(iv, data, None)
if __name__ == '__main__':
    pub = serialization.load_pem_public_key(open(sys.argv[1], 'rb').read())
    data = open(sys.argv[2], 'rb').read()
    if sys.argv[2].endswith('.json'): data = gzip.compress(data)  # page un-gzips it
    open(sys.argv[3], 'wb').write(enc(pub, data))
