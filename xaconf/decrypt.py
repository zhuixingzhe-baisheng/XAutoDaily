#!/usr/bin/env python3
"""Decrypt XAutoDaily xa_conf file (replicates native-lib.cpp decryptXAConf)."""
import sys, base64
from cryptography.hazmat.primitives import serialization

ENC_RSA_PUBKEY = (
    "GMJrGK0JYImJIMp3ZEOFKEWKK4JAKZYFaEXFhEYNiQdP15L4zogm4u\n"
    "ERI4oTNdFOzts1LaU2i3EwbKMbxGYlNuarl9nKNqbVeA9h8f+BJSjO\n"
    "kDrEIEX8Y/OjU6kuHixx6gEmR3wyoVEQX83IlUXeKNLMKlc1o88jY3\n"
    "3GnojHG6oq7bnBwFMjQCvODaggH1ZiArlh1T+tuBobux9u0cMZKEKF"
)

UC_DECRYPT = ['N','V','P','J','Q','B','M','R','S','G','A','Z','I','X','E','O',
              'H','Y','L','F','W','T','U','K','C','D']
LC_DECRYPT = ['i','h','w','v','s','j','t','g','k','x','m','d','q','y','e','b',
              'l','f','p','a','n','r','z','u','o','c']

def caesar_decrypt(s):
    out = []
    for ch in s:
        o = ord(ch)
        if 65 <= o <= 90:          # A-Z
            out.append(UC_DECRYPT[o - 65])
        elif 97 <= o <= 122:       # a-z
            out.append(LC_DECRYPT[o - 97])
        else:
            out.append(ch)
    return ''.join(out)

def pkcs1_unpad(pt: bytes) -> bytes:
    # PKCS#1 v1.5: 00 || BT || PS || 00 || M
    # BT=01 (signature style, PS=0xFF) or BT=02 (encryption style, PS=non-zero)
    if len(pt) < 11 or pt[0] != 0 or pt[1] not in (1, 2):
        raise ValueError(f"not pkcs1v15: first bytes {pt[:4].hex()}")
    idx = pt.find(b'\x00', 2)
    if idx < 0:
        raise ValueError("no separator")
    return pt[idx+1:]

def rsa_pub_decrypt(cipher: bytes, pub_pem: str) -> bytes:
    pub = serialization.load_pem_public_key(pub_pem.encode())
    n = pub.public_numbers().n
    e = pub.public_numbers().e
    klen = (n.bit_length() + 7) // 8
    c = int.from_bytes(cipher, 'big')
    m = pow(c, e, n)
    pt = m.to_bytes(klen, 'big')
    return pkcs1_unpad(pt)

def aes_128_ecb_decrypt(data: bytes, key: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
    dec = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend()).decryptor()
    out = dec.update(data) + dec.finalize()
    # PKCS5/7 unpad
    pad = out[-1]
    if 1 <= pad <= 16 and out[-pad:] == bytes([pad]) * pad:
        out = out[:-pad]
    return out

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "xa_conf"
    with open(path, "rb") as f:
        raw = f.read()
    src = raw.decode("ascii").rstrip("\r\n\t ")
    print(f"src len={len(src)}", file=sys.stderr)
    pub_b64 = caesar_decrypt(ENC_RSA_PUBKEY)
    pub_pem = "-----BEGIN PUBLIC KEY-----\n" + pub_b64 + "\n-----END PUBLIC KEY-----\n"
    print("pubkey (first 40):", pub_pem[:60].replace("\n","|"), file=sys.stderr)

    enc_aes_key_b64 = src[:171] + "="
    enc_conf_b64 = src[171:]
    enc_aes_key = base64.b64decode(enc_aes_key_b64)
    enc_conf = base64.b64decode(enc_conf_b64)
    print(f"enc_aes_key bytes={len(enc_aes_key)} enc_conf bytes={len(enc_conf)}", file=sys.stderr)

    aes_key = rsa_pub_decrypt(enc_aes_key, pub_pem)
    print(f"aes_key len={len(aes_key)} hex={aes_key.hex()}", file=sys.stderr)

    conf = aes_128_ecb_decrypt(enc_conf, aes_key)
    print(f"decrypted conf len={len(conf)}", file=sys.stderr)
    with open("xa_conf.yaml", "wb") as f:
        f.write(conf)
    print("wrote xa_conf.yaml", file=sys.stderr)
    # print head
    sys.stdout.write(conf[:1500].decode("utf-8", "replace"))

if __name__ == "__main__":
    main()
