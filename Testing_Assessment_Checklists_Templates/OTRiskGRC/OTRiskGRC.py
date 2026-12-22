#!/usr/bin/env python3
"""
OTRiskGRC v1.0.0 - ICS/OT/IoT cyber-physical risk assessment and governance, risk and compliance (GRC)
Copyright (c) 2026 Isiah Jones. Licensed under the GNU General Public License v3.0 (GPL-3.0).

A wizard-based GRC risk assessment application: governance, security program, maturity, mission and
business dependencies, PHA and CyberPHA hazards, consequences and impacts, ISA-TR84.00.09-2024,
ISA/IEC 62443-2-1, 62443-3-2 and 62443-3-3, CMMI and NIST CSF 2.0.

OTRiskGRC is strictly an assessment tool. It never connects to, scans or reads from any system or
network. Its only network use is its own local web page on 127.0.0.1, which is its interface.
Python standard library only. One SQLite database, OTRiskGRC.db, holds every project and is kept
in the same folder as this file and the launchers.

Run:
    python OTRiskGRC.py              opens the web interface in your browser
    python OTRiskGRC.py --help       all startup options
"""

import argparse
import base64
import collections
import datetime
import hashlib
import hmac
import html
import http.server
import io
import json
import math
import os
import re
import secrets
import signal
import socketserver
import sqlite3
import struct
import sys
import threading
import time
import urllib.parse
import uuid
import webbrowser
import zipfile
from collections import OrderedDict

VERSION = "1.0.0"
APP = "OTRiskGRC"
APP_DIR = os.path.dirname(os.path.abspath(__file__))

# ===============================================================================
# SECTION 1: UTILITIES
# ===============================================================================

def now_iso():
    return datetime.datetime.now().isoformat(timespec="seconds")


def new_id(prefix=""):
    return (prefix + "-" if prefix else "") + uuid.uuid4().hex[:12]


def write_private(path, data, mode="w"):
    """Write a file readable only by the current user (owner-only on Linux and macOS)."""
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    binary = "b" in mode
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb" if binary else "w", **({} if binary else {"encoding": "utf-8", "newline": ""})) as f:
            f.write(data)
    except OSError:
        with open(path, "wb" if binary else "w", **({} if binary else {"encoding": "utf-8", "newline": ""})) as f:
            f.write(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def current_user():
    try:
        import getpass
        return getpass.getuser()
    except Exception:
        return ""


def clean_text(v, limit=4000):
    """Trim user text and drop control characters (keeps line breaks and tabs)."""
    s = "" if v is None else str(v)
    s = "".join(ch for ch in s if ch in "\n\t" or ord(ch) >= 32)
    return s.strip()[:limit]


def safe_filename(name, default="project"):
    s = re.sub(r"[^\w .-]", "", str(name or ""), flags=re.UNICODE).strip(" .")
    return s[:80] or default


# ===============================================================================
# SECTION 2: DATA PROTECTION (all optional)
#   AES-256-GCM (NIST SP 800-38D) for data, scrypt (RFC 7914) for passwords,
#   passphrases and PINs, a recovery key, and an optional post-quantum hybrid
#   recipient key: ML-KEM-768 (NIST FIPS 203) combined with X25519 (RFC 7748).
#   The 'cryptography' package is used when installed (faster); otherwise the
#   built-in implementations below run (checked against NIST/RFC test vectors).
# ===============================================================================

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM   # optional accelerator
except BaseException as _e:          # a broken install can raise outside Exception (for example a pyo3 PanicException)
    if isinstance(_e, (KeyboardInterrupt, SystemExit)):
        raise
    _AESGCM = None

# ── AES-256 (FIPS 197) and GCM (SP 800-38D), pure Python ─────────────────────

_SBOX = []


def _aes_tables():
    if _SBOX:
        return
    p = q = 1
    sbox = [0] * 256
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1) | (q >> 7)) & 0xFF ^ ((q << 2) | (q >> 6)) & 0xFF ^ ((q << 3) | (q >> 5)) & 0xFF ^ ((q << 4) | (q >> 4)) & 0xFF
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    _SBOX.extend(sbox)


def _xt(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


class _AES256:
    def __init__(self, key):
        _aes_tables()
        assert len(key) == 32
        w = [list(key[i:i + 4]) for i in range(0, 32, 4)]
        rcon = 1
        for i in range(8, 60):
            t = list(w[i - 1])
            if i % 8 == 0:
                t = [_SBOX[b] for b in t[1:] + t[:1]]
                t[0] ^= rcon
                rcon = _xt(rcon)
            elif i % 8 == 4:
                t = [_SBOX[b] for b in t]
            w.append([a ^ b for a, b in zip(w[i - 8], t)])
        self.rk = [sum(w[r * 4:r * 4 + 4], []) for r in range(15)]

    def encrypt_block(self, block):
        s = [b ^ k for b, k in zip(block, self.rk[0])]
        for r in range(1, 15):
            s = [_SBOX[b] for b in s]
            s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]            # ShiftRows (column-major state)
            if r != 14:
                m = []
                for c in range(4):
                    a = s[4 * c:4 * c + 4]
                    t = a[0] ^ a[1] ^ a[2] ^ a[3]
                    m += [a[0] ^ t ^ _xt(a[0] ^ a[1]), a[1] ^ t ^ _xt(a[1] ^ a[2]), a[2] ^ t ^ _xt(a[2] ^ a[3]), a[3] ^ t ^ _xt(a[3] ^ a[0])]
                s = m
            s = [b ^ k for b, k in zip(s, self.rk[r])]
        return bytes(s)


def _ghash_mul(x, y):
    r = 0xE1 << 120
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ r if v & 1 else v >> 1
    return z


def _gcm_pure(key, nonce, data, aad, encrypt, tag=None):
    aes = _AES256(key)
    h = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    ctr = int.from_bytes(j0, "big")
    out = bytearray()
    for i in range(0, len(data), 16):
        ctr = (ctr & ~0xFFFFFFFF) | ((ctr + 1) & 0xFFFFFFFF)
        ks = aes.encrypt_block(ctr.to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
    ct = bytes(out) if encrypt else data
    y = 0
    for blk in (aad, ct):
        for i in range(0, len(blk), 16):
            y = _ghash_mul(y ^ int.from_bytes(blk[i:i + 16].ljust(16, b"\x00"), "big"), h)
    y = _ghash_mul(y ^ ((len(aad) * 8) << 64 | (len(ct) * 8)), h)
    t = bytes(a ^ b for a, b in zip(y.to_bytes(16, "big"), aes.encrypt_block(j0)))
    if encrypt:
        return bytes(out) + t
    if not hmac.compare_digest(t, tag):
        raise ValueError("authentication failed: wrong key or the file was changed")
    return bytes(out)


def aes_gcm_encrypt(key, nonce, plaintext, aad=b""):
    if _AESGCM:
        return _AESGCM(key).encrypt(nonce, plaintext, aad)
    return _gcm_pure(key, nonce, plaintext, aad, True)


def aes_gcm_decrypt(key, nonce, ciphertext, aad=b""):
    if _AESGCM:
        try:
            return _AESGCM(key).decrypt(nonce, ciphertext, aad)
        except Exception:
            raise ValueError("authentication failed: wrong key or the file was changed")
    return _gcm_pure(key, nonce, ciphertext[:-16], aad, False, ciphertext[-16:])


# ── X25519 (RFC 7748) ─────────────────────────────────────────────────────────

_P25519 = 2 ** 255 - 19


def x25519(k, u):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, "little")
    u = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % _P25519, (x2 - z2) % _P25519
        aa, bb = a * a % _P25519, b * b % _P25519
        e = (aa - bb) % _P25519
        c, d = (x3 + z3) % _P25519, (x3 - z3) % _P25519
        da, cb = d * a % _P25519, c * b % _P25519
        x3 = (da + cb) ** 2 % _P25519
        z3 = x1 * (da - cb) ** 2 % _P25519
        x2 = aa * bb % _P25519
        z2 = e * (aa + 121665 * e) % _P25519
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, _P25519 - 2, _P25519) % _P25519).to_bytes(32, "little")


def x25519_public(k):
    return x25519(k, (9).to_bytes(32, "little"))


# ── ML-KEM-768 (FIPS 203) ─────────────────────────────────────────────────────

_Q, _N, _K, _ETA1, _ETA2, _DU, _DV = 3329, 256, 3, 2, 2, 10, 4


def _br7(i):
    return int(f"{i:07b}"[::-1], 2)


_ZETAS = [pow(17, _br7(i), _Q) for i in range(128)]
_GAMMAS = [pow(17, 2 * _br7(i) + 1, _Q) for i in range(128)]


def _ntt(f):
    f, i, ln = list(f), 1, 128
    while ln >= 2:
        for start in range(0, 256, 2 * ln):
            z = _ZETAS[i]
            i += 1
            for j in range(start, start + ln):
                t = z * f[j + ln] % _Q
                f[j + ln] = (f[j] - t) % _Q
                f[j] = (f[j] + t) % _Q
        ln //= 2
    return f


def _intt(f):
    f, i, ln = list(f), 127, 2
    while ln <= 128:
        for start in range(0, 256, 2 * ln):
            z = _ZETAS[i]
            i -= 1
            for j in range(start, start + ln):
                t = f[j]
                f[j] = (t + f[j + ln]) % _Q
                f[j + ln] = z * (f[j + ln] - t) % _Q
        ln *= 2
    return [x * 3303 % _Q for x in f]


def _mul_ntt(f, g):
    h = [0] * 256
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * _GAMMAS[i]) % _Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % _Q
    return h


def _add(a, b):
    return [(x + y) % _Q for x, y in zip(a, b)]


def _byte_encode(f, d):
    bits = 0
    out = 0
    for i, v in enumerate(f):
        out |= (v % (1 << d) if d < 12 else v) << (i * d)
        bits += d
    return out.to_bytes(32 * d, "little")


def _byte_decode(b, d):
    v = int.from_bytes(b, "little")
    m = (1 << d) - 1
    out = [(v >> (i * d)) & m for i in range(256)]
    return [x % _Q for x in out] if d == 12 else out


def _compress(x, d):
    return [((v << d) + _Q // 2) // _Q % (1 << d) for v in x]


def _decompress(y, d):
    return [(v * _Q + (1 << (d - 1))) >> d for v in y]


def _sample_ntt(seed):
    xof = hashlib.shake_128(seed).digest(840)
    out, i = [], 0
    while len(out) < 256:
        if i + 3 > len(xof):
            xof = hashlib.shake_128(seed).digest(len(xof) * 2)
        c0, c1, c2 = xof[i], xof[i + 1], xof[i + 2]
        i += 3
        d1, d2 = c0 + 256 * (c1 % 16), c1 // 16 + 16 * c2
        if d1 < _Q:
            out.append(d1)
        if d2 < _Q and len(out) < 256:
            out.append(d2)
    return out


def _cbd(b, eta):
    v = int.from_bytes(b, "little")
    f = []
    for i in range(256):
        x = sum((v >> (2 * i * eta + j)) & 1 for j in range(eta))
        y = sum((v >> (2 * i * eta + eta + j)) & 1 for j in range(eta))
        f.append((x - y) % _Q)
    return f


def _prf(s, b, eta):
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


def _matrix(rho):
    return [[_sample_ntt(rho + bytes([j, i])) for j in range(_K)] for i in range(_K)]


def _kpke_keygen(d):
    g = hashlib.sha3_512(d + bytes([_K])).digest()
    rho, sigma = g[:32], g[32:]
    A = _matrix(rho)
    n = 0
    s, e = [], []
    for _ in range(_K):
        s.append(_ntt(_cbd(_prf(sigma, n, _ETA1), _ETA1)))
        n += 1
    for _ in range(_K):
        e.append(_ntt(_cbd(_prf(sigma, n, _ETA1), _ETA1)))
        n += 1
    t = []
    for i in range(_K):
        acc = [0] * 256
        for j in range(_K):
            acc = _add(acc, _mul_ntt(A[i][j], s[j]))
        t.append(_add(acc, e[i]))
    ek = b"".join(_byte_encode(x, 12) for x in t) + rho
    dk = b"".join(_byte_encode(x, 12) for x in s)
    return ek, dk


def _kpke_encrypt(ek, m, r):
    t = [_byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(_K)]
    rho = ek[384 * _K:]
    A = _matrix(rho)
    n = 0
    y, e1 = [], []
    for _ in range(_K):
        y.append(_ntt(_cbd(_prf(r, n, _ETA1), _ETA1)))
        n += 1
    for _ in range(_K):
        e1.append(_cbd(_prf(r, n, _ETA2), _ETA2))
        n += 1
    e2 = _cbd(_prf(r, n, _ETA2), _ETA2)
    u = []
    for i in range(_K):
        acc = [0] * 256
        for j in range(_K):
            acc = _add(acc, _mul_ntt(A[j][i], y[j]))
        u.append(_add(_intt(acc), e1[i]))
    mu = _decompress(_byte_decode(m, 1), 1)
    acc = [0] * 256
    for i in range(_K):
        acc = _add(acc, _mul_ntt(t[i], y[i]))
    v = _add(_add(_intt(acc), e2), mu)
    return b"".join(_byte_encode(_compress(x, _DU), _DU) for x in u) + _byte_encode(_compress(v, _DV), _DV)


def _kpke_decrypt(dk, c):
    u = [_decompress(_byte_decode(c[32 * _DU * i:32 * _DU * (i + 1)], _DU), _DU) for i in range(_K)]
    v = _decompress(_byte_decode(c[32 * _DU * _K:], _DV), _DV)
    s = [_byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(_K)]
    acc = [0] * 256
    for i in range(_K):
        acc = _add(acc, _mul_ntt(s[i], _ntt(u[i])))
    w = [(a - b) % _Q for a, b in zip(v, _intt(acc))]
    return _byte_encode(_compress(w, 1), 1)


def mlkem768_keygen(seed=None):
    """Returns (encapsulation key 1184 bytes, decapsulation key 2400 bytes). seed = d||z (64 bytes) for test vectors."""
    seed = seed or os.urandom(64)
    d, z = seed[:32], seed[32:]
    ek, dkp = _kpke_keygen(d)
    return ek, dkp + ek + hashlib.sha3_256(ek).digest() + z


def mlkem768_encaps(ek, m=None):
    if len(ek) != 1184 or any(_byte_encode(_byte_decode(ek[384 * i:384 * (i + 1)], 12), 12) != ek[384 * i:384 * (i + 1)] for i in range(_K)):
        raise ValueError("invalid ML-KEM-768 encapsulation key")
    m = m or os.urandom(32)
    g = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
    return g[:32], _kpke_encrypt(ek, m, g[32:])          # (shared secret, ciphertext)


def mlkem768_decaps(dk, c):
    dkp, ek, h, z = dk[:1152], dk[1152:2336], dk[2336:2368], dk[2368:2400]
    m2 = _kpke_decrypt(dkp, c)
    g = hashlib.sha3_512(m2 + h).digest()
    kbar = hashlib.shake_256(z + c).digest(32)
    c2 = _kpke_encrypt(ek, m2, g[32:])
    return g[:32] if hmac.compare_digest(c, c2) else kbar


# ── Hybrid recipient keys (ML-KEM-768 + X25519) ───────────────────────────────

HYBRID_LABEL = b"OTRiskGRC-v1 ML-KEM-768+X25519"


def hybrid_keypair():
    ek, dk = mlkem768_keygen()
    xs = os.urandom(32)
    pub = {"alg": "ML-KEM-768+X25519", "mlkem": base64.b64encode(ek).decode(), "x25519": base64.b64encode(x25519_public(xs)).decode()}
    pub["kid"] = hashlib.sha256((pub["mlkem"] + pub["x25519"]).encode()).hexdigest()[:16]
    priv = dict(pub, mlkem_dk=base64.b64encode(dk).decode(), x25519_sk=base64.b64encode(xs).decode())
    return pub, priv


def _hybrid_combine(ss_m, ss_x, ct_x, pk_x):
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + HYBRID_LABEL).digest()


def hybrid_wrap(pub, file_key):
    ek, pkx = base64.b64decode(pub["mlkem"]), base64.b64decode(pub["x25519"])
    ss_m, ct_m = mlkem768_encaps(ek)
    eph = os.urandom(32)
    ct_x = x25519_public(eph)
    kek = _hybrid_combine(ss_m, x25519(eph, pkx), ct_x, pkx)
    nonce = os.urandom(12)
    return {"type": "pq", "kid": pub["kid"], "ct_mlkem": base64.b64encode(ct_m).decode(), "x25519_eph": base64.b64encode(ct_x).decode(),
            "nonce": base64.b64encode(nonce).decode(), "wrapped": base64.b64encode(aes_gcm_encrypt(kek, nonce, file_key, b"roe4-keywrap")).decode()}


def hybrid_unwrap(priv, rec):
    ss_m = mlkem768_decaps(base64.b64decode(priv["mlkem_dk"]), base64.b64decode(rec["ct_mlkem"]))
    ct_x = base64.b64decode(rec["x25519_eph"])
    pkx = base64.b64decode(priv["x25519"])
    kek = _hybrid_combine(ss_m, x25519(base64.b64decode(priv["x25519_sk"]), ct_x), ct_x, pkx)
    return aes_gcm_decrypt(kek, base64.b64decode(rec["nonce"]), base64.b64decode(rec["wrapped"]), b"roe4-keywrap")


# ── Passwords, passphrases, PINs, recovery keys and the protected-file format ─

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 17, 8, 1
PASSPHRASE_WORDS = ("acorn amber anchor apple arch arrow aspen atlas autumn badge bamboo banner barley basin beacon berry birch bison blade blanket "
                    "bloom bolt bonfire border bottle boulder bramble breeze brick bridge brook bucket buffalo cabin cactus camel candle canyon canvas "
                    "carbon cargo carpet castle cedar cello chalk channel chapel cherry chimney cider cinder citrus clover cobalt comet compass copper "
                    "coral cotton cradle crane crater cricket crystal cypress dagger daisy delta desert dolphin domino dragon drum dune eagle easel "
                    "echo ember emerald engine falcon feather fern ferry fiddle field fig flame flint forest fossil fountain fox galaxy garden garnet "
                    "geyser ginger glacier globe granite grape gravel harbor harvest hazel heron hickory hollow honey horizon hornet iceberg indigo "
                    "island ivory jade jasmine jetty jungle juniper kayak kernel kettle kiwi ladder lagoon lantern larch lava lemon lilac linen lobster "
                    "locket lotus lumber magnet mango maple marble meadow melon mesa meteor mint mirror monsoon mosaic moss nectar needle nickel "
                    "nutmeg oak oasis ocean olive onyx orbit orchid otter oyster paddle palace panther paper parrot pebble pepper pillar pine planet "
                    "plaza plume pond poplar prairie prism pumpkin quail quarry quartz quill rabbit radar rain ranch raven reef ribbon ridge river "
                    "robin rocket saddle saffron salmon sandal sapphire satin scarlet shadow shell shore sierra silver sketch sparrow spruce stable "
                    "starling stone summit sunset swallow tango teapot thistle thunder tiger timber topaz torch tulip tundra turtle umber valley "
                    "velvet violet volcano walnut walrus wave willow window winter wren yarrow zebra zenith zephyr").split()


def generate_passphrase(words=8):
    return "-".join(secrets.choice(PASSPHRASE_WORDS) for _ in range(words))


def passphrase_bits(words=8):
    return round(words * math.log2(len(set(PASSPHRASE_WORDS))), 1)


def generate_recovery_key():
    raw = os.urandom(32)
    chk = hashlib.sha256(raw).digest()[:2]
    b32 = base64.b32encode(raw + chk).decode().rstrip("=")
    return "-".join(b32[i:i + 5] for i in range(0, len(b32), 5))


def recovery_key_bytes(text):
    b32 = re.sub(r"[^A-Z2-7]", "", text.upper())
    raw = base64.b32decode(b32 + "=" * (-len(b32) % 8))
    if hashlib.sha256(raw[:32]).digest()[:2] != raw[32:34]:
        raise ValueError("recovery key mistyped (checksum does not match)")
    return raw[:32]


def check_secret_strength(kind, value):
    if kind == "pin":
        if not re.fullmatch(r"\d{8,}", value or ""):
            raise ValueError("a PIN must be at least 8 digits (offline files cannot lock out guessing)")
    elif kind in ("password", "passphrase"):
        if len(value or "") < 12:
            raise ValueError("use at least 12 characters (or a generated passphrase)")


def _kdf(secret, salt):
    return hashlib.scrypt(secret.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, maxmem=512 * 1024 * 1024, dklen=32)


PROTECTED_MAGIC = b"OTRG1ENC"


def make_slots(file_key, secrets_by_kind=None, recipients=None, recovery=True):
    """Key slots that each unlock file_key. Returns (slots, recovery_key_text_or_None)."""
    slots, rec_text = [], None
    for kind, value in (secrets_by_kind or {}).items():
        if not value:
            continue
        check_secret_strength(kind, value)
        salt, nonce = os.urandom(16), os.urandom(12)
        slots.append({"type": kind, "kdf": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P, "salt": base64.b64encode(salt).decode(),
                      "nonce": base64.b64encode(nonce).decode(), "wrapped": base64.b64encode(aes_gcm_encrypt(_kdf(value, salt), nonce, file_key, b"roe4-keywrap")).decode()})
    if recovery:
        rec_text = generate_recovery_key()
        nonce = os.urandom(12)
        slots.append({"type": "recovery", "nonce": base64.b64encode(nonce).decode(),
                      "wrapped": base64.b64encode(aes_gcm_encrypt(recovery_key_bytes(rec_text), nonce, file_key, b"roe4-keywrap")).decode()})
    for pub in recipients or []:
        slots.append(hybrid_wrap(pub, file_key))
    if not slots:
        raise ValueError("choose at least one way to unlock the file")
    return slots, rec_text


def seal(file_key, slots, data, label="", name=""):
    header = json.dumps({"v": 1, "cipher": "AES-256-GCM", "slots": slots, "label": label, "name": name,
                         "created": datetime.datetime.now().isoformat(timespec="seconds"), "tool": f"OTRiskGRC {VERSION}"}).encode()
    nonce = os.urandom(12)
    body = aes_gcm_encrypt(file_key, nonce, data, PROTECTED_MAGIC + header)
    return PROTECTED_MAGIC + struct.pack(">I", len(header)) + header + nonce + body


def protect_bytes(data, secrets_by_kind=None, recipients=None, recovery=True, label="", name=""):
    """Encrypt data. secrets_by_kind: {"password": "...", "passphrase": "...", "pin": "..."}; recipients: hybrid public keys.
    Returns (protected_bytes, recovery_key_text_or_None)."""
    file_key = os.urandom(32)
    slots, rec_text = make_slots(file_key, secrets_by_kind, recipients, recovery)
    return seal(file_key, slots, data, label, name), rec_text


def protected_header(blob):
    if blob[:8] != PROTECTED_MAGIC:
        return None
    n = struct.unpack(">I", blob[8:12])[0]
    return json.loads(blob[12:12 + n])


def unprotect_bytes(blob, secret=None, kind=None, recovery_key=None, private_key=None, return_key=False):
    hdr = protected_header(blob)
    if hdr is None:
        raise ValueError("not an OTRiskGRC protected file")
    n = struct.unpack(">I", blob[8:12])[0]
    header_raw = blob[12:12 + n]
    nonce, body = blob[12 + n:24 + n], blob[24 + n:]
    file_key = None
    for s in hdr["slots"]:
        try:
            if s["type"] == "recovery" and recovery_key:
                kek = recovery_key_bytes(recovery_key)
            elif s["type"] in ("password", "passphrase", "pin") and secret is not None and (kind is None or kind == s["type"]):
                kek = hashlib.scrypt(secret.encode(), salt=base64.b64decode(s["salt"]), n=s["n"], r=s["r"], p=s["p"], maxmem=512 * 1024 * 1024, dklen=32)
            elif s["type"] == "pq" and private_key and private_key.get("kid") == s["kid"]:
                file_key = hybrid_unwrap(private_key, s)
                break
            else:
                continue
            file_key = aes_gcm_decrypt(kek, base64.b64decode(s["nonce"]), base64.b64decode(s["wrapped"]), b"roe4-keywrap")
            break
        except ValueError:
            continue
    if file_key is None:
        raise ValueError("could not unlock: wrong password, passphrase, PIN, recovery key or private key")
    data = aes_gcm_decrypt(file_key, nonce, body, PROTECTED_MAGIC + header_raw)
    return (data, file_key, hdr) if return_key else data

# ===============================================================================
# SECTION 3: THE OTRiskGRC DATABASE (one SQLite file for every project; optionally encrypted at rest)
# ===============================================================================

LABEL_SCHEMES = OrderedDict([
    ("off", []),
    ("default", ["Public", "Internal", "Confidential", "Restricted"]),
    ("tlp", ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"]),
    ("custom", []),                       # only the organization's own labels
])
LABEL_SCHEME_NAMES = {"off": "Off", "default": "Public / Internal / Confidential / Restricted", "tlp": "Traffic Light Protocol (TLP)",
                      "custom": "Custom: only your own labels"}


def custom_labels(store):
    try:
        return [x for x in json.loads(store.meta("custom_labels") or "[]") if isinstance(x, str)]
    except ValueError:
        return []


def effective_labels(store):
    """The project's labels: the built-in scheme's labels, then the organization's own added labels."""
    scheme = store.meta("label_scheme", "off")
    if scheme == "off":
        return []
    return list(LABEL_SCHEMES.get(scheme, [])) + [x for x in custom_labels(store) if x not in LABEL_SCHEMES.get(scheme, [])]

DB_NAME = "OTRiskGRC.db"           # the one database: every project and all of the tool's data
SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, created TEXT, updated TEXT);
CREATE TABLE IF NOT EXISTS meta (project TEXT NOT NULL, key TEXT NOT NULL, value TEXT, PRIMARY KEY (project, key));
CREATE TABLE IF NOT EXISTS audit (project TEXT, time TEXT, actor TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS nodes (project TEXT NOT NULL, id TEXT PRIMARY KEY, type TEXT NOT NULL, parent TEXT, name TEXT NOT NULL,
    attrs TEXT, sort INTEGER DEFAULT 0, created TEXT, updated TEXT);
CREATE INDEX IF NOT EXISTS nodes_project ON nodes(project);
CREATE INDEX IF NOT EXISTS nodes_parent ON nodes(parent);
CREATE TABLE IF NOT EXISTS links (project TEXT NOT NULL, id TEXT PRIMARY KEY, kind TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL,
    attrs TEXT, created TEXT);
CREATE INDEX IF NOT EXISTS links_project ON links(project);
CREATE TABLE IF NOT EXISTS layouts (project TEXT NOT NULL, name TEXT NOT NULL, data TEXT, updated TEXT, PRIMARY KEY (project, name));
"""
PROJECT_TABLES = ["meta", "audit", "nodes", "links", "layouts"]     # later sections add theirs


class Database:
    """The one OTRiskGRC database in the application folder. When protected it is OTRiskGRC.db.enc and is opened in memory only."""

    def __init__(self, folder, secret=None, secret_kind="password", recovery_key=None):
        self.folder = os.path.abspath(folder)
        self.path = os.path.join(self.folder, DB_NAME)
        self.enc_path = self.path + ".enc"
        self.encrypted = os.path.exists(self.enc_path)
        self.lock = threading.RLock()
        self._wlock = threading.Lock()          # one encrypted write at a time
        self._timer, self._dirty = None, False
        self.file_key, self.slots = None, None
        if self.encrypted:
            if sys.version_info < (3, 11):
                raise RuntimeError("a protected database needs Python 3.11 or later; install the latest Python")
            with open(self.enc_path, "rb") as f:
                blob = f.read()
            data, self.file_key, hdr = unprotect_bytes(blob, secret=secret, kind=secret_kind, recovery_key=recovery_key, return_key=True)
            self.slots = hdr["slots"]
            self.db = sqlite3.connect(":memory:", check_same_thread=False)
            self.db.deserialize(data)
        else:
            os.makedirs(self.folder, exist_ok=True)
            self.db = sqlite3.connect(self.path, check_same_thread=False)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        if not self.app_meta("created"):
            self.set_app_meta("created", now_iso())
        self.set_app_meta("app_version", VERSION)
        self.db.commit()

    @staticmethod
    def locked(folder):
        """True when the database is protected (it must be unlocked before use)."""
        return os.path.exists(os.path.join(folder, DB_NAME + ".enc"))

    ENC_WRITE_DELAY = 1.5     # seconds: autosave sends many small saves, so a protected database is re-encrypted once they pause

    def save(self):
        """Commit at once. A plain database is then on disk. A protected database is encrypted to disk shortly after,
        in the background (so typing stays responsive), and always when OTRiskGRC stops."""
        with self.lock:
            self.db.commit()
            if not self.encrypted:
                return
            self._dirty = True
            if self._timer is None:
                self._timer = threading.Timer(self.ENC_WRITE_DELAY, self._write_later)
                self._timer.daemon = True
                self._timer.start()

    def _write_later(self):
        with self.lock:
            self._timer = None
        try:
            self.write_encrypted()
        except Exception as e:                    # pragma: no cover - reported, retried on the next save and at close
            self._dirty = True
            print(f"  Could not write the protected database: {e}", file=sys.stderr)

    def write_encrypted(self):
        """Encrypt the in-memory database to OTRiskGRC.db.enc now (only if something changed)."""
        with self._wlock:
            with self.lock:
                if not self.encrypted or not self._dirty:
                    return
                data = self.db.serialize()
                self._dirty = False
            blob = seal(self.file_key, self.slots, data, "", DB_NAME)
            tmp = self.enc_path + ".tmp"
            write_private(tmp, blob, "wb")
            os.replace(tmp, self.enc_path)

    def close(self):
        with self.lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            self.db.commit()
        self.write_encrypted()
        self.db.close()

    def protect(self, secret, kind="password"):
        """Encrypt the whole database at rest (AES-256-GCM, password or passphrase plus a recovery key). Returns the recovery key."""
        if sys.version_info < (3, 11):
            raise RuntimeError("protecting the database needs Python 3.11 or later; install the latest Python")
        check_secret_strength(kind, secret)
        with self.lock:
            file_key = os.urandom(32)
            slots, rec = make_slots(file_key, {kind: secret}, None, True)
            if not self.encrypted:
                self.db.commit()
                mem = sqlite3.connect(":memory:", check_same_thread=False)
                self.db.backup(mem)
                self.db.close()
                mem.row_factory = sqlite3.Row
                self.db = mem
            self.encrypted, self.file_key, self.slots = True, file_key, slots
            self.db.commit()
            blob = seal(self.file_key, self.slots, self.db.serialize(), "", DB_NAME)   # written now, before the plain file is removed
            tmp = self.enc_path + ".tmp"
            write_private(tmp, blob, "wb")
            os.replace(tmp, self.enc_path)
            self._dirty = False
            if os.path.exists(self.path):
                try:
                    with open(self.path, "r+b") as f:          # overwrite the plain copy before removing it
                        n = os.path.getsize(self.path)
                        f.write(b"\0" * n)
                except OSError:
                    pass
                for ext in ("", "-journal", "-wal", "-shm"):
                    try:
                        os.remove(self.path + ext)
                    except OSError:
                        pass
            self.audit_app("database", "protected")
        return rec

    def app_meta(self, key, default=None):
        r = self.db.execute("SELECT value FROM meta WHERE project='' AND key=?", (key,)).fetchone()
        return r["value"] if r else default

    def set_app_meta(self, key, value):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO meta(project, key, value) VALUES ('', ?, ?)", (key, value))

    def audit_app(self, action, detail=""):
        with self.lock:
            self.db.execute("INSERT INTO audit VALUES ('',?,?,?,?)", (now_iso(), current_user(), action, clean_text(detail, 1000)))
            self.save()

    # -- projects
    def projects(self):
        out = []
        for r in self.db.execute("SELECT * FROM projects ORDER BY name").fetchall():
            n = self.db.execute("SELECT COUNT(*) c FROM nodes WHERE project=?", (r["id"],)).fetchone()["c"]
            out.append({"id": r["id"], "name": r["name"], "created": r["created"] or "", "modified": r["updated"] or "", "items": n})
        return out

    def create_project(self, name, label_scheme="off"):
        name = clean_text(name, 80)
        if not name:
            raise ValueError("give the project a name")
        with self.lock:
            if self.db.execute("SELECT 1 FROM projects WHERE name=?", (name,)).fetchone():
                raise ValueError("a project with that name already exists")
            pid = new_id("prj")
            self.db.execute("INSERT INTO projects VALUES (?,?,?,?)", (pid, name, now_iso(), now_iso()))
            st = ProjectStore(self, pid)
            st.set_meta("created", now_iso())
            st.set_meta("app_version", VERSION)
            st.set_meta("label_scheme", label_scheme if label_scheme in LABEL_SCHEMES else "off")
            st.set_meta("project_name", name)
            st.audit("project", "created")
            self.save()
        return st

    def project(self, pid):
        if not self.db.execute("SELECT 1 FROM projects WHERE id=?", (str(pid or ""),)).fetchone():
            raise ValueError("that project is not in the database")
        return ProjectStore(self, pid)

    def rename_project(self, pid, name):
        name = clean_text(name, 80)
        if not name:
            raise ValueError("the project name cannot be empty")
        with self.lock:
            if self.db.execute("SELECT 1 FROM projects WHERE name=? AND id<>?", (name, pid)).fetchone():
                raise ValueError("a project with that name already exists")
            self.db.execute("UPDATE projects SET name=?, updated=? WHERE id=?", (name, now_iso(), pid))

    def delete_project(self, pid):
        with self.lock:
            for t in PROJECT_TABLES:
                self.db.execute(f"DELETE FROM {t} WHERE project=?", (pid,))
            self.db.execute("DELETE FROM projects WHERE id=?", (pid,))
            self.audit_app("project", "deleted " + pid)


class ProjectStore:
    """One project inside the OTRiskGRC database. Every read and write is limited to this project's rows."""

    def __init__(self, database, pid):
        self.database, self.pid = database, pid
        self.lock = database.lock

    @property
    def db(self):
        return self.database.db

    @property
    def encrypted(self):
        return self.database.encrypted

    # -- persistence
    def save(self):
        with self.lock:
            self.db.execute("UPDATE projects SET updated=? WHERE id=?", (now_iso(), self.pid))
            self.database.save()

    def close(self):
        self.database.save()

    def meta(self, key, default=None):
        r = self.db.execute("SELECT value FROM meta WHERE project=? AND key=?", (self.pid, key)).fetchone()
        return r["value"] if r else default

    def set_meta(self, key, value):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO meta(project, key, value) VALUES (?, ?, ?)", (self.pid, key, value))
            if key == "project_name":
                self.db.execute("UPDATE projects SET name=? WHERE id=?", (value, self.pid))
            self.db.commit()

    def audit(self, action, detail="", actor=""):
        with self.lock:
            self.db.execute("INSERT INTO audit VALUES (?,?,?,?,?)", (self.pid, now_iso(), actor or current_user(), action, clean_text(detail, 1000)))
            self.db.commit()

    def audit_log(self, limit=500):
        return [dict(r) for r in self.db.execute("SELECT time, actor, action, detail FROM audit WHERE project=? ORDER BY rowid DESC LIMIT ?", (self.pid, int(limit)))]

    # -- nodes and links (generic, validated by the hierarchy model)
    def node(self, nid):
        r = self.db.execute("SELECT * FROM nodes WHERE project=? AND id=?", (self.pid, nid)).fetchone()
        return _node_row(r) if r else None

    def nodes(self, ntype=None, parent=None):
        q, args = "SELECT * FROM nodes WHERE project=?", [self.pid]
        if ntype:
            q += " AND type=?"
            args.append(ntype)
        if parent is not None:
            q += " AND parent IS ?" if parent == "" else " AND parent=?"
            args.append(None if parent == "" else parent)
        q += " ORDER BY sort, name"
        return [_node_row(r) for r in self.db.execute(q, args)]

    def put_node(self, nid, ntype, parent, name, attrs, sort=0, actor=""):
        with self.lock:
            exists = self.node(nid) if nid else None
            nid = nid or new_id(ntype)
            if exists:
                self.db.execute("UPDATE nodes SET parent=?, name=?, attrs=?, sort=?, updated=? WHERE project=? AND id=?",
                                (parent, name, json.dumps(attrs or {}), int(sort or 0), now_iso(), self.pid, nid))
            else:
                self.db.execute("INSERT INTO nodes VALUES (?,?,?,?,?,?,?,?,?)",
                                (self.pid, nid, ntype, parent, name, json.dumps(attrs or {}), int(sort or 0), now_iso(), now_iso()))
            self.audit("update" if exists else "create", f"{ntype} {name} ({nid})", actor)
            self.save()
            return nid

    def delete_node(self, nid, actor=""):
        """Delete a node, everything under it, and every link touching any of them."""
        with self.lock:
            doomed, stack = [], [nid]
            while stack:
                cur = stack.pop()
                doomed.append(cur)
                stack.extend(r["id"] for r in self.db.execute("SELECT id FROM nodes WHERE project=? AND parent=?", (self.pid, cur)))
            for d in doomed:
                self.db.execute("DELETE FROM links WHERE project=? AND (src=? OR dst=?)", (self.pid, d, d))
                self.db.execute("DELETE FROM nodes WHERE project=? AND id=?", (self.pid, d))
            self.audit("delete", f"{nid} and {len(doomed) - 1} item(s) under it", actor)
            self.save()
            return doomed

    def links(self, kind=None, node=None):
        q, args = "SELECT * FROM links WHERE project=?", [self.pid]
        if kind:
            q += " AND kind=?"
            args.append(kind)
        if node:
            q += " AND (src=? OR dst=?)"
            args += [node, node]
        return [dict(r, attrs=json.loads(r["attrs"] or "{}")) for r in self.db.execute(q, args)]

    def put_link(self, lid, kind, src, dst, attrs=None, actor=""):
        with self.lock:
            lid = lid or new_id("ln")
            self.db.execute("DELETE FROM links WHERE project=? AND id=?", (self.pid, lid))
            self.db.execute("INSERT INTO links VALUES (?,?,?,?,?,?,?)", (self.pid, lid, kind, src, dst, json.dumps(attrs or {}), now_iso()))
            self.audit("link", f"{kind} {src} -> {dst}", actor)
            self.save()
            return lid

    def delete_link(self, lid, actor=""):
        with self.lock:
            self.db.execute("DELETE FROM links WHERE project=? AND id=?", (self.pid, lid))
            self.audit("unlink", lid, actor)
            self.save()

    def layout(self, name):
        r = self.db.execute("SELECT data FROM layouts WHERE project=? AND name=?", (self.pid, name)).fetchone()
        return json.loads(r["data"]) if r else {}

    def set_layout(self, name, data):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO layouts VALUES (?,?,?,?)", (self.pid, name, json.dumps(data or {}), now_iso()))
            self.save()


def _node_row(r):
    d = dict(r)
    d["attrs"] = json.loads(d.get("attrs") or "{}")
    return d

# ===============================================================================
# SECTION 4: HIERARCHY, DEPENDENCIES AND ROLL-UP
#   Organization -> regions -> sites -> system types -> systems under consideration
#   (SuC) -> zones, with conduits within and between SuCs, system types, sites and
#   regions. Mission, business, process and essential functions and the resources
#   they depend on attach at any level. Risk rolls up as the highest residual risk
#   among everything linked below, with counts.
# ===============================================================================

NODE_TYPES = OrderedDict([
    ("organization", {"label": "Organization", "plural": "Organizations", "parents": [None], "level": 1}),
    ("region", {"label": "Region", "plural": "Regions", "parents": ["organization"], "level": 2}),
    ("site", {"label": "Site", "plural": "Sites", "parents": ["region", "organization"], "level": 3}),
    ("system_type", {"label": "System type", "plural": "System types", "parents": ["site"], "level": 4}),
    ("suc", {"label": "System under consideration (SuC)", "plural": "Systems under consideration", "parents": ["system_type"], "level": 5}),
    ("zone", {"label": "Zone", "plural": "Zones", "parents": ["suc"], "level": 6}),
    ("conduit", {"label": "Conduit", "plural": "Conduits", "parents": ["suc", "system_type", "site", "region", "organization"], "level": 6}),
    ("function", {"label": "Function", "plural": "Functions", "parents": ["organization", "region", "site", "system_type", "suc"], "level": 0}),
    ("resource", {"label": "Dependency resource", "plural": "Dependency resources", "parents": ["organization", "region", "site", "system_type", "suc"], "level": 0}),
])
STRUCTURE_TYPES = ["organization", "region", "site", "system_type", "suc", "zone", "conduit"]

FUNCTION_KINDS = OrderedDict([
    ("mission", "Mission function"), ("business", "Business function"), ("process", "Process function"),
    ("essential_basic", "Essential function: basic control"), ("essential_complementary", "Essential function: complementary"),
    ("essential_safety", "Essential function: safety"),
])
RESOURCE_KINDS = OrderedDict([
    ("process", "Process"), ("role", "Role or discipline"), ("supplier", "Supplier"), ("service", "Service or provider"),
    ("technology", "Technology"), ("network", "Network or communications"), ("utility", "Utility (power, water, other)"), ("data", "Data or information"),
])
SYSTEM_TYPE_CATEGORIES = ["Safety instrumented system (SIS)", "Basic process control (BPCS / DCS)", "SCADA", "Building management (BMS / BAS)",
                          "Fire and gas", "Power and electrical", "Utilities", "Manufacturing execution (MES)", "Physical security", "Other"]
ASSESSMENT_STAGES = OrderedDict([("initial", "Initial (likelihood held at 5)"), ("detailed", "Detailed")])
CONDUIT_KINDS = ["Within an SuC", "Between SuCs", "Between system types", "Site to site", "Region or enterprise", "Remote access", "Cloud or third party", "Other"]

LINK_KINDS = OrderedDict([
    ("depends_on", "Depends on"),
    ("connects", "Conduit connects"),
])
DEPENDENCY_DIRECTIONS = ["upstream", "downstream", "shared"]


def validate_node(store, ntype, parent, nid=None):
    if ntype not in NODE_TYPES:
        raise ValueError(f"unknown item type: {ntype}")
    allowed = NODE_TYPES[ntype]["parents"]
    if parent in (None, ""):
        if None not in allowed:
            raise ValueError(f"a {NODE_TYPES[ntype]['label'].lower()} must sit under one of: {', '.join(NODE_TYPES[p]['label'] for p in allowed if p)}")
        if ntype == "organization":
            others = [n for n in store.nodes("organization") if n["id"] != nid]
            if others:
                raise ValueError("a project holds one organization; open or create another project for another organization")
        return None
    p = store.node(parent)
    if not p:
        raise ValueError("the parent item does not exist")
    if p["type"] not in allowed:
        raise ValueError(f"a {NODE_TYPES[ntype]['label'].lower()} cannot sit under a {NODE_TYPES[p['type']]['label'].lower()}")
    if nid:
        cur = parent
        while cur:                       # no moving an item under itself
            if cur == nid:
                raise ValueError("an item cannot be moved under itself")
            n = store.node(cur)
            cur = n["parent"] if n else None
    return parent


def validate_link(store, kind, src, dst):
    if kind not in LINK_KINDS:
        raise ValueError(f"unknown link kind: {kind}")
    if src == dst:
        raise ValueError("an item cannot link to itself")
    a, b = store.node(src), store.node(dst)
    if not a or not b:
        raise ValueError("both items must exist")
    if kind == "connects":
        if a["type"] != "conduit":
            raise ValueError("a conduit link must start at a conduit")
        if b["type"] not in ("zone", "suc", "system_type", "site", "region"):
            raise ValueError("a conduit connects zones, SuCs, system types, sites or regions")
    if kind == "depends_on" and a["type"] in ("conduit",):
        raise ValueError("record what a conduit connects with conduit links; other items can depend on a conduit")
    for l in store.links(kind):
        if l["src"] == src and l["dst"] == dst:
            raise ValueError("that link already exists")


def ancestors(store, nid, index=None):
    index = index or {n["id"]: n for n in store.nodes()}
    out, cur = [], index.get(nid, {}).get("parent")
    while cur and cur in index:
        out.append(cur)
        cur = index[cur]["parent"]
    return out


def path_name(store, nid, index=None):
    index = index or {n["id"]: n for n in store.nodes()}
    chain = [nid] + ancestors(store, nid, index)
    return " / ".join(index[c]["name"] for c in reversed(chain) if c in index)


def tree(store):
    """The structure as nested dicts, with functions and resources listed on their owner."""
    order = {t: i for i, t in enumerate(STRUCTURE_TYPES + ["function", "resource"])}
    nodes = sorted(store.nodes(), key=lambda n: (order.get(n["type"], 99), int(n.get("sort") or 0), n["name"].lower()))
    kids = collections.defaultdict(list)
    for n in nodes:
        kids[n["parent"]].append(n)

    def build(n):
        d = {k: n[k] for k in ("id", "type", "name", "parent", "attrs")}
        d["children"] = [build(c) for c in kids.get(n["id"], []) if c["type"] in STRUCTURE_TYPES]
        d["functions"] = [{"id": c["id"], "name": c["name"], "attrs": c["attrs"]} for c in kids.get(n["id"], []) if c["type"] == "function"]
        d["resources"] = [{"id": c["id"], "name": c["name"], "attrs": c["attrs"]} for c in kids.get(n["id"], []) if c["type"] == "resource"]
        return d
    return [build(n) for n in kids.get(None, []) if n["type"] in STRUCTURE_TYPES]


def rollup(store, items):
    """Roll scored items up the hierarchy and across dependencies.

    items: [{"id", "anchor" (node id), "unmitigated" (1-25), "residual" (1-25)}].
    Each node gets the set of items that reach it: its own, its children's, those of conduits that
    connect to it, and, for anything that depends on other items, those of what it depends on.
    A node's score = the highest residual (and unmitigated) risk in its set; count = the set's size.
    """
    nodes = {n["id"]: n for n in store.nodes()}
    reach = {nid: set() for nid in nodes}
    score = {i["id"]: i for i in items}
    for i in items:
        for a in (i.get("anchors") or [i.get("anchor")]):
            if a in reach:
                reach[a].add(i["id"])
    edges = collections.defaultdict(set)      # contributor -> receivers
    for n in nodes.values():
        if n["parent"] in nodes:
            edges[n["id"]].add(n["parent"])
    for l in store.links():
        if l["src"] in nodes and l["dst"] in nodes:
            if l["kind"] == "connects":
                edges[l["src"]].add(l["dst"])      # a conduit's risk reaches every endpoint
            elif l["kind"] == "depends_on":
                edges[l["dst"]].add(l["src"])      # what an item depends on reaches the item
    changed, passes = True, 0
    while changed and passes < len(nodes) + 2:   # fixpoint: max is monotone and the sets are finite
        changed, passes = False, passes + 1
        for src, dsts in edges.items():
            s = reach.get(src)
            if not s:
                continue
            for d in dsts:
                before = len(reach[d])
                reach[d] |= s
                if len(reach[d]) != before:
                    changed = True
    out = {}
    for nid, ids in reach.items():
        rs = [score[i] for i in ids]
        top_r = max(rs, key=lambda r: (r.get("band_r") or 0, r.get("residual") or 0), default={})
        top_u = max(rs, key=lambda r: (r.get("band_u") or 0, r.get("unmitigated") or 0), default={})
        out[nid] = {"count": len(rs), "residual": top_r.get("residual") or 0, "band_r": top_r.get("band_r") or 0,
                    "unmitigated": top_u.get("unmitigated") or 0, "band_u": top_u.get("band_u") or 0, "items": sorted(ids)}
    return out

# ===============================================================================
# SECTION 4b: HAZARD LIBRARY (built for OTRiskGRC; every entry cites its source)
#   Standards are cited by document and clause only and paraphrased; no standard
#   text is reproduced. Public government documents are linked.
# ===============================================================================

LIB_SOURCES = OrderedDict([
    ("tr84", {"title": "ISA-TR84.00.09-2024 Part 1, Cybersecurity Related to the Functional Safety Lifecycle (initial and detailed cybersecurity risk assessment; Annex D cyber PHA)", "url": ""}),
    ("iec61511", {"title": "IEC 61511-1, clause 8.2.4 (security risk assessment of the SIS)", "url": ""}),
    ("iec62443_3_2", {"title": "ISA/IEC 62443-3-2:2020, Security risk assessment for system design (ZCR 2 and ZCR 5)", "url": ""}),
    ("sp80082r3", {"title": "NIST SP 800-82 Rev. 3, Guide to Operational Technology (OT) Security (September 2023)", "url": "https://csrc.nist.gov/pubs/sp/800/82/r3/final"}),
    ("cce", {"title": "Idaho National Laboratory, CCE Phase 1: Consequence Prioritization (INL/EXT-20-58089)", "url": "https://inl.gov/content/uploads/2023/07/CCE-Phase-1-4-Reference-Document.pdf"}),
    ("attack_impact", {"title": "MITRE ATT&CK for ICS v20.1, Impact tactic (TA0105)", "url": "https://attack.mitre.org/tactics/TA0105"}),
    ("aa21_042a", {"title": "CISA Joint Cybersecurity Advisory AA21-042A, Compromise of U.S. Water Treatment Facility (February 2021)", "url": "https://www.cisa.gov/news-events/alerts/2021/02/11/compromise-us-water-treatment-facility"}),
    ("mar_17_352_01", {"title": "CISA ICS-CERT MAR-17-352-01, HatMan: Safety System Targeted Malware (TRITON)", "url": "https://www.cisa.gov/sites/default/files/documents/MAR-17-352-01%20HatMan%E2%80%94Safety%20System%20Targeted%20Malware_S508C.pdf"}),
    ("fbi_triton_2022", {"title": "FBI Private Industry Notification 220325, TRITON Malware Remains Threat to Global Critical Infrastructure ICS (March 2022)", "url": "https://www.ic3.gov/CSA/2022/220325.pdf"}),
    ("ir_alert_16_056", {"title": "CISA ICS Alert IR-ALERT-H-16-056-01, Cyber-Attack Against Ukrainian Critical Infrastructure (February 2016)", "url": "https://cisa.gov/news-events/ics-alerts/ir-alert-h-16-056-01"}),
    ("crashoverride", {"title": "CISA Alert, CrashOverride Malware (June 2017)", "url": "https://www.cisa.gov/news-events/alerts/2017/06/12/crashoverride-malware"}),
])

# Impact types: the 12 techniques of the MITRE ATT&CK for ICS Impact tactic (v20.1).
IMPACT_TYPES = OrderedDict([
    ("T0879", "Damage to Property"), ("T0813", "Denial of Control"), ("T0815", "Denial of View"), ("T0826", "Loss of Availability"),
    ("T0827", "Loss of Control"), ("T0828", "Loss of Productivity and Revenue"), ("T0837", "Loss of Protection"), ("T0880", "Loss of Safety"),
    ("T0829", "Loss of View"), ("T0831", "Manipulation of Control"), ("T0832", "Manipulation of View"), ("T0882", "Theft of Operational Information"),
])

CONSEQUENCE_CATEGORIES = OrderedDict([
    ("health_safety", "Health and safety"), ("environmental", "Environmental"), ("operational", "Operational"),
    ("financial", "Financial"), ("regulatory", "Regulatory"), ("reputational", "Reputational"),
])
CONSEQUENCE_SCOPES = OrderedDict([("internal", "Inside the organization"), ("upstream", "Upstream"), ("downstream", "Downstream"), ("external", "External (public, environment, others)")])

# Cyber injects: how a hazardous event could be induced by cyber means (the "HOW" of the detailed assessment).
LIB_INJECTS = [
    {"id": "INJ-01", "name": "Unauthorized setpoint or operating parameter change", "impacts": ["T0831", "T0827"], "sources": ["tr84", "sp80082r3", "aa21_042a"]},
    {"id": "INJ-02", "name": "Unauthorized control logic or program change", "impacts": ["T0831", "T0827"], "sources": ["tr84", "sp80082r3"]},
    {"id": "INJ-03", "name": "Safety function bypass, inhibit or trip suppression", "impacts": ["T0880", "T0837"], "sources": ["tr84", "iec61511", "mar_17_352_01", "fbi_triton_2022"]},
    {"id": "INJ-04", "name": "Safety controller program or firmware tampering", "impacts": ["T0880", "T0837"], "sources": ["mar_17_352_01", "fbi_triton_2022", "iec61511"]},
    {"id": "INJ-05", "name": "False sensor, feedback or status data to operators or controllers", "impacts": ["T0832", "T0831"], "sources": ["tr84", "sp80082r3"]},
    {"id": "INJ-06", "name": "Alarm suppression, flooding or alarm setting change", "impacts": ["T0832", "T0829", "T0837"], "sources": ["tr84", "sp80082r3"]},
    {"id": "INJ-07", "name": "Unauthorized remote operation of equipment (for example breakers, valves, pumps)", "impacts": ["T0831", "T0827", "T0826"], "sources": ["ir_alert_16_056", "crashoverride", "sp80082r3"]},
    {"id": "INJ-08", "name": "Unauthorized mode change (run, program, maintenance, local or remote)", "impacts": ["T0827", "T0831"], "sources": ["tr84", "sp80082r3"]},
    {"id": "INJ-09", "name": "Loss or flooding of control communications", "impacts": ["T0813", "T0815", "T0826"], "sources": ["sp80082r3", "ir_alert_16_056"]},
    {"id": "INJ-10", "name": "Loss of operator view (HMI, SCADA or historian unavailable or wiped)", "impacts": ["T0829", "T0815"], "sources": ["ir_alert_16_056", "sp80082r3"]},
    {"id": "INJ-11", "name": "Misuse of remote access or remote desktop software", "impacts": ["T0831", "T0827"], "sources": ["aa21_042a", "sp80082r3"]},
    {"id": "INJ-12", "name": "Ransomware or destructive malware on HMIs, engineering workstations or servers", "impacts": ["T0828", "T0829", "T0826"], "sources": ["sp80082r3"]},
    {"id": "INJ-13", "name": "Protection relay or substation automation command abuse", "impacts": ["T0831", "T0837", "T0826"], "sources": ["crashoverride", "sp80082r3"]},
    {"id": "INJ-14", "name": "Compromised supplier software, firmware or update", "impacts": ["T0831", "T0827"], "sources": ["sp80082r3", "iec62443_3_2"]},
    {"id": "INJ-15", "name": "Theft of process, recipe or configuration information", "impacts": ["T0882"], "sources": ["attack_impact", "sp80082r3"]},
]

# Process deviations an inject can drive (PHA guide words applied to process parameters).
LIB_DEVIATIONS = ["High pressure", "Low pressure", "High temperature", "Low temperature", "High flow", "Low or no flow", "Reverse flow",
                  "High level", "Low level", "Wrong composition or chemical dosing", "Overspeed", "Loss of power or electrical fault",
                  "Loss of containment", "Unintended start", "Unintended stop", "Loss of safety function", "Loss of monitoring or alarms"]

# Starter scenarios from public incident reports (used as example bowties).
LIB_EXAMPLES = [
    {"id": "EX-OLDSMAR", "name": "Water treatment chemical dosing changed through remote access (Oldsmar, 2021)",
     "inject": "INJ-11", "deviation": "Wrong composition or chemical dosing", "impacts": ["T0831"], "category": "health_safety", "sources": ["aa21_042a"]},
    {"id": "EX-TRITON", "name": "Safety instrumented system controllers targeted to disable safety functions (TRITON, 2017)",
     "inject": "INJ-04", "deviation": "Loss of safety function", "impacts": ["T0880", "T0837"], "category": "health_safety", "sources": ["mar_17_352_01", "fbi_triton_2022"]},
    {"id": "EX-UKR2015", "name": "Breakers opened by remote operation of dispatcher workstations, power outage (Ukraine, 2015)",
     "inject": "INJ-07", "deviation": "Loss of power or electrical fault", "impacts": ["T0831", "T0826"], "category": "operational", "sources": ["ir_alert_16_056"]},
    {"id": "EX-UKR2016", "name": "Substation protocol commands used against transmission equipment (CrashOverride, Ukraine 2016)",
     "inject": "INJ-13", "deviation": "Loss of power or electrical fault", "impacts": ["T0831", "T0826"], "category": "operational", "sources": ["crashoverride"]},
]

# ===============================================================================
# SECTION 4c: HAZARDS, CONSEQUENCES, IMPACTS AND MISSION DEPENDENCIES WIZARD
#   Follows the ISA-TR84.00.09-2024 initial and detailed cybersecurity risk
#   assessments and its cyber PHA procedure. Everything is scored 1-5; risk =
#   worst severity x likelihood (1-25), scored unmitigated and residual. Bands come
#   from a 5x5 matrix (rows = likelihood, columns = severity).
# ===============================================================================

BANDS = ["", "Low", "Medium", "High", "Critical"]
# MATRIX[likelihood][severity] -> band rank (1 Low .. 4 Critical); index 0 unused
RISK_MATRIX = {
    5: {1: 2, 2: 3, 3: 4, 4: 4, 5: 4},
    4: {1: 1, 2: 2, 3: 3, 4: 4, 5: 4},
    3: {1: 1, 2: 2, 3: 2, 4: 3, 5: 4},
    2: {1: 1, 2: 1, 3: 2, 4: 2, 5: 3},
    1: {1: 1, 2: 1, 3: 1, 4: 2, 5: 2},
}
SEVERITY_NAMES = {1: "Negligible", 2: "Minor", 3: "Moderate", 4: "Major", 5: "Catastrophic"}
LIKELIHOOD_NAMES = {1: "Rare", 2: "Unlikely", 3: "Possible", 4: "Likely", 5: "Almost certain"}
RESOLUTION_STATUSES = ["Open", "Recommendations made", "Approved", "Not tolerable: rework"]
# Mitigations (safeguards and security measures): effectiveness 1-5 reduces likelihood by 0-4 steps.
EFFECTIVENESS_NAMES = {1: "Negligible", 2: "Low", 3: "Moderate", 4: "High", 5: "Very high"}
MITIGATION_STATUSES = ["In place", "Planned", "In progress", "Risk accepted"]
POAM_OPEN = ("Planned", "In progress")
MITIGATION_FIELDS = {"text": "text", "zone": "text", "hackable": "bool", "effectiveness": "int15", "status": "text", "library_ref": "text",
                     "weakness": "text", "owner": "text", "due": "text", "milestones": "text", "resources": "text", "priority": "int15",
                     "completed": "text", "comments": "text", "cost": "money", "actual_cost": "money", "opened": "text", "side": "text",
                     "refs": "list"}
SL_LEVELS = ["", "SL 1", "SL 2", "SL 3", "SL 4"]
SPR_LEVELS = ["", "SPR 0", "SPR 1", "SPR 2", "SPR 3", "SPR 4"]

DEFAULT_CRITERIA = {
    "note": "Default descriptions. Replace them with the organization's own risk criteria (reuse the PHA risk criteria).",
    "tolerable_band": 2,
    "severity": {
        "health_safety": ["No injury", "First aid case", "Recordable injury or illness", "Serious injury or long-term health effect", "Fatality or multiple serious injuries"],
        "environmental": ["No measurable effect", "Minor release contained on site", "Release with short-term off-site effect", "Significant release with lasting effect", "Major release with widespread or long-term damage"],
        "operational": ["No interruption", "Brief interruption, no loss of service", "Partial loss of service or production", "Extended loss of a critical function", "Prolonged loss of critical functions across sites"],
        "financial": ["Negligible cost", "Minor cost", "Moderate cost", "Major cost", "Severe cost threatening the organization"],
        "regulatory": ["No regulatory interest", "Reportable, no action", "Regulatory notice or inquiry", "Enforcement action or fines", "License loss or prosecution"],
        "reputational": ["No attention", "Local attention", "Regional attention", "National attention", "Sustained international attention"],
    },
    "likelihood": ["Not expected in the life of the system", "Could occur in exceptional circumstances", "Could occur sometime",
                   "Expected to occur in most circumstances", "Expected to occur often"],
}

RISK_SCHEMA = """
CREATE TABLE IF NOT EXISTS hazards (project TEXT NOT NULL, id TEXT PRIMARY KEY, suc TEXT NOT NULL, data TEXT, created TEXT, updated TEXT);
CREATE INDEX IF NOT EXISTS hazards_project ON hazards(project);
CREATE TABLE IF NOT EXISTS scenarios (project TEXT NOT NULL, id TEXT PRIMARY KEY, suc TEXT NOT NULL, hazard TEXT NOT NULL, data TEXT, created TEXT, updated TEXT);
CREATE INDEX IF NOT EXISTS scenarios_project ON scenarios(project);
CREATE INDEX IF NOT EXISTS hazards_suc ON hazards(suc);
CREATE INDEX IF NOT EXISTS scenarios_hazard ON scenarios(hazard);
"""
SCHEMA += RISK_SCHEMA
PROJECT_TABLES += ["hazards", "scenarios"]


def band_rank(likelihood, severity):
    try:
        return RISK_MATRIX[int(likelihood)][int(severity)]
    except (KeyError, TypeError, ValueError):
        return 0


def _int15(v, allow_zero=True):
    try:
        i = int(v)
    except (TypeError, ValueError):
        return 0
    return i if 1 <= i <= 5 else 0


def criteria(store):
    c = json.loads(store.meta("risk_criteria") or "null") or {}
    out = json.loads(json.dumps(DEFAULT_CRITERIA))
    for k in ("note", "tolerable_band"):
        if k in c:
            out[k] = c[k]
    for cat in CONSEQUENCE_CATEGORIES:
        if isinstance(c.get("severity", {}).get(cat), list) and len(c["severity"][cat]) == 5:
            out["severity"][cat] = [clean_text(x, 300) for x in c["severity"][cat]]
    if isinstance(c.get("likelihood"), list) and len(c["likelihood"]) == 5:
        out["likelihood"] = [clean_text(x, 300) for x in c["likelihood"]]
    return out


def save_criteria(store, b):
    c = criteria(store)
    if "tolerable_band" in b:
        t = int(b["tolerable_band"])
        if t not in (1, 2, 3, 4):
            raise ValueError("tolerable band must be Low, Medium, High or Critical")
        c["tolerable_band"] = t
    for cat in CONSEQUENCE_CATEGORIES:
        v = (b.get("severity") or {}).get(cat)
        if isinstance(v, list) and len(v) == 5:
            c["severity"][cat] = [clean_text(x, 300) for x in v]
    if isinstance(b.get("likelihood"), list) and len(b["likelihood"]) == 5:
        c["likelihood"] = [clean_text(x, 300) for x in b["likelihood"]]
    c["note"] = "Organization risk criteria." if b else c["note"]
    store.set_meta("risk_criteria", json.dumps(c))
    store.audit("criteria", "risk criteria updated")
    store.save()
    return c


# -- the project's own library: user-added hazards, consequences and impacts, each with a 1-5 score
LIBRARY_KINDS = OrderedDict([("hazards", "Hazards"), ("consequences", "Consequences"), ("impacts", "Impacts"), ("mitigations", "Mitigations")])


def custom_library(store):
    try:
        c = json.loads(store.meta("custom_library") or "{}")
    except ValueError:
        c = {}
    return {k: [x for x in c.get(k, []) if isinstance(x, dict)] for k in LIBRARY_KINDS}


def all_impacts(store):
    """The 12 ATT&CK for ICS Impact types, then the project's own impacts."""
    out = OrderedDict((k, {"name": v, "builtin": True, "severity": 0, "description": ""}) for k, v in IMPACT_TYPES.items())
    for x in custom_library(store)["impacts"]:
        out[x["id"]] = {"name": x["name"], "builtin": False, "severity": x.get("severity", 0), "description": x.get("description", "")}
    return out


def library(store):
    """Built-in choices (read-only, cited) plus the project's own entries."""
    c = custom_library(store)
    return {"builtin": {"hazards": [{"id": "DEV-%02d" % (i + 1), "name": d, "kind": "deviation"} for i, d in enumerate(LIB_DEVIATIONS)]
                        + [dict(x, kind="example") for x in LIB_EXAMPLES],
                        "impacts": [{"id": k, "name": v, "sources": ["attack_impact"]} for k, v in IMPACT_TYPES.items()],
                        "consequences": [], "injects": LIB_INJECTS, "sources": LIB_SOURCES},
            "custom": c, "impacts": all_impacts(store)}


def save_library_item(store, b):
    kind = b.get("kind")
    if kind not in LIBRARY_KINDS:
        raise ValueError("unknown library kind")
    d = b.get("data") or {}
    name = clean_text(d.get("name"), 300)
    if not name:
        raise ValueError("name the entry")
    sev = _int15(d.get("severity"))
    if not sev:
        raise ValueError("score the entry 1 to 5")
    item = {"name": name, "description": clean_text(d.get("description"), 2000), "severity": sev, "source": clean_text(d.get("source"), 300)}
    if kind == "consequences":
        cat = d.get("category") or ""
        if cat and cat not in CONSEQUENCE_CATEGORIES:
            raise ValueError("unknown consequence category")
        item["category"] = cat
    if kind == "hazards":
        item["deviation"] = clean_text(d.get("deviation"), 200)
    if kind == "mitigations":
        mk = d.get("mitigation_kind") or "measure"
        if mk not in ("safeguard", "measure"):
            raise ValueError("a mitigation is a safeguard or a security measure")
        item["mitigation_kind"] = mk
    with store.lock:
        c = custom_library(store)
        names = {x["name"].lower() for x in c[kind] if x["id"] != b.get("id")}
        if kind == "impacts":
            names |= {v.lower() for v in IMPACT_TYPES.values()}
        if name.lower() in names:
            raise ValueError("an entry with that name already exists")
        iid = b.get("id")
        if iid:
            for x in c[kind]:
                if x["id"] == iid:
                    x.update(item)
                    break
            else:
                raise ValueError("entry not found")
        else:
            iid = {"hazards": "UH-", "consequences": "UC-", "impacts": "UI-", "mitigations": "UM-"}[kind] + secrets.token_hex(3).upper()
            c[kind].append(dict(item, id=iid))
        store.set_meta("custom_library", json.dumps(c))
        store.audit("library", f"{LIBRARY_KINDS[kind]}: {name} ({iid}) scored {sev}")
        store.save()
    return iid


def delete_library_item(store, kind, iid):
    if kind not in LIBRARY_KINDS:
        raise ValueError("unknown library kind")
    with store.lock:
        if kind == "impacts":
            used = [h["data"]["name"] for h in hazards(store) if any(iid in c.get("impact_types", []) for c in h["data"].get("consequences", []))]
            if used:
                raise ValueError("this impact is used by: " + "; ".join(used[:5]) + ". Remove it there first.")
        c = custom_library(store)
        c[kind] = [x for x in c[kind] if x["id"] != iid]
        store.set_meta("custom_library", json.dumps(c))
        store.audit("library", f"deleted {kind} {iid}")
        store.save()


# -- storage
def hazards(store, suc=None):
    q = "SELECT * FROM hazards WHERE project=?" + (" AND suc=?" if suc else "") + " ORDER BY created"
    return [dict(r, data=json.loads(r["data"] or "{}")) for r in store.db.execute(q, (store.pid, suc) if suc else (store.pid,))]


def scenarios(store, suc=None, hazard=None):
    q, a = "SELECT * FROM scenarios WHERE project=?", [store.pid]
    if suc:
        q += " AND suc=?"
        a.append(suc)
    if hazard:
        q += " AND hazard=?"
        a.append(hazard)
    return [dict(r, data=json.loads(r["data"] or "{}")) for r in store.db.execute(q + " ORDER BY created", a)]


def _clean_list(items, fields, limit=100):
    out = []
    for it in (items or [])[:limit]:
        if not isinstance(it, dict):
            continue
        d = {"id": clean_text(it.get("id"), 40) or new_id("x")}
        for k, kind in fields.items():
            v = it.get(k)
            if kind == "bool":
                d[k] = bool(v)
            elif kind == "int15":
                d[k] = _int15(v)
            elif kind == "list":
                d[k] = [clean_text(x, 60) for x in (v or []) if isinstance(x, str)][:50]
            elif kind == "money":
                d[k] = _money(v)
            else:
                d[k] = clean_text(v, 2000)
        out.append(d)
    return out


def save_hazard(store, b):
    suc = b.get("suc")
    n = store.node(suc)
    if not n or n["type"] != "suc":
        raise ValueError("a hazard belongs to a system under consideration (SuC)")
    d = b.get("data") or {}
    name = clean_text(d.get("name"), 300)
    if not name:
        raise ValueError("name the major hazard or hazardous event")
    cons = _clean_list(d.get("consequences"), {"text": "text", "category": "text", "severity": "int15", "scope": "text", "hce": "bool",
                                               "impact_types": "list", "functions": "list", "library_ref": "text", "cost": "money"})
    known = all_impacts(store)
    raw = {str(x.get("id")): x for x in (d.get("consequences") or []) if isinstance(x, dict)}
    for c in cons:
        sc = (raw.get(c["id"]) or {}).get("impact_scores") or {}
        c["impact_types"] = [t for t in c["impact_types"] if t in known]
        c["impact_scores"] = {t: _int15(sc.get(t)) for t in c["impact_types"] if _int15(sc.get(t))}
        ic = (raw.get(c["id"]) or {}).get("impact_costs") or {}
        c["impact_costs"] = {t: _money(ic.get(t)) for t in c["impact_types"] if _money(ic.get(t))}
        if c["category"] and c["category"] not in CONSEQUENCE_CATEGORIES:
            raise ValueError("unknown consequence category")
        if c["scope"] and c["scope"] not in CONSEQUENCE_SCOPES:
            raise ValueError("unknown consequence scope")
    data = {"name": name, "description": clean_text(d.get("description")), "pha_ref": clean_text(d.get("pha_ref"), 200),
            "library_ref": clean_text(d.get("library_ref"), 40), "severity": _int15(d.get("severity")), "cost": _money(d.get("cost")),
            "deviation": clean_text(d.get("deviation"), 200), "event": clean_text(d.get("event")), "consequences": cons}
    with store.lock:
        hid = b.get("id") or new_id("hz")
        if store.db.execute("SELECT 1 FROM hazards WHERE project=? AND id=?", (store.pid, hid)).fetchone():
            store.db.execute("UPDATE hazards SET data=?, updated=? WHERE project=? AND id=?", (json.dumps(data), now_iso(), store.pid, hid))
        else:
            store.db.execute("INSERT INTO hazards VALUES (?,?,?,?,?,?)", (store.pid, hid, suc, json.dumps(data), now_iso(), now_iso()))
        store.audit("hazard", f"{name} ({hid})")
        store.save()
    return hid


def _clean_mitigations(items):
    out = _clean_list(items, MITIGATION_FIELDS)
    for m in out:
        if m["status"] not in MITIGATION_STATUSES:
            m["status"] = "In place"
        if m["side"] not in ("prevention", "mitigation"):
            m["side"] = "prevention"
        m["refs"] = clean_refs(m["refs"])
        if m["status"] in POAM_OPEN and not m["opened"]:
            m["opened"] = datetime.date.today().isoformat()
        for k in ("due", "completed", "opened"):
            if m[k] and not re.match(r"^\d{4}-\d{2}-\d{2}$", m[k]):
                raise ValueError("dates are YYYY-MM-DD")
    return out


def likelihood_credit(mitigations, statuses):
    """Likelihood reduction (steps) from mitigations with the given statuses: effectiveness 1-5 gives 0-4 steps;
    the strongest counts fully, the next half, the third a quarter, and so on (rounded down)."""
    steps = sorted((max(0, (m.get("effectiveness") or 0) - 1) for m in mitigations if m.get("status", "In place") in statuses), reverse=True)
    return sum(st // (2 ** i) for i, st in enumerate(steps))


def save_scenario(store, b):
    h = store.db.execute("SELECT * FROM hazards WHERE project=? AND id=?", (store.pid, b.get("hazard"))).fetchone()
    if not h:
        raise ValueError("a scenario belongs to a major hazard")
    d = b.get("data") or {}
    zone = clean_text(d.get("zone"), 60)
    if zone:
        z = store.node(zone)
        if not z or z["type"] not in ("zone", "conduit"):
            raise ValueError("the scenario's location must be a zone or conduit")
    res = d.get("resolution") or {}
    status = res.get("status") or "Open"
    if status not in RESOLUTION_STATUSES:
        raise ValueError("unknown resolution status")
    hz = json.loads(h["data"] or "{}")
    cids = {c["id"] for c in hz.get("consequences", [])} | {"_hazard"}
    data = {"zone": zone, "cyber_node": clean_text(d.get("cyber_node"), 300), "threat": clean_text(d.get("threat"), 500),
            "threat_vector": clean_text(d.get("threat_vector"), 500), "cause": clean_text(d.get("cause"), 500),
            "inject": clean_text(d.get("inject"), 20), "cause_hackable": bool(d.get("cause_hackable", True)),
            "safeguards": _clean_mitigations(d.get("safeguards")),
            "likelihood_u": _int15(d.get("likelihood_u")),
            "measures": _clean_mitigations(d.get("measures")),
            "sl_t": d.get("sl_t") if d.get("sl_t") in SL_LEVELS else "", "spr_t": d.get("spr_t") if d.get("spr_t") in SPR_LEVELS else "",
            "likelihood_r": _int15(d.get("likelihood_r")),
            "residual_severity": {k: _int15(v) for k, v in (d.get("residual_severity") or {}).items() if k in cids and _int15(v)},
            "resolution": {"status": status, "approver": clean_text(res.get("approver"), 200), "date": clean_text(res.get("date"), 20),
                           "recommendations": clean_text(res.get("recommendations"))}}
    with store.lock:
        sid = b.get("id") or new_id("sc")
        if store.db.execute("SELECT 1 FROM scenarios WHERE project=? AND id=?", (store.pid, sid)).fetchone():
            store.db.execute("UPDATE scenarios SET data=?, updated=? WHERE project=? AND id=?", (json.dumps(data), now_iso(), store.pid, sid))
        else:
            store.db.execute("INSERT INTO scenarios VALUES (?,?,?,?,?,?,?)", (store.pid, sid, h["suc"], h["id"], json.dumps(data), now_iso(), now_iso()))
        store.audit("scenario", f"{data['cause'] or sid} ({sid})")
        store.save()
    return sid


def delete_hazard(store, hid):
    with store.lock:
        store.db.execute("DELETE FROM scenarios WHERE project=? AND hazard=?", (store.pid, hid))
        store.db.execute("DELETE FROM hazards WHERE project=? AND id=?", (store.pid, hid))
        store.audit("delete", f"hazard {hid} and its scenarios")
        store.save()


def delete_scenario(store, sid):
    with store.lock:
        store.db.execute("DELETE FROM scenarios WHERE project=? AND id=?", (store.pid, sid))
        store.audit("delete", f"scenario {sid}")
        store.save()


_orig_delete_node = ProjectStore.delete_node


def _delete_node_with_risk(self, nid, actor=""):
    doomed = _orig_delete_node(self, nid, actor)
    with self.lock:
        for d in doomed:
            for h in self.db.execute("SELECT id FROM hazards WHERE project=? AND suc=?", (self.pid, d)).fetchall():
                self.db.execute("DELETE FROM scenarios WHERE project=? AND hazard=?", (self.pid, h["id"]))
            self.db.execute("DELETE FROM hazards WHERE project=? AND suc=?", (self.pid, d))
        for r in self.db.execute("SELECT id, data FROM scenarios WHERE project=?", (self.pid,)).fetchall():   # a deleted zone or conduit: the scenario falls back to its SuC
            dd = json.loads(r["data"] or "{}")
            if dd.get("zone") in doomed:
                dd["zone"] = ""
                self.db.execute("UPDATE scenarios SET data=? WHERE project=? AND id=?", (json.dumps(dd), self.pid, r["id"]))
        self.save()
    return doomed


ProjectStore.delete_node = _delete_node_with_risk


# -- scoring
def suc_stage(store, suc):
    n = store.node(suc)
    return (n or {}).get("attrs", {}).get("assessment_stage") or "detailed"


def score_scenario(sc, hz, crit, stage):
    d, cons = sc["data"], hz["data"].get("consequences", [])
    def worst(c):   # a consequence's severity: the higher of its own score and its impacts' scores
        return max([c.get("severity") or 0] + list((c.get("impact_scores") or {}).values()))
    rs, hs = d.get("residual_severity") or {}, hz["data"].get("severity") or 0
    sev_u = max([hs] + [worst(c) for c in cons])
    sev_r = max([(rs.get("_hazard") or hs) if hs else 0] + [rs.get(c["id"]) or worst(c) for c in cons])
    lu = 5 if stage == "initial" else (d.get("likelihood_u") or 0)
    mits = d.get("safeguards", []) + d.get("measures", [])
    lr_calc = max(1, lu - likelihood_credit(mits, ("In place",))) if lu else 0
    lt = max(1, lu - likelihood_credit(mits, ("In place",) + POAM_OPEN)) if lu else 0
    lr = d.get("likelihood_r") or lr_calc
    bu, br = band_rank(lu, sev_u) if lu and sev_u else 0, band_rank(lr, sev_r) if lr and sev_r else 0
    bt = band_rank(lt, sev_r) if lt and sev_r else 0
    hackable = bool(d.get("cause_hackable", True)) and all(s.get("hackable") for s in d.get("safeguards", []))
    impacts = sorted({t for c in cons for t in c.get("impact_types", [])})
    functions = sorted({f for c in cons for f in c.get("functions", [])})
    return {"severity_u": sev_u, "likelihood_u": lu, "unmitigated": sev_u * lu if lu else 0, "band_u": bu,
            "severity_r": sev_r, "likelihood_r": lr, "residual": sev_r * lr if lr else 0, "band_r": br,
            "likelihood_r_calc": lr_calc, "likelihood_r_override": bool(d.get("likelihood_r")),
            "likelihood_t": lt, "target": sev_r * lt if lt else 0, "band_t": bt,
            "open_poam": sum(1 for m in mits if m.get("status") in POAM_OPEN),
            "tolerable": (br and br <= int(crit.get("tolerable_band", 2))) or False, "hackable": hackable,
            "hce": any(c.get("hce") for c in cons), "impacts": impacts, "functions": functions,
            "categories": sorted({c.get("category") for c in cons if c.get("category")})}


def scored_scenarios(store, suc=None):
    crit = criteria(store)
    hz = {h["id"]: h for h in hazards(store, suc)}
    stages = {}
    out = []
    for sc in scenarios(store, suc):
        h = hz.get(sc["hazard"])
        if not h:
            continue
        st = stages.setdefault(sc["suc"], suc_stage(store, sc["suc"]))
        out.append(dict(sc, score=score_scenario(sc, h, crit, st), hazard_name=h["data"].get("name", ""), stage=st))
    return out


def risk_items_from(store):
    """Scored scenarios as roll-up items: anchored at their zone or conduit (or SuC) and at the functions their consequences affect."""
    items = []
    for sc in scored_scenarios(store):
        s = sc["score"]
        if not s["unmitigated"] and not s["residual"]:
            continue
        anchors = [sc["data"].get("zone") or sc["suc"]] + s["functions"]
        items.append({"id": sc["id"], "anchors": anchors, "unmitigated": s["unmitigated"], "residual": s["residual"] or s["unmitigated"],
                      "band_u": s["band_u"], "band_r": s["band_r"] or s["band_u"]})
    return items


def heatmap(scored, which="r"):
    grid = {l: {s: 0 for s in range(1, 6)} for l in range(1, 6)}
    for sc in scored:
        s = sc["score"]
        sev, lik = (s["severity_r"], s["likelihood_r"]) if which == "r" else (s["severity_u"], s["likelihood_u"])
        if sev and lik:
            grid[lik][sev] += 1
    return grid


def risk_register(store):
    index = {x["id"]: x for x in store.nodes()}
    out = []
    for sc in scored_scenarios(store):
        s, d = sc["score"], sc["data"]
        out.append({"id": sc["id"], "suc": sc["suc"], "hazard_id": sc["hazard"], "suc_path": path_name(store, sc["suc"], index), "hazard": sc["hazard_name"],
                    "where": path_name(store, d.get("zone"), index) if d.get("zone") else "", "cyber_node": d.get("cyber_node", ""),
                    "cause": d.get("cause", ""), "stage": sc["stage"], "score": s, "status": d.get("resolution", {}).get("status", "Open")})
    return out


def heatmap_target(scored):
    grid = {l: {s: 0 for s in range(1, 6)} for l in range(1, 6)}
    for sc in scored:
        s = sc["score"]
        if s["severity_r"] and s["likelihood_t"]:
            grid[s["likelihood_t"]][s["severity_r"]] += 1
    return grid


def risk_summary(store, scored=None):
    scored = scored if scored is not None else scored_scenarios(store)
    by_cat, by_imp = collections.Counter(), collections.Counter()
    for sc in scored:
        for c in sc["score"]["categories"]:
            by_cat[c] += 1
        for t in sc["score"]["impacts"]:
            by_imp[t] += 1
    hz = hazards(store)
    hce = [c for h in hz for c in h["data"].get("consequences", []) if c.get("hce")]
    hce_analyzed = {c["id"] for h in hz for c in h["data"].get("consequences", []) if c.get("hce")
                    and any(sc["hazard"] == h["id"] and sc["score"]["residual"] for sc in scored)}
    return {"heat_u": heatmap(scored, "u"), "heat_r": heatmap(scored, "r"), "count": len(scored),
            "scored_u": sum(1 for s in scored if s["score"]["unmitigated"]), "scored_r": sum(1 for s in scored if s["score"]["residual"]),
            "not_tolerable": sum(1 for s in scored if s["score"]["residual"] and not s["score"]["tolerable"]),
            "awaiting_approval": sum(1 for s in scored if s["score"]["residual"] and s["data"].get("resolution", {}).get("status") != "Approved"),
            "heat_t": heatmap_target(scored), "open_poam": sum(s["score"]["open_poam"] for s in scored),
            "by_category": dict(by_cat), "by_impact": dict(by_imp), "hce_total": len(hce), "hce_analyzed": len(hce_analyzed),
            "top": sorted(({"id": s["id"], "suc": s["suc"], "hazard": s["hazard_name"], "cause": s["data"].get("cause", ""),
                            "residual": s["score"]["residual"], "band_r": s["score"]["band_r"], "unmitigated": s["score"]["unmitigated"],
                            "band_u": s["score"]["band_u"], "status": s["data"].get("resolution", {}).get("status", "Open")} for s in scored),
                          key=lambda x: (-(x["band_r"] or x["band_u"]), -(x["residual"] or x["unmitigated"])))[:10]}


# -- POA&M: planned and in-progress mitigations are open items; in place and risk accepted are closed
def poam(store):
    index = {x["id"]: x for x in store.nodes()}
    curs = {}
    today = datetime.date.today().isoformat()
    out = []
    for sc in scored_scenarios(store):
        d, s = sc["data"], sc["score"]
        for lst, label in (("safeguards", "Safeguard"), ("measures", "Security measure")):
            for m in d.get(lst, []):
                if m.get("status") not in POAM_OPEN and not m.get("owner") and not m.get("due") and m.get("status") != "Risk accepted":
                    continue    # in place from the start, never tracked
                open_ = m.get("status") in POAM_OPEN
                out.append({"scenario": sc["id"], "suc": sc["suc"], "list": lst, "id": m["id"], "type": label, "mitigation": m.get("text", ""),
                            "weakness": m.get("weakness") or f"{sc['hazard_name']}: {d.get('cause', '')}", "hazard": sc["hazard_name"],
                            "suc_path": path_name(store, sc["suc"], index), "where": path_name(store, m.get("zone") or d.get("zone"), index) if (m.get("zone") or d.get("zone")) else "",
                            "effectiveness": m.get("effectiveness", 0), "status": m.get("status"), "open": open_, "owner": m.get("owner", ""),
                            "due": m.get("due", ""), "overdue": bool(open_ and m.get("due") and m["due"] < today), "milestones": m.get("milestones", ""),
                            "resources": m.get("resources", ""), "priority": m.get("priority", 0), "cost": m.get("cost"), "actual_cost": m.get("actual_cost"), "opened": m.get("opened", ""),
                            "currency": curs.setdefault(sc["suc"], effective_currency(store, sc["suc"], index)), "completed": m.get("completed", ""), "comments": m.get("comments", ""),
                            "residual": s["residual"], "band_r": s["band_r"], "target": s["target"], "band_t": s["band_t"],
                            "refs": m.get("refs", []), "requirements": [ref_label(x) for x in m.get("refs", [])], "own_ref": ""})
    out.sort(key=lambda x: (not x["open"], -(x["band_r"] or 0), x["due"] or "9999"))
    return out


def save_poam_item(store, b):
    """Update one mitigation's POA&M fields (and status) without touching the rest of its scenario."""
    lst = b.get("list")
    if lst not in ("safeguards", "measures"):
        raise ValueError("unknown mitigation list")
    with store.lock:
        r = store.db.execute("SELECT * FROM scenarios WHERE project=? AND id=?", (store.pid, b.get("scenario"))).fetchone()
        if not r:
            raise ValueError("scenario not found")
        d = json.loads(r["data"] or "{}")
        for m in d.get(lst, []):
            if m["id"] == b.get("id"):
                upd = {k: v for k, v in (b.get("data") or {}).items() if k in MITIGATION_FIELDS and k not in ("zone", "library_ref")}
                new = _clean_mitigations([dict(m, **upd)])[0]
                if new["status"] == "In place" and m.get("status") in POAM_OPEN and not new["completed"]:
                    new["completed"] = datetime.date.today().isoformat()
                m.clear()
                m.update(new)
                break
        else:
            raise ValueError("mitigation not found")
        store.db.execute("UPDATE scenarios SET data=?, updated=? WHERE project=? AND id=?", (json.dumps(d), now_iso(), store.pid, r["id"]))
        store.audit("poam", f"{b.get('id')} {new['status']}")
        store.save()

# ===============================================================================
# SECTION 4d: COSTS AND FINANCIAL TRACKING
#   Costs can be entered on hazards, consequences, impacts,
#   Optional. Costs and values are amounts in the project's currency, or in a currency
#   set on a region, site, system type or SuC and inherited below it. Totals are kept
#   per currency; OTRiskGRC never converts between currencies.
# ===============================================================================

CURRENCIES = OrderedDict([
    ("USD", "US dollar"), ("EUR", "Euro"), ("GBP", "Pound sterling"), ("JPY", "Japanese yen"), ("CNY", "Chinese yuan"), ("CAD", "Canadian dollar"),
    ("AUD", "Australian dollar"), ("NZD", "New Zealand dollar"), ("CHF", "Swiss franc"), ("SEK", "Swedish krona"), ("NOK", "Norwegian krone"),
    ("DKK", "Danish krone"), ("PLN", "Polish zloty"), ("CZK", "Czech koruna"), ("HUF", "Hungarian forint"), ("RON", "Romanian leu"),
    ("TRY", "Turkish lira"), ("ILS", "Israeli new shekel"), ("SAR", "Saudi riyal"), ("AED", "UAE dirham"), ("QAR", "Qatari riyal"),
    ("KWD", "Kuwaiti dinar"), ("BHD", "Bahraini dinar"), ("OMR", "Omani rial"), ("EGP", "Egyptian pound"), ("ZAR", "South African rand"),
    ("NGN", "Nigerian naira"), ("KES", "Kenyan shilling"), ("GHS", "Ghanaian cedi"), ("MAD", "Moroccan dirham"), ("INR", "Indian rupee"),
    ("PKR", "Pakistani rupee"), ("BDT", "Bangladeshi taka"), ("SGD", "Singapore dollar"), ("MYR", "Malaysian ringgit"), ("IDR", "Indonesian rupiah"),
    ("THB", "Thai baht"), ("VND", "Vietnamese dong"), ("PHP", "Philippine peso"), ("KRW", "South Korean won"), ("TWD", "New Taiwan dollar"),
    ("HKD", "Hong Kong dollar"), ("MXN", "Mexican peso"), ("BRL", "Brazilian real"), ("ARS", "Argentine peso"), ("CLP", "Chilean peso"),
    ("COP", "Colombian peso"), ("PEN", "Peruvian sol"), ("UYU", "Uruguayan peso"),
])


# Values and costs recorded on hierarchy items (organization, regions, sites, system types, SuCs, zones,
# conduits, functions and resources). Values are listed per item, not summed: a parent's value may include its children.
VALUE_BASES = OrderedDict([
    ("replacement", "Replacement value"), ("revenue", "Revenue or output value (per year)"), ("downtime_hour", "Cost of downtime per hour"),
    ("downtime_day", "Cost of downtime per day"), ("operating", "Annual operating cost"), ("capital", "Capital cost"), ("other", "Other value or cost"),
])


def clean_values(items):
    out = []
    for it in (items or [])[:50]:
        if not isinstance(it, dict):
            continue
        m = _money(it)
        if not m:
            continue
        basis = it.get("basis") or "other"
        if basis not in VALUE_BASES:
            raise ValueError("unknown value type")
        out.append(dict(m, id=clean_text(it.get("id"), 40) or new_id("v"), basis=basis, note=clean_text(it.get("note"), 300)))
    return out


def _money(v):
    """{"amount": >= 0} or None. The currency comes from where the item sits (see effective_currency)."""
    if isinstance(v, (int, float, str)):
        v = {"amount": v}
    if not isinstance(v, dict):
        return None
    a = v.get("amount")
    if a in (None, ""):
        return None
    try:
        a = round(float(a), 2)
    except (TypeError, ValueError):
        raise ValueError("a cost must be a number")
    if a < 0 or a > 1e15 or a != a:
        raise ValueError("a cost must be zero or more")
    return {"amount": a}


def clean_currency(v):
    cur = str(v or "").upper().strip()
    if cur and not re.match(r"^[A-Z]{3}$", cur):
        raise ValueError("a currency is a three-letter ISO 4217 code, for example USD or EUR")
    return cur


def project_currency(store):
    return store.meta("currency") or "USD"


def effective_currency(store, nid, index=None):
    """The item's own currency, else the nearest one above it, else the project currency."""
    index = index or {x["id"]: x for x in store.nodes()}
    for a in [nid] + list(reversed(ancestors(store, nid, index))):
        c = (index.get(a) or {}).get("attrs", {}).get("currency")
        if c:
            return c
    return project_currency(store)


STRUCT_ORDER = {t: i for i, t in enumerate(["organization", "region", "site", "system_type", "suc", "zone", "conduit", "function", "resource"])}


def finance_summary(store):
    """Cost totals, kept separately for each currency (OTRiskGRC never converts between currencies)."""
    index = {x["id"]: x for x in store.nodes()}
    KEYS = ("exposure", "mitigation_in_place", "poam_budget", "poam_actual", "poam_open_budget")
    cur_cache = {}

    def cur(nid):
        if nid not in cur_cache:
            cur_cache[nid] = effective_currency(store, nid, index)
        return cur_cache[nid]

    def site_of(nid):
        if index.get(nid, {}).get("type") == "site":
            return nid
        return next((a for a in ancestors(store, nid, index) if index.get(a, {}).get("type") == "site"), "")

    C = {}   # currency -> {"totals", "detail", "by_site", "by_suc", "by_month", "values"}

    def bucket(c):
        return C.setdefault(c, {"totals": {k: 0.0 for k in KEYS}, "detail": {"hazards": 0.0, "consequences": 0.0, "impacts": 0.0, "safeguards": 0.0, "measures": 0.0},
                                "by_site": collections.OrderedDict(), "by_suc": {}, "by_month": {}, "values": {"totals": {}, "by_site": collections.OrderedDict(), "items": []}})

    def add(suc, key, m, det=None):
        v = (m or {}).get("amount") or 0.0
        if not v:
            return 0.0
        b = bucket(cur(suc))
        for grp, k in ((b["by_site"], site_of(suc)), (b["by_suc"], suc)):
            grp.setdefault(k, {x: 0.0 for x in KEYS})[key] += v
        b["totals"][key] += v
        if det:
            b["detail"][det] += v
        return v

    for h in hazards(store):
        d = h["data"]
        add(h["suc"], "exposure", d.get("cost"), "hazards")
        for c in d.get("consequences", []):
            add(h["suc"], "exposure", c.get("cost"), "consequences")
            for m in (c.get("impact_costs") or {}).values():
                add(h["suc"], "exposure", m, "impacts")
    tracked = {(r["scenario"], r["id"]) for r in poam(store)}
    for sc in scenarios(store):
        d = sc["data"]
        for lst in ("safeguards", "measures"):
            for m in d.get(lst, []):
                if m.get("status", "In place") == "In place":
                    add(sc["suc"], "mitigation_in_place", m.get("actual_cost") or m.get("cost"), lst)
                if (sc["id"], m["id"]) in tracked:
                    bud = add(sc["suc"], "poam_budget", m.get("cost"))
                    act = add(sc["suc"], "poam_actual", m.get("actual_cost"))
                    if m.get("status") in POAM_OPEN:
                        add(sc["suc"], "poam_open_budget", m.get("cost"))
                    if bud or act:
                        mm = bucket(cur(sc["suc"]))["by_month"].setdefault((m.get("due") or "")[:7] or "No due date", {"budget": 0.0, "actual": 0.0})
                        mm["budget"] += bud
                        mm["actual"] += act
    for n in index.values():
        for v in n["attrs"].get("values") or []:
            amt = v.get("amount") or 0.0
            if not amt:
                continue
            vb = bucket(cur(n["id"]))["values"]
            vb["totals"][v["basis"]] = vb["totals"].get(v["basis"], 0.0) + amt
            s = site_of(n["id"])
            vb["by_site"].setdefault(s, {})
            vb["by_site"][s][v["basis"]] = vb["by_site"][s].get(v["basis"], 0.0) + amt
            vb["items"].append({"id": n["id"], "type": n["type"], "path": path_name(store, n["id"], index), "basis": v["basis"], "amount": amt, "note": v.get("note", "")})
    # value vs risk costs: costs reach items by the same roll-up as risk (children, conduits, dependencies)
    citems = []
    for h in hazards(store):
        d = h["data"]
        amt = ((d.get("cost") or {}).get("amount") or 0) + sum(((c.get("cost") or {}).get("amount") or 0)
                                                                + sum((m or {}).get("amount") or 0 for m in (c.get("impact_costs") or {}).values())
                                                                for c in d.get("consequences", []))
        if amt:
            fns = sorted({f for c in d.get("consequences", []) for f in c.get("functions", [])})
            citems.append({"id": "H:" + h["id"], "anchors": [h["suc"]] + fns, "cur": cur(h["suc"]), "k": {"exposure": amt}})
    for sc in scenarios(store):
        d, k = sc["data"], {}
        for lst in ("safeguards", "measures"):
            for m in d.get(lst, []):
                if m.get("status", "In place") == "In place":
                    k["mitigation_in_place"] = k.get("mitigation_in_place", 0) + ((m.get("actual_cost") or m.get("cost") or {}).get("amount") or 0)
                if (sc["id"], m["id"]) in tracked:
                    k["poam_budget"] = k.get("poam_budget", 0) + ((m.get("cost") or {}).get("amount") or 0)
                    k["poam_actual"] = k.get("poam_actual", 0) + ((m.get("actual_cost") or {}).get("amount") or 0)
        if any(k.values()):
            hz = store.db.execute("SELECT data FROM hazards WHERE project=? AND id=?", (store.pid, sc["hazard"])).fetchone()
            fns = sorted({f for c in json.loads(hz["data"] or "{}").get("consequences", []) for f in c.get("functions", [])}) if hz else []
            citems.append({"id": "S:" + sc["id"], "anchors": [d.get("zone") or sc["suc"]] + fns, "cur": cur(sc["suc"]), "k": k})
    reach = rollup(store, citems) if citems else {}
    byid = {i["id"]: i for i in citems}
    compare = {}
    for n in index.values():
        vals = [v for v in (n["attrs"].get("values") or []) if v.get("amount")]
        if not vals:
            continue
        c = cur(n["id"])
        row = {"id": n["id"], "type": n["type"], "path": path_name(store, n["id"], index), "values": {}, "other_currencies": {}}
        for v in vals:
            row["values"][v["basis"]] = row["values"].get(v["basis"], 0.0) + v["amount"]
        sums = {}
        for iid in (reach.get(n["id"]) or {}).get("items", []):
            it = byid[iid]
            dst = sums.setdefault(it["cur"], {"exposure": 0.0, "mitigation_in_place": 0.0, "poam_budget": 0.0, "poam_actual": 0.0})
            for kk, vv in it["k"].items():
                dst[kk] += vv
        row.update({kk: round(vv, 2) for kk, vv in sums.pop(c, {"exposure": 0.0, "mitigation_in_place": 0.0, "poam_budget": 0.0, "poam_actual": 0.0}).items()})
        row["other_currencies"] = {oc: {kk: round(vv, 2) for kk, vv in d2.items()} for oc, d2 in sums.items()}
        compare.setdefault(c, []).append(row)
        bucket(c)
    r2 = lambda d: {k: round(x, 2) for k, x in d.items()}
    nm = lambda k, none: index[k]["name"] if k in index else none
    out = []
    for c, b in C.items():
        out.append({"currency": c, "totals": r2(b["totals"]), "detail": r2(b["detail"]),
                    "compare": sorted(compare.get(c, []), key=lambda x: (STRUCT_ORDER.get(x["type"], 9), x["path"])),
                    "by_site": [dict(r2(v), id=k, name=nm(k, "Not under a site")) for k, v in b["by_site"].items()],
                    "by_suc": [dict(r2(v), id=k, name=path_name(store, k, index)) for k, v in b["by_suc"].items()],
                    "by_month": [dict(r2(v), month=k) for k, v in sorted(b["by_month"].items())],
                    "values": {"totals": r2(b["values"]["totals"]), "items": sorted(b["values"]["items"], key=lambda x: x["path"]),
                               "by_site": [dict(values=r2(v), id=k, name=nm(k, "Not under a site")) for k, v in b["values"]["by_site"].items()]}})
    pc = project_currency(store)
    out.sort(key=lambda x: (x["currency"] != pc, x["currency"]))
    return {"project_currency": pc, "currencies": out, "any": bool(out)}

# ===============================================================================
# SECTION 4e: PROGRAM CATALOGS (generated by data/gen_catalogs.py; do not edit by hand)
#   NIST CSF 2.0: NIST's OSCAL catalog (public domain; statements as published).
#   ISA/IEC 62443-2-1:2024 and 62443-3-2:2020: requirement IDs and titles for citation, with
#   paraphrased summaries (not the standards' text).
#   TR84 Annex L KPIs, CMMI domains and the 10 universal best practices: from the
#   security-methodology KPI tool and maturity templates.
# ===============================================================================

CSF2 = [['GV', 'Govern', [['GV.OC', 'Organizational Context', "The circumstances - mission, stakeholder expectations, dependencies, and legal, regulatory, and contractual requirements - surrounding the organization's cybersecurity risk management decisions are understood", [['GV.OC-01', 'The organizational mission is understood and informs cybersecurity risk management'], ['GV.OC-02', 'Internal and external stakeholders are understood, and their needs and expectations regarding cybersecurity risk management are understood and considered'], ['GV.OC-03', 'Legal, regulatory, and contractual requirements regarding cybersecurity - including privacy and civil liberties obligations - are understood and managed'], ['GV.OC-04', 'Critical objectives, capabilities, and services that external stakeholders depend on or expect from the organization are understood and communicated'], ['GV.OC-05', 'Outcomes, capabilities, and services that the organization depends on are understood and communicated']]], ['GV.OV', 'Oversight', 'Results of organization-wide cybersecurity risk management activities and performance are used to inform, improve, and adjust the risk management strategy', [['GV.OV-01', 'Cybersecurity risk management strategy outcomes are reviewed to inform and adjust strategy and direction'], ['GV.OV-02', 'The cybersecurity risk management strategy is reviewed and adjusted to ensure coverage of organizational requirements and risks'], ['GV.OV-03', 'Organizational cybersecurity risk management performance is evaluated and reviewed for adjustments needed']]], ['GV.PO', 'Policy', 'Organizational cybersecurity policy is established, communicated, and enforced', [['GV.PO-01', 'Policy for managing cybersecurity risks is established based on organizational context, cybersecurity strategy, and priorities and is communicated and enforced'], ['GV.PO-02', 'Policy for managing cybersecurity risks is reviewed, updated, communicated, and enforced to reflect changes in requirements, threats, technology, and organizational mission']]], ['GV.RM', 'Risk Management Strategy', "The organization's priorities, constraints, risk tolerance and appetite statements, and assumptions are established, communicated, and used to support operational risk decisions", [['GV.RM-01', 'Risk management objectives are established and agreed to by organizational stakeholders'], ['GV.RM-02', 'Risk appetite and risk tolerance statements are established, communicated, and maintained'], ['GV.RM-03', 'Cybersecurity risk management activities and outcomes are included in enterprise risk management processes'], ['GV.RM-04', 'Strategic direction that describes appropriate risk response options is established and communicated'], ['GV.RM-05', 'Lines of communication across the organization are established for cybersecurity risks, including risks from suppliers and other third parties'], ['GV.RM-06', 'A standardized method for calculating, documenting, categorizing, and prioritizing cybersecurity risks is established and communicated'], ['GV.RM-07', 'Strategic opportunities (i.e., positive risks) are characterized and are included in organizational cybersecurity risk discussions']]], ['GV.RR', 'Roles, Responsibilities, and Authorities', 'Cybersecurity roles, responsibilities, and authorities to foster accountability, performance assessment, and continuous improvement are established and communicated', [['GV.RR-01', 'Organizational leadership is responsible and accountable for cybersecurity risk and fosters a culture that is risk-aware, ethical, and continually improving'], ['GV.RR-02', 'Roles, responsibilities, and authorities related to cybersecurity risk management are established, communicated, understood, and enforced'], ['GV.RR-03', 'Adequate resources are allocated commensurate with the cybersecurity risk strategy, roles, responsibilities, and policies'], ['GV.RR-04', 'Cybersecurity is included in human resources practices']]], ['GV.SC', 'Cybersecurity Supply Chain Risk Management', 'Cyber supply chain risk management processes are identified, established, managed, monitored, and improved by organizational stakeholders', [['GV.SC-01', 'A cybersecurity supply chain risk management program, strategy, objectives, policies, and processes are established and agreed to by organizational stakeholders'], ['GV.SC-02', 'Cybersecurity roles and responsibilities for suppliers, customers, and partners are established, communicated, and coordinated internally and externally'], ['GV.SC-03', 'Cybersecurity supply chain risk management is integrated into cybersecurity and enterprise risk management, risk assessment, and improvement processes'], ['GV.SC-04', 'Suppliers are known and prioritized by criticality'], ['GV.SC-05', 'Requirements to address cybersecurity risks in supply chains are established, prioritized, and integrated into contracts and other types of agreements with suppliers and other relevant third parties'], ['GV.SC-06', 'Planning and due diligence are performed to reduce risks before entering into formal supplier or other third-party relationships'], ['GV.SC-07', 'The risks posed by a supplier, their products and services, and other third parties are understood, recorded, prioritized, assessed, responded to, and monitored over the course of the relationship'], ['GV.SC-08', 'Relevant suppliers and other third parties are included in incident planning, response, and recovery activities'], ['GV.SC-09', 'Supply chain security practices are integrated into cybersecurity and enterprise risk management programs, and their performance is monitored throughout the technology product and service life cycle'], ['GV.SC-10', 'Cybersecurity supply chain risk management plans include provisions for activities that occur after the conclusion of a partnership or service agreement']]]]], ['ID', 'Identify', [['ID.AM', 'Asset Management', "Assets (e.g., data, hardware, software, systems, facilities, services, people) that enable the organization to achieve business purposes are identified and managed consistent with their relative importance to organizational objectives and the organization's risk strategy", [['ID.AM-01', 'Inventories of hardware managed by the organization are maintained'], ['ID.AM-02', 'Inventories of software, services, and systems managed by the organization are maintained'], ['ID.AM-03', "Representations of the organization's authorized network communication and internal and external network data flows are maintained"], ['ID.AM-04', 'Inventories of services provided by suppliers are maintained'], ['ID.AM-05', 'Assets are prioritized based on classification, criticality, resources, and impact on the mission'], ['ID.AM-07', 'Inventories of data and corresponding metadata for designated data types are maintained'], ['ID.AM-08', 'Systems, hardware, software, services, and data are managed throughout their life cycles']]], ['ID.IM', 'Improvement', 'Improvements to organizational cybersecurity risk management processes, procedures and activities are identified across all CSF Functions', [['ID.IM-01', 'Improvements are identified from evaluations'], ['ID.IM-02', 'Improvements are identified from security tests and exercises, including those done in coordination with suppliers and relevant third parties'], ['ID.IM-03', 'Improvements are identified from execution of operational processes, procedures, and activities'], ['ID.IM-04', 'Incident response plans and other cybersecurity plans that affect operations are established, communicated, maintained, and improved']]], ['ID.RA', 'Risk Assessment', 'The cybersecurity risk to the organization, assets, and individuals is understood by the organization', [['ID.RA-01', 'Vulnerabilities in assets are identified, validated, and recorded'], ['ID.RA-02', 'Cyber threat intelligence is received from information sharing forums and sources'], ['ID.RA-03', 'Internal and external threats to the organization are identified and recorded'], ['ID.RA-04', 'Potential impacts and likelihoods of threats exploiting vulnerabilities are identified and recorded'], ['ID.RA-05', 'Threats, vulnerabilities, likelihoods, and impacts are used to understand inherent risk and inform risk response prioritization'], ['ID.RA-06', 'Risk responses are chosen, prioritized, planned, tracked, and communicated'], ['ID.RA-07', 'Changes and exceptions are managed, assessed for risk impact, recorded, and tracked'], ['ID.RA-08', 'Processes for receiving, analyzing, and responding to vulnerability disclosures are established'], ['ID.RA-09', 'The authenticity and integrity of hardware and software are assessed prior to acquisition and use'], ['ID.RA-10', 'Critical suppliers are assessed prior to acquisition']]]]], ['PR', 'Protect', [['PR.AA', 'Identity Management, Authentication, and Access Control', 'Access to physical and logical assets is limited to authorized users, services, and hardware and managed commensurate with the assessed risk of unauthorized access', [['PR.AA-01', 'Identities and credentials for authorized users, services, and hardware are managed by the organization'], ['PR.AA-02', 'Identities are proofed and bound to credentials based on the context of interactions'], ['PR.AA-03', 'Users, services, and hardware are authenticated'], ['PR.AA-04', 'Identity assertions are protected, conveyed, and verified'], ['PR.AA-05', 'Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties'], ['PR.AA-06', 'Physical access to assets is managed, monitored, and enforced commensurate with risk']]], ['PR.AT', 'Awareness and Training', "The organization's personnel are provided with cybersecurity awareness and training so that they can perform their cybersecurity-related tasks", [['PR.AT-01', 'Personnel are provided with awareness and training so that they possess the knowledge and skills to perform general tasks with cybersecurity risks in mind'], ['PR.AT-02', 'Individuals in specialized roles are provided with awareness and training so that they possess the knowledge and skills to perform relevant tasks with cybersecurity risks in mind']]], ['PR.DS', 'Data Security', "Data are managed consistent with the organization's risk strategy to protect the confidentiality, integrity, and availability of information", [['PR.DS-01', 'The confidentiality, integrity, and availability of data-at-rest are protected'], ['PR.DS-02', 'The confidentiality, integrity, and availability of data-in-transit are protected'], ['PR.DS-10', 'The confidentiality, integrity, and availability of data-in-use are protected'], ['PR.DS-11', 'Backups of data are created, protected, maintained, and tested']]], ['PR.IR', 'Technology Infrastructure Resilience', "Security architectures are managed with the organization's risk strategy to protect asset confidentiality, integrity, and availability, and organizational resilience", [['PR.IR-01', 'Networks and environments are protected from unauthorized logical access and usage'], ['PR.IR-02', "The organization's technology assets are protected from environmental threats"], ['PR.IR-03', 'Mechanisms are implemented to achieve resilience requirements in normal and adverse situations'], ['PR.IR-04', 'Adequate resource capacity to ensure availability is maintained']]], ['PR.PS', 'Platform Security', "The hardware, software (e.g., firmware, operating systems, applications), and services of physical and virtual platforms are managed consistent with the organization's risk strategy to protect their confidentiality, integrity, and availability", [['PR.PS-01', 'Configuration management practices are established and applied'], ['PR.PS-02', 'Software is maintained, replaced, and removed commensurate with risk'], ['PR.PS-03', 'Hardware is maintained, replaced, and removed commensurate with risk'], ['PR.PS-04', 'Log records are generated and made available for continuous monitoring'], ['PR.PS-05', 'Installation and execution of unauthorized software are prevented'], ['PR.PS-06', 'Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle']]]]], ['DE', 'Detect', [['DE.AE', 'Adverse Event Analysis', 'Anomalies, indicators of compromise, and other potentially adverse events are analyzed to characterize the events and detect cybersecurity incidents', [['DE.AE-02', 'Potentially adverse events are analyzed to better understand associated activities'], ['DE.AE-03', 'Information is correlated from multiple sources'], ['DE.AE-04', 'The estimated impact and scope of adverse events are understood'], ['DE.AE-06', 'Information on adverse events is provided to authorized staff and tools'], ['DE.AE-07', 'Cyber threat intelligence and other contextual information are integrated into the analysis'], ['DE.AE-08', 'Incidents are declared when adverse events meet the defined incident criteria']]], ['DE.CM', 'Continuous Monitoring', 'Assets are monitored to find anomalies, indicators of compromise, and other potentially adverse events', [['DE.CM-01', 'Networks and network services are monitored to find potentially adverse events'], ['DE.CM-02', 'The physical environment is monitored to find potentially adverse events'], ['DE.CM-03', 'Personnel activity and technology usage are monitored to find potentially adverse events'], ['DE.CM-06', 'External service provider activities and services are monitored to find potentially adverse events'], ['DE.CM-09', 'Computing hardware and software, runtime environments, and their data are monitored to find potentially adverse events']]]]], ['RS', 'Respond', [['RS.AN', 'Incident Analysis', 'Investigations are conducted to ensure effective response and support forensics and recovery activities', [['RS.AN-03', 'Analysis is performed to establish what has taken place during an incident and the root cause of the incident'], ['RS.AN-06', "Actions performed during an investigation are recorded, and the records' integrity and provenance are preserved"], ['RS.AN-07', 'Incident data and metadata are collected, and their integrity and provenance are preserved'], ['RS.AN-08', "An incident's magnitude is estimated and validated"]]], ['RS.CO', 'Incident Response Reporting and Communication', 'Response activities are coordinated with internal and external stakeholders as required by laws, regulations, or policies', [['RS.CO-02', 'Internal and external stakeholders are notified of incidents'], ['RS.CO-03', 'Information is shared with designated internal and external stakeholders']]], ['RS.MA', 'Incident Management', 'Responses to detected cybersecurity incidents are managed', [['RS.MA-01', 'The incident response plan is executed in coordination with relevant third parties once an incident is declared'], ['RS.MA-02', 'Incident reports are triaged and validated'], ['RS.MA-03', 'Incidents are categorized and prioritized'], ['RS.MA-04', 'Incidents are escalated or elevated as needed'], ['RS.MA-05', 'The criteria for initiating incident recovery are applied']]], ['RS.MI', 'Incident Mitigation', 'Activities are performed to prevent expansion of an event and mitigate its effects', [['RS.MI-01', 'Incidents are contained'], ['RS.MI-02', 'Incidents are eradicated']]]]], ['RC', 'Recover', [['RC.CO', 'Incident Recovery Communication', 'Restoration activities are coordinated with internal and external parties', [['RC.CO-03', 'Recovery activities and progress in restoring operational capabilities are communicated to designated internal and external stakeholders'], ['RC.CO-04', 'Public updates on incident recovery are shared using approved methods and messaging']]], ['RC.RP', 'Incident Recovery Plan Execution', 'Restoration activities are performed to ensure operational availability of systems and services affected by cybersecurity incidents', [['RC.RP-01', 'The recovery portion of the incident response plan is executed once initiated from the incident response process'], ['RC.RP-02', 'Recovery actions are selected, scoped, prioritized, and performed'], ['RC.RP-03', 'The integrity of backups and other restoration assets is verified before using them for restoration'], ['RC.RP-04', 'Critical mission functions and cybersecurity risk management are considered to establish post-incident operational norms'], ['RC.RP-05', 'The integrity of restored assets is verified, systems and services are restored, and normal operating status is confirmed'], ['RC.RP-06', 'The end of incident recovery is declared based on criteria, and incident-related documentation is completed']]]]]]

CSMS_REQS = [['ORG 1.1', 'Information security management system (ISMS)', 'Coordinate the IACS SP with the corporate ISMS, or build the management processes into the SP if there is no ISMS.', 'ORG 1', 'Security-related organization and policies', 'SPE 1', 'Organizational security measures'], ['ORG 1.2', 'Background checks', 'Background checks, where feasible and lawful, for everyone needing IACS access (staff, contractors, suppliers, service providers) before access is granted.', 'ORG 1', 'Security-related organization and policies', 'SPE 1', 'Organizational security measures'], ['ORG 1.3', 'Security roles and responsibilities', 'Define security roles and assign them to qualified people.', 'ORG 1', 'Security-related organization and policies', 'SPE 1', 'Organizational security measures'], ['ORG 1.4', 'Security awareness training', 'Formal, regularly updated cybersecurity awareness training for everyone who interacts with the IACS.', 'ORG 1', 'Security-related organization and policies', 'SPE 1', 'Organizational security measures'], ['ORG 1.5', 'Security responsibilities training', 'Role-specific cybersecurity training for people with IACS security duties.', 'ORG 1', 'Security-related organization and policies', 'SPE 1', 'Organizational security measures'], ['ORG 1.6', 'Supply chain security', 'Cybersecurity requirements on product and service suppliers, passed down the supply chain where feasible.', 'ORG 1', 'Security-related organization and policies', 'SPE 1', 'Organizational security measures'], ['ORG 2.1', 'Security risk mitigation', 'Identify, document and mitigate or otherwise manage IACS cyber risk, including setting a tolerable risk level and responding to risk outside it.', 'ORG 2', 'Security assessments and reviews', 'SPE 1', 'Organizational security measures'], ['ORG 2.2', 'Processes for discovery of security anomalies', 'Periodically find and address undocumented or unauthorized components, software, connections and similar anomalies.', 'ORG 2', 'Security assessments and reviews', 'SPE 1', 'Organizational security measures'], ['ORG 2.3', 'Secure development and support', 'Require a secure development lifecycle for systems and components used in the IACS.', 'ORG 2', 'Security assessments and reviews', 'SPE 1', 'Organizational security measures'], ['ORG 2.4', 'SP reviews', 'Periodically review the SP: it is applied, it still meets the security requirements, and it reflects organizational, process and threat changes.', 'ORG 2', 'Security assessments and reviews', 'SPE 1', 'Organizational security measures'], ['ORG 3.1', 'Physical access control', 'Control physical access to facilities, equipment and cabling to meet risk targets.', 'ORG 3', 'Security of physical access', 'SPE 1', 'Organizational security measures'], ['CM 1.1', 'Asset inventory baseline', 'Maintain a lifecycle inventory baseline of devices, hardware, software, protocols and open ports.', 'CM 1', 'Inventory management of IACS hardware, software and network communications', 'SPE 2', 'Configuration management'], ['CM 1.2', 'Infrastructure drawings/documentation', 'Keep current drawings of physical and logical connectivity.', 'CM 1', 'Inventory management of IACS hardware, software and network communications', 'SPE 2', 'Configuration management'], ['CM 1.3', 'Configuration settings', 'Document configuration settings and verify that operation complies with them.', 'CM 1', 'Inventory management of IACS hardware, software and network communications', 'SPE 2', 'Configuration management'], ['CM 1.4', 'Change control', 'Authorize, validate and approve changes to the configuration baseline and drawings, including revisions and patch levels.', 'CM 1', 'Inventory management of IACS hardware, software and network communications', 'SPE 2', 'Configuration management'], ['NET 1.1', 'Segmentation from non-IACS zones', 'Segment the IACS from non-IACS zones, with only the interconnections needed and within tolerable risk.', 'NET 1', 'System segmentation', 'SPE 3', 'Network and communications security'], ['NET 1.2', 'Documentation of zones and network zone interconnections', 'A baseline of zones, conduits and interconnections, their risks, and whether each is trusted or untrusted.', 'NET 1', 'System segmentation', 'SPE 3', 'Network and communications security'], ['NET 1.3', 'Network segmentation from safety systems', 'Protect the safety system network from interference by non-safety networks and devices.', 'NET 1', 'System segmentation', 'SPE 3', 'Network and communications security'], ['NET 1.4', 'Network autonomy', 'The IACS can operate as designed when cut off from external networks (fail-safe, safe shutdown, restricted or normal operation).', 'NET 1', 'System segmentation', 'SPE 3', 'Network and communications security'], ['NET 1.5', 'Network disconnection from external networks', 'Ability to disconnect from external networks against actual or suspected threats.', 'NET 1', 'System segmentation', 'SPE 3', 'Network and communications security'], ['NET 1.6', 'Internal network access control', 'Manage the risk of communications between internal IACS segments against tolerable risk.', 'NET 1', 'System segmentation', 'SPE 3', 'Network and communications security'], ['NET 1.7', 'Network accessible services', 'Protect network services from unauthorized access.', 'NET 1', 'System segmentation', 'SPE 3', 'Network and communications security'], ['NET 1.8', 'User messaging', 'Restrict user-to-user messages on IACS networks from carrying attack payloads (attachments, links, scripts).', 'NET 1', 'System segmentation', 'SPE 3', 'Network and communications security'], ['NET 1.9', 'Network time distribution', 'Distribute and synchronize time securely.', 'NET 1', 'System segmentation', 'SPE 3', 'Network and communications security'], ['NET 2.1', 'Wireless protocols', 'Authorize wireless use and industry-accepted protocols; document the baseline configuration.', 'NET 2', 'Secure wireless access', 'SPE 3', 'Network and communications security'], ['NET 2.2', 'Wireless network segmentation', 'Segment wireless networks from the other IACS segments.', 'NET 2', 'Secure wireless access', 'SPE 3', 'Network and communications security'], ['NET 2.3', 'Wireless properties and addresses', 'Configure wireless properties and addresses to give attackers as little information as possible.', 'NET 2', 'Secure wireless access', 'SPE 3', 'Network and communications security'], ['NET 3.1', 'Remote access applications', 'Use only commonly accepted remote access applications.', 'NET 3', 'Secure remote access', 'SPE 3', 'Network and communications security'], ['NET 3.2', 'Remote access connections', 'Authorize, authenticate, encrypt, document, log and monitor every interactive remote connection.', 'NET 3', 'Secure remote access', 'SPE 3', 'Network and communications security'], ['NET 3.3', 'Remote access termination', 'End interactive remote sessions after a configured inactivity period.', 'NET 3', 'Secure remote access', 'SPE 3', 'Network and communications security'], ['COMP 1.1', 'Component hardening', 'Harden components before use, keep them hardened for life, and document the hardening.', 'COMP 1', 'Components and portable media', 'SPE 4', 'Component security'], ['COMP 1.2', 'Dedicated portable media', 'Approved and disallowed use of portable media.', 'COMP 1', 'Components and portable media', 'SPE 4', 'Component security'], ['COMP 2.1', 'Malware free', 'Verify that components and portable media are free of known malware before use.', 'COMP 2', 'Malware protection', 'SPE 4', 'Component security'], ['COMP 2.2', 'Malware protection', 'Install, run and maintain malware protection where feasible.', 'COMP 2', 'Malware protection', 'SPE 4', 'Component security'], ['COMP 2.3', 'Malware protection software validation and installation', 'Test compatibility, approve and promptly install malware software and signatures.', 'COMP 2', 'Malware protection', 'SPE 4', 'Component security'], ['COMP 3.1', 'Security patch authenticity/integrity', 'Verify patch authenticity and integrity before installation.', 'COMP 3', 'Patch management', 'SPE 4', 'Component security'], ['COMP 3.2', 'Security patch validation and installation', 'Test compatibility, approve and promptly install applicable security patches.', 'COMP 3', 'Patch management', 'SPE 4', 'Component security'], ['COMP 3.3', 'Security patch status', 'Document and maintain the patch status of every component.', 'COMP 3', 'Patch management', 'SPE 4', 'Component security'], ['COMP 3.4', 'Security patching retention of security', "Verify that patching doesn't weaken component security.", 'COMP 3', 'Patch management', 'SPE 4', 'Component security'], ['COMP 3.5', 'Security patch mitigation', "Assess the risk of not patching; if it isn't tolerable, address it and document the resolution.", 'COMP 3', 'Patch management', 'SPE 4', 'Component security'], ['DATA 1.1', 'Data classification', 'Identify and classify IACS data that needs safeguarding.', 'DATA 1', 'Protection of data', 'SPE 5', 'Protection of data'], ['DATA 1.2', 'Data confidentiality', 'Protect confidentiality according to the classification.', 'DATA 1', 'Protection of data', 'SPE 5', 'Protection of data'], ['DATA 1.3', 'Safety system configuration mode', 'Change the safety system configuration only in configuration mode, and enable that mode only when needed.', 'DATA 1', 'Protection of data', 'SPE 5', 'Protection of data'], ['DATA 1.4', 'Data retention policy', 'Retain and purge data across the IACS lifecycle.', 'DATA 1', 'Protection of data', 'SPE 5', 'Protection of data'], ['DATA 1.5', 'Cryptographic mechanisms', 'Use commonly accepted cryptography.', 'DATA 1', 'Protection of data', 'SPE 5', 'Protection of data'], ['DATA 1.6', 'Key management', 'Use, protect and enforce the lifetime of cryptographic keys following accepted industrial and security practice.', 'DATA 1', 'Protection of data', 'SPE 5', 'Protection of data'], ['DATA 1.7', 'Data integrity', 'Protect data integrity at rest and in motion (electronic or physical), based on risk.', 'DATA 1', 'Protection of data', 'SPE 5', 'Protection of data'], ['USER 1.1', 'User identity assignment', 'Assign IACS-specific identifiers, authenticators and roles to humans, software processes and devices.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.2', 'User identity removal', 'Remove or disable identities and access no longer needed.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.3', 'User identity persistence', 'Accounts essential to operations (for example, operator accounts) must not disable themselves automatically.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.4', 'Access rights assignment', 'Assign, review and remove access rights for roles and users.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.5', 'Least privilege', 'Grant only the access a task needs.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.6', 'Software service authentication', 'Identify and authenticate software services before they run.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.7', 'Software services interactive login rights', 'Deny interactive login to software service accounts.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.8', 'Human user authentication', 'Identify and authenticate humans on every interface they can use.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.9', 'Multifactor authentication (MFA)', 'MFA for remote interactive access and for devices in public areas.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.10', 'Mutual authentication', 'Mutual authentication for server applications hosted on IACS devices, including web servers.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.11', 'Password protection', 'Password strength: complexity, lifetime and reuse.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.12', 'Shared and disclosed/compromised passwords', 'Manage shared and compromised passwords.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.13', 'User login display information', 'Show login information that helps users spot fraudulent logins.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.14', 'User login failure displays', 'Limit what failed-login messages reveal.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.15', 'Consecutive login failures', 'Lock out after a set number of failed logins, for a set time or until an administrator unlocks.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.16', 'Session integrity', 'Protect sessions from unauthorized access or change.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.17', 'Concurrent sessions', 'Limit concurrent sessions per interface for each user, process or device.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.18', 'Screen lock', 'Lock screens on request or after inactivity unless that creates greater risk; re-authenticate to unlock.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 1.19', 'Component authentication', 'Identify and authenticate every component connected to the IACS.', 'USER 1', 'Identification and authentication', 'SPE 6', 'User access control'], ['USER 2.1', 'Authorization', 'Enforce assigned access rights.', 'USER 2', 'Authorization and access control', 'SPE 6', 'User access control'], ['USER 2.2', 'Separation of duties', 'Separate duties and minimize privileges.', 'USER 2', 'Authorization and access control', 'SPE 6', 'User access control'], ['USER 2.3', 'Multiple approvals', 'Two or more approvals for actions with serious process impact, unless waiting would cause greater impact.', 'USER 2', 'Authorization and access control', 'SPE 6', 'User access control'], ['USER 2.4', 'Manual elevation of privileges', 'Explicit elevation, including supervisor overrides, for privileged operations.', 'USER 2', 'Authorization and access control', 'SPE 6', 'User access control'], ['EVENT 1.1', 'Event detection', 'Report, log, analyze and respond to detected security events.', 'EVENT 1', 'Event and incident management', 'SPE 7', 'Event and incident management'], ['EVENT 1.2', 'Event reporting', 'Report security events promptly.', 'EVENT 1', 'Event and incident management', 'SPE 7', 'Event and incident management'], ['EVENT 1.3', 'Event reporting interfaces', 'Use commonly accepted interfaces for reporting events.', 'EVENT 1', 'Event and incident management', 'SPE 7', 'Event and incident management'], ['EVENT 1.4', 'Logging', 'Write events to protected logs and keep them long enough.', 'EVENT 1', 'Event and incident management', 'SPE 7', 'Event and incident management'], ['EVENT 1.5', 'Log entries', 'Log content that supports non-repudiation and time-correlated analysis.', 'EVENT 1', 'Event and incident management', 'SPE 7', 'Event and incident management'], ['EVENT 1.6', 'Log access', 'Use commonly accepted interfaces to access logs.', 'EVENT 1', 'Event and incident management', 'SPE 7', 'Event and incident management'], ['EVENT 1.7', 'Event analysis', 'Analyze events promptly to identify and characterize attacks and incidents.', 'EVENT 1', 'Event and incident management', 'SPE 7', 'Event and incident management'], ['EVENT 1.8', 'Incident handling and response', 'Keep an incident evaluation and response process current.', 'EVENT 1', 'Event and incident management', 'SPE 7', 'Event and incident management'], ['EVENT 1.9', 'Vulnerability handling', 'Identify, address and resolve vulnerabilities promptly.', 'EVENT 1', 'Event and incident management', 'SPE 7', 'Event and incident management'], ['AVAIL 1.1', 'Continuity management', 'A current disaster recovery plan, business continuity plan or both, with scenarios and failure handling.', 'AVAIL 1', 'System availability and intended functionality', 'SPE 8', 'System integrity and availability'], ['AVAIL 1.2', 'Resource availability management', 'Protect against power loss, overloads, hardware failure and DoS.', 'AVAIL 1', 'System availability and intended functionality', 'SPE 8', 'System integrity and availability'], ['AVAIL 1.3', 'Failure-state', 'Bring the IACS to a predetermined state when a detected compromise prevents normal operation.', 'AVAIL 1', 'System availability and intended functionality', 'SPE 8', 'System integrity and availability'], ['AVAIL 2.1', 'Backup', 'Back up regularly enough to recover to a stable state.', 'AVAIL 2', 'Backup, restore and archive', 'SPE 8', 'System integrity and availability'], ['AVAIL 2.2', 'Backup non-interference', 'Backups must not disturb normal operation.', 'AVAIL 2', 'Backup, restore and archive', 'SPE 8', 'System integrity and availability'], ['AVAIL 2.3', 'Backup verification', 'Verify backup integrity at completion and periodically afterwards.', 'AVAIL 2', 'Backup, restore and archive', 'SPE 8', 'System integrity and availability'], ['AVAIL 2.4', 'Backup media', 'Handle and store backup media securely (integrity, authenticity, availability, confidentiality).', 'AVAIL 2', 'Backup, restore and archive', 'SPE 8', 'System integrity and availability'], ['AVAIL 2.5', 'Backup restoration', 'Restore promptly from backup to a stable state.', 'AVAIL 2', 'Backup, restore and archive', 'SPE 8', 'System integrity and availability']]

ZCRS = [['ZCR 1.1', 'Identify the SUC perimeter and access points', 'Define the SUC clearly, with its security perimeter and every access point. Use inventories, architecture and network diagrams, and data flows.', 'ZCR 1', 'Identify the SUC', False], ['ZCR 2.1', 'Perform initial cybersecurity risk assessment', 'Assess, or confirm a previous assessment of, the worst-case unmitigated risk from interference with, breach, disruption or disablement of mission-critical IACS operations. Cover impact on HSE, business interruption, production, quality, financial, legal, regulatory and reputation. Use PHA and functional safety assessment results (IEC 61511) for hazardous processes, and threat intelligence (government, ISACs). Usually done with the corporate risk matrix.', 'ZCR 2', 'Initial cybersecurity risk assessment', False], ['ZCR 3.1', 'Establish zones and conduits', 'Group assets into zones and conduits by risk: initial assessment results, criticality, function, physical or logical location, required access, responsible organization. Pay special attention to SIS, wireless, Internet-connected systems, externally managed systems and mobile devices. Purdue (IEC 62264-1) and supplier reference architectures help.', 'ZCR 3', 'Partition the SUC into zones and conduits', False], ['ZCR 3.2', 'Separate business and IACS assets', 'IACS assets go in zones logically or physically separated from business and enterprise assets.', 'ZCR 3', 'Partition the SUC into zones and conduits', False], ['ZCR 3.3', 'Separate safety-related assets', "Safety-related assets go in zones separate from non-safety assets. If they can't be separated, the whole zone is safety-related.", 'ZCR 3', 'Partition the SUC into zones and conduits', False], ['ZCR 3.4', 'Separate temporarily connected devices', 'Put temporarily connected devices (maintenance laptops, USB, portable test gear) in their own zones.', 'ZCR 3', 'Partition the SUC into zones and conduits', True], ['ZCR 3.5', 'Separate wireless devices', 'Put wireless devices in zones separate from wired devices. The access point is usually modeled as the conduit.', 'ZCR 3', 'Partition the SUC into zones and conduits', True], ['ZCR 3.6', 'Separate devices connected via external networks', 'Model remote access and external connections as separate zones.', 'ZCR 3', 'Partition the SUC into zones and conduits', True], ['ZCR 4.1', 'Compare initial risk to tolerable risk', 'If the initial risk exceeds tolerable risk, do a detailed assessment (ZCR 5).', 'ZCR 4', 'Risk comparison', False], ['ZCR 5.1', 'Identify threats', 'Threat source, capability, threat vectors, and the assets affected.', 'ZCR 5', 'Detailed cybersecurity risk assessment', False], ['ZCR 5.2', 'Identify vulnerabilities', 'Vulnerabilities in the zone or conduit, from vulnerability assessments, advisories and similar sources (see ISA-TR84.00.09 Annex C).', 'ZCR 5', 'Detailed cybersecurity risk assessment', False], ['ZCR 5.3', 'Determine consequence and impact', 'Worst-case consequence if the threat succeeds: safety, environment, financial, business interruption and other impacts. Reuse PHA results.', 'ZCR 5', 'Detailed cybersecurity risk assessment', False], ['ZCR 5.4', 'Determine unmitigated likelihood', 'Likelihood without credit for cyber countermeasures. Inherent design features and non-cyber protection layers may be considered. Consequence-only methods are allowed, with likelihood held constant.', 'ZCR 5', 'Detailed cybersecurity risk assessment', False], ['ZCR 5.5', 'Determine unmitigated cybersecurity risk', 'Combine impact and likelihood, usually with a risk matrix.', 'ZCR 5', 'Detailed cybersecurity risk assessment', False], ['ZCR 5.6', 'Determine SL-T', 'Set the SL-T; iterate until the target brings the risk to tolerable.', 'ZCR 5', 'Detailed cybersecurity risk assessment', False], ['ZCR 5.7', 'Compare unmitigated risk with tolerable risk', 'If above tolerable, mitigate, transfer or accept per policy.', 'ZCR 5', 'Detailed cybersecurity risk assessment', False], ['ZCR 5.8', 'Identify and evaluate existing countermeasures', 'Existing technical, administrative and physical countermeasures and their effectiveness (SL-C, SL-A).', 'ZCR 5', 'Detailed cybersecurity risk assessment', False], ['ZCR 5.9', 'Reevaluate likelihood and impact', 'Re-score with credit for the countermeasures.', 'ZCR 5', 'Detailed cybersecurity risk assessment', False], ['ZCR 5.10', 'Determine residual risk', 'Determine the residual risk for each threat scenario.', 'ZCR 5', 'Detailed cybersecurity risk assessment', False], ['ZCR 5.11', 'Compare residual risk with tolerable risk', 'Compare the residual risk with the tolerable risk.', 'ZCR 5', 'Detailed cybersecurity risk assessment', False], ['ZCR 5.12', 'Identify additional cybersecurity countermeasures', 'Where residual risk is above tolerable, add countermeasures (62443-3-3 SRs, re-zoning, cost-effective choices) and iterate.', 'ZCR 5', 'Detailed cybersecurity risk assessment', False], ['ZCR 5.13', 'Document and communicate results', 'Record the results with dates, participants and archived inputs, so the assessment can be repeated and audited.', 'ZCR 5', 'Detailed cybersecurity risk assessment', False], ['ZCR 6.1', 'Cybersecurity requirements specification', 'Create a CRS that records the mandatory security requirements for the SUC.', 'ZCR 6', 'Document cybersecurity requirements, assumptions and constraints', False], ['ZCR 6.2', 'SUC description', 'Name, high-level function, intended users, data and process flows.', 'ZCR 6', 'Document cybersecurity requirements, assumptions and constraints', False], ['ZCR 6.3', 'Zone and conduit drawings', 'Drawings showing every zone and conduit.', 'ZCR 6', 'Document cybersecurity requirements, assumptions and constraints', False], ['ZCR 6.4', 'Zone and conduit characteristics', 'For each zone and conduit, record:  a) identifier b) accountable organization c) logical boundary d) physical boundary e) safety designation f) logical access points g) physical access points h) data flows per access point i) connected zones and conduits j) assets with classification, criticality and business value k) SL-T l) applicable security requirements m) applicable policies n) assumptions and external dependencies', 'ZCR 6', 'Document cybersecurity requirements, assumptions and constraints', False], ['ZCR 6.5', 'Operating environment assumptions', 'Physical and logical environment, site security plans, existing assessments.', 'ZCR 6', 'Document cybersecurity requirements, assumptions and constraints', False], ['ZCR 6.6', 'Threat environment', 'Current and emerging threats, with their intelligence sources.', 'ZCR 6', 'Document cybersecurity requirements, assumptions and constraints', False], ['ZCR 6.7', 'Organizational security policies', 'The policies that apply to the SUC.', 'ZCR 6', 'Document cybersecurity requirements, assumptions and constraints', False], ['ZCR 6.8', 'Tolerable risk', "The asset owner's tolerable risk for the SUC.", 'ZCR 6', 'Document cybersecurity requirements, assumptions and constraints', False], ['ZCR 6.9', 'Regulatory requirements', 'The cybersecurity regulations that apply.', 'ZCR 6', 'Document cybersecurity requirements, assumptions and constraints', False], ['ZCR 7.1', 'Attain asset owner approval', 'The accountable asset owner approves the risk assessment results and the CRS.', 'ZCR 7', 'Asset owner approval', False]]

KPI_CATEGORIES = [['L.1', 'CSMS Performance'], ['L.2', 'Risk Assessment'], ['L.3', 'Security Architecture'], ['L.4', 'Threat Management'], ['L.5', 'Vulnerability Management'], ['L.6', 'Incident Management'], ['L.7', 'Compliance & Audit'], ['L.8', 'Training & Awareness'], ['L.9', 'Supply Chain Security'], ['L.10', 'Operational Effectiveness']]
KPIS = [{'id': 'L.1.1', 'cat': 'L.1', 'name': 'CSMS Policy Compliance Rate', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Units compliant', 'den': 'Total units'}, {'id': 'L.1.2', 'cat': 'L.1', 'name': 'Management Review Completion', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Reviews completed', 'den': 'Scheduled reviews'}, {'id': 'L.1.3', 'cat': 'L.1', 'name': 'Resource Allocation Adequacy', 'unit': '%', 'target': 90, 'dir': 'gte', 'num': 'Actual resources ($)', 'den': 'Required resources ($)'}, {'id': 'L.1.4', 'cat': 'L.1', 'name': 'Budget Execution Rate', 'unit': '%', 'target': 85, 'dir': 'gte', 'num': 'Actual expenditure ($)', 'den': 'Approved budget ($)'}, {'id': 'L.1.5', 'cat': 'L.1', 'name': 'Roles & Responsibilities Coverage', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Filled positions', 'den': 'Required positions'}, {'id': 'L.2.1', 'cat': 'L.2', 'name': 'ICSA Completion Rate', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Systems with ICSA', 'den': 'Total systems'}, {'id': 'L.2.2', 'cat': 'L.2', 'name': 'DCRA Completion Rate', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'High-risk w/ DCRA', 'den': 'Total high-risk'}, {'id': 'L.2.3', 'cat': 'L.2', 'name': 'Risk Assessment Currency', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Current assessments', 'den': 'Total required'}, {'id': 'L.2.4', 'cat': 'L.2', 'name': 'Risk Mitigation Rate', 'unit': '%', 'target': 95, 'dir': 'gte', 'num': 'Risks mitigated', 'den': 'Total risks'}, {'id': 'L.2.5', 'cat': 'L.2', 'name': 'Residual Risk Documentation', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Documented accepted', 'den': 'Total accepted'}, {'id': 'L.2.6', 'cat': 'L.2', 'name': 'HCE Coverage Rate', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'HCEs analyzed', 'den': 'Total HCEs'}, {'id': 'L.3.1', 'cat': 'L.3', 'name': 'Zone/Conduit Doc Completeness', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Documented zones', 'den': 'Total zones'}, {'id': 'L.3.2', 'cat': 'L.3', 'name': 'SL-T Achievement Rate', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Zones SL-A>=SL-T', 'den': 'Total zones w/ SL-T'}, {'id': 'L.3.3', 'cat': 'L.3', 'name': 'Network Segmentation Verification', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Verified boundaries', 'den': 'Total boundaries'}, {'id': 'L.3.4', 'cat': 'L.3', 'name': 'Defense-in-Depth Coverage', 'unit': '%', 'target': 90, 'dir': 'gte', 'num': 'Implemented layers', 'den': 'Required layers'}, {'id': 'L.3.5', 'cat': 'L.3', 'name': 'Architecture Review Currency', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Current docs', 'den': 'Total arch docs'}, {'id': 'L.4.1', 'cat': 'L.4', 'name': 'Threat Intel Integration Rate', 'unit': '%', 'target': 80, 'dir': 'gte', 'num': 'Active sources', 'den': 'Relevant sources'}, {'id': 'L.4.2', 'cat': 'L.4', 'name': 'Threat Assessment Update Freq', 'unit': '%', 'target': 90, 'dir': 'gte', 'num': 'Updated within SLA', 'den': 'Updates required'}, {'id': 'L.4.3', 'cat': 'L.4', 'name': 'Attack Surface Reduction', 'unit': '%', 'target': 20, 'dir': 'gte', 'num': 'Items eliminated', 'den': 'Baseline items'}, {'id': 'L.4.4', 'cat': 'L.4', 'name': 'ATT&CK ICS Coverage Rate', 'unit': '%', 'target': 70, 'dir': 'gte', 'num': 'Techniques covered', 'den': 'Applicable techniques'}, {'id': 'L.5.1', 'cat': 'L.5', 'name': 'Vulnerability Identification Rate', 'unit': '%', 'target': 95, 'dir': 'gte', 'num': 'Systems assessed', 'den': 'Total systems'}, {'id': 'L.5.2', 'cat': 'L.5', 'name': 'Critical Vuln Remediation Rate', 'unit': '%', 'target': 95, 'dir': 'gte', 'num': 'Critical fixed in SLA', 'den': 'Total critical'}, {'id': 'L.5.3', 'cat': 'L.5', 'name': 'High Vuln Remediation Rate', 'unit': '%', 'target': 90, 'dir': 'gte', 'num': 'High fixed in SLA', 'den': 'Total high'}, {'id': 'L.5.4', 'cat': 'L.5', 'name': 'Med/Low Vuln Remediation Rate', 'unit': '%', 'target': 85, 'dir': 'gte', 'num': 'Med/Low fixed in SLA', 'den': 'Total med/low'}, {'id': 'L.5.5', 'cat': 'L.5', 'name': 'MTTR - Critical', 'unit': 'hrs', 'target': 72, 'dir': 'lte', 'num': 'Sum remediation hrs', 'den': 'Count critical vulns'}, {'id': 'L.5.6', 'cat': 'L.5', 'name': 'MTTR - All Severities', 'unit': 'days', 'target': 30, 'dir': 'lte', 'num': 'Sum remediation days', 'den': 'Count all vulns'}, {'id': 'L.5.7', 'cat': 'L.5', 'name': 'Patch Currency Rate', 'unit': '%', 'target': 85, 'dir': 'gte', 'num': 'Patched systems', 'den': 'Total systems'}, {'id': 'L.5.8', 'cat': 'L.5', 'name': 'Compensating Control Coverage', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Unpatched w/ controls', 'den': 'Total unpatched'}, {'id': 'L.6.1', 'cat': 'L.6', 'name': 'Mean Time to Detect (MTTD)', 'unit': 'hrs', 'target': 24, 'dir': 'lte', 'num': 'Sum detection hrs', 'den': 'Count events'}, {'id': 'L.6.2', 'cat': 'L.6', 'name': 'Mean Time to Respond (MTTR-I)', 'unit': 'hrs', 'target': 4, 'dir': 'lte', 'num': 'Sum response hrs', 'den': 'Count incidents'}, {'id': 'L.6.3', 'cat': 'L.6', 'name': 'Mean Time to Recover (MTTR-R)', 'unit': 'hrs', 'target': 48, 'dir': 'lte', 'num': 'Sum recovery hrs', 'den': 'Count incidents'}, {'id': 'L.6.4', 'cat': 'L.6', 'name': 'IR Plan Test Completion Rate', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Drills completed', 'den': 'Drills scheduled'}, {'id': 'L.6.5', 'cat': 'L.6', 'name': 'Incident Recurrence Rate', 'unit': '%', 'target': 10, 'dir': 'lte', 'num': 'Recurring incidents', 'den': 'Total incidents'}, {'id': 'L.6.6', 'cat': 'L.6', 'name': 'Lessons Learned Implementation', 'unit': '%', 'target': 90, 'dir': 'gte', 'num': 'Implemented recs', 'den': 'Total recs'}, {'id': 'L.7.1', 'cat': 'L.7', 'name': 'Security Policy Compliance Rate', 'unit': '%', 'target': 95, 'dir': 'gte', 'num': 'Compliant systems', 'den': 'Total assessed'}, {'id': 'L.7.2', 'cat': 'L.7', 'name': 'Audit Finding Closure Rate', 'unit': '%', 'target': 90, 'dir': 'gte', 'num': 'Findings closed in SLA', 'den': 'Total findings'}, {'id': 'L.7.3', 'cat': 'L.7', 'name': 'Regulatory Compliance Rate', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Requirements met', 'den': 'Total requirements'}, {'id': 'L.7.4', 'cat': 'L.7', 'name': 'Config Baseline Compliance', 'unit': '%', 'target': 90, 'dir': 'gte', 'num': 'Systems on baseline', 'den': 'Total baselined'}, {'id': 'L.7.5', 'cat': 'L.7', 'name': 'Access Control Compliance Rate', 'unit': '%', 'target': 95, 'dir': 'gte', 'num': 'Compliant accounts', 'den': 'Total reviewed'}, {'id': 'L.8.1', 'cat': 'L.8', 'name': 'Security Training Completion Rate', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Personnel trained', 'den': 'Personnel required'}, {'id': 'L.8.2', 'cat': 'L.8', 'name': 'Role-Based Training Coverage', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Roles with training', 'den': 'Roles requiring'}, {'id': 'L.8.3', 'cat': 'L.8', 'name': 'Awareness Assessment Score', 'unit': '%', 'target': 80, 'dir': 'gte', 'num': 'Sum scores', 'den': 'Assessments taken'}, {'id': 'L.8.4', 'cat': 'L.8', 'name': 'Social Engineering Performance', 'unit': '%', 'target': 85, 'dir': 'gte', 'num': 'Reported simulation', 'den': 'Received simulation'}, {'id': 'L.9.1', 'cat': 'L.9', 'name': 'Vendor Security Assessment', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Vendors assessed', 'den': 'Critical vendors'}, {'id': 'L.9.2', 'cat': 'L.9', 'name': 'Supply Chain Monitoring Coverage', 'unit': '%', 'target': 80, 'dir': 'gte', 'num': 'Components monitored', 'den': 'Total components'}, {'id': 'L.9.3', 'cat': 'L.9', 'name': 'Third-Party Access Compliance', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Compliant sessions', 'den': 'Total sessions'}, {'id': 'L.9.4', 'cat': 'L.9', 'name': 'SBOM Coverage Rate', 'unit': '%', 'target': 75, 'dir': 'gte', 'num': 'Components w/ SBOM', 'den': 'Total deployed'}, {'id': 'L.10.1', 'cat': 'L.10', 'name': 'Backup & Recovery Test Success', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Tested systems', 'den': 'Systems req backup'}, {'id': 'L.10.2', 'cat': 'L.10', 'name': 'Security-Related Availability', 'unit': '%', 'target': 99.5, 'dir': 'gte', 'num': 'Uptime hrs', 'den': 'Total hrs'}, {'id': 'L.10.3', 'cat': 'L.10', 'name': 'Change Mgmt Security Review', 'unit': '%', 'target': 100, 'dir': 'gte', 'num': 'Changes reviewed', 'den': 'Total changes'}, {'id': 'L.10.4', 'cat': 'L.10', 'name': 'POA&M Closure Rate', 'unit': '%', 'target': 85, 'dir': 'gte', 'num': 'Closed on time', 'den': 'Total due'}, {'id': 'L.10.5', 'cat': 'L.10', 'name': 'POA&M Aging (Avg Days)', 'unit': 'days', 'target': 60, 'dir': 'lte', 'num': 'Sum days open', 'den': 'Open items'}, {'id': 'L.10.6', 'cat': 'L.10', 'name': 'Security Monitoring Coverage', 'unit': '%', 'target': 90, 'dir': 'gte', 'num': 'Monitored systems', 'den': 'Total systems'}, {'id': 'L.10.7', 'cat': 'L.10', 'name': 'Control Effectiveness Score', 'unit': '%', 'target': 85, 'dir': 'gte', 'num': 'Controls effective', 'den': 'Controls tested'}]

CMMI_DOMAINS = [['D01', 'Security Program, Risk Management & Governance', 'roles, responsibilities, standards e.g. ISA/IEC 62443, policies, procedures etc'], ['D02', 'Asset Inventory', ''], ['D03', 'Configuration Management & Change Control', ''], ['D04', 'Network Security & Architecture', ''], ['D05', 'Access Control', 'all of it physical, logical, personnel management etc etc'], ['D06', 'Third Party & Supply Chain Risk Management', ''], ['D07', 'Insider Threat Program', 'Is there a defined insider threat program with roles, responsibilities, policies, procedures, reporting, chain of command etcetera?'], ['D08', 'RF & Wireless Security', 'e.g. wireless, cellular, other frequency bands, Bluetooth, Zigbee, zWave, WirelessHART etc'], ['D09', 'Portable, Mobile & Peripheral Devices', 'e.g. laptops, tablets, USB etc'], ['D10', 'Systems Security Engineering', 'e.g. secure by design of control systems, products systems, secure coding for PLC logic languages as well as traditional programming languages, acceptance testing, functional feature requirements (ISA/IEC 62443 3-3 and 4-2) etc'], ['D11', 'Business Continuity', 'e.g. COOP, DRP, backups, playbooks etc'], ['D12', 'Incident Response, OT SOC & Threat Hunting', ''], ['D13', 'Security Assessments', 'e.g. all threats all hazards, red teaming, pentesting, consequence based PHA/HAZOP etc'], ['D14', 'Safety', 'especially integration with security assessments and systems security engineering etc'], ['D15', 'ICS specific awareness & training', 'e.g. ISA/IEC 62443, ISA84, SANS ICS GICSP, DHS ICS-CERT/INL 301 etc']]
CMMI_LEVELS = [['N/A', 'Not Applicable', 'Process does not apply'], ['0', 'No Action', 'No Action taken for ICS OT to date'], ['1', 'Initial', 'Processes unpredictable, poorly controlled and reactive'], ['2', 'Managed', 'Processes characterized for projects and is often reactive'], ['3', 'Defined', 'Process Characterized for the Organization and is Proactive.'], ['4', 'Quantitatively Managed', 'Processes measured and controlled'], ['5', 'Optimizing', 'Focus on process improvement']]
BP_MLS = ['ML0 - No Achievements for Best Practice', 'ML 1 - Practice Being performed but ad hoc', 'ML 2 - Practice is documented. Stakeholders indentified and involved. Adequate resources provided to support the practice. Standards and guidelines are identified to guide implementation of the practice.', 'ML 3 - Activities are guided by organizational directives, policies, governance. Compliance requirements for identified standards and guidelines are defined. Activities are periodically reviewed for conformance to policies. Roles and Responsibilities are defined and assigned to personnel. Personnel have adequate skills and training to perform roles and responsibilities.']
BP_PRACTICES = [['BP01', 'Operational Resilience and Business Continuity', 'Seek out trained individuals or resources from your sector peers and trade organizations that can help you with conducting a business impact analysis. Then seek resources to help implement and enforce in your contracts that backup, recovery, exercises, testing and redundancy be built into your assets and operations. Leverage open source tools and public resources from organizations like NIST. NIST SP 800-34 and other sources have templates that can be leveraged to help even small organizations know what areas they should consider and how they should go about doing it.'], ['BP02', 'Governance, Risk and Security Program Management', 'For industrial control systems (ICS), automation, and operational technology (OT) in general (includes SCADA, DCS, PCS, PLCs, HMIs etc) there is a need for organizations to designate in writing a person responsible for ICS security and critical infrastructure operational resilience. Often this role is best filled by someone with an operations and ICS background who has also been trained in ICS specific security tactic, techniques and procedures. This role should also work with the CISO and CSO collaboratively for ICS security. An ICS security council and change or configuration control board (CCB) should be created where these folks meet monthly to hash out and make execution decisions on issues related to ICS and dependent operations.'], ['BP03', 'Asset and Inventory Management', 'You cannot protect what you do not know you have. You cannot protect what you know you have if you don’t collect or require by contract the collection, maintenance and documentation of ports, protocols, services, real-time OS, OS, firmware, interfaces etc. Leverage tools and ICS trained and experienced individuals to help you keep up with an inventory. Tag assets by name, type, operational business unit, site location etc.'], ['BP04', 'Insider Threat and Personnel Security Program', 'Nation states and terrorist are not the only issue. Sometimes your trusted integrator will make mistakes on your assets in the field and not fix it, know it was broken or tell you about it if they did. You also have former employees you should pay attention to. Third-parties and employees can and have caused more ICS and operational resilience impact than nation states have combined in many cases. Do not overlook all threat sources.'], ['BP05', 'Configuration Management and Patch Management', 'ICS and operational infrastructure is not IT. Do not patch, scan, fix in ICS. Instead by contract and by procedure and policy create at least quarterly maintenance windows, a spare parts inventory, and a test lab and jump kit culture so that patches, drivers, updates, retrofits and other changes can be simulated, tested and scoped prior to a phased zone by zone implementation in production operations. This is very important for ICS. Leverage virtualization and simulation tools as much as possible.'], ['BP06', 'Vulnerability, Risk, Threat Assessments and Penetration Tests', 'At least annually but especially after mergers, acquisitions, divestments or major new greenfield projects or even major brownfield retrofits you should do at a minimum a vulnerability assessment and at best a full risk, threat, consequence, and impact assessment plus a penetration test for ICS and dependent operations. Call in ICS focused security professionals to help you do this on all Commissioning, Factory Acceptance Test (FAT), Site Acceptance Test (SAT), annual exercises and annual assessments.'], ['BP07', 'Network Management and Security', 'ISA/IEC 62443 security zones and conduits is not just a buzzword it is something you must implement in ICS environments. You should always have DMZs with separate domains and zero trust between domains with shared data services locked in the DMZ as needed to avoid direct two-way communication between safety, primary ICS and any other system outside of ICS (e.g. IT, internet and third-party connections). Always enforce this in all designs and all contracts.'], ['BP08', 'Incident Response, Analysis and Monitoring', 'For ICS leverage the US Cyber Command Advanced Control Systems Tactics, Techniques and Procedures (ACI TTP) for ICS, ICS-CERT recommended practices, NIST SP 800-61, ISA/IEC 62443 and SANS Incident Handlers Handbook to create an ICS specific Incident response program with policies, procedures and guides that define what an event is, when an event becomes an incident, chain of command, chain of custody, chain of communication both internal and external to ICS operations and the approved tools, roles, responsibilities, tactics and techniques. Ensure ICS focuses on ICS devices and protocols.'], ['BP09', 'Security Requirements based Contract/Procurement and Supply Chain Management', 'Your third-parties and where you shop is your weakest link. Ensure all technical specifications sections of all contracts and agreements list out the specific security controls you want to implement from NIST SP 800-82, ISA/IEC 62443, NERC CIP and other critical infrastructure and ICS focused security standards, best practices and regulations. Also ensure controls from the NIST SP 800-161 for Supply Chain Risk Management are implemented within all contracts and agreements as well as organizational practices, procedures, cultural processes and policies.'], ['BP10', 'Systems Security Engineering', 'Secure system design, testing and validation, acceptance testing, commissioning and continuous lifecycle checkups is the best way to ensure your ICS assets arrive secure by design and remain secure by design until they are properly decommissioned. Ensure controls from NIST SP 800-160 for Systems Security Engineering is implemented in all processes, procedures and contract agreements.']]
BP_COVERAGE = [['A', 'Fully implemented the maturity level across the organization for all ICS assets and peripheral assets impacting or communicating with ICS assets'], ['B', 'Fully Implemented the maturity level across most of the ICS assets and peripheral assets impacting or communicating with ICS assets'], ['C', 'Fully Implemented the maturity level across some of the ICS assets and peripheral assets impacting or communicating with ICS assets'], ['D', 'partially implemented or initiated the maturity level across at least one ICS asset and at least one peripheral asset impacting or communicating with at least one ICS asset'], ['F', 'No implementation of maturity level for any ICS asset']]

# NIST SP 800-53 Rev. 5.2.0 moderate baseline as tailored by the NIST SP 800-82 Rev. 3 OT overlay (Appendix F):
#   [control, title, family, OT addition, OT discussion]; and NIST SP 800-171 Rev. 3 (1.1.0) requirements. Public domain NIST text.
SSP_53_FAMILIES = {'AC': 'Access Control', 'AT': 'Awareness and Training', 'AU': 'Audit and Accountability', 'CA': 'Assessment, Authorization, and Monitoring', 'CM': 'Configuration Management', 'CP': 'Contingency Planning', 'IA': 'Identification and Authentication', 'IR': 'Incident Response', 'MA': 'Maintenance', 'MP': 'Media Protection', 'PE': 'Physical and Environmental Protection', 'PL': 'Planning', 'PM': 'Program Management', 'PS': 'Personnel Security', 'PT': 'Personally Identifiable Information Processing and Transparency', 'RA': 'Risk Assessment', 'SA': 'System and Services Acquisition', 'SC': 'System and Communications Protection', 'SI': 'System and Information Integrity', 'SR': 'Supply Chain Risk Management'}
SSP_53_OT_MOD = [['AC-01', 'Policy and Procedures', 'AC', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems. OT access by vendors and maintenance staff can occur over a large facility footprint or geographic area and into unobserved spaces, such as mechanical or electrical rooms, ceilings, floors, field substations, switch and valve vaults, and pump stations.'], ['AC-02', 'Account Management', 'AC', '', 'In OT systems, physical security, personnel security, intrusion detection, or auditing measures may support this control objective.'], ['AC-02(01)', 'Automated System Account Management', 'AC', '', 'No OT discussion for this control.'], ['AC-02(02)', 'Automated Temporary and Emergency Account Management', 'AC', '', 'When the OT (e.g., field devices) cannot support temporary or emergency accounts, this enhancement does not apply. Example compensating controls include employing nonautomated mechanisms or procedures.'], ['AC-02(03)', 'Disable Accounts', 'AC', '', 'No OT discussion for this control.'], ['AC-02(04)', 'Automated Audit Actions', 'AC', '', 'No OT discussion for this control.'], ['AC-02(05)', 'Inactivity Logout', 'AC', '', 'This control enhancement defines situations or timeframes in which users log out of accounts in the policy. Automatic enforcement is not addressed by this control enhancement. Organizations determine whether this control enhancement is appropriate for the mission and/or functions of the OT system and define the timeframe or scenarios. If no timeframe or scenarios apply, the organization-defined parameter reflects as much.'], ['AC-02(13)', 'Disable Accounts for High-risk Individuals', 'AC', '', 'Close coordination occurs between OT, HR, IT, and physical security personnel to ensure the timely removal of high-risk individuals.'], ['AC-03', 'Access Enforcement', 'AC', '', 'The organization ensures that access enforcement mechanisms do not adversely impact the operational performance of the OT. Example compensating controls include encapsulation. The policy for logical access control to non-addressable and non-routable system resources and the associated information is made explicit. Access control mechanisms include hardware, firmware, and software that control the device or have device access, such as device drivers and communications controllers. Physical access control may serve as a compensating control for logical access control. However, it may not provide sufficient granularity when users require access to different functions.'], ['AC-04', 'Information Flow Enforcement', 'AC', '', 'Information flow policy may be achieved using a combination of logical and physical flow restriction techniques. The inspection of message content may enforce information flow policy. For example, industrial OT protocols may be restricted using inbound and outbound traffic rules on a network control device between OT and IT networks. For non-routable communication, such as serial connections, devices may be configured to limit commands to and from specific tags within the OT device. The information flow policy may be supported by labeling or coloring physical connectors to aid in connecting networks. Devices that do not have a business need to communicate should not be connected (i.e., air gapped).'], ['AC-05', 'Separation of Duties', 'AC', '', 'Example compensating controls include providing increased personnel security and auditing. The organization carefully considers the appropriateness of a single individual performing multiple critical roles.'], ['AC-06', 'Least Privilege', 'AC', '', 'Example compensating controls include providing increased personnel security and auditing. The organization carefully considers the appropriateness of a single individual having multiple critical privileges. System privilege models may be tailored to enforce integrity and availability (e.g., lower privileges include read access, and higher privileges include write access).'], ['AC-06(01)', 'Authorize Access to Security Functions', 'AC', '', 'When OT components (e.g., PLCs) cannot support the logging of privileged functions, other system components within the authorization boundary may be used (e.g., engineering workstations or physical access monitoring).'], ['AC-06(02)', 'Non-privileged Access for Nonsecurity Functions', 'AC', '', 'When OT components (e.g., PLCs) cannot support the logging of privileged functions, other system components within the authorization boundary may be used (e.g., engineering workstations or physical access monitoring).'], ['AC-06(05)', 'Privileged Accounts', 'AC', '', 'When OT components (e.g., PLCs) cannot support the logging of privileged functions, other system components within the authorization boundary may be used (e.g., engineering workstations or physical access monitoring).'], ['AC-06(07)', 'Review of User Privileges', 'AC', '', 'No OT Discussion for this control.'], ['AC-06(09)', 'Log Use of Privileged Functions', 'AC', '', 'When OT components (e.g., PLCs) cannot support the logging of privileged functions, other system components within the authorization boundary may be used (e.g., engineering workstations or physical access monitoring).'], ['AC-06(10)', 'Prohibit Non-privileged Users from Executing Privileged Functions', 'AC', '', 'Example compensating controls include enhanced auditing.'], ['AC-07', 'Unsuccessful Logon Attempts', 'AC', '', 'Many OT systems remain in continuous operation, and operators remain logged onto the system at all times. A “log-over” capability may be employed. Example compensating controls include logging or recording all unsuccessful logon attempts and alerting OT security personnel through alarms or other means when the number of organization-defined consecutive invalid access attempts is exceeded. Unsuccessful logon attempt limits are enforced for accounts (e.g., administrator) or systems (e.g., engineering workstations) that are not required for continuous operation.'], ['AC-08', 'System Use Notification', 'AC', '', 'Many OT systems must remain in continuous operation, and system use notification may not be supported or effective. Example compensating controls include posting physical notices in OT facilities or providing recurring training on system use prior to permitting access.'], ['AC-11', 'Device Lock', 'AC', '', 'This control assumes a staffed environment where users interact with system displays. This control may be tailored appropriately where systems do not have displays configured, systems are placed in an access-controlled facility or locked enclosure, or immediate operator response is required in emergency situations. Example compensating controls include locating the display in an area with physical access controls that limit access to individuals with permission and need-to-know for the displayed information.'], ['AC-11(01)', 'Pattern-hiding Displays', 'AC', '', 'Physical protection may be employed to prevent access to a display or the attachment of a display. When the OT cannot conceal displayed information, the organization employs nonautomated mechanisms or procedures as compensating controls in accordance with the general tailoring guidance.'], ['AC-12', 'Session Termination', 'AC', '', 'Example compensating controls include providing increased auditing measures or limiting remote access privileges to key personnel.'], ['AC-14', 'Permitted Actions Without Identification or Authentication', 'AC', '', 'No OT Discussion for this control.'], ['AC-17', 'Remote Access', 'AC', '', 'When the OT cannot implement any or all of the components of this control, the organization employs other mechanisms or procedures as compensating controls in accordance with the general tailoring guidance.'], ['AC-17(01)', 'Monitoring and Control', 'AC', '', 'Example compensating controls include employing nonautomated mechanisms or procedures as compensating controls. Compensating controls could include limiting remote access to a specified period of time or placing a call from the OT site to the authenticated remote entity.'], ['AC-17(02)', 'Protection of Confidentiality and Integrity Using Encryption', 'AC', '', 'Encryption-based technologies should be used to support the confidentiality and integrity of remote access sessions. While OT devices often lack the ability to support modern encryption, additional devices (e.g., VPNs) can be added to support these features. This control should not be confused with SC-8 – Transmission Confidentiality and Integrity, which discusses confidentiality and integrity requirements for general communications, including between OT devices.'], ['AC-17(03)', 'Managed Access Control Points', 'AC', '', 'Example compensating controls include connection- specific manual authentication of the remote entity.'], ['AC-17(04)', 'Privileged Commands and Access', 'AC', '', 'No OT Discussion for this control.'], ['AC-17(09)', 'Disconnect or Disable Access', 'AC', 'OT addition', 'Implementation of the remote access disconnect should not impact OT operations. OT personnel should be trained on how to use the remote access disconnect.'], ['AC-17(10)', 'Authenticate Remote Commands', 'AC', 'OT addition', 'No OT Discussion for this control.'], ['AC-18', 'Wireless Access', 'AC', '', 'When OT cannot implement any or all of the components of this control, the organization employs other mechanisms or procedures as compensating controls in accordance with the general tailoring guidance.'], ['AC-18(01)', 'Authentication and Encryption', 'AC', '', 'The implementation of authentication and encryption is driven by the OT environment. If devices and users cannot all be authenticated and encrypted due to operational or technology constraints, compensating controls include providing increased auditing for wireless access, limiting wireless access privileges to key personnel, or using AC-18 (5) to reduce the boundary of wireless access.'], ['AC-18(03)', 'Disable Wireless Networking', 'AC', '', 'No OT Discussion for this control.'], ['AC-19', 'Access Control for Mobile Devices', 'AC', '', 'No OT Discussion for this control.'], ['AC-19(05)', 'Full Device or Container-based Encryption', 'AC', '', ''], ['AC-20', 'Use of External Systems', 'AC', '', 'Organizations refine the definition of “external” to reflect lines of authority and responsibility, the granularity of an organization entity, and their relationships. An organization may consider a system to be external if that system performs different functions, implements different policies, falls under different management authorities, or does not provide sufficient visibility into the implementation of controls to allow the establishment of a satisfactory trust relationship. For example, an OT system and a business data processing system may be considered external to each other depending on the organization’s system boundaries. Access to an OT for support by a business partner, such as a vendor or support contractor, is another common example. The definition and trustworthiness of external systems is reexamined with respect to OT functions, purposes, technology, and limitations to establish a clearly documented technical or business case for use and an acceptance of the risk inherent in the use of an external system.'], ['AC-20(01)', 'Limits on Authorized Use', 'AC', '', 'No OT Discussion for this control.'], ['AC-20(02)', 'Portable Storage Devices — Restricted Use', 'AC', '', 'No OT Discussion for this control.'], ['AC-21', 'Information Sharing', 'AC', '', 'No OT Discussion for this control.'], ['AC-22', 'Publicly Accessible Content', 'AC', '', 'Generally, public access to OT systems is not permitted. Select information may be transferred to a publicly accessible system, possibly with added controls. The organization should review what information is being made accessible prior to publication.'], ['AT-01', 'Policy and Procedures', 'AT', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['AT-02', 'Literacy Training and Awareness', 'AT', '', 'Security awareness training includes initial and periodic review of OT-specific policies, standard operating procedures, security trends, and vulnerabilities. The OT security awareness program is consistent with the requirements of the security awareness and training policy established by the organization.'], ['AT-02(02)', 'Insider Threat', 'AT', '', 'No OT Discussion for this control.'], ['AT-02(03)', 'Social Engineering and Mining', 'AT', '', 'No OT Discussion for this control.'], ['AT-02(04)', 'Suspicious Communications and Anomalous System Behavior', 'AT', 'OT addition', 'Identify and communicate suspicious and anomalous behaviors within the OT environment. Some examples of OT suspicious or anomalous behavior may include a PLC still in programming mode when it is expected to be in run mode, process trips with an undetermined root cause, malware on an HMI, unexpected mouse movement, or process changes that are not being performed by the operator.'], ['AT-03', 'Role-based Training', 'AT', '', 'Security training includes initial and periodic review of OT-specific policies, standard operating procedures, security trends, and vulnerabilities. The OT security training program is consistent with the requirements of the security awareness and training policy established by the organization. The training may be customized for specific OT roles, which could include operators, maintainers, engineers, supervisors, and administrators.'], ['AT-04', 'Training Records', 'AT', '', 'No OT Discussion for this control.'], ['AU-01', 'Policy and Procedures', 'AU', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['AU-02', 'Event Logging', 'AU', '', 'Organizations may want to include relevant OT events (e.g., alerts, alarms, configuration and status changes, operator actions) in their event logging, which may be designated as audit events.'], ['AU-03', 'Content of Audit Records', 'AU', '', 'No OT Discussion for this control.'], ['AU-03(01)', 'Additional Audit Information', 'AU', '', ''], ['AU-04', 'Audit Log Storage Capacity', 'AU', '', 'No OT Discussion for this control.'], ['AU-04(01)', 'Transfer to Alternate Storage', 'AU', 'OT addition', ''], ['AU-05', 'Response to Audit Logging Process Failures', 'AU', '', 'No OT Discussion for this control.'], ['AU-06', 'Audit Record Review, Analysis, and Reporting', 'AU', '', 'No OT Discussion for this control.'], ['AU-06(01)', 'Automated Process Integration', 'AU', '', 'Example compensating controls include manual mechanisms or procedures. For devices where audit records cannot be feasibly collected, periodic manual review may be necessary.'], ['AU-06(03)', 'Correlate Audit Record Repositories', 'AU', '', 'No OT Discussion for this control.'], ['AU-07', 'Audit Record Reduction and Report Generation', 'AU', '', 'No OT Discussion for this control.'], ['AU-07(01)', 'Automatic Processing', 'AU', '', ''], ['AU-08', 'Time Stamps', 'AU', '', 'Example compensating controls include using a separate system designated as an authoritative time source. See related control SC-45.'], ['AU-09', 'Protection of Audit Information', 'AU', '', 'No OT Discussion for this control.'], ['AU-09(04)', 'Access by Subset of Privileged Users', 'AU', '', ''], ['AU-11', 'Audit Record Retention', 'AU', '', 'No OT Discussion for this control.'], ['AU-12', 'Audit Record Generation', 'AU', '', 'No OT Discussion for this control.'], ['CA-01', 'Policy and Procedures', 'CA', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['CA-02', 'Control Assessments', 'CA', '', 'Assessments are performed and documented by qualified assessors (i.e., experienced in assessing OT) authorized by the organization. The individual or group conducting the assessment fully understands the organizational information security policies and procedures, the OT security policies and procedures, and the specific health, safety, and environmental risks associated with a particular facility and/or process. The organization ensures that the assessment does not affect system operation or result in unintentional system modification. If assessment activities must be performed on the production OT, it may need to be taken offline before an assessment can be conducted, or the assessment should be scheduled to occur during planned OT outages whenever possible.'], ['CA-02(01)', 'Independent Assessors', 'CA', '', 'No OT Discussion on this control.'], ['CA-03', 'Information Exchange', 'CA', '', 'Organizations perform risk-benefit analysis to determine whether an OT should be connected to other systems. The authorizing official (AO) fully understands the organizational information security policies and procedures; the OT security policies and procedures; the risks to organizational operations and assets, individuals, other organizations, and the Nation associated with the connection to other systems; the individuals and organizations that operate and maintain the systems, including maintenance contractors or service providers; and the specific health, safety, and environmental risks associated with a particular interconnection. Connections from the OT environment to other security zones may cross the authorization boundary such that two different authorizing officials may be required to approve the connection. Decisions to accept risk are documented.'], ['CA-05', 'Plan of Action and Milestones', 'CA', '', 'Corrective actions identified in assessments may not be immediately actionable in an OT environment. Therefore, short-term mitigations may be implemented to reduce risk as part of the gap closure plan or plan of action and milestones.'], ['CA-06', 'Authorization', 'CA', '', 'No OT Discussion for this control.'], ['CA-07', 'Continuous Monitoring', 'CA', '', 'Continuous monitoring programs for OT are designed, documented, and implemented with input from OT personnel. The organization ensures that continuous monitoring does not interfere with OT functions. The individual or group designing and conducting the continuous monitoring for the OT systems implements a monitoring program that is consistent with the organizational information security policies and procedures, the OT security policies and procedures, and the specific health, safety, and environmental risks associated with a particular facility and/or process. Continuous monitoring can be automated or manual at a frequency sufficient to support risk-based decisions. For example, the organization may monitor event logs manually on a specified frequency less often for lower-risk, isolated systems than for higher-risk, networked systems.'], ['CA-07(01)', 'Independent Assessment', 'CA', '', 'No OT Discussion for this control.'], ['CA-07(04)', 'Risk Monitoring', 'CA', '', 'No OT Discussion for this control.'], ['CA-09', 'Internal System Connections', 'CA', '', 'Organizations perform risk-benefit analysis to determine whether OT equipment should be connected to other internal system components and then document those connections. The AO fully understands the potential risks associated with approving individual connections or approving a class of components to be connected. For example, the AO may broadly approve the connection of any sensors limited to 4 to 20 milliamp (mA) communication, while other connection types (e.g., serial or Ethernet) require individual approval. Decisions to accept risk are documented.'], ['CM-01', 'Policy and Procedures', 'CM', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['CM-02', 'Baseline Configuration', 'CM', '', 'No OT Discussion for this control.'], ['CM-02(02)', 'Automation Support for Accuracy and Currency', 'CM', '', ''], ['CM-02(03)', 'Retention of Previous Configurations', 'CM', '', ''], ['CM-02(07)', 'Configure Systems and Components for High-risk Areas', 'CM', '', ''], ['CM-03', 'Configuration Change Control', 'CM', '', 'Configuration change control procedures should align with the organization’s management of change practices.'], ['CM-03(02)', 'Testing, Validation, and Documentation of Changes', 'CM', '', 'No OT Discussion for this control.'], ['CM-03(04)', 'Security and Privacy Representatives', 'CM', '', 'No OT Discussion for this control.'], ['CM-04', 'Impact Analyses', 'CM', '', 'The organization considers OT safety and security interdependencies. OT security and safety personnel are included in change process management if the change to the system may impact safety or security.'], ['CM-04(02)', 'Verification of Controls', 'CM', '', 'No OT Discussion for this control.'], ['CM-05', 'Access Restrictions for Change', 'CM', '', 'Some OT devices allow for the configuration and use of mode change switches. Where available, these should be used to prevent unauthorized changes. For example, many PLCs have key switches that allow the device to be placed in a programming mode or a running mode. Those PLCs should be placed in a running or remote mode to prevent unauthorized programming changes, and the key should be removed from the key switch and managed appropriately.'], ['CM-06', 'Configuration Settings', 'CM', '', 'No OT Discussion for this control.'], ['CM-07', 'Least Functionality', 'CM', '', 'The organization implements least functionality by allowing only the specified functions, protocols, and/or services required for OT operations. For non-routable protocols, such as serial communications, interrupts could be disabled or set points could be made read- only except for privileged users to limit functionality. Ports are part of the address space in network protocols and are often associated with specific protocols or functions. For routable protocols, ports can be disabled on many networking devices to limit functionality to the minimum required for operation.'], ['CM-07(01)', 'Periodic Review', 'CM', '', 'No OT Discussion.'], ['CM-07(02)', 'Prevent Program Execution', 'CM', '', 'No OT Discussion.'], ['CM-07(05)', 'Authorized Software — Allow-by-exception', 'CM', '', 'The set of applications that run in OT is relatively static, making allowlisting practical. DHS recommends using application allowlisting for OT equipment.'], ['CM-08', 'System Component Inventory', 'CM', '', 'No OT Discussion for this control.'], ['CM-08(01)', 'Updates During Installation and Removal', 'CM', '', ''], ['CM-08(03)', 'Automated Unauthorized Component Detection', 'CM', '', ''], ['CM-09', 'Configuration Management Plan', 'CM', '', 'Configuration management plans apply to the internal and external (e.g., contractors, integrators) resources responsible for device configuration.'], ['CM-10', 'Software Usage Restrictions', 'CM', '', 'No OT Discussion for this control.'], ['CM-11', 'User-installed Software', 'CM', '', 'No OT Discussion for this control.'], ['CM-12', 'Information Location', 'CM', '', 'Organizations identify specific information types or components to track where information is being processed and stored. Information to consider in the OT environment may include shared account passwords, PLC backup files, detailed network drawings, and risk assessments that identify specific threats with the environment.'], ['CM-12(01)', 'Automated Tools to Support Information Location', 'CM', '', 'No OT Discussion for this control.'], ['CP-01', 'Policy and Procedures', 'CP', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['CP-02', 'Contingency Plan', 'CP', '', 'The organization defines contingency plans for categories of disruptions or failures. In the case of a contingency, the OT equipment executes preprogrammed functions, such as alerting the operator of the failure and then doing nothing, alerting the operator and then safely shutting down the industrial process, or alerting the operator and then maintaining the last operational setting prior to failure. Contingency plans for widespread disruption may involve specialized organizations (e.g., FEMA, emergency services, regulatory authorities).'], ['CP-02(01)', 'Coordinate with Related Plans', 'CP', '', 'No OT Discussion for this control.'], ['CP-02(03)', 'Resume Mission and Business Functions', 'CP', '', 'No OT Discussion for this control.'], ['CP-02(08)', 'Identify Critical Assets', 'CP', '', 'No OT Discussion for this control.'], ['CP-03', 'Contingency Training', 'CP', '', 'No OT Discussion for this control.'], ['CP-04', 'Contingency Plan Testing', 'CP', '', 'No OT Discussion for this control.'], ['CP-04(01)', 'Coordinate with Related Plans', 'CP', '', 'No OT Discussion for this control.'], ['CP-06', 'Alternate Storage Site', 'CP', '', 'No OT Discussion for this control.'], ['CP-06(01)', 'Separation from Primary Site', 'CP', '', ''], ['CP-06(03)', 'Accessibility', 'CP', '', ''], ['CP-07', 'Alternate Processing Site', 'CP', '', 'Many site-wide supervisory or optimization servers (i.e., Level 3 and above of the Purdue model) can be supported from an alternate processing site. It is likely not feasible for control systems or field devices, such as sensors or final elements (i.e., Level 1 and 0 of the Purdue model), to be made available from an alternate processing site.'], ['CP-07(01)', 'Separation from Primary Site', 'CP', '', 'No OT Discussion for this control.'], ['CP-07(02)', 'Accessibility', 'CP', '', 'No OT Discussion for this control.'], ['CP-07(03)', 'Priority of Service', 'CP', '', 'No OT Discussion for this control.'], ['CP-08', 'Telecommunications Services', 'CP', '', 'Quality of service factors for OT include latency and throughput.'], ['CP-08(01)', 'Priority of Service Provisions', 'CP', '', 'No OT Discussion for this control.'], ['CP-08(02)', 'Single Points of Failure', 'CP', '', 'No OT Discussion for this control.'], ['CP-09', 'System Backup', 'CP', '', 'No OT Discussion for this control.'], ['CP-09(01)', 'Testing for Reliability and Integrity', 'CP', '', 'Testing for reliability and integrity increases confidence that the system can be restored after an incident and minimizes the impact associated with downtime and outages. The ability to test backups is often dependent on the resources needed to appropriately represent the environment, such as the availability of spare devices and testing equipment. Testing backup and restoration on OT is often limited to systems with redundancy or spare equipment. In certain cases, sampling will be limited to those redundant systems. Compensating controls may include alternative methods for testing backups, such as hash or checksum validations.'], ['CP-09(08)', 'Cryptographic Protection', 'CP', '', 'No OT Discussion for this control.'], ['CP-10', 'System Recovery and Reconstitution', 'CP', '', 'Reconstitution of the OT includes considering whether system state variables should be restored to initial values or the values before disruption (e.g., are valves restored to full open, full closed, or settings prior to disruption). Restoring system state variables may be disruptive to ongoing physical processes (e.g., valves initially closed may adversely affect system cooling).'], ['CP-10(02)', 'Transaction Recovery', 'CP', '', 'No OT Discussion for this control.'], ['CP-10(06)', 'Component Protection', 'CP', 'OT addition', 'Organizations should consider recovery and reconstitution timeframes when storing spare equipment, including environmental hazards that could damage the equipment. Storage locations and environments should be chosen appropriately for the type of backup equipment.'], ['CP-12', 'Safe Mode', 'CP', 'OT addition', 'No OT Discussion for this control.'], ['IA-01', 'Policy and Procedures', 'IA', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['IA-02', 'Identification and Authentication (Organizational Users)', 'IA', '', 'When shared accounts are required, compensating controls include providing increased physical security, personnel security, and auditing measures. For certain OT, the capability for immediate operator interaction is critical. Local emergency actions for OT are not hampered by identification or authentication requirements. Access to these systems may be restricted by appropriate physical controls.'], ['IA-02(01)', 'Multi-factor Authentication to Privileged Accounts', 'IA', '', 'As a compensating control, physical access restrictions may sufficiently represent one authentication factor, provided that the system is not remotely accessible.'], ['IA-02(02)', 'Multi-factor Authentication to Non-privileged Accounts', 'IA', '', 'As a compensating control, physical access restrictions may sufficiently represent one authentication factor, provided that the system is not remotely accessible.'], ['IA-02(08)', 'Access to Accounts — Replay Resistant', 'IA', '', 'No OT Discussion for this control.'], ['IA-02(12)', 'Acceptance of PIV Credentials', 'IA', '', 'The acceptance of PIV credentials is only required for federal organizations, as defined by OMB Memorandum M-19-17 [OMB-M1917]. Non- federal organizations should refer to IA-2 (1) (2) for guidance on multi-factor authentication credentials. Furthermore, many OT systems do not have the ability to accept PIV credentials and will require compensating controls.'], ['IA-03', 'Device Identification and Authentication', 'IA', '', 'OT devices may not inherently support device authentication. If devices are local to one another, physical security measures that prevent unauthorized communication between devices can be used as compensating controls. For remote communication, additional hardware may be required to meet authentication requirements.'], ['IA-04', 'Identifier Management', 'IA', '', 'No OT Discussion for this control.'], ['IA-04(04)', 'Identify User Status', 'IA', '', 'This control enhancement is typically implemented by the organization rather than at the system level. However, to manage risk for certain OT environments, identifiers (e.g., badges) may have different markings to indicate the status of individuals, such as contractors, foreign nationals, and non-organizational users.'], ['IA-05', 'Authenticator Management', 'IA', '', 'Example compensating controls include physical access control and encapsulating the OT to provide authentication external to the OT.'], ['IA-05(01)', 'Password-based Authentication', 'IA', '', 'No OT Discussion for this control.'], ['IA-05(02)', 'Public Key-based Authentication', 'IA', '', 'No OT Discussion for this control.'], ['IA-05(06)', 'Protection of Authenticators', 'IA', '', 'No OT Discussion for this control.'], ['IA-06', 'Authentication Feedback', 'IA', '', 'This control assumes a visual interface that provides feedback about authentication information during the authentication process. When OT authentication uses an interface that does not support visual feedback (e.g., protocol-based authentication), this control may be tailored out.'], ['IA-07', 'Cryptographic Module Authentication', 'IA', '', 'No OT Discussion for this control.'], ['IA-08', 'Identification and Authentication (Non-organizational Users)', 'IA', '', 'The OT Discussion for IA-2, Identification and Authentication (Organizational Users) is applicable for non-organizational users.'], ['IA-08(01)', 'Acceptance of PIV Credentials from Other Agencies', 'IA', '', 'Acceptance of PIV credentials is only required for organizations that follow OMB Memorandum M-19-17 [OMB-M1917] (e.g., federal agencies and contractors).'], ['IA-08(02)', 'Acceptance of External Authenticators', 'IA', '', 'Example compensating controls include implementing support external to the OT and multi-factor authentication.'], ['IA-08(04)', 'Use of Defined Profiles', 'IA', '', 'Example compensating controls include implementing support external to the OT and multi-factor authentication.'], ['IA-11', 'Re-authentication', 'IA', '', 'No OT Discussion for this control.'], ['IA-12', 'Identity Proofing', 'IA', '', 'Identity proofing is likely performed by different departments within the organization. Existing organizational systems (e.g., HR or IT processes) should be leveraged to perform this control.'], ['IA-12(02)', 'Identity Evidence', 'IA', '', 'If the organization already performs these controls, existing organizational processes should be leveraged. For example, HR may provide a system for tracking identity evidence. OT does not need to develop an independent system for achieving this control.'], ['IA-12(03)', 'Identity Evidence Validation and Verification', 'IA', '', 'If the organization already performs these controls, existing organizational processes should be leveraged. For example, HR may provide a system for tracking identity evidence. OT does not need to develop an independent system for achieving this control.'], ['IA-12(05)', 'Address Confirmation', 'IA', '', 'If the organization already performs these controls, existing organizational processes should be leveraged. For example, HR may provide a system for tracking identity evidence. OT does not need to develop an independent system for achieving this control.'], ['IR-01', 'Policy and Procedures', 'IR', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['IR-02', 'Incident Response Training', 'IR', '', 'No OT Discussion for this control.'], ['IR-03', 'Incident Response Testing', 'IR', '', 'No OT Discussion for this control.'], ['IR-03(02)', 'Coordination with Related Plans', 'IR', '', ''], ['IR-04', 'Incident Handling', 'IR', '', 'As part of the incident handling capability, the organization coordinates with external vendors, integrators, or suppliers as necessary to ensure that they have the capability to address events that are specific to embedded components and devices.'], ['IR-04(01)', 'Automated Incident Handling Processes', 'IR', '', 'No OT Discussion for this control.'], ['IR-05', 'Incident Monitoring', 'IR', '', 'No OT Discussion for this control.'], ['IR-06', 'Incident Reporting', 'IR', '', 'The organization should report incidents on a timely basis. CISA collaborates with international and private-sector computer emergency response teams (CERTs) to share control systems-related security incidents and mitigation measures.'], ['IR-06(01)', 'Automated Reporting', 'IR', '', 'The automated mechanisms used to support the incident reporting process are not necessarily part of or connected to the OT.'], ['IR-06(03)', 'Supply Chain Coordination', 'IR', '', 'No OT Discussion for this control.'], ['IR-07', 'Incident Response Assistance', 'IR', '', 'No OT Discussion for this control.'], ['IR-07(01)', 'Automation Support for Availability of Information and Support', 'IR', '', ''], ['IR-08', 'Incident Response Plan', 'IR', '', 'No OT Discussion for this control.'], ['MA-01', 'Policy and Procedures', 'MA', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['MA-02', 'Controlled Maintenance', 'MA', '', 'No OT Discussion for this control.'], ['MA-03', 'Maintenance Tools', 'MA', '', 'No OT Discussion for this control.'], ['MA-03(01)', 'Inspect Tools', 'MA', '', ''], ['MA-03(02)', 'Inspect Media', 'MA', '', ''], ['MA-03(03)', 'Prevent Unauthorized Removal', 'MA', '', ''], ['MA-04', 'Nonlocal Maintenance', 'MA', '', 'No OT Discussion for this control.'], ['MA-04(01)', 'Logging and Review', 'MA', 'OT addition', 'No OT Discussion for this control.'], ['MA-05', 'Maintenance Personnel', 'MA', '', 'No OT Discussion for this control.'], ['MA-06', 'Timely Maintenance', 'MA', '', 'No OT Discussion for this control.'], ['MA-07', 'Field Maintenance', 'MA', 'OT addition', 'Organizations identify OT systems and system components with specific calibration, maintenance, or other requirements and limit maintenance to specific facilities. Some examples may include safety-critical systems or systems involved in custody transfer where accuracy tolerances are limited and additional quality control checks are required.'], ['MP-01', 'Policy and Procedures', 'MP', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['MP-02', 'Media Access', 'MP', '', 'No OT Discussion for this control.'], ['MP-03', 'Media Marking', 'MP', '', 'No OT Discussion for this control.'], ['MP-04', 'Media Storage', 'MP', '', 'No OT Discussion for this control.'], ['MP-05', 'Media Transport', 'MP', '', 'No OT Discussion for this control.'], ['MP-06', 'Media Sanitization', 'MP', '', 'No OT Discussion for this control.'], ['MP-07', 'Media Use', 'MP', '', 'No OT Discussion for this control.'], ['PE-01', 'Policy and Procedures', 'PE', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems. The OT components can be distributed over a large facility footprint or geographic area and can be an entry point into the entire organizational network OT. Regulatory controls may also apply.'], ['PE-02', 'Physical Access Authorizations', 'PE', '', 'No OT Discussion for this control.'], ['PE-03', 'Physical Access Control', 'PE', '', 'The organization considers OT safety and security interdependencies and access requirements in emergency situations. During an emergency, the organization may restrict access to OT facilities and assets to authorized individuals only. OT systems are often constructed of devices that do not have or cannot use comprehensive access control capabilities due to time- restrictive safety constraints. Physical access controls and defense-in-depth measures are used by the organization when necessary and possible to supplement OT security when electronic mechanisms are unable to fulfill the security requirements of the organization’s security plan.'], ['PE-04', 'Access Control for Transmission', 'PE', '', 'No OT Discussion for this control.'], ['PE-05', 'Access Control for Output Devices', 'PE', '', 'No OT Discussion for this control.'], ['PE-06', 'Monitoring Physical Access', 'PE', '', 'No OT Discussion for this control.'], ['PE-06(01)', 'Intrusion Alarms and Surveillance Equipment', 'PE', '', 'No OT Discussion for this control.'], ['PE-06(04)', 'Monitoring Physical Access to Systems', 'PE', 'OT addition', 'No OT Discussion for this control.'], ['PE-08', 'Visitor Access Records', 'PE', '', 'No OT Discussion for this control.'], ['PE-09', 'Power Equipment and Cabling', 'PE', '', 'No OT Discussion for this control.'], ['PE-10', 'Emergency Shutoff', 'PE', '', 'It may not be possible or advisable to shut off power to some OT. The organizational-defined parameters for this control should be implemented in consultation with safety and operational personnel. Example compensating controls include failing to a known state and emergency procedures.'], ['PE-11', 'Emergency Power', 'PE', '', 'No OT Discussion for this control.'], ['PE-12', 'Emergency Lighting', 'PE', '', 'No OT Discussion for this control.'], ['PE-13', 'Fire Protection', 'PE', '', 'Fire suppression mechanisms should take the OT environment into account (e.g., water sprinkler systems could be hazardous in specific environments).'], ['PE-13(01)', 'Detection Systems — Automatic Activation and Notification', 'PE', '', 'No OT Discussion for this control.'], ['PE-14', 'Environmental Controls', 'PE', '', 'Temperature and humidity controls are typically components of other OT systems (e.g., HVAC, process, or lighting systems) or can be a stand-alone and unique OT system. OT can operate in extreme environments and both interior and exterior locations. For a specific OT, the temperature and humidity design and operational parameters dictate the performance specifications. Power circuits, distribution closets, routers, and switches that support fire protection and life safety systems must be maintained at the proper temperature and humidity. When environmental controls cannot be implemented, use hardware that is engineered to withstand the OT’s unique environmental hazards.'], ['PE-15', 'Water Damage Protection', 'PE', '', 'Water damage protection and the use of shutoff and isolation valves are procedural actions and specific types of OT. OT used in the manufacturing, hydropower, transportation/navigation, water, and wastewater industries rely on the movement of water and are specifically designed to manage the quantity, flow, and pressure of water. Power circuits, distribution closets, routers, and switches that support fire protection and life safety systems should ensure that water will not disable the system (e.g., a fire that activates the sprinkler system does not spray onto the fire control servers, routers, or switches or short out the alarms, egress systems, emergency lighting, or suppression systems).'], ['PE-16', 'Delivery and Removal', 'PE', '', 'No OT Discussion for this control.'], ['PE-17', 'Alternate Work Site', 'PE', '', 'No OT Discussion for this control.'], ['PE-22', 'Component Marking', 'PE', 'OT addition', 'Hardware components are marked or labeled to indicate information that is processed, stored, or transmitted. Component markings can be useful for differentiating between safety and control systems, OT and IT equipment, and internally and externally connected systems. Marking components reduces the probability of mismanaging the system or performing maintenance on an incorrect device.'], ['PL-01', 'Policy and Procedures', 'PL', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['PL-02', 'System Security and Privacy Plans', 'PL', '', 'When systems are highly interconnected, coordinated planning is essential. A low-impact system could adversely affect a higher-impact system.'], ['PL-04', 'Rules of Behavior', 'PL', '', 'No OT Discussion for this control.'], ['PL-04(01)', 'Social Media and External Site/Application Usage Restrictions', 'PL', '', ''], ['PL-08', 'Security and Privacy Architectures', 'PL', '', 'No OT Discussion for this control.'], ['PL-10', 'Baseline Selection', 'PL', '', 'No OT Discussion for this control.'], ['PL-11', 'Baseline Tailoring', 'PL', '', 'No OT Discussion for this control.'], ['PS-01', 'Policy and Procedures', 'PS', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['PS-02', 'Position Risk Designation', 'PS', '', 'Private organizations should utilize existing sector-specific regulations, laws, policy, and guidance for determining appropriate risk designations for positions.'], ['PS-03', 'Personnel Screening', 'PS', '', 'No OT Discussion for this control.'], ['PS-04', 'Personnel Termination', 'PS', '', 'No OT Discussion for this control.'], ['PS-05', 'Personnel Transfer', 'PS', '', 'No OT Discussion for this control.'], ['PS-06', 'Access Agreements', 'PS', '', 'No OT Discussion for this control.'], ['PS-07', 'External Personnel Security', 'PS', '', 'No OT Discussion for this control.'], ['PS-08', 'Personnel Sanctions', 'PS', '', 'No OT Discussion for this control.'], ['PS-09', 'Position Descriptions', 'PS', '', 'No OT Discussion for this control.'], ['RA-01', 'Policy and Procedures', 'RA', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['RA-02', 'Security Categorization', 'RA', '', 'PHA, functional safety assessments, and other organization-established risk assessments can be referenced to identify the impact level of the OT systems.'], ['RA-03', 'Risk Assessment', 'RA', '', 'No OT Discussion for this control.'], ['RA-03(01)', 'Supply Chain Risk Assessment', 'RA', '', ''], ['RA-05', 'Vulnerability Monitoring and Scanning', 'RA', '', 'The organization makes a risk-based determination of how to monitor or scan for vulnerabilities on their system. This may include active scanning, passive monitoring, or compensating controls, depending on the system being scanned. For example, vulnerability examination may be performed using passive monitoring and manual visual inspection to maintain an up-to-date inventory of assets. That inventory can be cross-referenced against a list of known vulnerabilities (e.g., CISA advisories, NIST NVD). Production may need to be taken offline before active scans can be conducted. Scans are scheduled to occur during planned OT outages whenever possible. If vulnerability scanning tools are used on adjacent non-OT networks, extra care is taken to ensure that they do not mistakenly scan the OT network. Automated network scanning is not applicable to non-routable communications, such as serial networks. Compensating controls include providing a replicated or simulated system for conducting scans or host-based vulnerability applications.'], ['RA-05(02)', 'Update Vulnerabilities to Be Scanned', 'RA', '', 'No OT Discussion for this control.'], ['RA-05(05)', 'Privileged Access', 'RA', '', 'No OT Discussion for this control.'], ['RA-05(11)', 'Public Disclosure Program', 'RA', '', 'For federal organizations, CISA Binding Operational Directive 20-01 requires individual federal civilian executive branch agencies to develop and publish a vulnerability disclosure policy (VDP) for their internet-accessible systems and services and maintain processes to support their VDP. A VDP may be implemented at the organization level rather than for each individual system. Federal and non-federal organizations could achieve this control by creating and monitoring an email address published on a public-facing website for contacting the organization regarding disclosures.'], ['RA-07', 'Risk Response', 'RA', '', 'No OT Discussion for this control.'], ['RA-09', 'Criticality Analysis', 'RA', '', 'No OT Discussion for this control.'], ['SA-01', 'Policy and Procedures', 'SA', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['SA-02', 'Allocation of Resources', 'SA', '', 'No OT Discussion for this control.'], ['SA-03', 'System Development Life Cycle', 'SA', '', 'No OT Discussion for this control. Control Enhancements: (1) OT Discussion: Organizations that do not maintain local pre- production environments and utilize a third-party integrator should ensure that contracts are developed to limit security and privacy risks. Control Enhancements: (3) OT Discussion: Many OT systems have an expected life cycle that is longer than most IT components. Technology refresh is addressed in budget planning to limit the use of obsolete systems that present security or reliability risks.'], ['SA-04', 'Acquisition Process', 'SA', '', 'Organizations engage with OT suppliers to raise awareness of cybersecurity needs. The SCADA/Control Systems Procurement Project provides example cybersecurity procurement language for OT. Control Enhancements: (1) (2) (9) OT Discussion: When acquiring OT products, consideration for security requirements may not have been incorporated into the design. Procurement may need to consider alternative products or complementary hardware or plan for compensating controls.'], ['SA-04(01)', 'Functional Properties of Controls', 'SA', '', ''], ['SA-04(02)', 'Design and Implementation Information for Controls', 'SA', '', ''], ['SA-04(09)', 'Functions, Ports, Protocols, and Services in Use', 'SA', '', ''], ['SA-04(10)', 'Use of Approved PIV Products', 'SA', '', 'The use of approved PIV products is only required for organizations that follow OMB Memorandum M-19-17 (e.g., federal agencies and contractors). Example compensating controls include employing external products on the FIPS 201-approved products list for PIV capabilities in conjunction with OT products.'], ['SA-04(12)', 'Data Ownership', 'SA', 'OT addition', 'No OT Discussion for this control.'], ['SA-05', 'System Documentation', 'SA', '', 'No OT Discussion for this control.'], ['SA-08', 'Security and Privacy Engineering Principles', 'SA', '', 'No OT Discussion for this control.'], ['SA-09', 'External System Services', 'SA', '', 'No OT Discussion for this control.'], ['SA-09(02)', 'Identification of Functions, Ports, Protocols, and Services', 'SA', '', ''], ['SA-10', 'Developer Configuration Management', 'SA', '', 'Personnel with knowledge about security and privacy requirements are included in the change management process for the developer.'], ['SA-11', 'Developer Testing and Evaluation', 'SA', '', 'No OT Discussion for this control.'], ['SA-15', 'Development Process, Standards, and Tools', 'SA', '', 'No OT Discussion for this control.'], ['SA-15(03)', 'Criticality Analysis', 'SA', '', ''], ['SA-22', 'Unsupported System Components', 'SA', '', 'OT systems may contain system components that are no longer supported by the developer, vendor, or manufacturer and have not been replaced due to various operational, safety, availability, or lifetime constraints. Organizations identify alternative methods to continue supported operation of such system components and consider additional compensating controls to mitigate against known threats and vulnerabilities to unsupported system components.'], ['SC-01', 'Policy and Procedures', 'SC', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['SC-02', 'Separation of System and User Functionality', 'SC', '', 'Physical separation includes using separate systems for managing the OT and for operating OT components. Logical separation includes the use of different user accounts for administrative and operator privileges. Example compensating controls include providing increased auditing measures.'], ['SC-04', 'Information in Shared System Resources', 'SC', '', 'This control is especially relevant for OT systems that process confidential data. Example compensating controls include engineering the use of the OT to prevent sharing system resources.'], ['SC-05', 'Denial-of-service Protection', 'SC', '', 'Some OT equipment may be more susceptible to DoS attacks due to the time criticality of some OT applications. Risk-based analysis informs the prioritization of DoS protection and the establishment of policy and procedure.'], ['SC-07', 'Boundary Protection', 'SC', '', 'No OT Discussion for this control.'], ['SC-07(03)', 'Access Points', 'SC', '', 'No OT discussion for this control.'], ['SC-07(04)', 'External Telecommunications Services', 'SC', '', 'No OT discussion for this control.'], ['SC-07(05)', 'Deny by Default — Allow by Exception', 'SC', '', 'No OT discussion for this control.'], ['SC-07(07)', 'Split Tunneling for Remote Devices', 'SC', '', 'No OT discussion for this control.'], ['SC-07(08)', 'Route Traffic to Authenticated Proxy Servers', 'SC', '', 'No OT discussion for this control.'], ['SC-07(18)', 'Fail Secure', 'SC', 'OT addition', 'The organization selects an appropriate failure mode (e.g., permit or block all communications).'], ['SC-07(28)', 'Connections to Public Networks', 'SC', 'OT addition', 'Organizations consider the need for a direct connection to a public network for each OT system, including potential benefits, additional threat vectors, and potential adverse impacts that are specifically relevant to the type of public access that connection introduces.'], ['SC-07(29)', 'Separate Subnets to Isolate Functions', 'SC', 'OT addition', 'Subnets can be used to isolate low-risk functions from higher-risk ones and control from safety. Subnets should be considered along with other boundary protection technologies.'], ['SC-08', 'Transmission Confidentiality and Integrity', 'SC', '', 'No OT Discussion for this control.'], ['SC-08(01)', 'Cryptographic Protection', 'SC', '', 'When transmitting across untrusted network segments, the organization explores all possible cryptographic integrity mechanisms (e.g., digital signature, hash function) to protect the confidentiality and integrity of the information. Example compensating controls include physical protections, such as a secure conduit (e.g., point-to-point link) between two system components.'], ['SC-12', 'Cryptographic Key Establishment and Management', 'SC', '', 'No OT Discussion for this control.'], ['SC-13', 'Cryptographic Protection', 'SC', '', 'No OT Discussion for this control.'], ['SC-15', 'Collaborative Computing Devices and Applications', 'SC', '', 'No OT Discussion for this control.'], ['SC-17', 'Public Key Infrastructure Certificates', 'SC', '', 'No OT Discussion for this control.'], ['SC-18', 'Mobile Code', 'SC', '', 'No OT Discussion for this control.'], ['SC-20', 'Secure Name/Address Resolution Service (Authoritative Source)', 'SC', '', 'Secure name/address resolution services should only be used after careful consideration and verification that they do not adversely impact the operational performance of the OT.'], ['SC-21', 'Secure Name/Address Resolution Service (Recursive or Caching Resolver)', 'SC', '', 'Secure name/address resolution services should only be used after careful consideration and verification that they do not adversely impact the operational performance of the OT.'], ['SC-22', 'Architecture and Provisioning for Name/Address Resolution Service', 'SC', '', 'Secure name/address resolution services should only be used after careful consideration and verification that they do not adversely impact the operational performance of the OT.'], ['SC-23', 'Session Authenticity', 'SC', '', 'Example compensating controls include auditing measures.'], ['SC-24', 'Fail in Known State', 'SC', 'OT addition', 'The organization selects an appropriate failure state. Preserving OT state information includes consistency among OT state variables and the physical state that the OT represents (e.g., whether valves are open or closed, communication permitted or blocked, continue operations).'], ['SC-28', 'Protection of Information at Rest', 'SC', '', 'Cryptographic mechanisms are implemented only after careful consideration and verification that they do not adversely impact the operational performance of the OT. When cryptographic mechanisms are not feasible on certain OT devices, compensating controls may include relocating the data to a location that does support cryptographic mechanisms.'], ['SC-28(01)', 'Cryptographic Protection', 'SC', '', 'No OT Discussion for this control.'], ['SC-39', 'Process Isolation', 'SC', '', 'Example compensating controls include partition processes to separate platforms.'], ['SC-41', 'Port and I/O Device Access', 'SC', 'OT addition', 'No OT discussion for this control.'], ['SC-45', 'System Time Synchronization', 'SC', 'OT addition', 'Organizations coordinate time synchronization on OT to allow for accurate troubleshooting and forensics.'], ['SI-01', 'Policy and Procedures', 'SI', '', 'The policy specifically addresses the unique properties and requirements of OT and the relationship to non-OT systems.'], ['SI-02', 'Flaw Remediation', 'SI', '', 'Flaw remediation, or patching, is complicated since many OT employ OSs and other software that are no longer maintained by the vendors. OT operators may also not have the resources or capability to test patches and are dependent on vendors to validate the operability of a patch. Sometimes, the organization has no choice but to accept additional risk if no vendor patch is available, if patching requires additional time to complete validation or testing, or if deployment requires an unacceptable operations shutdown. In these situations, compensating controls should be implemented (e.g., limiting the exposure of the vulnerable system, restricting vulnerable services, implementing virtual patching). Other compensating controls that do not decrease the residual risk but increase the ability to respond may be desirable (e.g., provide a timely response in case of an incident, devise a plan to ensure that the OT can identify exploitation of the flaw). Testing flaw remediation in an OT may exceed the organization’s available resources.'], ['SI-02(02)', 'Automated Flaw Remediation Status', 'SI', '', 'No OT discussion for this control.'], ['SI-03', 'Malicious Code Protection', 'SI', '', 'Malicious code protection should only be deployed after careful consideration and verification that it does not adversely impact the operation of the OT. Malicious code protection tools should be configured to minimize their potential impact on the OT (e.g., employ notification rather than quarantine). Example compensating controls include increased traffic monitoring and auditing.'], ['SI-04', 'System Monitoring', 'SI', '', 'The organization ensures that the use of monitoring tools and techniques does not adversely impact the operational performance of the OT. Example compensating controls include deploying sufficient network, process, and physical monitoring.'], ['SI-04(02)', 'Automated Tools and Mechanisms for Real-time Analysis', 'SI', '', 'When the OT cannot support the use of automated tools for near-real-time analysis of events, the organization employs compensating controls (e.g., providing an auditing capability on a separate system, nonautomated mechanisms or procedures) in accordance with the general tailoring guidance.'], ['SI-04(04)', 'Inbound and Outbound Communications Traffic', 'SI', '', 'No OT Discussion for this control.'], ['SI-04(05)', 'System-generated Alerts', 'SI', '', 'Example compensating controls include manually generating alerts.'], ['SI-05', 'Security Alerts, Advisories, and Directives', 'SI', '', 'CISA generates security alerts and advisories relative to OT at https://www.cisa.gov/uscert/ics. Industry-specific ISACs often provide tailored advisories and alerts, which can be found at https://www.nationalisacs.org/.'], ['SI-07', 'Software, Firmware, and Information Integrity', 'SI', '', 'The organization determines whether the use of integrity verification applications would adversely impact operation of the ICS and employs compensating controls (e.g., manual integrity verifications that do not affect performance). Control Enhancements: (1) OT Discussion: The organization ensures that the use of integrity verification applications does not adversely impact the operational performance of the OT.'], ['SI-07(01)', 'Integrity Checks', 'SI', '', ''], ['SI-07(07)', 'Integration of Detection and Response', 'SI', '', 'When the ICS cannot detect unauthorized security- relevant changes, the organization employs compensating controls (e.g., manual procedures) in accordance with the general tailoring guidance.'], ['SI-08', 'Spam Protection', 'SI', '', 'OT organizations implement spam protection by removing spam transport mechanisms, functions, and services (e.g., electronic mail, web browsing) from the OT.'], ['SI-10', 'Information Input Validation', 'SI', '', 'No OT Discussion for this control.'], ['SI-11', 'Error Handling', 'SI', '', 'No OT Discussion for this control.'], ['SI-12', 'Information Management and Retention', 'SI', '', 'No OT Discussion for this control.'], ['SI-16', 'Memory Protection', 'SI', '', 'No OT Discussion for this control.'], ['SI-17', 'Fail-safe Procedures', 'SI', 'OT addition', 'The selected failure conditions and corresponding procedures may vary among baselines. The same failure event may trigger different responses, depending on the impact level. Mechanical and analog systems can be used to provide mechanisms to ensure fail-safe procedures. Fail-safe states should incorporate potential impacts to human safety, physical systems, and the environment. A related controls is CP-6.'], ['SR-01', 'Policy and Procedures', 'SR', '', 'Supply chain policies and procedures for OT should consider both components received and components produced. Many OT systems use legacy components that cannot meet modern supply chain expectations. Appropriate compensating controls should be developed to achieve organizational supply chain expectations for legacy systems.'], ['SR-02', 'Supply Chain Risk Management Plan', 'SR', '', 'No OT Discussion for this control.'], ['SR-02(01)', 'Establish SCRM Team', 'SR', '', ''], ['SR-03', 'Supply Chain Controls and Processes', 'SR', '', 'No OT Discussion for this control.'], ['SR-05', 'Acquisition Strategies, Tools, and Methods', 'SR', '', 'No OT Discussion for this control.'], ['SR-05(01)', 'Adequate Supply', 'SR', 'OT addition', 'Vendor relationships and spare parts strategies are developed to ensure that an adequate supply of critical components is available to meet operational needs.'], ['SR-06', 'Supplier Assessments and Reviews', 'SR', '', 'No OT Discussion for this control.'], ['SR-08', 'Notification Agreements', 'SR', '', 'No OT Discussion for this control.'], ['SR-10', 'Inspection of Systems or Components', 'SR', '', 'No OT Discussion for this control.'], ['SR-11', 'Component Authenticity', 'SR', '', 'No OT Discussion for this control.'], ['SR-11(01)', 'Anti-counterfeit Training', 'SR', '', ''], ['SR-11(02)', 'Configuration Control for Component Service and Repair', 'SR', '', ''], ['SR-12', 'Component Disposal', 'SR', '', 'No OT Discussion for this control.']]
SSP_171_FAMILIES = {'03.01': 'Access Control', '03.02': 'Awareness and Training', '03.03': 'Audit and Accountability', '03.04': 'Configuration Management', '03.05': 'Identification and Authentication', '03.06': 'Incident Response', '03.07': 'Maintenance', '03.08': 'Media Protection', '03.09': 'Personnel Security', '03.10': 'Physical Protection', '03.11': 'Risk Assessment', '03.12': 'Security Assessment and Monitoring', '03.13': 'System and Communications Protection', '03.14': 'System and Information Integrity', '03.15': 'Planning', '03.16': 'System and Services Acquisition', '03.17': 'Supply Chain Risk Management'}
SSP_171 = [['03.01.01', 'Account Management', '03.01'], ['03.01.02', 'Access Enforcement', '03.01'], ['03.01.03', 'Information Flow Enforcement', '03.01'], ['03.01.04', 'Separation of Duties', '03.01'], ['03.01.05', 'Least Privilege', '03.01'], ['03.01.06', 'Least Privilege – Privileged Accounts', '03.01'], ['03.01.07', 'Least Privilege – Privileged Functions', '03.01'], ['03.01.08', 'Unsuccessful Logon Attempts', '03.01'], ['03.01.09', 'System Use Notification', '03.01'], ['03.01.10', 'Device Lock', '03.01'], ['03.01.11', 'Session Termination', '03.01'], ['03.01.12', 'Remote Access', '03.01'], ['03.01.16', 'Wireless Access', '03.01'], ['03.01.18', 'Access Control for Mobile Devices', '03.01'], ['03.01.20', 'Use of External Systems', '03.01'], ['03.01.22', 'Publicly Accessible Content', '03.01'], ['03.02.01', 'Literacy Training and Awareness', '03.02'], ['03.02.02', 'Role-Based Training', '03.02'], ['03.03.01', 'Event Logging', '03.03'], ['03.03.02', 'Audit Record Content', '03.03'], ['03.03.03', 'Audit Record Generation', '03.03'], ['03.03.04', 'Response to Audit Logging Process Failures', '03.03'], ['03.03.05', 'Audit Record Review, Analysis, and Reporting', '03.03'], ['03.03.06', 'Audit Record Reduction and Report Generation', '03.03'], ['03.03.07', 'Time Stamps', '03.03'], ['03.03.08', 'Protection of Audit Information', '03.03'], ['03.04.01', 'Baseline Configuration', '03.04'], ['03.04.02', 'Configuration Settings', '03.04'], ['03.04.03', 'Configuration Change Control', '03.04'], ['03.04.04', 'Impact Analyses', '03.04'], ['03.04.05', 'Access Restrictions for Change', '03.04'], ['03.04.06', 'Least Functionality', '03.04'], ['03.04.08', 'Authorized Software – Allow by Exception', '03.04'], ['03.04.10', 'System Component Inventory', '03.04'], ['03.04.11', 'Information Location', '03.04'], ['03.04.12', 'System and Component Configuration for High-Risk Areas', '03.04'], ['03.05.01', 'User Identification and Authentication', '03.05'], ['03.05.02', 'Device Identification and Authentication', '03.05'], ['03.05.03', 'Multi-Factor Authentication', '03.05'], ['03.05.04', 'Replay-Resistant Authentication', '03.05'], ['03.05.05', 'Identifier Management', '03.05'], ['03.05.07', 'Password Management', '03.05'], ['03.05.11', 'Authentication Feedback', '03.05'], ['03.05.12', 'Authenticator Management', '03.05'], ['03.06.01', 'Incident Handling', '03.06'], ['03.06.02', 'Incident Monitoring, Reporting, and Response Assistance', '03.06'], ['03.06.03', 'Incident Response Testing', '03.06'], ['03.06.04', 'Incident Response Training', '03.06'], ['03.06.05', 'Incident Response Plan', '03.06'], ['03.07.04', 'Maintenance Tools', '03.07'], ['03.07.05', 'Nonlocal Maintenance', '03.07'], ['03.07.06', 'Maintenance Personnel', '03.07'], ['03.08.01', 'Media Storage', '03.08'], ['03.08.02', 'Media Access', '03.08'], ['03.08.03', 'Media Sanitization', '03.08'], ['03.08.04', 'Media Marking', '03.08'], ['03.08.05', 'Media Transport', '03.08'], ['03.08.07', 'Media Use', '03.08'], ['03.08.09', 'System Backup – Cryptographic Protection', '03.08'], ['03.09.01', 'Personnel Screening', '03.09'], ['03.09.02', 'Personnel Termination and Transfer', '03.09'], ['03.10.01', 'Physical Access Authorizations', '03.10'], ['03.10.02', 'Monitoring Physical Access', '03.10'], ['03.10.06', 'Alternate Work Site', '03.10'], ['03.10.07', 'Physical Access Control', '03.10'], ['03.10.08', 'Access Control for Transmission', '03.10'], ['03.11.01', 'Risk Assessment', '03.11'], ['03.11.02', 'Vulnerability Monitoring and Scanning', '03.11'], ['03.11.04', 'Risk Response', '03.11'], ['03.12.01', 'Security Assessment', '03.12'], ['03.12.02', 'Plan of Action and Milestones', '03.12'], ['03.12.03', 'Continuous Monitoring', '03.12'], ['03.12.05', 'Information Exchange', '03.12'], ['03.13.01', 'Boundary Protection', '03.13'], ['03.13.04', 'Information in Shared System Resources', '03.13'], ['03.13.06', 'Network Communications – Deny by Default – Allow by Exception', '03.13'], ['03.13.08', 'Transmission and Storage Confidentiality', '03.13'], ['03.13.09', 'Network Disconnect', '03.13'], ['03.13.10', 'Cryptographic Key Establishment and Management', '03.13'], ['03.13.11', 'Cryptographic Protection', '03.13'], ['03.13.12', 'Collaborative Computing Devices and Applications', '03.13'], ['03.13.13', 'Mobile Code', '03.13'], ['03.13.15', 'Session Authenticity', '03.13'], ['03.14.01', 'Flaw Remediation', '03.14'], ['03.14.02', 'Malicious Code Protection', '03.14'], ['03.14.03', 'Security Alerts, Advisories, and Directives', '03.14'], ['03.14.06', 'System Monitoring', '03.14'], ['03.14.08', 'Information Management and Retention', '03.14'], ['03.15.01', 'Policy and Procedures', '03.15'], ['03.15.02', 'System Security Plan', '03.15'], ['03.15.03', 'Rules of Behavior', '03.15'], ['03.16.01', 'Security Engineering Principles', '03.16'], ['03.16.02', 'Unsupported System Components', '03.16'], ['03.16.03', 'External System Services', '03.16'], ['03.17.01', 'Supply Chain Risk Management Plan', '03.17'], ['03.17.02', 'Acquisition Strategies, Tools, and Methods', '03.17'], ['03.17.03', 'Supply Chain Requirements and Processes', '03.17']]
SSP_VERSIONS = {'sp800_53': '5.2.0', 'sp800_171': '1.1.0'}

# ===============================================================================
# SECTION 4f: REGULATORY OVERLAY CATALOG (generated by data/gen_overlays.py - do not edit by hand)
#   Each overlay item crosswalks to core framework requirements (refs) or is a unique obligation (no refs).
#   Summaries are OTRiskGRC's own words; no standard or regulation text is reproduced.
# ===============================================================================

OVERLAYS = [{'key': 'nerc_cip', 'name': 'NERC Critical Infrastructure Protection (CIP) Reliability Standards', 'short': 'NERC CIP', 'continent': 'North America', 'country': 'US and Canada', 'sector': 'Electric (Bulk Electric System)', 'binding': 'Mandatory reliability standards', 'version': 'Enforceable versions: CIP-002-5.1a, CIP-003-9, CIP-004-7, CIP-005-7, CIP-006-6, CIP-007-6, CIP-008-6, CIP-009-6, CIP-010-4, CIP-011-3, CIP-012-2, CIP-013-2, CIP-014-3; CIP-015-1 approved (FERC Order No. 907) with phased enforcement', 'as_of': '2026-12-22', 'url': 'https://www.nerc.com/pa/Stand/Pages/ReliabilityStandards.aspx', 'basis': "NERC standards are copyrighted by NERC: requirement IDs and short titles only; summaries are OTRiskGRC's own words. Read the standard for the requirement text.", 'attributes': [{'key': 'impact', 'name': 'BES Cyber System impact rating (CIP-002)', 'level': 'suc', 'options': ['High', 'Medium', 'Low', 'Not a BES Cyber System']}], 'reporting': [{'obligation': 'Reportable Cyber Security Incident (CIP-008-6 R4)', 'recipient': 'E-ISAC and CISA', 'deadline': 'Within 1 hour of determination; attempts to compromise by the end of the next calendar day'}], 'notes': '', 'items': [{'id': 'CIP-002-5.1a R1', 'title': 'Identify and categorize BES Cyber Systems', 'summary': 'Identify BES Cyber Systems and rate each high, medium or low impact using the Attachment 1 criteria.', 'refs': ['iec62443_3_2|ZCR 1.1', 'iec62443_3_2|ZCR 2.1', 'iec62443_2_1|CM 1.1', 'csf2|ID.AM-05'], 'where': 'zones'}, {'id': 'CIP-002-5.1a R2', 'title': 'Review and approve categorization', 'summary': 'Review the identifications at least every 15 calendar months; the CIP Senior Manager approves them.', 'refs': ['iec62443_2_1|ORG 2.4'], 'where': ''}, {'id': 'CIP-003-9 R1', 'title': 'Cyber security policies', 'summary': 'Documented policies for high and medium impact systems, and for assets with low impact systems, approved by the CIP Senior Manager and reviewed every 15 months.', 'refs': ['iec62443_2_1|ORG 1.1', 'csf2|GV.PO-01'], 'where': 'gov.policies'}, {'id': 'CIP-003-9 R2', 'title': 'Low impact cyber security plan', 'summary': 'Plans for assets with low impact systems: awareness, physical security, electronic access, incident response, transient devices and vendor access.', 'refs': ['iec62443_2_1|ORG 1.1', 'iec62443_2_1|ORG 1.4', 'iec62443_2_1|ORG 3.1', 'iec62443_2_1|NET 3.2', 'iec62443_2_1|EVENT 1.8'], 'where': ''}, {'id': 'CIP-003-9 R3', 'title': 'CIP Senior Manager', 'summary': 'Name a CIP Senior Manager and document any change within 30 calendar days.', 'refs': ['iec62443_2_1|ORG 1.3'], 'where': 'gov.roles'}, {'id': 'CIP-003-9 R4', 'title': 'Delegation of authority', 'summary': "Document any delegation of the CIP Senior Manager's authority, with changes recorded within 30 days.", 'refs': ['iec62443_2_1|ORG 1.3'], 'where': 'gov.roles'}, {'id': 'CIP-004-7 R1', 'title': 'Security awareness', 'summary': 'Reinforce cyber security practices with personnel at least once every calendar quarter.', 'refs': ['iec62443_2_1|ORG 1.4', 'csf2|PR.AT-01'], 'where': ''}, {'id': 'CIP-004-7 R2', 'title': 'Cyber security training', 'summary': 'Role-based training before access is granted and at least every 15 calendar months.', 'refs': ['iec62443_2_1|ORG 1.5', 'csf2|PR.AT-02'], 'where': ''}, {'id': 'CIP-004-7 R3', 'title': 'Personnel risk assessment', 'summary': 'Identity verification and criminal history checks before access, repeated at least every seven years.', 'refs': ['iec62443_2_1|ORG 1.2', 'csf2|GV.RR-04'], 'where': ''}, {'id': 'CIP-004-7 R4', 'title': 'Access management', 'summary': 'Authorize electronic, unescorted physical and information access, and verify accounts and privileges periodically.', 'refs': ['iec62443_2_1|USER 1.4', 'iec62443_2_1|USER 2.1', 'csf2|PR.AA-05'], 'where': ''}, {'id': 'CIP-004-7 R5', 'title': 'Access revocation', 'summary': 'Remove access when someone leaves (within 24 hours) or no longer needs it.', 'refs': ['iec62443_2_1|USER 1.2', 'csf2|PR.AA-01'], 'where': ''}, {'id': 'CIP-004-7 R6', 'title': 'Access to BES Cyber System Information', 'summary': 'Authorize, verify and revoke provisioned access to BES Cyber System Information.', 'refs': ['iec62443_2_1|DATA 1.2', 'iec62443_2_1|USER 1.4'], 'where': ''}, {'id': 'CIP-005-7 R1', 'title': 'Electronic Security Perimeter', 'summary': 'Put applicable systems inside an Electronic Security Perimeter with defined access points, permitted traffic and malicious communication detection.', 'refs': ['iec62443_2_1|NET 1.1', 'iec62443_2_1|NET 1.2', 'iec62443_3_3|SR 5.1', 'iec62443_3_3|SR 5.2', 'csf2|PR.IR-01'], 'where': 'zones'}, {'id': 'CIP-005-7 R2', 'title': 'Remote access management', 'summary': 'Interactive remote access only through an Intermediate System, with encryption and multi-factor authentication.', 'refs': ['iec62443_2_1|NET 3.1', 'iec62443_2_1|NET 3.2', 'iec62443_2_1|USER 1.9', 'iec62443_3_3|SR 1.13', 'iec62443_3_3|SR 4.1'], 'where': ''}, {'id': 'CIP-005-7 R3', 'title': 'Vendor remote access', 'summary': 'Know which vendor remote sessions are active and be able to disable them.', 'refs': ['iec62443_2_1|NET 3.3', 'iec62443_3_3|SR 2.6', 'iec62443_2_1|ORG 1.6'], 'where': ''}, {'id': 'CIP-006-6 R1', 'title': 'Physical security plan', 'summary': 'Physical Security Perimeters with access controls, monitoring and alarms for unauthorized access.', 'refs': ['iec62443_2_1|ORG 3.1', 'csf2|PR.AA-06'], 'where': ''}, {'id': 'CIP-006-6 R2', 'title': 'Visitor control program', 'summary': 'Continuous escort of visitors and visitor logs kept for at least 90 days.', 'refs': ['iec62443_2_1|ORG 3.1'], 'where': ''}, {'id': 'CIP-006-6 R3', 'title': 'Physical access control system maintenance and testing', 'summary': 'Maintain and test physical access control systems and locally mounted hardware at least every 24 months.', 'refs': ['iec62443_2_1|ORG 3.1'], 'where': ''}, {'id': 'CIP-007-6 R1', 'title': 'Ports and services', 'summary': 'Enable only needed logical ports and protect against use of unneeded physical ports.', 'refs': ['iec62443_2_1|NET 1.7', 'iec62443_2_1|COMP 1.1', 'iec62443_3_3|SR 7.7'], 'where': ''}, {'id': 'CIP-007-6 R2', 'title': 'Security patch management', 'summary': 'Track patch sources, evaluate patches at least every 35 days and apply them or create a mitigation plan.', 'refs': ['iec62443_2_1|COMP 3.2', 'iec62443_2_1|COMP 3.3', 'iec62443_2_1|COMP 3.5', 'csf2|PR.PS-02'], 'where': ''}, {'id': 'CIP-007-6 R3', 'title': 'Malicious code prevention', 'summary': 'Deter, detect or prevent malicious code and keep signatures or patterns current.', 'refs': ['iec62443_2_1|COMP 2.2', 'iec62443_3_3|SR 3.2'], 'where': ''}, {'id': 'CIP-007-6 R4', 'title': 'Security event monitoring', 'summary': 'Log security events, alert on detected events, keep logs at least 90 days and review them.', 'refs': ['iec62443_2_1|EVENT 1.4', 'iec62443_2_1|EVENT 1.7', 'iec62443_3_3|SR 2.8', 'iec62443_3_3|SR 6.2', 'csf2|DE.CM-01'], 'where': ''}, {'id': 'CIP-007-6 R5', 'title': 'System access control', 'summary': 'Enforce authentication, manage default, generic and shared accounts, and set password and failed-login rules.', 'refs': ['iec62443_2_1|USER 1.8', 'iec62443_2_1|USER 1.11', 'iec62443_2_1|USER 1.12', 'iec62443_2_1|USER 1.15', 'iec62443_3_3|SR 1.1', 'iec62443_3_3|SR 1.5', 'iec62443_3_3|SR 1.7'], 'where': ''}, {'id': 'CIP-008-6 R1', 'title': 'Cyber Security Incident response plan', 'summary': 'Plans to identify, classify and respond to incidents and to decide whether they are reportable.', 'refs': ['iec62443_2_1|EVENT 1.8', 'csf2|RS.MA-01'], 'where': ''}, {'id': 'CIP-008-6 R2', 'title': 'Response plan implementation and testing', 'summary': 'Test the plan at least every 15 calendar months and keep records of incidents.', 'refs': ['iec62443_2_1|EVENT 1.8', 'csf2|ID.IM-02'], 'where': ''}, {'id': 'CIP-008-6 R3', 'title': 'Response plan review and update', 'summary': 'Update the plan within 90 days after a test or real incident and tell the people affected.', 'refs': ['iec62443_2_1|EVENT 1.8', 'csf2|ID.IM-03'], 'where': ''}, {'id': 'CIP-008-6 R4', 'title': 'Incident notifications and reporting', 'summary': 'Report Reportable Cyber Security Incidents and attempts to compromise to the E-ISAC and CISA within the set deadlines.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'CIP-009-6 R1', 'title': 'Recovery plan specifications', 'summary': 'Recovery plans with activation conditions, roles, backup and storage of information and verification of backups.', 'refs': ['iec62443_2_1|AVAIL 1.1', 'iec62443_2_1|AVAIL 2.1', 'csf2|RC.RP-01'], 'where': ''}, {'id': 'CIP-009-6 R2', 'title': 'Recovery plan implementation and testing', 'summary': 'Test recovery plans at least every 15 calendar months and test restoring from backup media.', 'refs': ['iec62443_2_1|AVAIL 2.3', 'iec62443_2_1|AVAIL 2.5', 'csf2|ID.IM-02'], 'where': ''}, {'id': 'CIP-009-6 R3', 'title': 'Recovery plan review and update', 'summary': 'Record lessons learned and update the plan within 90 days after a test or real recovery.', 'refs': ['iec62443_2_1|AVAIL 1.1', 'csf2|ID.IM-03'], 'where': ''}, {'id': 'CIP-010-4 R1', 'title': 'Configuration change management', 'summary': 'Keep baseline configurations, authorize and document changes and verify security controls after change.', 'refs': ['iec62443_2_1|CM 1.3', 'iec62443_2_1|CM 1.4', 'csf2|PR.PS-01'], 'where': ''}, {'id': 'CIP-010-4 R2', 'title': 'Configuration monitoring', 'summary': 'Monitor high impact systems for unauthorized baseline changes at least every 35 days.', 'refs': ['iec62443_2_1|CM 1.3', 'csf2|DE.CM-09'], 'where': ''}, {'id': 'CIP-010-4 R3', 'title': 'Vulnerability assessments', 'summary': 'Paper or active vulnerability assessments at least every 15 calendar months (active every 36 months for high impact).', 'refs': ['iec62443_2_1|EVENT 1.9', 'csf2|ID.RA-01', 'bp10|BP06', 'cmmi|D13'], 'where': ''}, {'id': 'CIP-010-4 R4', 'title': 'Transient Cyber Assets and Removable Media', 'summary': 'Plans to manage transient cyber assets and removable media.', 'refs': ['iec62443_2_1|COMP 1.2', 'iec62443_3_3|SR 2.3', 'cmmi|D09'], 'where': ''}, {'id': 'CIP-011-3 R1', 'title': 'Information protection program', 'summary': 'Identify BES Cyber System Information and protect it in storage, in transit and in use.', 'refs': ['iec62443_2_1|DATA 1.1', 'iec62443_2_1|DATA 1.2', 'iec62443_3_3|SR 4.1'], 'where': ''}, {'id': 'CIP-011-3 R2', 'title': 'Asset reuse and disposal', 'summary': 'Prevent retrieval of BES Cyber System Information before assets are reused or disposed of.', 'refs': ['iec62443_2_1|DATA 1.2', 'iec62443_3_3|SR 4.2'], 'where': ''}, {'id': 'CIP-012-2 R1', 'title': 'Communications between Control Centers', 'summary': 'Plans to protect real-time assessment and monitoring data between Control Centers from disclosure and modification and to keep it available.', 'refs': ['iec62443_3_3|SR 3.1', 'iec62443_3_3|SR 4.1', 'csf2|PR.DS-02'], 'where': ''}, {'id': 'CIP-013-2 R1', 'title': 'Supply chain cyber security risk management plan', 'summary': 'Procurement processes that assess vendor risk, including vendor incident notification, disclosure of vulnerabilities and software integrity.', 'refs': ['iec62443_2_1|ORG 1.6', 'csf2|GV.SC-05', 'bp10|BP09'], 'where': ''}, {'id': 'CIP-013-2 R2', 'title': 'Supply chain plan implementation', 'summary': 'Implement the supply chain risk management plans.', 'refs': ['iec62443_2_1|ORG 1.6', 'csf2|GV.SC-07'], 'where': ''}, {'id': 'CIP-013-2 R3', 'title': 'Supply chain plan review', 'summary': 'Review and approve the plans at least every 15 calendar months.', 'refs': ['iec62443_2_1|ORG 1.6', 'csf2|GV.SC-03'], 'where': ''}, {'id': 'CIP-014-3 R1', 'title': 'Transmission station risk assessment', 'summary': 'Assess transmission stations and substations to find those whose loss could cause instability or cascading.', 'refs': ['iec62443_2_1|ORG 3.1'], 'where': 'risk.wizard'}, {'id': 'CIP-014-3 R2', 'title': 'Third-party verification of the risk assessment', 'summary': 'An unaffiliated third party verifies the risk assessment.', 'refs': [], 'where': ''}, {'id': 'CIP-014-3 R3', 'title': 'Notify the Transmission Operator', 'summary': 'Tell the operating Transmission Operator which stations were identified.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'CIP-014-3 R4', 'title': 'Physical threats and vulnerabilities', 'summary': 'Evaluate physical threats and vulnerabilities for each identified station.', 'refs': ['iec62443_2_1|ORG 3.1'], 'where': ''}, {'id': 'CIP-014-3 R5', 'title': 'Physical security plans', 'summary': 'Develop and implement physical security plans for identified stations.', 'refs': ['iec62443_2_1|ORG 3.1'], 'where': ''}, {'id': 'CIP-014-3 R6', 'title': 'Third-party review of evaluation and plans', 'summary': 'An unaffiliated third party reviews the evaluation and the security plans.', 'refs': [], 'where': ''}, {'id': 'CIP-015-1 R1', 'title': 'Internal network security monitoring', 'summary': 'Monitor networks inside the Electronic Security Perimeters of high impact systems for anomalous activity.', 'refs': ['iec62443_2_1|EVENT 1.1', 'iec62443_3_3|SR 6.2', 'csf2|DE.CM-01'], 'where': ''}, {'id': 'CIP-015-1 R2', 'title': 'Monitoring data retention', 'summary': 'Retain the monitoring data needed to analyze anomalous activity.', 'refs': ['iec62443_2_1|EVENT 1.4', 'iec62443_2_1|DATA 1.4'], 'where': ''}, {'id': 'CIP-015-1 R3', 'title': 'Monitoring data protection', 'summary': 'Protect collected monitoring data from deletion and modification.', 'refs': ['iec62443_2_1|EVENT 1.6', 'iec62443_3_3|SR 3.9'], 'where': ''}]}, {'key': 'tsa_sd', 'name': 'TSA Security Directives: pipeline and rail cybersecurity', 'short': 'TSA SD', 'continent': 'North America', 'country': 'US', 'sector': 'Pipelines, freight and passenger rail', 'binding': 'Security directives (renewed annually)', 'version': 'SD Pipeline-2021-01G and SD Pipeline-2021-02G (2026 series); SD 1580/82-2022-01 series and SD 1580-21-01 / 1582-21-01 (revised 15 Jan 2026); check TSA for the current letter', 'as_of': '2026-12-22', 'url': 'https://www.tsa.gov/sd-and-ea', 'basis': "Public US Government directives; summaries are OTRiskGRC's own words. Some directive content is Sensitive Security Information and is not public.", 'attributes': [{'key': 'critical', 'name': 'Critical Cyber System (TSA)', 'level': 'suc', 'options': ['Yes', 'No']}], 'reporting': [{'obligation': 'Cybersecurity incident involving IT or OT systems', 'recipient': 'CISA', 'deadline': 'As soon as practicable, no later than 24 hours after identification'}], 'notes': '', 'items': [{'id': 'PL-01 Coordinator', 'title': 'Cybersecurity Coordinator', 'summary': 'Name a primary and alternate Cybersecurity Coordinator at corporate level, reachable by TSA and CISA at all times.', 'refs': ['iec62443_2_1|ORG 1.3'], 'where': 'gov.roles'}, {'id': 'PL-01 Reporting', 'title': 'Incident reporting to CISA', 'summary': 'Report IT and OT cybersecurity incidents to CISA within 24 hours.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'PL-01 Assessment', 'title': 'Gap assessment', 'summary': 'Review practices against the directive, find gaps and plan remediation.', 'refs': ['iec62443_2_1|ORG 2.4', 'csf2|ID.RA-01', 'iec62443_3_2|ZCR 5.2'], 'where': ''}, {'id': 'PL-02 Critical Cyber Systems', 'title': 'Identify Critical Cyber Systems', 'summary': 'Identify the IT and OT systems whose compromise could disrupt pipeline operations.', 'refs': ['iec62443_3_2|ZCR 1.1', 'iec62443_2_1|CM 1.1', 'csf2|ID.AM-05'], 'where': 'zones'}, {'id': 'PL-02 Segmentation', 'title': 'Network segmentation', 'summary': 'Segment networks so OT can keep operating safely if IT is compromised.', 'refs': ['iec62443_2_1|NET 1.1', 'iec62443_2_1|NET 1.4', 'iec62443_3_3|SR 5.1', 'iec62443_3_2|ZCR 3.1'], 'where': ''}, {'id': 'PL-02 Access control', 'title': 'Access control', 'summary': 'Access control including multi-factor authentication or equivalent for Critical Cyber Systems.', 'refs': ['iec62443_2_1|USER 1.9', 'iec62443_2_1|USER 1.4', 'iec62443_3_3|SR 1.1', 'iec62443_3_3|SR 2.1'], 'where': ''}, {'id': 'PL-02 Monitoring', 'title': 'Continuous monitoring and detection', 'summary': 'Monitoring and detection to find threats and anomalies affecting Critical Cyber Systems.', 'refs': ['iec62443_2_1|EVENT 1.1', 'iec62443_3_3|SR 6.2', 'csf2|DE.CM-01'], 'where': ''}, {'id': 'PL-02 Patching', 'title': 'Patch and update management', 'summary': 'Apply security patches and updates on a risk basis, with mitigations where patching is not possible.', 'refs': ['iec62443_2_1|COMP 3.2', 'iec62443_2_1|COMP 3.5', 'csf2|PR.PS-02'], 'where': ''}, {'id': 'PL-02 Implementation Plan', 'title': 'Cybersecurity Implementation Plan', 'summary': 'A TSA-approved plan describing how each required outcome is met.', 'refs': [], 'where': 'gov.policies'}, {'id': 'PL-02 CIRP', 'title': 'Cybersecurity Incident Response Plan', 'summary': 'An incident response plan to limit operational impact, exercised regularly.', 'refs': ['iec62443_2_1|EVENT 1.8', 'csf2|RS.MA-01'], 'where': ''}, {'id': 'PL-02 CAP', 'title': 'Cybersecurity Assessment Program', 'summary': 'A program and annual plan to assess how well the measures work, including architecture design reviews.', 'refs': ['iec62443_2_1|ORG 2.4', 'csf2|ID.IM-02', 'cmmi|D13'], 'where': ''}, {'id': 'PL-02 Records', 'title': 'Records for TSA', 'summary': 'Keep the records TSA needs to establish compliance.', 'refs': [], 'where': ''}, {'id': 'RL-21-01', 'title': 'Rail: coordinator, reporting and assessment', 'summary': 'Rail owners name a Cybersecurity Coordinator, report incidents to CISA and assess gaps.', 'refs': ['iec62443_2_1|ORG 1.3', 'iec62443_2_1|ORG 2.4'], 'where': 'gov.roles'}, {'id': 'RL-2022-01 CIP', 'title': 'Rail: Cybersecurity Implementation Plan', 'summary': 'TSA-approved plan covering segmentation, access control, monitoring and patching.', 'refs': ['iec62443_3_2|ZCR 3.1', 'iec62443_3_3|SR 5.1', 'iec62443_2_1|USER 1.9', 'iec62443_2_1|EVENT 1.1', 'iec62443_2_1|COMP 3.2'], 'where': ''}, {'id': 'RL-2022-01 CIRP', 'title': 'Rail: incident response plan', 'summary': 'Incident response plan exercised at least annually.', 'refs': ['iec62443_2_1|EVENT 1.8', 'csf2|RS.MA-01'], 'where': ''}, {'id': 'RL-2022-01 CAP', 'title': 'Rail: assessment program', 'summary': 'Assessment program and annual plan to test the measures.', 'refs': ['iec62443_2_1|ORG 2.4', 'cmmi|D13'], 'where': ''}]}, {'key': 'api_1164', 'name': 'API Standard 1164, Pipeline Control Systems Cybersecurity', 'short': 'API 1164', 'continent': 'North America', 'country': 'US', 'sector': 'Oil and gas pipeline SCADA', 'binding': 'Industry standard', 'version': 'Third edition (August 2021) with Errata 1', 'as_of': '2026-12-22', 'url': 'https://www.api.org/products-and-services/standards/important-standards-announcements/1164', 'basis': "Copyrighted API standard: section topics only; summaries are OTRiskGRC's own words.", 'attributes': [], 'reporting': [], 'notes': '', 'items': [{'id': 'Scope', 'title': 'Scope and IAC environment', 'summary': 'Define the industrial automation and control environment the program covers.', 'refs': ['iec62443_3_2|ZCR 1.1'], 'where': 'zones'}, {'id': 'Program', 'title': 'Cybersecurity program', 'summary': 'Run an IAC cybersecurity program with governance, roles, policies and links to the corporate program.', 'refs': ['iec62443_2_1|ORG 1.1', 'csf2|GV.RM-01', 'cmmi|D01'], 'where': ''}, {'id': 'Risk', 'title': 'Risk assessment', 'summary': 'Assess IAC cyber risk to safety, operations and the environment and prioritize mitigation.', 'refs': ['iec62443_3_2|ZCR 2.1', 'iec62443_3_2|ZCR 5.5', 'csf2|ID.RA-05'], 'where': 'risk.wizard'}, {'id': 'Tailoring', 'title': 'Tailoring of requirements', 'summary': 'Map existing program elements to the standard and plan the missing ones.', 'refs': ['iec62443_2_1|ORG 2.4'], 'where': ''}, {'id': 'Identify', 'title': 'Identify', 'summary': 'Asset inventory, architecture documents, data flows and risk identification.', 'refs': ['iec62443_2_1|CM 1.1', 'iec62443_2_1|CM 1.2', 'csf2|ID.AM-01', 'csf2|ID.AM-03'], 'where': ''}, {'id': 'Protect', 'title': 'Protect', 'summary': 'Isolation from non-IAC networks, access control, configuration and patch management.', 'refs': ['iec62443_2_1|NET 1.1', 'iec62443_2_1|USER 1.4', 'iec62443_2_1|CM 1.3', 'iec62443_2_1|COMP 3.2', 'csf2|PR.AA-05'], 'where': ''}, {'id': 'Detect', 'title': 'Detect', 'summary': 'Monitoring, logging and detection of anomalous events.', 'refs': ['iec62443_2_1|EVENT 1.1', 'iec62443_2_1|EVENT 1.4', 'csf2|DE.CM-01'], 'where': ''}, {'id': 'Respond', 'title': 'Respond', 'summary': 'Incident response planning, communication and analysis.', 'refs': ['iec62443_2_1|EVENT 1.8', 'csf2|RS.MA-01'], 'where': ''}, {'id': 'Recover', 'title': 'Recover', 'summary': 'Recovery planning, backups and improvement after incidents.', 'refs': ['iec62443_2_1|AVAIL 2.1', 'csf2|RC.RP-01'], 'where': ''}]}, {'key': 'uscg_101f', 'name': 'US Coast Guard cybersecurity in the Marine Transportation System (33 CFR part 101, subpart F)', 'short': 'USCG 33 CFR 101 F', 'continent': 'North America', 'country': 'US', 'sector': 'Maritime: US-flagged vessels, facilities and OCS facilities', 'binding': 'Federal regulation', 'version': 'Final rule 17 Jan 2025, effective 16 Jul 2025; training by 12 Jan 2026; Cybersecurity Officer, Assessment and Plan by 16 Jul 2027 (check eCFR for any delay for US-flagged vessels)', 'as_of': '2026-12-22', 'url': 'https://www.govinfo.gov/content/pkg/FR-2025-01-17/html/2025-00708.htm', 'basis': "Public US federal regulation; summaries are OTRiskGRC's own words.", 'attributes': [], 'reporting': [{'obligation': 'Reportable cyber incident', 'recipient': 'National Response Center', 'deadline': 'Without delay'}], 'notes': '', 'items': [{'id': '101.620', 'title': 'Owner or operator duties', 'summary': 'Make sure the Cybersecurity Plan is developed, approved and kept current and a Cybersecurity Officer is designated in writing.', 'refs': ['iec62443_2_1|ORG 1.3'], 'where': 'gov.roles'}, {'id': '101.625', 'title': 'Cybersecurity Officer (CySO)', 'summary': 'The CySO runs the assessment, measures, plan and drills and keeps the records.', 'refs': [], 'where': 'gov.roles'}, {'id': '101.630', 'title': 'Cybersecurity Plan', 'summary': 'A plan with the required sections, submitted for approval and kept current.', 'refs': ['iec62443_2_1|ORG 1.1'], 'where': 'gov.policies'}, {'id': '101.635', 'title': 'Drills and exercises', 'summary': 'Cybersecurity drills at least twice each calendar year and an exercise each year.', 'refs': ['iec62443_2_1|EVENT 1.8', 'csf2|ID.IM-02'], 'where': ''}, {'id': '101.640', 'title': 'Records and documentation', 'summary': 'Keep records of training, drills, exercises, threats, incidents and plan audits.', 'refs': [], 'where': ''}, {'id': '101.645', 'title': 'Communications', 'summary': 'Means for the CySO to tell personnel about changing cyber conditions.', 'refs': ['iec62443_2_1|EVENT 1.2', 'csf2|RS.CO-03'], 'where': ''}, {'id': '101.650(a)', 'title': 'Account security', 'summary': 'Lockout after failed logins, no default passwords, password strength, MFA, least privilege.', 'refs': ['iec62443_2_1|USER 1.11', 'iec62443_2_1|USER 1.15', 'iec62443_2_1|USER 1.9', 'iec62443_3_3|SR 1.5', 'iec62443_3_3|SR 1.11'], 'where': ''}, {'id': '101.650(b)', 'title': 'Device security', 'summary': 'Approved hardware, firmware and software list; executable code disabled by default; inventory.', 'refs': ['iec62443_2_1|CM 1.1', 'iec62443_2_1|COMP 1.1', 'iec62443_3_3|SR 2.4', 'iec62443_3_3|SR 7.7'], 'where': ''}, {'id': '101.650(c)', 'title': 'Data security', 'summary': 'Capture and protect logs; encrypt data where feasible.', 'refs': ['iec62443_2_1|EVENT 1.6', 'iec62443_2_1|DATA 1.5', 'iec62443_3_3|SR 3.9', 'iec62443_3_3|SR 4.1'], 'where': ''}, {'id': '101.650(d)', 'title': 'Cybersecurity training', 'summary': 'Training for everyone with system access, more for key personnel.', 'refs': ['iec62443_2_1|ORG 1.4', 'iec62443_2_1|ORG 1.5', 'csf2|PR.AT-01'], 'where': ''}, {'id': '101.650(e)', 'title': 'Risk management', 'summary': 'Cybersecurity Assessment, penetration testing with plan renewal and vulnerability management.', 'refs': ['iec62443_3_2|ZCR 5.1', 'iec62443_2_1|EVENT 1.9', 'csf2|ID.RA-01', 'bp10|BP06'], 'where': 'risk.wizard'}, {'id': '101.650(f)', 'title': 'Supply chain', 'summary': 'Consider cybersecurity in procurement; vendors report vulnerabilities and incidents.', 'refs': ['iec62443_2_1|ORG 1.6', 'csf2|GV.SC-05'], 'where': ''}, {'id': '101.650(g)', 'title': 'Resilience and incident response', 'summary': 'Report incidents, keep an incident response plan, back up critical systems and test recovery.', 'refs': ['iec62443_2_1|EVENT 1.8', 'iec62443_2_1|AVAIL 1.1', 'csf2|RS.MA-01'], 'where': ''}, {'id': '101.650(h)', 'title': 'Network segmentation', 'summary': 'Segment IT from OT and log and monitor IT/OT connections.', 'refs': ['iec62443_2_1|NET 1.1', 'iec62443_3_3|SR 5.1', 'iec62443_3_3|SR 5.2'], 'where': ''}, {'id': '101.650(i)', 'title': 'Physical security', 'summary': 'Limit physical access to OT and related IT and secure unused ports.', 'refs': ['iec62443_2_1|ORG 3.1', 'csf2|PR.AA-06'], 'where': ''}, {'id': '101.655', 'title': 'Compliance dates', 'summary': 'Meet the plan submission and assessment deadlines.', 'refs': [], 'where': ''}, {'id': '101.665', 'title': 'Waivers and equivalents', 'summary': 'Request waivers or equivalence determinations where needed.', 'refs': [], 'where': ''}]}, {'key': 'awia', 'name': "America's Water Infrastructure Act section 2013 (SDWA section 1433) risk and resilience assessment and emergency response plan", 'short': 'AWIA RRA/ERP', 'continent': 'North America', 'country': 'US', 'sector': 'Water (community water systems serving more than 3,300 people)', 'binding': 'Federal law', 'version': 'SDWA section 1433 as amended by AWIA (2018); 2025-2026 five-year recertification cycle (last ERP deadline 31 Dec 2026)', 'as_of': '2026-12-22', 'url': 'https://www.epa.gov/system/files/documents/2024-07/awia-sdwa1433-factsheet.pdf', 'basis': "Public US law and EPA guidance; summaries are OTRiskGRC's own words. AWWA's cybersecurity guidance and tool are used alongside the core frameworks.", 'attributes': [{'key': 'population', 'name': 'Population served', 'level': 'scope', 'options': ['100,000 or more', '50,000 to 99,999', '3,301 to 49,999']}], 'reporting': [{'obligation': 'Certify the risk and resilience assessment (RRA)', 'recipient': 'US EPA', 'deadline': 'By the population-based deadline, then every five years'}, {'obligation': 'Certify the emergency response plan (ERP)', 'recipient': 'US EPA', 'deadline': 'Within six months of the RRA certification'}], 'notes': '', 'items': [{'id': '1433(a)(1)', 'title': 'Risk and resilience assessment', 'summary': 'Assess risk to the system from malevolent acts (including cyber) and natural hazards.', 'refs': ['iec62443_3_2|ZCR 2.1', 'iec62443_3_2|ZCR 5.1', 'csf2|ID.RA-03'], 'where': 'risk.wizard'}, {'id': '1433(a)(2)(A)', 'title': 'Resilience of system assets', 'summary': 'Assess pipes and conveyances, physical barriers, source water, treatment, storage, distribution and electronic, computer and automated systems, including their security.', 'refs': ['iec62443_3_2|ZCR 1.1', 'iec62443_2_1|CM 1.1', 'csf2|ID.AM-01'], 'where': 'risk.dependencies'}, {'id': '1433(a)(2)(B)', 'title': 'Monitoring practices', 'summary': 'Assess monitoring practices.', 'refs': ['iec62443_2_1|EVENT 1.1', 'csf2|DE.CM-01'], 'where': ''}, {'id': '1433(a)(2)(C)', 'title': 'Financial infrastructure', 'summary': 'Assess the financial infrastructure of the system.', 'refs': [], 'where': 'finance'}, {'id': '1433(a)(2)(D)', 'title': 'Chemicals', 'summary': 'Assess the use, storage and handling of chemicals.', 'refs': [], 'where': 'risk.wizard'}, {'id': '1433(a)(2)(E)', 'title': 'Operation and maintenance', 'summary': 'Assess operation and maintenance of the system.', 'refs': ['iec62443_2_1|CM 1.4', 'iec62443_2_1|AVAIL 1.2'], 'where': ''}, {'id': '1433(a)(2)(F)', 'title': 'Capital and operational needs', 'summary': 'Evaluate capital and operational needs for risk and resilience management.', 'refs': [], 'where': 'finance'}, {'id': '1433(b)', 'title': 'ERP: strategies and resources', 'summary': 'Emergency response plan with strategies and resources to improve resilience, including physical security and cybersecurity.', 'refs': ['iec62443_2_1|AVAIL 1.1', 'csf2|RC.RP-01'], 'where': ''}, {'id': '1433(b)(2)', 'title': 'ERP: plans, procedures and equipment', 'summary': 'Plans and procedures for responding to a malevolent act or natural hazard, including alternative sources and isolation.', 'refs': ['iec62443_2_1|EVENT 1.8', 'iec62443_2_1|AVAIL 1.3'], 'where': ''}, {'id': '1433(b)(3)', 'title': 'ERP: actions to lessen impact', 'summary': 'Actions, procedures and equipment that lessen the impact, including detection strategies.', 'refs': ['iec62443_2_1|EVENT 1.1', 'csf2|DE.AE-02'], 'where': ''}, {'id': '1433(c)', 'title': 'Coordination with local emergency planning', 'summary': 'Coordinate with local emergency planning committees when preparing or revising the assessment or plan.', 'refs': [], 'where': 'gov.committees'}, {'id': '1433(d)', 'title': 'Certification and five-year review', 'summary': 'Certify the RRA and ERP to EPA and review and recertify them every five years.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'AWWA', 'title': 'AWWA cybersecurity guidance', 'summary': "Use AWWA's water sector cybersecurity risk management guidance and tool to prioritize controls.", 'refs': ['csf2|GV.RM-01'], 'where': ''}]}, {'key': 'nrc_7354', 'name': 'NRC protection of digital computer and communication systems and networks (10 CFR 73.54)', 'short': '10 CFR 73.54', 'continent': 'North America', 'country': 'US', 'sector': 'Nuclear power reactors', 'binding': 'Federal regulation', 'version': 'Current eCFR text; Regulatory Guide 5.71 Rev. 1 (2023); incident notifications under 10 CFR 73.77', 'as_of': '2026-12-22', 'url': 'https://www.nrc.gov/reading-rm/doc-collections/cfr/part073/part073-0054.html', 'basis': "Public US federal regulation; summaries are OTRiskGRC's own words.", 'attributes': [], 'reporting': [{'obligation': 'Cyber security event notification (10 CFR 73.77)', 'recipient': 'NRC Headquarters Operations Center', 'deadline': 'Within 1, 4 or 8 hours depending on the event; confirm the category in 73.77'}], 'notes': '', 'items': [{'id': '73.54(a)', 'title': 'Protect critical digital assets', 'summary': 'Protect digital systems tied to safety, security, emergency preparedness and support functions from cyber attack.', 'refs': ['iec62443_3_2|ZCR 1.1', 'iec62443_2_1|CM 1.1'], 'where': ''}, {'id': '73.54(b)(1)', 'title': 'Identify critical digital assets', 'summary': 'Analyze digital systems and identify the critical digital assets.', 'refs': ['iec62443_3_2|ZCR 1.1', 'iec62443_2_1|CM 1.1', 'csf2|ID.AM-05'], 'where': 'zones'}, {'id': '73.54(b)(2)', 'title': 'Cyber security program', 'summary': 'Establish, implement and maintain a cyber security program.', 'refs': ['iec62443_2_1|ORG 1.1'], 'where': ''}, {'id': '73.54(b)(3)', 'title': 'Part of the physical protection program', 'summary': 'Incorporate the cyber security program into the physical protection program.', 'refs': ['iec62443_2_1|ORG 3.1'], 'where': ''}, {'id': '73.54(c)', 'title': 'Defense in depth', 'summary': 'Design the program to implement security controls, apply defense in depth and keep functions from being adversely affected.', 'refs': ['iec62443_2_1|NET 1.1', 'iec62443_3_2|ZCR 3.1', 'iec62443_3_3|SR 5.1'], 'where': ''}, {'id': '73.54(d)(1)', 'title': 'Awareness and training', 'summary': 'Make sure people are aware of cyber security and trained.', 'refs': ['iec62443_2_1|ORG 1.4'], 'where': ''}, {'id': '73.54(d)(2)', 'title': 'Evaluate and manage cyber risk', 'summary': 'Evaluate and manage cyber risks.', 'refs': ['iec62443_3_2|ZCR 5.5', 'csf2|ID.RA-05'], 'where': 'risk.wizard'}, {'id': '73.54(d)(3)', 'title': 'Evaluate modifications', 'summary': 'Evaluate modifications to critical digital assets before they are implemented.', 'refs': ['iec62443_2_1|CM 1.4', 'csf2|ID.RA-07'], 'where': ''}, {'id': '73.54(e)(1)', 'title': 'Cyber security plan', 'summary': 'A cyber security plan that describes how the requirements are met.', 'refs': [], 'where': 'gov.policies'}, {'id': '73.54(e)(2)', 'title': 'Incident response and recovery', 'summary': 'Incident response and recovery for cyber attacks.', 'refs': ['iec62443_2_1|EVENT 1.8', 'iec62443_2_1|AVAIL 1.1'], 'where': ''}, {'id': '73.54(f)', 'title': 'Policies and procedures', 'summary': 'Policies, implementing procedures and the site-specific analysis.', 'refs': ['iec62443_2_1|ORG 1.1'], 'where': ''}, {'id': '73.54(g)', 'title': 'Program review', 'summary': 'Review the program as part of the physical security program reviews.', 'refs': ['iec62443_2_1|ORG 2.4'], 'where': ''}, {'id': '73.54(h)', 'title': 'Records', 'summary': 'Keep records and supporting technical documentation as required.', 'refs': [], 'where': ''}]}, {'key': 'c2m2', 'name': 'DOE Cybersecurity Capability Maturity Model (C2M2)', 'short': 'C2M2', 'continent': 'North America', 'country': 'US', 'sector': 'Energy (electricity, oil and natural gas)', 'binding': 'Voluntary maturity model', 'version': 'Version 2.1 (June 2022)', 'as_of': '2026-12-22', 'url': 'https://www.energy.gov/ceser/cybersecurity-capability-maturity-model-c2m2', 'basis': "Public US Government model; domain names only; summaries are OTRiskGRC's own words. Practices are scored in the C2M2 tool.", 'attributes': [{'key': 'target_mil', 'name': 'Target maturity indicator level', 'level': 'scope', 'options': ['MIL1', 'MIL2', 'MIL3']}], 'reporting': [], 'notes': '', 'items': [{'id': 'ASSET', 'title': 'Asset, Change, and Configuration Management', 'summary': 'Manage IT and OT assets, configurations and changes in proportion to risk.', 'refs': ['iec62443_2_1|CM 1.1', 'iec62443_2_1|CM 1.3', 'iec62443_2_1|CM 1.4', 'cmmi|D02', 'cmmi|D03'], 'where': ''}, {'id': 'THREAT', 'title': 'Threat and Vulnerability Management', 'summary': 'Find, analyze and manage threats and vulnerabilities.', 'refs': ['iec62443_2_1|EVENT 1.9', 'csf2|ID.RA-02', 'cmmi|D13'], 'where': ''}, {'id': 'RISK', 'title': 'Risk Management', 'summary': 'Establish and run a cyber risk management program.', 'refs': ['iec62443_3_2|ZCR 5.5', 'csf2|GV.RM-01', 'cmmi|D01'], 'where': 'risk.wizard'}, {'id': 'ACCESS', 'title': 'Identity and Access Management', 'summary': 'Manage identities, credentials and logical and physical access.', 'refs': ['iec62443_2_1|USER 1.4', 'iec62443_2_1|USER 2.1', 'cmmi|D05'], 'where': ''}, {'id': 'SITUATION', 'title': 'Situational Awareness', 'summary': 'Log, monitor and maintain a common operating picture.', 'refs': ['iec62443_2_1|EVENT 1.1', 'iec62443_2_1|EVENT 1.7', 'csf2|DE.CM-01', 'cmmi|D12'], 'where': ''}, {'id': 'RESPONSE', 'title': 'Event and Incident Response, Continuity of Operations', 'summary': 'Detect, analyze and respond to events and keep operations going.', 'refs': ['iec62443_2_1|EVENT 1.8', 'iec62443_2_1|AVAIL 1.1', 'csf2|RS.MA-01', 'cmmi|D11', 'cmmi|D12'], 'where': ''}, {'id': 'THIRD-PARTIES', 'title': 'Third-Party Risk Management', 'summary': 'Manage cyber risk from suppliers and other third parties.', 'refs': ['iec62443_2_1|ORG 1.6', 'csf2|GV.SC-01', 'cmmi|D06'], 'where': ''}, {'id': 'WORKFORCE', 'title': 'Workforce Management', 'summary': 'Plans, training and personnel practices for a cyber-ready workforce.', 'refs': ['iec62443_2_1|ORG 1.4', 'iec62443_2_1|ORG 1.5', 'iec62443_2_1|ORG 1.2', 'cmmi|D15', 'cmmi|D07'], 'where': ''}, {'id': 'ARCHITECTURE', 'title': 'Cybersecurity Architecture', 'summary': 'Network protection, segmentation and security architecture.', 'refs': ['iec62443_2_1|NET 1.1', 'iec62443_3_2|ZCR 3.1', 'cmmi|D04', 'cmmi|D10'], 'where': ''}, {'id': 'PROGRAM', 'title': 'Cybersecurity Program Management', 'summary': 'Strategy, sponsorship and oversight of the cybersecurity program.', 'refs': ['iec62443_2_1|ORG 1.1', 'csf2|GV.RR-01', 'cmmi|D01'], 'where': 'gov.charter'}]}, {'key': 'ca_ccspa', 'name': 'Critical Cyber Systems Protection Act (Canada, Bill C-8)', 'short': 'CCSPA', 'continent': 'North America', 'country': 'Canada', 'sector': 'Federally regulated energy, transportation, telecommunications, finance and nuclear', 'binding': 'Federal law (phased commencement)', 'version': 'S.C. 2026, c. 9, s. 11; royal assent 15 June 2026; provisions not yet in force as of Dec 2026 (phased by order in council)', 'as_of': '2026-12-22', 'url': 'https://laws-lois.justice.gc.ca/eng/acts/C-47.4/page-1.html', 'basis': "Public Canadian legislation; summaries are OTRiskGRC's own words.", 'attributes': [{'key': 'designated', 'name': 'Designated operator', 'level': 'scope', 'options': ['Yes', 'No', 'Pending']}], 'reporting': [{'obligation': 'Cyber security incident affecting a critical cyber system (s. 17)', 'recipient': 'Communications Security Establishment', 'deadline': 'Within the period set by regulations, not more than 72 hours'}, {'obligation': 'Notify the appropriate regulator after reporting (s. 18)', 'recipient': 'Appropriate regulator', 'deadline': 'Immediately after the report'}], 'notes': '', 'items': [{'id': 's. 9(1)(a)', 'title': 'Program: identify and manage risks', 'summary': 'Cyber security program that identifies and manages risks, including supply chain and third-party risks.', 'refs': ['iec62443_2_1|ORG 1.1', 'csf2|GV.RM-01', 'iec62443_2_1|ORG 1.6'], 'where': ''}, {'id': 's. 9(1)(b)', 'title': 'Program: protect critical cyber systems', 'summary': 'Program steps to protect critical cyber systems from compromise.', 'refs': ['iec62443_2_1|ORG 2.1', 'csf2|PR.PS-01'], 'where': ''}, {'id': 's. 9(1)(c)', 'title': 'Program: detect incidents', 'summary': 'Program steps to detect cyber security incidents.', 'refs': ['iec62443_2_1|EVENT 1.1', 'csf2|DE.CM-01'], 'where': ''}, {'id': 's. 9(1)(d)', 'title': 'Program: minimize impact', 'summary': 'Program steps to minimize the impact of incidents.', 'refs': ['iec62443_2_1|EVENT 1.8', 'iec62443_2_1|AVAIL 1.1'], 'where': ''}, {'id': 's. 10', 'title': 'Provide the program to the regulator', 'summary': 'Give the program to the appropriate regulator after it is established.', 'refs': [], 'where': 'gov.reporting'}, {'id': 's. 12', 'title': 'Implement and maintain the program', 'summary': 'Implement and maintain the cyber security program.', 'refs': ['iec62443_2_1|ORG 2.4'], 'where': ''}, {'id': 's. 13', 'title': 'Review the program', 'summary': 'Review the program as required and tell the regulator the result.', 'refs': ['iec62443_2_1|ORG 2.4'], 'where': 'gov.reporting'}, {'id': 's. 14', 'title': 'Notify other changes', 'summary': 'Notify the regulator of prescribed changes such as ownership, control or supply chain changes.', 'refs': [], 'where': 'gov.reporting'}, {'id': 's. 15', 'title': 'Mitigate supply chain and third-party risks', 'summary': 'Mitigate supply chain and third-party risks as soon as they are identified.', 'refs': ['iec62443_2_1|ORG 1.6', 'csf2|GV.SC-07'], 'where': ''}, {'id': 's. 17-18', 'title': 'Report incidents', 'summary': 'Report incidents to CSE within the set period and then notify the regulator.', 'refs': [], 'where': 'gov.reporting'}, {'id': 's. 20', 'title': 'Comply with cyber security directions', 'summary': 'Comply with any cyber security direction issued to the operator.', 'refs': [], 'where': ''}, {'id': 's. 30', 'title': 'Records', 'summary': 'Keep records of program steps, reported incidents, supply chain mitigation and directions.', 'refs': [], 'where': ''}]}, {'key': 'br_aneel_ons', 'name': 'ANEEL Resolução Normativa 964/2021 and ONS RO-CB.BR.01 minimum cybersecurity controls', 'short': 'ANEEL 964 / ONS RO-CB', 'continent': 'South America', 'country': 'Brazil', 'sector': 'Electric (agents of the National Interconnected System)', 'binding': 'Regulation and grid procedure', 'version': 'REN ANEEL 964/2021 (in force 1 Jul 2022); ONS RO-CB.BR.01 (Submódulo 5.13, published Jul 2021; ONS review survey opened Dec 2025 - check for a newer revision)', 'as_of': '2026-12-22', 'url': 'https://www.gov.br/aneel/pt-br/empreendedores/seguranca-cibernetica', 'basis': "Public Brazilian regulation and ONS procedure; summaries are OTRiskGRC's own words. Confirm details against the current RO-CB.BR.01 revision.", 'attributes': [], 'reporting': [{'obligation': 'Relevant cyber incidents and crises (REN 964)', 'recipient': 'ANEEL (OSCIP system) and the sector coordination team', 'deadline': 'As soon as the agent knows of the incident and its size'}], 'notes': '', 'items': [{'id': 'REN 964 Policy', 'title': 'Board-approved cybersecurity policy', 'summary': "A cybersecurity policy proportionate to the agent's size, approved by the board or equivalent body.", 'refs': ['iec62443_2_1|ORG 1.1', 'csf2|GV.PO-01'], 'where': 'gov.policies'}, {'id': 'REN 964 Prevention', 'title': 'Prevent, detect, respond and reduce vulnerabilities', 'summary': 'The policy commits to preventing, detecting, responding to and reducing vulnerability to incidents.', 'refs': ['iec62443_2_1|ORG 2.1'], 'where': ''}, {'id': 'REN 964 Risk', 'title': 'Risk management process', 'summary': 'Processes to manage, assess and treat cybersecurity risk.', 'refs': ['csf2|GV.RM-01', 'iec62443_3_2|ZCR 5.5'], 'where': 'risk.wizard'}, {'id': 'REN 964 Incidents', 'title': 'Incident relevance criteria and procedures', 'summary': 'Criteria to judge incident relevance and procedures for prevention, handling and response.', 'refs': ['iec62443_2_1|EVENT 1.8'], 'where': ''}, {'id': 'REN 964 Culture', 'title': 'Awareness and culture', 'summary': 'Spread a cybersecurity culture through awareness and training.', 'refs': ['iec62443_2_1|ORG 1.4'], 'where': ''}, {'id': 'REN 964 Notification', 'title': 'Notify relevant incidents', 'summary': 'Notify relevant incidents to ANEEL and the sector coordination team and keep records.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'RO 4.1 Segmentation', 'title': 'Architecture: security zones', 'summary': 'Segregate networks into security zones by function.', 'refs': ['iec62443_2_1|NET 1.1', 'iec62443_3_2|ZCR 3.1', 'iec62443_3_3|SR 5.1'], 'where': 'zones'}, {'id': 'RO 4.1 Remote access', 'title': 'Architecture: remote access through VPN', 'summary': 'External access to regulated components only through VPN.', 'refs': ['iec62443_2_1|NET 3.1', 'iec62443_2_1|NET 3.2', 'iec62443_3_3|SR 1.13'], 'where': ''}, {'id': 'RO 4.1 Endpoint', 'title': 'Architecture: anti-malware', 'summary': 'Deploy and update anti-malware in the regulated environment.', 'refs': ['iec62443_2_1|COMP 2.2', 'iec62443_3_3|SR 3.2'], 'where': ''}, {'id': 'RO 4.2', 'title': 'Governance: responsible manager and policy', 'summary': 'Name the manager responsible and keep the cybersecurity policy.', 'refs': ['iec62443_2_1|ORG 1.3'], 'where': 'gov.roles'}, {'id': 'RO 4.3', 'title': 'Asset inventory and hardening', 'summary': 'Inventory assets at least every 24 months with type, maker, function, addresses, protocols and versions; harden them.', 'refs': ['iec62443_2_1|CM 1.1', 'iec62443_2_1|COMP 1.1'], 'where': ''}, {'id': 'RO 4.4', 'title': 'Vulnerability management', 'summary': 'Identify and treat vulnerabilities with an update schedule.', 'refs': ['iec62443_2_1|COMP 3.2', 'iec62443_2_1|EVENT 1.9'], 'where': ''}, {'id': 'RO 4.5', 'title': 'Access management', 'summary': 'Access policy, password complexity, revocation and multi-factor authentication.', 'refs': ['iec62443_2_1|USER 1.11', 'iec62443_2_1|USER 1.2', 'iec62443_2_1|USER 1.9'], 'where': ''}, {'id': 'RO 4.6', 'title': 'Monitoring and incident response', 'summary': 'Manage security events and incidents, alert on suspicious activity and test regularly.', 'refs': ['iec62443_2_1|EVENT 1.1', 'iec62443_2_1|EVENT 1.8'], 'where': ''}, {'id': 'RO Exceptions', 'title': 'Documented exceptions', 'summary': 'Document and justify any exception to the minimum controls.', 'refs': [], 'where': ''}]}, {'key': 'cl_21663', 'name': 'Ley 21.663 Marco de Ciberseguridad: duties of operators of vital importance (OIV)', 'short': 'Ley 21.663', 'continent': 'South America', 'country': 'Chile', 'sector': 'Essential services and operators of vital importance', 'binding': 'National law', 'version': 'Ley 21.663 (published 8 Apr 2024); OIV duties (art. 5, 8, 9) in force 1 Mar 2025; ANCI general instructions (IG 2-4, Dec 2025)', 'as_of': '2026-12-22', 'url': 'https://www.bcn.cl/leychile/navegar?idNorma=1202434', 'basis': "Public Chilean law; summaries are OTRiskGRC's own words. Confirm the lettering of article 8 against the official text.", 'attributes': [{'key': 'oiv', 'name': 'Qualified as operator of vital importance (OIV)', 'level': 'scope', 'options': ['Yes', 'No (essential service only)']}], 'reporting': [{'obligation': 'Significant cyber incident: early alert (art. 9)', 'recipient': 'CSIRT Nacional (ANCI platform)', 'deadline': 'Within 3 hours'}, {'obligation': 'Incident update with assessment, severity and impact', 'recipient': 'CSIRT Nacional', 'deadline': 'Within 72 hours (24 hours for an OIV when an essential service is affected)'}, {'obligation': 'Final report', 'recipient': 'CSIRT Nacional', 'deadline': 'Within 15 calendar days'}], 'notes': '', 'items': [{'id': 'Art. 8 ISMS', 'title': 'Continuous information security management system', 'summary': 'Run a continuous ISMS that identifies risks to networks, systems, data and continuity.', 'refs': ['iec62443_2_1|ORG 1.1', 'csf2|GV.RM-01'], 'where': ''}, {'id': 'Art. 8 Register', 'title': 'Record of ISMS actions', 'summary': 'Keep a record of the actions that make up the ISMS.', 'refs': [], 'where': ''}, {'id': 'Art. 8 Continuity', 'title': 'Operational continuity and cybersecurity plans', 'summary': 'Prepare and implement operational continuity and cybersecurity plans, reviewed periodically.', 'refs': ['iec62443_2_1|AVAIL 1.1', 'csf2|RC.RP-01'], 'where': ''}, {'id': 'Art. 8 Review', 'title': 'Continuous review, exercises and audits', 'summary': 'Review, exercise and audit continuously to find vulnerabilities.', 'refs': ['iec62443_2_1|ORG 2.4', 'iec62443_2_1|EVENT 1.9', 'bp10|BP06'], 'where': ''}, {'id': 'Art. 8 Containment', 'title': 'Reduce impact and spread', 'summary': 'Adopt measures to reduce the impact and spread of incidents.', 'refs': ['iec62443_2_1|EVENT 1.8', 'iec62443_3_3|SR 5.1'], 'where': ''}, {'id': 'Art. 8 Certification', 'title': 'Cybersecurity certifications', 'summary': 'Hold the cybersecurity certifications the authority requires.', 'refs': [], 'where': ''}, {'id': 'Art. 8 Inform', 'title': 'Inform those affected', 'summary': 'Tell potentially affected people about incidents where required.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'Art. 8 Training', 'title': 'Training and awareness', 'summary': 'Continuous training and awareness programs.', 'refs': ['iec62443_2_1|ORG 1.4'], 'where': ''}, {'id': 'Art. 8 Delegate', 'title': 'Cybersecurity delegate', 'summary': 'Name a cybersecurity delegate as counterpart to ANCI, independent of the IT area.', 'refs': [], 'where': 'gov.roles'}, {'id': 'Art. 9', 'title': 'Report incidents', 'summary': 'Report significant incidents to CSIRT Nacional within the set deadlines.', 'refs': [], 'where': 'gov.reporting'}]}, {'key': 'co_cno', 'name': 'CNO Acuerdo 1960 (2025) and CNO cybersecurity guide with critical asset criteria (Acuerdo 1502)', 'short': 'CNO 1960', 'continent': 'South America', 'country': 'Colombia', 'sector': 'Electric (National Interconnected System)', 'binding': 'Sector agreement (mandatory for SIN agents)', 'version': 'Acuerdo CNO 1960 (April 2025, risk assessments due April 2026); Acuerdo CNO 1502 (2 Dec 2021) critical asset criteria', 'as_of': '2026-12-22', 'url': 'https://gestornormativo.creg.gov.co/gestor/entorno/docs/resolucion_minminas_40333_2026.htm', 'basis': "Built from public summaries of the agreements; summaries are OTRiskGRC's own words. Confirm every item against the official CNO text before relying on it.", 'attributes': [{'key': 'critical', 'name': 'Critical asset (Acuerdo 1502 Annex 1 criteria)', 'level': 'suc', 'options': ['Yes', 'No']}], 'reporting': [{'obligation': 'Periodic implementation progress', 'recipient': 'CNO', 'deadline': 'As set in the agreement (confirm)'}], 'notes': '', 'items': [{'id': 'Critical assets', 'title': 'Identify critical assets', 'summary': 'Identify critical cyber assets using the criteria in Acuerdo 1502 Annex 1.', 'refs': ['iec62443_3_2|ZCR 1.1', 'iec62443_2_1|CM 1.1'], 'where': 'zones'}, {'id': 'Risk assessment', 'title': 'Risk assessment including suppliers', 'summary': 'Assess internal and supplier cyber risk, especially for critical assets.', 'refs': ['iec62443_3_2|ZCR 5.5', 'iec62443_2_1|ORG 1.6'], 'where': 'risk.wizard'}, {'id': 'Documentation', 'title': 'Documented controls', 'summary': 'Document the cybersecurity controls and their management.', 'refs': ['iec62443_2_1|ORG 1.1'], 'where': ''}, {'id': 'Access', 'title': 'Access management', 'summary': 'Manage access to critical assets.', 'refs': ['iec62443_2_1|USER 1.4'], 'where': ''}, {'id': 'Monitoring', 'title': 'Monitoring', 'summary': 'Monitor critical assets for security events.', 'refs': ['iec62443_2_1|EVENT 1.1'], 'where': ''}, {'id': 'Baselines', 'title': 'Configuration baselines', 'summary': 'Keep configuration baselines.', 'refs': ['iec62443_2_1|CM 1.3'], 'where': ''}, {'id': 'Patching', 'title': 'Patch management', 'summary': 'Manage security patches.', 'refs': ['iec62443_2_1|COMP 3.2'], 'where': ''}, {'id': 'Removable media', 'title': 'Removable media control', 'summary': 'Control removable media.', 'refs': ['iec62443_2_1|COMP 1.2'], 'where': ''}, {'id': 'Resilience', 'title': 'Operational resilience', 'summary': 'Keep operations resilient to cyber events.', 'refs': ['iec62443_2_1|AVAIL 1.1'], 'where': ''}, {'id': 'Supply chain', 'title': 'Supply chain', 'summary': 'Manage supply chain cyber risk.', 'refs': ['iec62443_2_1|ORG 1.6'], 'where': ''}, {'id': 'Penetration testing', 'title': 'Penetration testing', 'summary': 'Run penetration tests.', 'refs': ['bp10|BP06', 'cmmi|D13'], 'where': ''}, {'id': 'Backup', 'title': 'Backup and restoration', 'summary': 'Back up and test restoration.', 'refs': ['iec62443_2_1|AVAIL 2.1', 'iec62443_2_1|AVAIL 2.5'], 'where': ''}, {'id': 'Reporting', 'title': 'Progress reporting', 'summary': 'Report implementation progress.', 'refs': [], 'where': 'gov.reporting'}]}, {'key': 'eu_nis2', 'name': 'NIS2 Directive (EU) 2022/2555, with national transposition laws', 'short': 'NIS2', 'continent': 'Europe', 'country': 'EU', 'sector': 'Essential and important entities', 'binding': 'EU directive (applies through national law)', 'version': "OJ L 333, 27.12.2022; national laws such as Germany's NIS2 implementation (BSI Act, in force 6 Dec 2025) - check the member state law that applies", 'as_of': '2026-12-22', 'url': 'https://eur-lex.europa.eu/eli/dir/2022/2555/oj', 'basis': "EU legal text (EUR-Lex); summaries are OTRiskGRC's own words.", 'attributes': [{'key': 'entity', 'name': 'Entity type', 'level': 'scope', 'options': ['Essential', 'Important', 'Not in scope']}], 'reporting': [{'obligation': 'Significant incident: early warning (Art. 23(4)(a))', 'recipient': 'National CSIRT or competent authority', 'deadline': 'Within 24 hours of becoming aware'}, {'obligation': 'Incident notification (Art. 23(4)(b))', 'recipient': 'National CSIRT or competent authority', 'deadline': 'Within 72 hours of becoming aware'}, {'obligation': 'Final report (Art. 23(4)(d))', 'recipient': 'National CSIRT or competent authority', 'deadline': 'Within one month of the notification'}], 'notes': '', 'items': [{'id': 'Art. 20(1)', 'title': 'Management body approval and oversight', 'summary': 'Management bodies approve and oversee the risk-management measures and can be held liable.', 'refs': ['csf2|GV.RR-01', 'iec62443_2_1|ORG 1.1'], 'where': 'gov.charter'}, {'id': 'Art. 20(2)', 'title': 'Management body training', 'summary': 'Members of management bodies follow cybersecurity training.', 'refs': ['iec62443_2_1|ORG 1.5'], 'where': ''}, {'id': 'Art. 21(1)', 'title': 'Appropriate and proportionate measures', 'summary': 'Technical, operational and organizational measures proportionate to the risk.', 'refs': ['iec62443_2_1|ORG 2.1', 'csf2|GV.RM-01'], 'where': ''}, {'id': 'Art. 21(2)(a)', 'title': 'Risk analysis and security policies', 'summary': 'Policies on risk analysis and information system security.', 'refs': ['csf2|GV.PO-01', 'iec62443_3_2|ZCR 5.5'], 'where': 'risk.wizard'}, {'id': 'Art. 21(2)(b)', 'title': 'Incident handling', 'summary': 'Incident handling.', 'refs': ['iec62443_2_1|EVENT 1.8', 'csf2|RS.MA-01'], 'where': ''}, {'id': 'Art. 21(2)(c)', 'title': 'Business continuity and crisis management', 'summary': 'Business continuity, backup management, disaster recovery and crisis management.', 'refs': ['iec62443_2_1|AVAIL 1.1', 'iec62443_2_1|AVAIL 2.1', 'csf2|RC.RP-01'], 'where': ''}, {'id': 'Art. 21(2)(d)', 'title': 'Supply chain security', 'summary': 'Security of relationships with direct suppliers and service providers.', 'refs': ['iec62443_2_1|ORG 1.6', 'csf2|GV.SC-05'], 'where': ''}, {'id': 'Art. 21(2)(e)', 'title': 'Secure acquisition, development and maintenance', 'summary': 'Security in acquisition, development and maintenance, including vulnerability handling and disclosure.', 'refs': ['iec62443_2_1|ORG 2.3', 'iec62443_2_1|EVENT 1.9'], 'where': ''}, {'id': 'Art. 21(2)(f)', 'title': 'Assessing effectiveness', 'summary': 'Policies and procedures to assess how effective the measures are.', 'refs': ['iec62443_2_1|ORG 2.4', 'csf2|ID.IM-01'], 'where': ''}, {'id': 'Art. 21(2)(g)', 'title': 'Cyber hygiene and training', 'summary': 'Basic cyber hygiene practices and cybersecurity training.', 'refs': ['iec62443_2_1|ORG 1.4', 'csf2|PR.AT-01'], 'where': ''}, {'id': 'Art. 21(2)(h)', 'title': 'Cryptography', 'summary': 'Policies and procedures on cryptography and, where appropriate, encryption.', 'refs': ['iec62443_2_1|DATA 1.5', 'iec62443_3_3|SR 4.3'], 'where': ''}, {'id': 'Art. 21(2)(i)', 'title': 'HR security, access control and assets', 'summary': 'Human resources security, access control policies and asset management.', 'refs': ['iec62443_2_1|ORG 1.2', 'iec62443_2_1|USER 1.4', 'iec62443_2_1|CM 1.1'], 'where': ''}, {'id': 'Art. 21(2)(j)', 'title': 'Multi-factor authentication and secured communications', 'summary': 'MFA or continuous authentication, secured voice, video and text, and secured emergency communications.', 'refs': ['iec62443_2_1|USER 1.9', 'iec62443_3_3|SR 1.1'], 'where': ''}, {'id': 'Art. 21(3)', 'title': 'Supplier vulnerabilities and practices', 'summary': 'Take account of supplier vulnerabilities and secure development practices.', 'refs': ['iec62443_2_1|ORG 1.6', 'csf2|GV.SC-06'], 'where': ''}, {'id': 'Art. 21(4)', 'title': 'Corrective measures', 'summary': 'Take corrective measures without undue delay when non-compliance is found.', 'refs': [], 'where': 'poam'}, {'id': 'Art. 23(1)', 'title': 'Notify significant incidents', 'summary': 'Notify significant incidents to the CSIRT or competent authority.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'Art. 23(2)', 'title': 'Inform service recipients', 'summary': 'Tell affected service recipients about significant threats and possible remedies.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'Art. 23(4)', 'title': 'Notification timeline', 'summary': 'Early warning in 24 hours, notification in 72 hours, intermediate report on request and final report in one month.', 'refs': [], 'where': 'gov.reporting'}]}, {'key': 'eu_cer', 'name': 'Critical Entities Resilience Directive (EU) 2022/2557, with national laws', 'short': 'CER', 'continent': 'Europe', 'country': 'EU', 'sector': 'Critical entities', 'binding': 'EU directive (applies through national law)', 'version': "OJ L 333, 27.12.2022; national laws such as Germany's KRITIS Umbrella Act (in force 17 Mar 2026)", 'as_of': '2026-12-22', 'url': 'https://eur-lex.europa.eu/eli/dir/2022/2557/oj', 'basis': "EU legal text (EUR-Lex); summaries are OTRiskGRC's own words.", 'attributes': [], 'reporting': [{'obligation': 'Incident that significantly disrupts essential services (Art. 15)', 'recipient': 'Competent authority', 'deadline': 'Initial notification within 24 hours; detailed report within one month'}], 'notes': '', 'items': [{'id': 'Art. 12(1)', 'title': 'Critical entity risk assessment', 'summary': 'Assess risk within nine months of notification and when needed, at least every four years.', 'refs': ['iec62443_3_2|ZCR 2.1', 'iec62443_3_2|ZCR 5.5'], 'where': 'risk.wizard'}, {'id': 'Art. 12(2)', 'title': 'All-hazards and dependencies', 'summary': 'Cover natural and man-made risks and dependencies on other sectors and countries.', 'refs': ['csf2|GV.OC-05'], 'where': 'risk.dependencies'}, {'id': 'Art. 13(1)(a)', 'title': 'Prevent incidents', 'summary': 'Prevent incidents, including disaster risk reduction and climate adaptation.', 'refs': [], 'where': ''}, {'id': 'Art. 13(1)(b)', 'title': 'Physical protection', 'summary': 'Adequate physical protection of premises and critical infrastructure.', 'refs': ['iec62443_2_1|ORG 3.1'], 'where': ''}, {'id': 'Art. 13(1)(c)', 'title': 'Respond and mitigate', 'summary': 'Respond to, resist and mitigate the consequences of incidents.', 'refs': ['iec62443_2_1|EVENT 1.8', 'iec62443_2_1|AVAIL 1.1'], 'where': ''}, {'id': 'Art. 13(1)(d)', 'title': 'Recover', 'summary': 'Recover from incidents, including business continuity and alternative supply chains.', 'refs': ['iec62443_2_1|AVAIL 1.1', 'csf2|RC.RP-01'], 'where': ''}, {'id': 'Art. 13(1)(e)', 'title': 'Employee security management', 'summary': 'Adequate employee security management, including critical roles and access rights.', 'refs': ['iec62443_2_1|ORG 1.2', 'iec62443_2_1|ORG 1.3'], 'where': ''}, {'id': 'Art. 13(1)(f)', 'title': 'Awareness and training', 'summary': 'Raise staff awareness of the measures.', 'refs': ['iec62443_2_1|ORG 1.4'], 'where': ''}, {'id': 'Art. 13(1) service providers', 'title': "External service providers' personnel", 'summary': 'Cover personnel of external service providers in employee security management.', 'refs': ['iec62443_2_1|ORG 1.6'], 'where': ''}, {'id': 'Art. 13(2)', 'title': 'Resilience plan', 'summary': 'Keep a resilience plan or equivalent document describing the measures.', 'refs': [], 'where': 'gov.policies'}, {'id': 'Art. 13(3)', 'title': 'Liaison officer', 'summary': 'Designate a liaison officer or equivalent as point of contact.', 'refs': [], 'where': 'gov.roles'}, {'id': 'Art. 14(1)', 'title': 'Background checks', 'summary': 'Background checks for people in sensitive roles where the member state allows.', 'refs': ['iec62443_2_1|ORG 1.2'], 'where': ''}, {'id': 'Art. 15(1)', 'title': 'Incident notification', 'summary': 'Notify incidents that significantly disrupt essential services.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'Art. 15(2)', 'title': 'Significance parameters', 'summary': 'Judge significance by users affected, duration and geographic area.', 'refs': [], 'where': ''}]}, {'key': 'eu_nccs', 'name': 'Network code on cybersecurity for cross-border electricity flows, Delegated Regulation (EU) 2024/1366', 'short': 'EU NCCS', 'continent': 'Europe', 'country': 'EU', 'sector': 'Electric (high-impact and critical-impact entities)', 'binding': 'EU delegated regulation', 'version': '(EU) 2024/1366 in force 13 Jun 2024, amended by (EU) 2025/1759 and corrected 19 May 2026; risk assessment and cyberattack classification methodologies approved 2026', 'as_of': '2026-12-22', 'url': 'https://eur-lex.europa.eu/eli/reg_del/2024/1366/oj', 'basis': "EU legal text (EUR-Lex); summaries are OTRiskGRC's own words. Article numbers from the EUR-Lex table of contents; confirm chapter references for reporting duties.", 'attributes': [{'key': 'impact', 'name': 'Entity impact level (Art. 24)', 'level': 'scope', 'options': ['Critical-impact', 'High-impact', 'Not identified']}], 'reporting': [{'obligation': 'Entity-level risk assessment results (Art. 27)', 'recipient': 'Competent authority', 'deadline': 'As set by the competent authority'}], 'notes': '', 'items': [{'id': 'Art. 24', 'title': 'Identification as high- or critical-impact entity', 'summary': 'Know whether the entity is identified as high-impact or critical-impact.', 'refs': [], 'where': 'zones'}, {'id': 'Art. 26 perimeters', 'title': 'High- and critical-impact perimeters', 'summary': 'Define the perimeters that contain high-impact and critical-impact assets.', 'refs': ['iec62443_3_2|ZCR 1.1', 'iec62443_3_2|ZCR 3.1', 'iec62443_2_1|NET 1.2'], 'where': 'zones'}, {'id': 'Art. 26 risk', 'title': 'Entity-level cybersecurity risk management', 'summary': 'Identify, assess and treat cybersecurity risk to the assets in the perimeters.', 'refs': ['iec62443_3_2|ZCR 5.5', 'csf2|ID.RA-05'], 'where': 'risk.wizard'}, {'id': 'Art. 27', 'title': 'Report the entity risk assessment', 'summary': 'Report risk assessment results to the competent authority.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'Art. 29', 'title': 'Minimum and advanced controls', 'summary': 'Apply minimum controls in the high-impact perimeter and advanced controls in the critical-impact perimeter.', 'refs': ['iec62443_2_1|ORG 2.1', 'csf2|PR.PS-01'], 'where': ''}, {'id': 'Art. 30', 'title': 'Derogations', 'summary': 'Document and request any derogation from the controls.', 'refs': [], 'where': ''}, {'id': 'Art. 32', 'title': 'Cybersecurity management system', 'summary': 'Run a cybersecurity management system.', 'refs': ['iec62443_2_1|ORG 1.1', 'csf2|GV.PO-01'], 'where': ''}, {'id': 'Art. 33', 'title': 'Supply chain controls', 'summary': 'Apply minimum and advanced controls in the supply chain and procurement.', 'refs': ['iec62443_2_1|ORG 1.6', 'csf2|GV.SC-05'], 'where': ''}, {'id': 'Art. 25', 'title': 'Verification', 'summary': 'Be ready for national verification of compliance.', 'refs': ['iec62443_2_1|ORG 2.4'], 'where': ''}, {'id': 'Information sharing', 'title': 'Incident and threat information sharing', 'summary': 'Share incident and cyber threat information as the code requires.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'Crisis management', 'title': 'Crisis management and exercises', 'summary': 'Take part in cybersecurity crisis management and exercises.', 'refs': ['iec62443_2_1|EVENT 1.8', 'csf2|ID.IM-02'], 'where': ''}]}, {'key': 'uk_caf', 'name': 'UK NIS Regulations and the NCSC Cyber Assessment Framework (CAF)', 'short': 'UK CAF', 'continent': 'Europe', 'country': 'UK', 'sector': 'Operators of essential services and relevant digital service providers', 'binding': 'Regulation with outcome-based framework', 'version': 'NIS Regulations 2018 (as amended); CAF version 4.0 (6 Aug 2025) and CAF Core Profile (Oct 2026); Cyber Security and Resilience Bill in Parliament', 'as_of': '2026-12-22', 'url': 'https://www.ncsc.gov.uk/collection/cyber-assessment-framework', 'basis': "Crown copyright guidance; principle IDs and names only; summaries are OTRiskGRC's own words.", 'attributes': [{'key': 'profile', 'name': 'CAF profile used', 'level': 'scope', 'options': ['CAF Core Profile', 'Sector profile', 'Other']}], 'reporting': [{'obligation': 'NIS incident with significant impact on the essential service', 'recipient': 'Competent authority (and NCSC as applicable)', 'deadline': 'Without undue delay, no later than 72 hours after becoming aware'}], 'notes': '', 'items': [{'id': 'A1', 'title': 'Governance', 'summary': 'Board direction, roles and decision-making for the security of essential functions.', 'refs': ['csf2|GV.RR-01', 'iec62443_2_1|ORG 1.3'], 'where': 'gov.charter'}, {'id': 'A2', 'title': 'Risk Management', 'summary': 'A risk management process and understanding of threats.', 'refs': ['iec62443_3_2|ZCR 5.5', 'csf2|ID.RA-05'], 'where': 'risk.wizard'}, {'id': 'A3', 'title': 'Asset Management', 'summary': 'Know the assets that support essential functions.', 'refs': ['iec62443_2_1|CM 1.1', 'csf2|ID.AM-01'], 'where': ''}, {'id': 'A4', 'title': 'Supply Chain', 'summary': 'Understand and manage supply chain security risk.', 'refs': ['iec62443_2_1|ORG 1.6', 'csf2|GV.SC-05'], 'where': ''}, {'id': 'B1', 'title': 'Service Protection Policies, Processes and Procedures', 'summary': 'Develop and implement protective policies and processes.', 'refs': ['csf2|GV.PO-01', 'iec62443_2_1|ORG 1.1'], 'where': ''}, {'id': 'B2', 'title': 'Identity and Access Control', 'summary': 'Manage identities and access to networks and systems.', 'refs': ['iec62443_2_1|USER 1.4', 'iec62443_2_1|USER 1.9', 'csf2|PR.AA-05'], 'where': ''}, {'id': 'B3', 'title': 'Data Security', 'summary': 'Protect data in transit, at rest and on media.', 'refs': ['iec62443_2_1|DATA 1.2', 'iec62443_2_1|DATA 1.5', 'csf2|PR.DS-01'], 'where': ''}, {'id': 'B4', 'title': 'System Security', 'summary': 'Secure design, configuration and vulnerability management of systems.', 'refs': ['iec62443_2_1|COMP 1.1', 'iec62443_2_1|COMP 3.2', 'csf2|PR.PS-01'], 'where': ''}, {'id': 'B5', 'title': 'Resilient Networks and Systems', 'summary': 'Resilience preparation, design and backups.', 'refs': ['iec62443_2_1|AVAIL 1.2', 'iec62443_2_1|AVAIL 2.1', 'csf2|PR.IR-03'], 'where': ''}, {'id': 'B6', 'title': 'Staff Awareness and Training', 'summary': 'Security culture and training.', 'refs': ['iec62443_2_1|ORG 1.4', 'csf2|PR.AT-01'], 'where': ''}, {'id': 'C1', 'title': 'Security Monitoring', 'summary': 'Logging, monitoring, alerting and triage.', 'refs': ['iec62443_2_1|EVENT 1.1', 'iec62443_2_1|EVENT 1.4', 'csf2|DE.CM-01'], 'where': ''}, {'id': 'C2', 'title': 'Threat Hunting', 'summary': 'Proactively look for attackers that monitoring has not caught.', 'refs': ['csf2|DE.AE-02', 'cmmi|D12'], 'where': ''}, {'id': 'D1', 'title': 'Response and Recovery Planning', 'summary': 'Response plan, capability, testing and exercising.', 'refs': ['iec62443_2_1|EVENT 1.8', 'csf2|RC.RP-01'], 'where': ''}, {'id': 'D2', 'title': 'Lessons Learned', 'summary': 'Learn from incidents and improve.', 'refs': ['csf2|ID.IM-03'], 'where': ''}]}, {'key': 'fr_anssi', 'name': 'ANSSI Cybersecurity of Industrial Control Systems: Classification Method', 'short': 'ANSSI ICS classes', 'continent': 'Europe', 'country': 'France', 'sector': 'Industrial systems', 'binding': 'National guidance (used for regulated operators)', 'version': 'Classification Method v2.0 (English 4 Dec 2025; French 10 Mar 2025) with Detailed Measures v2.0 (27 Nov 2025)', 'as_of': '2026-12-22', 'url': 'https://messervices.cyber.gouv.fr/guides/en-industrial-control-systems-classification-method', 'basis': "ANSSI guide under Licence Ouverte v2.0; summaries are OTRiskGRC's own words.", 'attributes': [{'key': 'class', 'name': 'ANSSI cybersecurity class', 'level': 'suc', 'options': ['Class 1', 'Class 2', 'Class 3', 'Class 4']}], 'reporting': [], 'notes': '', 'items': [{'id': 'Scope', 'title': 'Describe the industrial system', 'summary': 'Describe the system, its functions and its dependencies.', 'refs': ['iec62443_3_2|ZCR 1.1', 'iec62443_3_2|ZCR 6.2'], 'where': 'risk.dependencies'}, {'id': 'Feared events', 'title': 'Identify feared events and severity', 'summary': 'Identify feared events and rate their severity on people, the economy and the environment.', 'refs': ['iec62443_3_2|ZCR 5.3'], 'where': 'risk.wizard'}, {'id': 'Class', 'title': 'Assign the cybersecurity class', 'summary': 'Deduce the class (1 to 4) from the most severe feared event.', 'refs': ['iec62443_3_2|ZCR 2.1', 'iec62443_3_2|ZCR 5.6'], 'where': 'zones'}, {'id': 'Measures', 'title': 'Apply the measures for the class', 'summary': 'Apply the Detailed Measures for the class (mapped to IEC 62443).', 'refs': ['iec62443_3_2|ZCR 5.12'], 'where': ''}, {'id': 'Review', 'title': 'Review the class on change', 'summary': 'Revisit the classification when the system or its context changes.', 'refs': ['iec62443_2_1|CM 1.4', 'csf2|ID.RA-07'], 'where': ''}]}, {'key': 'maritime', 'name': 'Maritime: IMO cyber risk management guidance and IACS Unified Requirements E26 and E27', 'short': 'IMO / IACS E26-E27', 'continent': 'Global', 'country': 'Maritime', 'sector': 'Ships and shipboard computer-based systems', 'binding': 'IMO resolution and guidance; IACS class rules', 'version': 'IMO MSC.428(98) and MSC-FAL.1/Circ.3/Rev.3 (4 Apr 2025); IACS UR E26 Rev.1 and E27 Rev.1 for ships contracted on or after 1 Jul 2024', 'as_of': '2026-12-22', 'url': 'https://iacs.org.uk/resolutions/unified-requirements/ur-e', 'basis': "IMO and IACS documents: IDs and topics only; summaries are OTRiskGRC's own words.", 'attributes': [{'key': 'e26', 'name': 'Ship contracted on or after 1 July 2024 (E26/E27 apply)', 'level': 'suc', 'options': ['Yes', 'No']}], 'reporting': [], 'notes': '', 'items': [{'id': 'MSC.428(98)', 'title': 'Cyber risk in the safety management system', 'summary': 'Address cyber risk in the safety management system.', 'refs': ['iec62443_2_1|ORG 1.1'], 'where': 'gov.policies'}, {'id': 'IMO Govern', 'title': 'Govern', 'summary': 'Cyber risk strategy, roles and oversight.', 'refs': ['csf2|GV.RR-01', 'iec62443_2_1|ORG 1.3'], 'where': ''}, {'id': 'IMO Identify', 'title': 'Identify', 'summary': 'Identify systems, data and people that could pose risk.', 'refs': ['iec62443_2_1|CM 1.1', 'csf2|ID.AM-01'], 'where': ''}, {'id': 'IMO Protect', 'title': 'Protect', 'summary': 'Risk control measures and contingency planning.', 'refs': ['iec62443_2_1|ORG 2.1', 'csf2|PR.PS-01'], 'where': ''}, {'id': 'IMO Detect', 'title': 'Detect', 'summary': 'Detect cyber events in time.', 'refs': ['iec62443_2_1|EVENT 1.1', 'csf2|DE.CM-01'], 'where': ''}, {'id': 'IMO Respond', 'title': 'Respond', 'summary': 'Plans and activities to respond and keep operating.', 'refs': ['iec62443_2_1|EVENT 1.8', 'csf2|RS.MA-01'], 'where': ''}, {'id': 'IMO Recover', 'title': 'Recover', 'summary': 'Back up and restore systems needed for operations.', 'refs': ['iec62443_2_1|AVAIL 2.1', 'csf2|RC.RP-01'], 'where': ''}, {'id': 'E26 Inventory', 'title': 'Vessel asset inventory', 'summary': "Keep an inventory of shipboard computer-based systems for the ship's life.", 'refs': ['iec62443_2_1|CM 1.1', 'iec62443_3_3|SR 7.8'], 'where': ''}, {'id': 'E26 Zones', 'title': 'Security zones and segmentation', 'summary': 'Group systems into security zones and segment networks.', 'refs': ['iec62443_3_2|ZCR 3.1', 'iec62443_3_3|SR 5.1'], 'where': 'zones'}, {'id': 'E26 Network protection', 'title': 'Network protection safeguards', 'summary': 'Protect zone boundaries and communications from unauthorized traffic and denial of service.', 'refs': ['iec62443_3_3|SR 5.2', 'iec62443_3_3|SR 7.1'], 'where': ''}, {'id': 'E26 Malware', 'title': 'Protection from malicious code', 'summary': 'Malware protection or compensating measures.', 'refs': ['iec62443_3_3|SR 3.2', 'iec62443_2_1|COMP 2.2'], 'where': ''}, {'id': 'E26 Access', 'title': 'Access control', 'summary': 'Physical and logical access control with least privilege.', 'refs': ['iec62443_3_3|SR 2.1', 'iec62443_2_1|USER 1.5', 'iec62443_2_1|ORG 3.1'], 'where': ''}, {'id': 'E26 Wireless', 'title': 'Wireless communication', 'summary': 'Secure wireless communication.', 'refs': ['iec62443_3_3|SR 1.6', 'iec62443_2_1|NET 2.2'], 'where': ''}, {'id': 'E26 Remote', 'title': 'Remote access and untrusted networks', 'summary': 'Control remote access and untrusted network connections.', 'refs': ['iec62443_3_3|SR 1.13', 'iec62443_2_1|NET 3.1'], 'where': ''}, {'id': 'E26 Portable', 'title': 'Mobile and portable devices', 'summary': 'Control portable devices and removable media.', 'refs': ['iec62443_3_3|SR 2.3', 'iec62443_2_1|COMP 1.2'], 'where': ''}, {'id': 'E26 Monitoring', 'title': 'Network operation monitoring', 'summary': 'Monitor networks for anomalies and intrusions.', 'refs': ['iec62443_3_3|SR 6.2', 'iec62443_2_1|EVENT 1.1'], 'where': ''}, {'id': 'E26 Diagnostics', 'title': 'Verification and diagnostic functions', 'summary': 'Use verification and diagnostics to find malfunction and compromise.', 'refs': ['iec62443_3_3|SR 3.3', 'iec62443_3_3|SR 3.4'], 'where': ''}, {'id': 'E26 Response plan', 'title': 'Incident response plan', 'summary': 'Plan to respond to incidents affecting shipboard systems.', 'refs': ['iec62443_2_1|EVENT 1.8'], 'where': ''}, {'id': 'E26 Isolation', 'title': 'Disconnection and isolation', 'summary': 'Be able to disconnect or isolate affected systems and networks.', 'refs': ['iec62443_2_1|NET 1.5', 'iec62443_2_1|NET 1.4'], 'where': ''}, {'id': 'E26 Fallback', 'title': 'Fallback and local control', 'summary': 'Fall back to local or manual control so essential functions continue.', 'refs': ['iec62443_2_1|AVAIL 1.3', 'iec62443_3_3|SR 3.6'], 'where': ''}, {'id': 'E26 Recovery plan', 'title': 'Recovery plan', 'summary': 'Plan to restore systems after an incident.', 'refs': ['iec62443_2_1|AVAIL 1.1'], 'where': ''}, {'id': 'E26 Backup', 'title': 'Backup and restore', 'summary': 'Back up and restore software and data.', 'refs': ['iec62443_2_1|AVAIL 2.1', 'iec62443_3_3|SR 7.3'], 'where': ''}, {'id': 'E26 Safe state', 'title': 'Controlled shutdown and restart', 'summary': 'Bring systems to a safe state and restart in a controlled way.', 'refs': ['iec62443_3_3|SR 7.4', 'iec62443_2_1|AVAIL 1.3'], 'where': ''}, {'id': 'E27 I&A', 'title': 'Identification and authentication', 'summary': 'Identify and authenticate users, processes and devices.', 'refs': ['iec62443_3_3|SR 1.1', 'iec62443_3_3|SR 1.2'], 'where': ''}, {'id': 'E27 Use control', 'title': 'Use control', 'summary': 'Authorization enforcement, device use control and session control.', 'refs': ['iec62443_3_3|SR 2.1', 'iec62443_3_3|SR 2.4', 'iec62443_3_3|SR 2.6'], 'where': ''}, {'id': 'E27 Integrity', 'title': 'System integrity', 'summary': 'Communication integrity, malware protection and security function verification.', 'refs': ['iec62443_3_3|SR 3.1', 'iec62443_3_3|SR 3.2', 'iec62443_3_3|SR 3.3'], 'where': ''}, {'id': 'E27 Confidentiality', 'title': 'Data confidentiality', 'summary': 'Protect information confidentiality, with cryptography where needed.', 'refs': ['iec62443_3_3|SR 4.1', 'iec62443_3_3|SR 4.3'], 'where': ''}, {'id': 'E27 Data flow', 'title': 'Restricted data flow', 'summary': 'Segment networks and protect zone boundaries.', 'refs': ['iec62443_3_3|SR 5.1', 'iec62443_3_3|SR 5.2'], 'where': ''}, {'id': 'E27 Events', 'title': 'Timely response to events', 'summary': 'Accessible audit logs and support for continuous monitoring.', 'refs': ['iec62443_3_3|SR 6.1', 'iec62443_3_3|SR 6.2'], 'where': ''}, {'id': 'E27 Availability', 'title': 'Resource availability', 'summary': 'Denial of service protection, backup, recovery and emergency power.', 'refs': ['iec62443_3_3|SR 7.1', 'iec62443_3_3|SR 7.3', 'iec62443_3_3|SR 7.4'], 'where': ''}, {'id': 'E27 Untrusted', 'title': 'Additional requirements for untrusted networks', 'summary': 'Extra capabilities, such as MFA, for systems on untrusted networks.', 'refs': ['iec62443_3_3|SR 1.13', 'iec62443_2_1|USER 1.9'], 'where': ''}, {'id': 'E27 Development', 'title': 'Secure development and documentation', 'summary': 'Supplier secure development and documentation of security capabilities.', 'refs': ['iec62443_2_1|ORG 2.3'], 'where': ''}, {'id': 'E27 Compliance', 'title': 'Demonstration of compliance', 'summary': 'Type approval and testing for class.', 'refs': [], 'where': ''}]}, {'key': 'ke_cii', 'name': 'Kenya Computer Misuse and Cybercrimes (Critical Information Infrastructure and Cybercrime Management) Regulations, 2024', 'short': 'Kenya CII Regs', 'continent': 'Africa', 'country': 'Kenya', 'sector': 'Critical information infrastructure', 'binding': 'National regulations', 'version': 'Legal Notice 44 of 2024, in force 9 Feb 2024', 'as_of': '2026-12-22', 'url': 'https://new.kenyalaw.org/akn/ke/act/ln/2024/44/eng@2024-02-16', 'basis': "Public Kenyan legislation; summaries are OTRiskGRC's own words. Confirm regulation numbers and timings against the Legal Notice.", 'attributes': [{'key': 'cii', 'name': 'Designated critical information infrastructure', 'level': 'suc', 'options': ['Yes', 'No', 'Applied for']}], 'reporting': [{'obligation': 'Cybersecurity incident', 'recipient': 'Sector Cybersecurity Operations Centre (and NC4 under the Act)', 'deadline': 'Within 24 hours of becoming aware'}, {'obligation': 'Changes to a designated CII (reg. 26)', 'recipient': 'National Computer and Cybercrimes Co-ordination Committee', 'deadline': 'Within 21 days'}], 'notes': '', 'items': [{'id': 'Regs 18-25', 'title': 'Designation and register', 'summary': 'Respond to designation, apply for declaration where relevant and keep the CII on the register.', 'refs': [], 'where': 'zones'}, {'id': 'Reg. 26', 'title': 'Report changes', 'summary': 'Report changes to a designated CII within 21 days.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'Reg. 28', 'title': 'Localisation', 'summary': 'Keep critical information infrastructure in Kenya unless approval is given.', 'refs': [], 'where': ''}, {'id': 'Reg. 29', 'title': 'Owner obligations', 'summary': 'Implement the cybersecurity measures and directives that apply to the CII.', 'refs': ['iec62443_2_1|ORG 1.1', 'iec62443_2_1|ORG 2.1'], 'where': ''}, {'id': 'Risk assessment', 'title': 'Risk assessment', 'summary': 'Assess and prioritize internal and external threats (first one within 12 months of commencement).', 'refs': ['iec62443_3_2|ZCR 5.5', 'csf2|ID.RA-05'], 'where': 'risk.wizard'}, {'id': 'Incident reporting', 'title': 'Report incidents', 'summary': 'Report incidents to the sector operations centre within 24 hours.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'Reg. 46', 'title': 'Compliance report', 'summary': 'Submit compliance reports as required.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'Regs 47-49', 'title': 'Audit', 'summary': 'Have the CII audited as required, with the prescribed report content.', 'refs': ['iec62443_2_1|ORG 2.4'], 'where': ''}]}, {'key': 'gh_cii', 'name': 'Ghana Directive for the Protection of Critical Information Infrastructure', 'short': 'Ghana CII Directive', 'continent': 'Africa', 'country': 'Ghana', 'sector': '13 designated CII sectors', 'binding': 'Directive under the Cybersecurity Act, 2020 (Act 1038)', 'version': 'Directive in force 1 Oct 2021; CSA risk assessment framework for CII', 'as_of': '2026-12-22', 'url': 'https://csa.gov.gh/cii', 'basis': "Copyrighted CSA document: item numbers and topics only; summaries are OTRiskGRC's own words.", 'attributes': [{'key': 'cii', 'name': 'Designated CII', 'level': 'suc', 'options': ['Yes', 'No']}], 'reporting': [{'obligation': 'Cybersecurity incident (5.3)', 'recipient': 'Sectoral CERT, or CERT-GH where none exists', 'deadline': 'Within 24 hours of becoming aware'}, {'obligation': 'Vulnerabilities found by audits (5.3)', 'recipient': 'Cyber Security Authority', 'deadline': 'Within 72 hours of discovery'}, {'obligation': 'Planned significant changes (7)', 'recipient': 'Cyber Security Authority', 'deadline': 'Before final board approval'}], 'notes': '', 'items': [{'id': '5.1(a)', 'title': 'Cybersecurity policy', 'summary': 'A cybersecurity policy for CII risks consistent with sector good practice.', 'refs': ['csf2|GV.PO-01', 'iec62443_2_1|ORG 1.1'], 'where': ''}, {'id': '5.1(b)', 'title': 'Comply with CSA directives', 'summary': 'Comply with policy directives issued or approved by the CSA.', 'refs': [], 'where': ''}, {'id': '5.1(c)', 'title': 'Accountable senior officer', 'summary': 'Appoint an accountable senior officer for cybersecurity governance.', 'refs': ['iec62443_2_1|ORG 1.3'], 'where': 'gov.roles'}, {'id': '5.1(d)', 'title': 'Board approval', 'summary': 'The board approves the cybersecurity policy.', 'refs': [], 'where': 'gov.policies'}, {'id': '5.1(e)', 'title': 'Annual policy review', 'summary': 'Review the policy at least once a year.', 'refs': ['csf2|GV.PO-02', 'iec62443_2_1|ORG 2.4'], 'where': ''}, {'id': '5.1(f)', 'title': 'Data protection', 'summary': 'Cover data protection in the policy.', 'refs': ['iec62443_2_1|DATA 1.1'], 'where': ''}, {'id': '5.2(a)', 'title': 'Asset inventory and classification', 'summary': 'Identify, classify and catalogue CII assets.', 'refs': ['iec62443_2_1|CM 1.1', 'iec62443_2_1|DATA 1.1'], 'where': ''}, {'id': '5.2(b)', 'title': 'Access control', 'summary': 'Control and manage access to CII systems and services.', 'refs': ['iec62443_2_1|USER 1.4'], 'where': ''}, {'id': '5.2(c)', 'title': 'People and third-party risk', 'summary': 'Mitigate risk from employees, customers, suppliers and other third parties.', 'refs': ['iec62443_2_1|ORG 1.6'], 'where': ''}, {'id': '5.2(d)', 'title': 'Personnel screening', 'summary': 'Screen personnel who handle CII information.', 'refs': ['iec62443_2_1|ORG 1.2'], 'where': ''}, {'id': '5.2(e)', 'title': 'Awareness and training', 'summary': 'Awareness and training for all employees.', 'refs': ['iec62443_2_1|ORG 1.4'], 'where': ''}, {'id': '5.2(f)', 'title': 'Monitoring and response', 'summary': 'Security monitoring and response for timely detection.', 'refs': ['iec62443_2_1|EVENT 1.1', 'iec62443_2_1|EVENT 1.8'], 'where': ''}, {'id': '5.2(g)', 'title': 'Physical security', 'summary': 'Physical security for CII systems and dependent assets.', 'refs': ['iec62443_2_1|ORG 3.1'], 'where': ''}, {'id': '5.2(h)', 'title': 'Equipment failure, maintenance and updates', 'summary': 'Mitigate equipment failure, with maintenance and software updates.', 'refs': ['iec62443_2_1|COMP 3.2', 'iec62443_2_1|AVAIL 1.2'], 'where': ''}, {'id': '5.2(i)', 'title': 'BCP and DR tested', 'summary': 'Business continuity and disaster recovery plans, tested and updated.', 'refs': ['iec62443_2_1|AVAIL 1.1', 'iec62443_2_1|AVAIL 2.3'], 'where': ''}, {'id': '5.2(j)', 'title': 'Quarterly risk assessment', 'summary': 'Assess cyber risk every quarter.', 'refs': ['iec62443_3_2|ZCR 5.5', 'iec62443_2_1|EVENT 1.9'], 'where': 'risk.wizard'}, {'id': '5.2(k)', 'title': 'Yearly audit', 'summary': 'Cybersecurity audit every year.', 'refs': ['iec62443_2_1|ORG 2.4'], 'where': ''}, {'id': '5.2(l)', 'title': 'Risk register', 'summary': 'Keep a cybersecurity risk register.', 'refs': ['iec62443_3_2|ZCR 5.13'], 'where': 'risk.wizard'}, {'id': '5.2(m)', 'title': 'CSA-led activities', 'summary': 'Take part in CSA-led activities and readiness tests.', 'refs': [], 'where': ''}, {'id': '5.2(n)', 'title': 'Approved standards', 'summary': 'Adopt CSA-approved good practices and standards.', 'refs': [], 'where': ''}, {'id': '5.2(o)', 'title': 'Source code escrow', 'summary': 'Keep source code of critical systems in escrow.', 'refs': ['iec62443_2_1|ORG 1.6'], 'where': ''}, {'id': '5.3(a)', 'title': 'Investigate and mitigate', 'summary': 'Investigate, report and mitigate incidents.', 'refs': ['iec62443_2_1|EVENT 1.8'], 'where': ''}, {'id': '5.3(b)', 'title': 'Report incidents', 'summary': 'Report incidents within 24 hours.', 'refs': [], 'where': 'gov.reporting'}, {'id': '5.3(c)', 'title': 'Point of contact', 'summary': 'A point of contact for incident reports and advisories.', 'refs': [], 'where': 'gov.roles'}, {'id': '5.3(d)', 'title': 'Disclose vulnerabilities', 'summary': 'Disclose audit-found vulnerabilities within 72 hours.', 'refs': [], 'where': 'gov.reporting'}, {'id': '7(b)', 'title': 'Submit audit records', 'summary': 'Give the CSA audit reports, the risk register and activity records.', 'refs': [], 'where': 'gov.reporting'}, {'id': '7(d)', 'title': 'Notify significant changes', 'summary': 'Tell the CSA about planned significant changes before board approval.', 'refs': [], 'where': 'gov.reporting'}]}, {'key': 'ng_cnii', 'name': 'Nigeria Designation and Protection of Critical National Information Infrastructure Order, 2024', 'short': 'Nigeria CNII Order', 'continent': 'Africa', 'country': 'Nigeria', 'sector': '13 designated sectors', 'binding': 'Presidential order under the Cybercrimes Act, 2015 (amended 2024)', 'version': 'S.I. No. 21 of 2024 (24 Jun 2024); minimum standards to be added when issued', 'as_of': '2026-12-22', 'url': 'https://ncc.gov.ng/data/misc/Legal-CNII_Presidential_Order_Gazetted.pdf', 'basis': "Public Nigerian legal instrument; summaries are OTRiskGRC's own words. Check the official gazette before relying on it.", 'attributes': [{'key': 'cnii', 'name': 'Designated CNII', 'level': 'suc', 'options': ['Yes', 'No']}], 'reporting': [{'obligation': 'Cyber attacks, intrusions and disruptions (Cybercrimes Act as amended 2024)', 'recipient': 'ngCERT (through the sectoral CERT or SOC)', 'deadline': 'Within 72 hours'}], 'notes': '', 'items': [{'id': 'Para. 2', 'title': 'Designation', 'summary': "Know which systems are designated CNII in the owner's sector.", 'refs': [], 'where': 'zones'}, {'id': 'Para. 3', 'title': 'Protection plan', 'summary': 'Follow the CNII protection plan developed for the sector.', 'refs': ['iec62443_2_1|ORG 1.1'], 'where': ''}, {'id': 'Para. 4', 'title': 'Trusted information sharing network', 'summary': 'Take part in the trusted information sharing network.', 'refs': [], 'where': ''}, {'id': 'Para. 5', 'title': 'Implement protection measures', 'summary': 'Implement the protection plan and other measures.', 'refs': ['iec62443_2_1|ORG 2.1'], 'where': ''}, {'id': 'Para. 6', 'title': 'Audit and inspection', 'summary': 'Allow audit and inspection of CNII.', 'refs': ['iec62443_2_1|ORG 2.4'], 'where': ''}, {'id': 'Reporting', 'title': 'Report attacks', 'summary': 'Report cyber attacks, intrusions and disruptions within 72 hours.', 'refs': [], 'where': 'gov.reporting'}]}, {'key': 'sa_otcc', 'name': 'NCA Operational Technology Cybersecurity Controls (OTCC-1:2022)', 'short': 'NCA OTCC', 'continent': 'Asia', 'country': 'Saudi Arabia', 'sector': 'OT in sensitive industrial facilities', 'binding': 'National controls (extension of the NCA Essential Cybersecurity Controls)', 'version': 'OTCC-1:2022 with Methodology and Mapping Annex; assessment and compliance tool updated 29 Oct 2025', 'as_of': '2026-12-22', 'url': 'https://nca.gov.sa/en/regulatory-documents/controls-list/otcc/', 'basis': "NCA public document: subdomain numbers and names; summaries are OTRiskGRC's own words.", 'attributes': [{'key': 'level', 'name': 'Facility level (Facility Level Identification Tool)', 'level': 'suc', 'options': ['L1 (high criticality)', 'L2 (moderate)', 'L3 (low)']}], 'reporting': [], 'notes': '', 'items': [{'id': '1-1', 'title': 'Cybersecurity Policies and Procedures', 'summary': 'OT cybersecurity policies and procedures.', 'refs': ['csf2|GV.PO-01', 'iec62443_2_1|ORG 1.1'], 'where': ''}, {'id': '1-2', 'title': 'Cybersecurity Roles and Responsibilities', 'summary': 'Defined OT cybersecurity roles and responsibilities.', 'refs': ['iec62443_2_1|ORG 1.3', 'csf2|GV.RR-02'], 'where': 'gov.roles'}, {'id': '1-3', 'title': 'Cybersecurity Risk Management', 'summary': 'OT cybersecurity risk management.', 'refs': ['iec62443_3_2|ZCR 5.5', 'csf2|ID.RA-05'], 'where': 'risk.wizard'}, {'id': '1-4', 'title': 'Cybersecurity in Industrial Control System Project Management', 'summary': 'Cybersecurity in ICS projects.', 'refs': ['tr84|Clause 7', 'iec62443_2_1|ORG 2.3'], 'where': ''}, {'id': '1-5', 'title': 'Cybersecurity in Change Management', 'summary': 'Cybersecurity in OT change management.', 'refs': ['iec62443_2_1|CM 1.4'], 'where': ''}, {'id': '1-6', 'title': 'Periodical Cybersecurity Review and Audit', 'summary': 'Periodic review and audit of OT cybersecurity.', 'refs': ['iec62443_2_1|ORG 2.4'], 'where': ''}, {'id': '1-7', 'title': 'Cybersecurity in Human Resources', 'summary': 'Personnel security for OT roles.', 'refs': ['iec62443_2_1|ORG 1.2'], 'where': ''}, {'id': '1-8', 'title': 'Cybersecurity Awareness and Training Program', 'summary': 'OT awareness and training.', 'refs': ['iec62443_2_1|ORG 1.4', 'iec62443_2_1|ORG 1.5'], 'where': ''}, {'id': '2-1', 'title': 'Asset Management', 'summary': 'OT asset inventory and management.', 'refs': ['iec62443_2_1|CM 1.1'], 'where': ''}, {'id': '2-2', 'title': 'Identity and Access Management', 'summary': 'Identity and access management for OT.', 'refs': ['iec62443_2_1|USER 1.4', 'iec62443_2_1|USER 1.9', 'iec62443_3_3|SR 1.1'], 'where': ''}, {'id': '2-3', 'title': 'System and Processing Facilities Protection', 'summary': 'Protection of OT systems and processing facilities.', 'refs': ['iec62443_2_1|COMP 1.1', 'iec62443_2_1|COMP 2.2', 'iec62443_3_3|SR 3.2', 'iec62443_3_3|SR 7.7'], 'where': ''}, {'id': '2-4', 'title': 'Network Security Management', 'summary': 'OT network security and segmentation.', 'refs': ['iec62443_2_1|NET 1.1', 'iec62443_3_3|SR 5.1', 'iec62443_3_3|SR 5.2'], 'where': 'zones'}, {'id': '2-5', 'title': 'Mobile Devices Security', 'summary': 'Security of mobile and portable devices.', 'refs': ['iec62443_2_1|COMP 1.2', 'iec62443_3_3|SR 2.3'], 'where': ''}, {'id': '2-6', 'title': 'Data and Information Protection', 'summary': 'Protection of OT data and information.', 'refs': ['iec62443_2_1|DATA 1.1', 'iec62443_2_1|DATA 1.2'], 'where': ''}, {'id': '2-7', 'title': 'Cryptography', 'summary': 'Use of cryptography.', 'refs': ['iec62443_2_1|DATA 1.5', 'iec62443_2_1|DATA 1.6', 'iec62443_3_3|SR 4.3'], 'where': ''}, {'id': '2-8', 'title': 'Backup and Recovery Management', 'summary': 'Backup and recovery.', 'refs': ['iec62443_2_1|AVAIL 2.1', 'iec62443_2_1|AVAIL 2.5', 'iec62443_3_3|SR 7.3'], 'where': ''}, {'id': '2-9', 'title': 'Vulnerabilities Management', 'summary': 'Vulnerability management.', 'refs': ['iec62443_2_1|EVENT 1.9', 'iec62443_2_1|COMP 3.2'], 'where': ''}, {'id': '2-10', 'title': 'Penetration Testing', 'summary': 'Penetration testing.', 'refs': ['bp10|BP06', 'cmmi|D13'], 'where': ''}, {'id': '2-11', 'title': 'Cybersecurity Event Logs and Monitoring Management', 'summary': 'Event logging and monitoring.', 'refs': ['iec62443_2_1|EVENT 1.4', 'iec62443_3_3|SR 6.2'], 'where': ''}, {'id': '2-12', 'title': 'Cybersecurity Incident and Threat Management', 'summary': 'Incident and threat management.', 'refs': ['iec62443_2_1|EVENT 1.8', 'csf2|ID.RA-02'], 'where': ''}, {'id': '2-13', 'title': 'Physical Security', 'summary': 'Physical security of OT.', 'refs': ['iec62443_2_1|ORG 3.1'], 'where': ''}, {'id': '3-1', 'title': 'Cybersecurity Resilience Aspects of Business Continuity Management', 'summary': 'Cyber resilience in business continuity.', 'refs': ['iec62443_2_1|AVAIL 1.1'], 'where': ''}, {'id': '4-1', 'title': 'Third-Party Cybersecurity', 'summary': 'Third-party and supplier cybersecurity.', 'refs': ['iec62443_2_1|ORG 1.6', 'csf2|GV.SC-05'], 'where': ''}]}, {'key': 'sg_ccop', 'name': 'Singapore Cybersecurity Code of Practice for Critical Information Infrastructure 2026', 'short': 'SG CCoP 2026', 'continent': 'Asia', 'country': 'Singapore', 'sector': '11 CII sectors', 'binding': 'Code of practice under the Cybersecurity Act 2018', 'version': 'CCoP 2026, issued and in effect 29 Jul 2026; most section 3, 4, 6, 7 and 12 provisions due 29 Jul 2027; Cyber Trust Mark by 31 Dec 2027 for existing CII owners', 'as_of': '2026-12-22', 'url': 'https://www.csa.gov.sg/legislation/codes-of-practice/', 'basis': "Public CSA code; section numbers and titles; summaries are OTRiskGRC's own words.", 'attributes': [{'key': 'cii', 'name': 'Designated CII', 'level': 'suc', 'options': ['Yes', 'Interconnected system (section 12)', 'No']}], 'reporting': [{'obligation': 'Prescribed cybersecurity incident (Cybersecurity Act)', 'recipient': 'Commissioner of Cybersecurity (CSA)', 'deadline': 'Within the period in the CII regulations (confirm current timing)'}, {'obligation': 'Audit findings remediation plan (2.1.1)', 'recipient': 'Commissioner of Cybersecurity', 'deadline': 'Within 30 working days of the audit report'}], 'notes': '', 'items': [{'id': '2.1', 'title': 'Remediation of audit findings', 'summary': 'Remediation plan for audit findings within 30 working days.', 'refs': [], 'where': 'poam'}, {'id': '3.1', 'title': 'Board-level accountability', 'summary': 'The board oversees cyber risk, reviews risk appetite and recovery strategy yearly and is trained.', 'refs': ['csf2|GV.RR-01'], 'where': 'gov.charter'}, {'id': '3.2', 'title': 'Senior management responsibility', 'summary': 'Senior management reports to the board every six months and after reportable incidents.', 'refs': ['iec62443_2_1|ORG 1.3'], 'where': 'gov.committees'}, {'id': '3.3', 'title': 'Cyber Trust Mark certification', 'summary': 'Hold Cyber Trust Mark (Advocate tier) or equivalent.', 'refs': [], 'where': ''}, {'id': '3.4', 'title': 'Risk management', 'summary': 'Cybersecurity risk management for the CII.', 'refs': ['iec62443_3_2|ZCR 5.5', 'csf2|ID.RA-05'], 'where': 'risk.wizard'}, {'id': '3.5', 'title': 'Policies, standards, guidelines and procedures', 'summary': 'Policies and procedures reviewed at least every 12 months.', 'refs': ['csf2|GV.PO-01', 'csf2|GV.PO-02'], 'where': ''}, {'id': '3.6', 'title': 'Security-by-design', 'summary': 'Build security into the system lifecycle.', 'refs': ['iec62443_2_1|ORG 2.3', 'tr84|Clause 7'], 'where': ''}, {'id': '3.7', 'title': 'Cybersecurity design principles', 'summary': 'Apply secure design principles.', 'refs': ['cmmi|D10', 'bp10|BP10'], 'where': ''}, {'id': '3.8', 'title': 'Change management', 'summary': 'Manage changes securely.', 'refs': ['iec62443_2_1|CM 1.4'], 'where': ''}, {'id': '3.9', 'title': 'Cloud computing', 'summary': 'Assess and secure cloud use; submit the cloud risk assessment.', 'refs': [], 'where': 'gov.reporting'}, {'id': '3.10', 'title': 'Outsourcing management', 'summary': 'Manage outsourcing and vendor risk.', 'refs': ['iec62443_2_1|ORG 1.6', 'csf2|GV.SC-05'], 'where': ''}, {'id': '4.1', 'title': 'Asset management', 'summary': 'Keep an asset inventory.', 'refs': ['iec62443_2_1|CM 1.1'], 'where': ''}, {'id': '5.1', 'title': 'Access control', 'summary': 'Control access.', 'refs': ['iec62443_2_1|USER 1.4', 'iec62443_3_3|SR 2.1'], 'where': ''}, {'id': '5.2', 'title': 'Account management', 'summary': 'Manage accounts.', 'refs': ['iec62443_2_1|USER 1.1', 'iec62443_2_1|USER 1.2'], 'where': ''}, {'id': '5.3', 'title': 'Privileged access management', 'summary': 'Manage privileged access.', 'refs': ['iec62443_2_1|USER 1.5', 'iec62443_2_1|USER 2.4'], 'where': ''}, {'id': '5.4', 'title': 'Domain controller', 'summary': 'Secure domain controllers.', 'refs': ['iec62443_2_1|COMP 1.1'], 'where': ''}, {'id': '5.5', 'title': 'Network segmentation', 'summary': 'Segment networks.', 'refs': ['iec62443_2_1|NET 1.1', 'iec62443_3_3|SR 5.1'], 'where': 'zones'}, {'id': '5.6', 'title': 'Network security', 'summary': 'Secure networks.', 'refs': ['iec62443_3_3|SR 5.2'], 'where': ''}, {'id': '5.7', 'title': 'Remote connection', 'summary': 'Secure remote connections.', 'refs': ['iec62443_2_1|NET 3.1', 'iec62443_3_3|SR 1.13'], 'where': ''}, {'id': '5.8', 'title': 'Wireless communication', 'summary': 'Secure wireless communication.', 'refs': ['iec62443_2_1|NET 2.2', 'iec62443_3_3|SR 1.6'], 'where': ''}, {'id': '5.9', 'title': 'System hardening', 'summary': 'Harden systems.', 'refs': ['iec62443_2_1|COMP 1.1', 'iec62443_3_3|SR 7.7'], 'where': ''}, {'id': '5.10', 'title': 'Patch management', 'summary': 'Manage patches.', 'refs': ['iec62443_2_1|COMP 3.2'], 'where': ''}, {'id': '5.11', 'title': 'Portable devices and removable media', 'summary': 'Control portable devices and removable media.', 'refs': ['iec62443_2_1|COMP 1.2', 'iec62443_3_3|SR 2.3'], 'where': ''}, {'id': '5.12', 'title': 'Application security', 'summary': 'Secure applications.', 'refs': ['iec62443_2_1|ORG 2.3'], 'where': ''}, {'id': '5.13', 'title': 'Database security', 'summary': 'Secure databases.', 'refs': ['iec62443_2_1|DATA 1.2'], 'where': ''}, {'id': '5.14', 'title': 'Vulnerability assessment', 'summary': 'Vulnerability assessment every 12 months for IT and 24 months for OT.', 'refs': ['iec62443_2_1|EVENT 1.9', 'bp10|BP06'], 'where': ''}, {'id': '5.15', 'title': 'Penetration testing', 'summary': 'Penetration testing every 12 months for IT and 24 months for OT.', 'refs': ['bp10|BP06', 'cmmi|D13'], 'where': ''}, {'id': '5.16', 'title': 'Adversarial attack simulation', 'summary': 'Red or purple team simulation every 24 months.', 'refs': ['cmmi|D13'], 'where': ''}, {'id': '5.17', 'title': 'Cryptographic key management', 'summary': 'Manage cryptographic keys.', 'refs': ['iec62443_2_1|DATA 1.6'], 'where': ''}, {'id': '6.1', 'title': 'Logging', 'summary': 'Log events and keep logs at least 12 months.', 'refs': ['iec62443_2_1|EVENT 1.4', 'iec62443_2_1|DATA 1.4'], 'where': ''}, {'id': '6.2', 'title': 'Monitoring and detection', 'summary': 'Monitor and detect.', 'refs': ['iec62443_2_1|EVENT 1.1', 'iec62443_3_3|SR 6.2'], 'where': ''}, {'id': '6.3', 'title': 'Threat hunting', 'summary': 'Threat hunting every 24 months.', 'refs': ['csf2|DE.AE-02', 'cmmi|D12'], 'where': ''}, {'id': '6.4', 'title': 'Threat intelligence and information sharing', 'summary': 'Use and share threat intelligence.', 'refs': ['csf2|ID.RA-02'], 'where': ''}, {'id': '7.1', 'title': 'Incident management', 'summary': 'Manage incidents.', 'refs': ['iec62443_2_1|EVENT 1.8'], 'where': ''}, {'id': '7.2', 'title': 'Crisis communication plan', 'summary': 'Crisis communication plan.', 'refs': ['csf2|RC.CO-03'], 'where': ''}, {'id': '7.3', 'title': 'Cybersecurity exercise', 'summary': 'Take part in cybersecurity exercises.', 'refs': ['csf2|ID.IM-02'], 'where': ''}, {'id': '8.1', 'title': 'Backup and restoration plan', 'summary': 'Backup and restoration plan.', 'refs': ['iec62443_2_1|AVAIL 2.1', 'iec62443_2_1|AVAIL 2.5'], 'where': ''}, {'id': '8.2', 'title': 'BCP and DR plan', 'summary': 'Business continuity and disaster recovery plans.', 'refs': ['iec62443_2_1|AVAIL 1.1'], 'where': ''}, {'id': '9.1', 'title': 'Awareness programme', 'summary': 'Cybersecurity awareness programme.', 'refs': ['iec62443_2_1|ORG 1.4'], 'where': ''}, {'id': '9.2', 'title': 'Training and skills', 'summary': 'Cybersecurity training and skills.', 'refs': ['iec62443_2_1|ORG 1.5'], 'where': ''}, {'id': '10.2', 'title': 'OT architecture and security', 'summary': 'OT architecture and security.', 'refs': ['iec62443_3_2|ZCR 3.1', 'iec62443_2_1|NET 1.1'], 'where': ''}, {'id': '10.3', 'title': 'Secure coding', 'summary': 'Secure coding for OT.', 'refs': ['iec62443_2_1|ORG 2.3'], 'where': ''}, {'id': '10.4', 'title': 'Field controllers', 'summary': 'Secure field controllers.', 'refs': ['iec62443_2_1|COMP 1.1', 'iec62443_3_3|SR 3.4'], 'where': ''}, {'id': '12', 'title': 'Interconnected systems', 'summary': 'Asset, account, privileged access, segmentation, hardening, patching and monitoring for systems connected to the CII.', 'refs': ['iec62443_2_1|CM 1.1', 'iec62443_2_1|NET 1.1', 'iec62443_2_1|COMP 3.2', 'iec62443_2_1|EVENT 1.1'], 'where': ''}]}, {'key': 'jp_meti', 'name': 'METI Cyber/Physical Security Guidelines for Factory Systems and OT Security Guidelines for Semiconductor Device Factories', 'short': 'METI factory guidelines', 'continent': 'Asia', 'country': 'Japan', 'sector': 'Manufacturing and semiconductors', 'binding': 'Government guidance (not binding)', 'version': 'Factory Systems guidelines Ver 1.1 (11 Apr 2025); OT Security Guidelines for Semiconductor Device Factories (24 Oct 2025)', 'as_of': '2026-12-22', 'url': 'https://www.meti.go.jp/policy/netsecurity/wg1/factorysystems_guideline_ver1.1_eng.pdf', 'basis': "METI public guidance; step names; summaries are OTRiskGRC's own words.", 'attributes': [], 'reporting': [], 'notes': '', 'items': [{'id': 'Step 1-1', 'title': 'Business, importance and protection targets', 'summary': "Understand the factory's business, its importance and what must be protected.", 'refs': ['iec62443_2_1|CM 1.1'], 'where': 'risk.dependencies'}, {'id': 'Step 1-2', 'title': 'External requirements', 'summary': 'Understand laws, standards and customer requirements that apply.', 'refs': [], 'where': ''}, {'id': 'Step 1-3', 'title': 'Zoning', 'summary': 'Divide the factory into zones by business and function importance.', 'refs': ['iec62443_3_2|ZCR 3.1', 'iec62443_2_1|NET 1.2'], 'where': 'zones'}, {'id': 'Step 1-4', 'title': 'Threats per zone', 'summary': 'Connect zones with protection targets and assess threats.', 'refs': ['iec62443_3_2|ZCR 5.1'], 'where': 'risk.wizard'}, {'id': 'Step 2 Organizational', 'title': 'Organizational measures', 'summary': 'Structure, roles, rules, training and incident response.', 'refs': ['iec62443_2_1|ORG 1.3', 'iec62443_2_1|ORG 1.4', 'iec62443_2_1|EVENT 1.8'], 'where': ''}, {'id': 'Step 2 Physical', 'title': 'Physical measures', 'summary': 'Protect buildings, rooms, equipment and media.', 'refs': ['iec62443_2_1|ORG 3.1', 'iec62443_2_1|COMP 1.2'], 'where': ''}, {'id': 'Step 2 Technical', 'title': 'Technical measures', 'summary': 'Network, device and data protection per zone.', 'refs': ['iec62443_2_1|NET 1.1', 'iec62443_2_1|USER 1.4', 'iec62443_2_1|COMP 2.2', 'iec62443_2_1|COMP 3.2', 'iec62443_2_1|EVENT 1.4'], 'where': ''}, {'id': 'Step 2 Supply chain', 'title': 'Supply chain measures', 'summary': 'Security requirements for vendors and contracts.', 'refs': ['iec62443_2_1|ORG 1.6', 'bp10|BP09'], 'where': ''}, {'id': 'Step 3', 'title': 'Implement and review (PDCA)', 'summary': 'Implement measures and keep reviewing plans, measures and operations.', 'refs': ['iec62443_2_1|ORG 2.4', 'csf2|ID.IM-01'], 'where': ''}, {'id': 'Semiconductor', 'title': 'Semiconductor fab areas', 'summary': 'Measures for fab areas, fab system areas, external services, the IT/OT DMZ and people, organized by Purdue level.', 'refs': ['iec62443_3_2|ZCR 3.1', 'iec62443_2_1|NET 1.1'], 'where': ''}]}, {'key': 'in_cea', 'name': 'CEA (Cyber Security in Power Sector) Regulations, 2026', 'short': 'CEA 2026', 'continent': 'Asia', 'country': 'India', 'sector': 'Power sector entities with OT and interconnected IT', 'binding': 'Statutory regulations under the Electricity Act, 2003', 'version': 'Notified 31 Jul 2026; in force 1 Apr 2027', 'as_of': '2026-12-22', 'url': 'https://cea.nic.in/', 'basis': "Built from public summaries of the notified regulations; summaries are OTRiskGRC's own words. Confirm regulation numbers against the gazette text.", 'attributes': [], 'reporting': [{'obligation': 'Cyber security incident', 'recipient': 'CSIRT-Power and CERT-In', 'deadline': 'Within 6 hours'}], 'notes': '', 'items': [{'id': 'CISO', 'title': 'CISO and alternate CISO', 'summary': 'Appoint a senior CISO and alternate CISO with a minimum three-year tenure, reporting to the head of the entity.', 'refs': ['iec62443_2_1|ORG 1.3'], 'where': 'gov.roles'}, {'id': 'Security division', 'title': '24x7 information security division', 'summary': 'A dedicated round-the-clock information security division.', 'refs': ['iec62443_2_1|EVENT 1.1', 'cmmi|D12'], 'where': ''}, {'id': 'Policy', 'title': 'Board-approved cyber security policy', 'summary': 'Cyber security policy approved by the board.', 'refs': ['csf2|GV.PO-01', 'iec62443_2_1|ORG 1.1'], 'where': 'gov.policies'}, {'id': 'Crisis plan', 'title': 'Cyber crisis management plan', 'summary': 'Keep a cyber crisis management plan.', 'refs': ['iec62443_2_1|EVENT 1.8', 'iec62443_2_1|AVAIL 1.1'], 'where': ''}, {'id': 'Risk assessment', 'title': 'Risk assessments', 'summary': 'Regular cyber risk assessments.', 'refs': ['iec62443_3_2|ZCR 5.5'], 'where': 'risk.wizard'}, {'id': 'Audit', 'title': 'Annual comprehensive audit', 'summary': 'Audit critical systems every financial year (9 to 15 months apart) and close findings.', 'refs': ['iec62443_2_1|ORG 2.4'], 'where': 'poam'}, {'id': 'Self-audit', 'title': 'Annual self-audit', 'summary': 'Self-audit of compliance every financial year.', 'refs': ['iec62443_2_1|ORG 2.4'], 'where': ''}, {'id': 'ISO 27001', 'title': 'ISO/IEC 27001 or equivalent', 'summary': 'Obtain ISO/IEC 27001 certification or meet equivalent requirements.', 'refs': ['iec62443_2_1|ORG 1.1'], 'where': ''}, {'id': 'Isolation', 'title': 'OT network isolation', 'summary': 'Isolate OT networks as the regulations require.', 'refs': ['iec62443_2_1|NET 1.1', 'iec62443_2_1|NET 1.5', 'iec62443_3_3|SR 5.1'], 'where': 'zones'}, {'id': 'Localisation', 'title': 'Data localisation', 'summary': 'Keep operational and sensitive historical data in India.', 'refs': ['iec62443_2_1|DATA 1.4'], 'where': ''}, {'id': 'Vendors', 'title': 'Vendor and supply chain requirements', 'summary': 'Cyber security requirements for vendors and procurement.', 'refs': ['iec62443_2_1|ORG 1.6', 'bp10|BP09'], 'where': ''}, {'id': 'Vulnerabilities', 'title': 'Vulnerability management and testing', 'summary': 'Monitor and remediate vulnerabilities and run security testing.', 'refs': ['iec62443_2_1|EVENT 1.9', 'bp10|BP06'], 'where': ''}, {'id': 'Logs', 'title': 'Logs and records', 'summary': 'Maintain logs and records.', 'refs': ['iec62443_2_1|EVENT 1.4'], 'where': ''}, {'id': 'Training', 'title': 'Awareness and training', 'summary': 'Employee awareness and training.', 'refs': ['iec62443_2_1|ORG 1.4'], 'where': ''}, {'id': 'Incident reporting', 'title': 'Report incidents', 'summary': 'Report incidents to CSIRT-Power and CERT-In within 6 hours.', 'refs': [], 'where': 'gov.reporting'}]}, {'key': 'au_soci', 'name': 'SOCI Act critical infrastructure risk management program (CIRMP Rules, enhanced 2026)', 'short': 'SOCI CIRMP', 'continent': 'Oceania', 'country': 'Australia', 'sector': 'Critical infrastructure assets (enhanced rules for nine high-risk asset classes)', 'binding': 'Federal law and rules', 'version': 'CIRMP Rules (LIN 23/006) 2023 as amended by the Enhanced CIRMP Rules 2026 (LIN 26/075), commenced 10 Jun 2026 with 12- and 24-month grace periods', 'as_of': '2026-12-22', 'url': 'https://www.cisc.gov.au/resources-subsite/Documents/enhanced-cirmp-implementation-factsheet.pdf', 'basis': "Public Australian legislation; summaries are OTRiskGRC's own words.", 'attributes': [{'key': 'enhanced', 'name': 'Asset class under the enhanced CIRMP Rules', 'level': 'scope', 'options': ['Yes', 'No']}, {'key': 'framework', 'name': 'Cyber framework used', 'level': 'scope', 'options': ['AESCSF (SP-2)', 'Essential Eight (ML2)', 'C2M2 (MIL2)', 'AS ISO/IEC 27001', 'NIST CSF 2.0']}], 'reporting': [{'obligation': 'Cyber security incident with significant impact (SOCI Part 2B)', 'recipient': "ASD's ACSC", 'deadline': 'Within 12 hours of becoming aware'}, {'obligation': 'Cyber security incident with relevant impact', 'recipient': "ASD's ACSC", 'deadline': 'Within 72 hours of becoming aware'}, {'obligation': 'Board-approved annual CIRMP report', 'recipient': 'Cyber and Infrastructure Security Centre', 'deadline': 'Within 90 days after the end of the Australian financial year'}], 'notes': '', 'items': [{'id': 'CIRMP', 'title': 'Adopt and maintain a CIRMP', 'summary': 'Adopt, maintain, comply with and review a risk management program for the asset.', 'refs': ['iec62443_2_1|ORG 1.1'], 'where': 'risk.wizard'}, {'id': 'Material risks', 'title': 'Identify and minimize material risks', 'summary': 'Identify hazards that could have a relevant impact and minimize or eliminate them as far as reasonably practicable.', 'refs': ['iec62443_3_2|ZCR 5.5', 'csf2|ID.RA-05'], 'where': 'risk.wizard'}, {'id': 'Cyber', 'title': 'Cyber and information security hazards', 'summary': 'Comply with a recognized cyber framework at the required level.', 'refs': ['csf2|GV.RM-01', 'iec62443_2_1|ORG 2.1'], 'where': ''}, {'id': 'Phishing-resistant MFA', 'title': 'Phishing-resistant MFA', 'summary': 'Use phishing-resistant multi-factor authentication where the enhanced rules require it.', 'refs': ['iec62443_2_1|USER 1.9', 'iec62443_3_3|SR 1.1'], 'where': ''}, {'id': 'Segregation', 'title': 'Network segregation of critical OT', 'summary': 'Segregate critical OT networks.', 'refs': ['iec62443_2_1|NET 1.1', 'iec62443_3_3|SR 5.1'], 'where': 'zones'}, {'id': 'Personnel', 'title': 'Personnel hazards', 'summary': 'Identify critical workers and assess their suitability.', 'refs': ['iec62443_2_1|ORG 1.2'], 'where': ''}, {'id': 'Supply chain', 'title': 'Supply chain hazards', 'summary': 'Manage supply chain hazards.', 'refs': ['iec62443_2_1|ORG 1.6', 'csf2|GV.SC-05'], 'where': ''}, {'id': 'Physical and natural', 'title': 'Physical security and natural hazards', 'summary': 'Manage physical and natural hazards.', 'refs': ['iec62443_2_1|ORG 3.1'], 'where': ''}, {'id': 'Annual report', 'title': 'Annual report approved by the board', 'summary': 'Give a board-approved annual report on the program.', 'refs': [], 'where': 'gov.reporting'}, {'id': 'Incident reporting', 'title': 'Mandatory cyber incident reporting', 'summary': "Report cyber incidents to ASD's ACSC within 12 or 72 hours.", 'refs': [], 'where': 'gov.reporting'}]}, {'key': 'au_aescsf', 'name': 'Australian Energy Sector Cyber Security Framework (AESCSF)', 'short': 'AESCSF', 'continent': 'Oceania', 'country': 'Australia', 'sector': 'Energy', 'binding': 'Industry framework (recognized under the CIRMP Rules)', 'version': 'AESCSF Version 2 (2023 framework core; 11 domains); Security Profile 2 named by the Enhanced CIRMP Rules 2026', 'as_of': '2026-12-22', 'url': 'https://aemo.com.au/initiatives/major-programs/cyber-security/aescsf-framework-and-resources', 'basis': "AEMO framework: domain names only; summaries are OTRiskGRC's own words. Practices are scored in the AESCSF toolkit.", 'attributes': [{'key': 'sp', 'name': 'Target Security Profile', 'level': 'scope', 'options': ['SP-1', 'SP-2', 'SP-3']}], 'reporting': [], 'notes': '', 'items': [{'id': 'ASSET', 'title': 'Asset, Change and Configuration Management', 'summary': 'Manage assets, changes and configurations.', 'refs': ['iec62443_2_1|CM 1.1', 'iec62443_2_1|CM 1.3', 'iec62443_2_1|CM 1.4', 'cmmi|D02', 'cmmi|D03'], 'where': ''}, {'id': 'THREAT', 'title': 'Threat and Vulnerability Management', 'summary': 'Manage threats and vulnerabilities.', 'refs': ['iec62443_2_1|EVENT 1.9', 'csf2|ID.RA-02', 'cmmi|D13'], 'where': ''}, {'id': 'RISK', 'title': 'Risk Management', 'summary': 'Manage cyber risk.', 'refs': ['iec62443_3_2|ZCR 5.5', 'csf2|GV.RM-01', 'cmmi|D01'], 'where': 'risk.wizard'}, {'id': 'ACCESS', 'title': 'Identity and Access Management', 'summary': 'Manage identities and access.', 'refs': ['iec62443_2_1|USER 1.4', 'iec62443_2_1|USER 2.1', 'cmmi|D05'], 'where': ''}, {'id': 'SITUATION', 'title': 'Situational Awareness', 'summary': 'Log, monitor and maintain awareness.', 'refs': ['iec62443_2_1|EVENT 1.1', 'iec62443_2_1|EVENT 1.7', 'cmmi|D12'], 'where': ''}, {'id': 'RESPONSE', 'title': 'Event and Incident Response, Continuity of Operations', 'summary': 'Respond to incidents and keep operating.', 'refs': ['iec62443_2_1|EVENT 1.8', 'iec62443_2_1|AVAIL 1.1', 'cmmi|D11'], 'where': ''}, {'id': 'THIRD-PARTIES', 'title': 'Third-Party Risk Management', 'summary': 'Manage third-party risk.', 'refs': ['iec62443_2_1|ORG 1.6', 'cmmi|D06'], 'where': ''}, {'id': 'WORKFORCE', 'title': 'Workforce Management', 'summary': 'Workforce plans, training and personnel security.', 'refs': ['iec62443_2_1|ORG 1.4', 'iec62443_2_1|ORG 1.2', 'cmmi|D15'], 'where': ''}, {'id': 'ARCHITECTURE', 'title': 'Cyber Security Architecture', 'summary': 'Security architecture and segmentation.', 'refs': ['iec62443_2_1|NET 1.1', 'iec62443_3_2|ZCR 3.1', 'cmmi|D04'], 'where': ''}, {'id': 'PROGRAM', 'title': 'Cyber Security Program Management', 'summary': 'Run the cybersecurity program.', 'refs': ['iec62443_2_1|ORG 1.1', 'cmmi|D01'], 'where': 'gov.charter'}, {'id': 'PRIVACY', 'title': 'Privacy', 'summary': 'Manage personal information privacy.', 'refs': ['iec62443_2_1|DATA 1.1'], 'where': ''}]}]

# ===============================================================================
# SECTION 4f: GOVERNANCE, SECURITY PROGRAM, MATURITY, CSF 2.0, ZONES (62443-3-2 / 3-3),
#             TR84 LIFECYCLE, KPIs AND QUESTIONNAIRES
# ===============================================================================

# ISA/IEC 62443-3-3 foundational requirements and system requirements (IDs and short titles for citation).
FRS = OrderedDict([("FR1", "Identification and authentication control (IAC)"), ("FR2", "Use control (UC)"), ("FR3", "System integrity (SI)"),
                   ("FR4", "Data confidentiality (DC)"), ("FR5", "Restricted data flow (RDF)"), ("FR6", "Timely response to events (TRE)"),
                   ("FR7", "Resource availability (RA)")])
SRS = [
    ("SR 1.1", "FR1", "Human user identification and authentication"), ("SR 1.2", "FR1", "Software process and device identification and authentication"),
    ("SR 1.3", "FR1", "Account management"), ("SR 1.4", "FR1", "Identifier management"), ("SR 1.5", "FR1", "Authenticator management"),
    ("SR 1.6", "FR1", "Wireless access management"), ("SR 1.7", "FR1", "Strength of password-based authentication"),
    ("SR 1.8", "FR1", "Public key infrastructure certificates"), ("SR 1.9", "FR1", "Strength of public key authentication"),
    ("SR 1.10", "FR1", "Authenticator feedback"), ("SR 1.11", "FR1", "Unsuccessful login attempts"), ("SR 1.12", "FR1", "System use notification"),
    ("SR 1.13", "FR1", "Access via untrusted networks"),
    ("SR 2.1", "FR2", "Authorization enforcement"), ("SR 2.2", "FR2", "Wireless use control"), ("SR 2.3", "FR2", "Use control for portable and mobile devices"),
    ("SR 2.4", "FR2", "Mobile code"), ("SR 2.5", "FR2", "Session lock"), ("SR 2.6", "FR2", "Remote session termination"),
    ("SR 2.7", "FR2", "Concurrent session control"), ("SR 2.8", "FR2", "Auditable events"), ("SR 2.9", "FR2", "Audit storage capacity"),
    ("SR 2.10", "FR2", "Response to audit processing failures"), ("SR 2.11", "FR2", "Timestamps"), ("SR 2.12", "FR2", "Non-repudiation"),
    ("SR 3.1", "FR3", "Communication integrity"), ("SR 3.2", "FR3", "Malicious code protection"), ("SR 3.3", "FR3", "Security functionality verification"),
    ("SR 3.4", "FR3", "Software and information integrity"), ("SR 3.5", "FR3", "Input validation"), ("SR 3.6", "FR3", "Deterministic output"),
    ("SR 3.7", "FR3", "Error handling"), ("SR 3.8", "FR3", "Session integrity"), ("SR 3.9", "FR3", "Protection of audit information"),
    ("SR 4.1", "FR4", "Information confidentiality"), ("SR 4.2", "FR4", "Information persistence"), ("SR 4.3", "FR4", "Use of cryptography"),
    ("SR 5.1", "FR5", "Network segmentation"), ("SR 5.2", "FR5", "Zone boundary protection"),
    ("SR 5.3", "FR5", "General purpose person-to-person communication restrictions"), ("SR 5.4", "FR5", "Application partitioning"),
    ("SR 6.1", "FR6", "Audit log accessibility"), ("SR 6.2", "FR6", "Continuous monitoring"),
    ("SR 7.1", "FR7", "Denial of service protection"), ("SR 7.2", "FR7", "Resource management"), ("SR 7.3", "FR7", "Control system backup"),
    ("SR 7.4", "FR7", "Control system recovery and reconstitution"), ("SR 7.5", "FR7", "Emergency power"),
    ("SR 7.6", "FR7", "Network and security configuration settings"), ("SR 7.7", "FR7", "Least functionality"),
    ("SR 7.8", "FR7", "Control system component inventory"),
]
SR_IDS = {s[0]: s for s in SRS}

# ZCR 6.4 zone and conduit characteristics (paraphrased field names).
ZONE_CHARS = OrderedDict([("a", "Identifier"), ("b", "Accountable organization"), ("c", "Logical boundary"), ("d", "Physical boundary"),
                          ("e", "Safety designation"), ("f", "Logical access points"), ("g", "Physical access points"), ("h", "Data flows per access point"),
                          ("i", "Connected zones and conduits"), ("j", "Assets (classification, criticality, business value)"), ("k", "SL-T"),
                          ("l", "Applicable security requirements"), ("m", "Applicable policies"), ("n", "Assumptions and external dependencies")])

# ISA-TR84.00.09-2024 Part 1 lifecycle (clause numbers from the ballot copy; confirm against the published edition).
TR84_STAGES = [
    ("T04", "4", "Management of PSCAI cybersecurity"), ("T05", "5", "Project scope development"),
    ("T061", "6.1", "Safety hazard and risk assessment"), ("T062", "6.2", "Allocation of safety functions to protection layers"),
    ("T063", "6.3", "Initial cybersecurity risk assessment"), ("T064", "6.4", "Partition into zones and conduits"), ("T065", "6.5", "Initial SRS"),
    ("T066", "6.6", "Detailed cybersecurity risk assessment"), ("T07", "7", "Requirements specification (CRS with the SRS)"),
    ("T08", "8", "Stage 1 preliminary project assessment (CSSA 1)"), ("T09", "9", "Detailed design and procedure development"),
    ("T095", "9.5", "SPR verification"), ("T10", "10", "Stage 2 detailed design assessment (CSSA 2)"), ("T11", "11", "Implementation"),
    ("T12", "12", "Stage 3 assessment, PSSR contribution (CSSA 3)"), ("T13", "13", "Operation and maintenance"),
    ("T14", "14", "Stage 4 periodic assessment (CSSA 4)"), ("T15", "15", "Stage 5 assessment: management of change and decommissioning (CSSA 5)"),
]
STAGE_STATUSES = ["Not started", "In progress", "Complete", "Not applicable"]
CSMS_STATUSES = ["Not assessed", "Met", "Partially met", "Not met", "Not applicable"]
ML_NAMES = {0: "Not assessed", 1: "ML 1 Initial", 2: "ML 2 Managed", 3: "ML 3 Defined / Practiced", 4: "ML 4 Improving"}
CSF_SCALE = {1: "Not implemented", 2: "Partially implemented", 3: "Largely implemented", 4: "Fully implemented", 5: "Fully implemented and improving"}
CSF_TIERS = {1: "Tier 1 Partial", 2: "Tier 2 Risk Informed", 3: "Tier 3 Repeatable", 4: "Tier 4 Adaptive"}
GOV_MODELS = ["Centralized", "Decentralized", "Hybrid", "Matrixed", "Federated"]
COMMITTEE_TYPES = ["Executive committee", "Technical committee", "Council", "Working group", "Change control board"]
MEMBER_ROLES = ["Chair", "Co-chair", "Member", "Approver", "Advisor", "Secretary"]
POLICY_STATUSES = ["Draft", "Under review", "Approved", "Retired"]
Q_STATUSES = ["Not started", "Open", "Answered", "Not applicable"]
REQ_STATUSES = ["Not requested", "Requested", "Received", "Not available"]

# Built-in questionnaires, carried over from the security-methodology templates.
QUESTIONNAIRES = OrderedDict([
    ("QS-BENCH", {"name": "ICS/OT/SCADA assessment benchmarks checklist", "kind": "questions", "sections": [
        ("Asset inventory", ["What ICS protocols are being used?", "What Ethernet and IP ports are being used?",
                             "What type of asset? (PLC, RTU, VFD, pump, valve, tank, hydrant, pipe, sensor, timer, actuator, HMI, laptop, etc.)",
                             "What services are running on assets?", "What brand or OEM are the assets?", "What is the cost (unit price or license fee) of the asset?",
                             "Is there a spare of the asset?", "What condition is the spare of the asset in?", "Where are the spares located?",
                             "Is there an asset custodian assigned?", "Is there an asset tracking system?", "What is the asset tag or ID number or name?",
                             "What is the MAC address?", "What is the IP address?", "Is the business process and site location captured for each ICS/OT asset?",
                             "Is there a line of business owner for the asset?"]),
        ("Configuration management", ["Have they disabled features that are not absolutely critical?", "Do they have a change control process in place 24/7/365?",
                                      "Does their change control process include emergency or scheduled maintenance windows (e.g. remote access for control or monitoring)?",
                                      "Is lockout/tagout implemented?", "Can operators make changes without another operator shadowing and checking their work (including third parties)?",
                                      "Is there a continuous maintenance window that includes system checks, testing, assessments, upgrades, patching, etc.?"]),
        ("Supply chain and procurement", ["Is there security language and specific requirements in all SLA, MSA, MOU, RFI, RFP and contract technical specification sections of all agreements for products and services?",
                                          "Are third parties prevented from unsupervised access to field sites and ICS/OT assets?",
                                          "Is there a due diligence checklist for all mergers, acquisitions and divestments?",
                                          "Is asset or product source control implemented? Do they know where their components come from?"]),
        ("Access control", ["Is there a physical security program for the ICS/OT assets?", "Is there a cybersecurity program for the ICS/OT assets?",
                            "Do you have a smart key and lock system and program in place?",
                            "What kind of physical security is captured in pictures and walkdowns of ICS/OT assets? (e.g. types of locks, fences, sensors, cameras, gates, size, etc.)",
                            "Is attribute, tag, read/write and role-based access control implemented on all levels of ICS/OT assets (e.g. PLC, programmable VFD, relay, HMI, laptop, engineering workstation, radios, meters, etc.)?",
                            "Is removable media controlled, scanned and locked or blocked from working on ICS/OT assets (e.g. USB, CD/DVD, etc.)?"]),
        ("Telecommunications and network", ["Are they using industrial protocol firewalls?",
                                            "Are they implementing the zones and conduits principle at all levels and layers of devices, telecommunications, networks, site locations and areas of architecture?",
                                            "What kind of RF and wireless are they using?", "Is ICS/OT in a separate Active Directory domain?", "Are they using cloud with ICS/OT assets?",
                                            "Are they using SAP ERP and MES with ICS/OT assets?",
                                            "Do they have updated network, P&ID, process logic and other ICS/OT SCADA engineering, telecommunication, instrumentation and network diagrams?",
                                            "Is the ICS/OT telecom and networking segmented and segregated from third-party, IT, internet and extranet communications conduits and equipment?",
                                            "Are DMZs and unidirectional gateways or data diodes in place where only one-way communication is needed (e.g. monitor-only, read-only, subscribe-only traffic flowing outbound)?",
                                            "Is encryption being used, especially for remote and RF/wireless connections?",
                                            "Can devices log events, changes, alarms and notifications through mirror interfaces and to mirror servers?",
                                            "Is there a separate ICS/OT SIEM protected by data diodes, unidirectional gateways, firewalls and DMZs?",
                                            "Are they using serial and protocol converter devices?",
                                            "Do serial and protocol converter devices have configurable security features? Are those features being used properly?",
                                            "Have passive analysis tools been used to analyze ICS/OT network, device and protocol communications?",
                                            "Have they conducted an RF/wireless vulnerability analysis?"]),
        # FAT/SAT and incident response questions are kept only where they map to a framework requirement.
        ("FAT/SAT and validation testing", [
            ("Do they have independent third parties validate and check the design of ICS/OT systems, devices, networks and architecture?", ["62443-3-3 SR 3.3", "CSF 2.0 ID.IM-01", "CSF 2.0 ID.IM-02"]),
            ("Are you checking network access control (NAC)?", ["62443-2-1 NET 1.6", "62443-2-1 USER 1.19", "62443-3-3 SR 1.2", "CSF 2.0 PR.IR-01"]),
            ("Are you checking access control features?", ["62443-2-1 USER 2.1", "62443-3-3 SR 1.1", "62443-3-3 SR 2.1", "CSF 2.0 PR.AA-05"]),
            ("Are you checking ports, protocols, services, installed software, firmware, OS/RTOS, hardware and software types and versions?", ["62443-2-1 CM 1.1", "62443-2-1 COMP 1.1", "62443-3-3 SR 7.7", "62443-3-3 SR 7.8", "CSF 2.0 ID.AM-01", "CSF 2.0 ID.AM-02"]),
            ("Are assets configured in accordance with their specified FAT/SAT procedure, design and requirements specifications?", ["62443-2-1 CM 1.3", "62443-3-3 SR 7.6", "CSF 2.0 PR.PS-01"]),
            ("Are robustness and fuzzing tests run on protocols, software, hardware and communications (in an isolated or representative environment)?", ["62443-3-3 SR 3.5", "62443-3-3 SR 7.1"]),
        ]),
        ("Governance, risk and compliance", ["Do they have a governance council in place between the CISO, CSO, COO, CEO, external third parties, OEMs, operational VPs, asset and business unit or site managers, etc.?",
                                             "Has an executive owner of ICS/OT SCADA/DCS/PCS asset risk been assigned by the organization?",
                                             "Does the organization hold monthly or quarterly CCB meetings to decide ICS/OT maintenance windows and downtime for testing, upgrades, cyber maintenance activities, etc.?"]),
        ("Disaster recovery and business continuity", ["Do they have jump kits for ICS/OT assets?", "Do they have run books or playbooks for ICS/OT troubleshooting, resilience and recovery?",
                                                       "Do they have both warm and cold alternate sites for the most critical applications, operations and assets?",
                                                       "How often do they do exercises and drills? Quarterly? Annually?"]),
        ("Incident response, forensics and logging", [
            ("Do they have an ICS security manager appointed and trained?", ["62443-2-1 ORG 1.3", "62443-2-1 ORG 1.5", "CSF 2.0 GV.RR-02"]),
            ("Do they have event types and levels defined?", ["62443-2-1 EVENT 1.1", "62443-3-3 SR 2.8", "CSF 2.0 DE.AE-02"]),
            ("Do they define when an event becomes an incident?", ["62443-2-1 EVENT 1.7", "CSF 2.0 DE.AE-08"]),
            ("Do they have ICS/OT attack classes, categories and levels defined?", ["62443-2-1 EVENT 1.7", "CSF 2.0 RS.MA-03"]),
            ("Do they have events, incidents, attack classes, categories and levels mapped to types of consequences and impacts?", ["62443-2-1 EVENT 1.7", "CSF 2.0 DE.AE-04"]),
            ("Do they have established points of contact and regular communication with government CERTs, their sector ISAC, InfraGard chapter, local FBI field office or state fusion center?", ["62443-2-1 EVENT 1.2", "CSF 2.0 RS.CO-03", "CSF 2.0 ID.RA-02"]),
            ("Do they have locked, secured hard copies of incident manuals and playbooks with roles and responsibilities, contact information (internal and external) and communications procedures?", ["62443-2-1 EVENT 1.8", "CSF 2.0 ID.IM-04"]),
            ("Do incident jump kits include backup PLC programming licenses, a current copy of PLC logic, manuals, and log, configuration and packet capture analysis tools?", ["62443-2-1 AVAIL 2.1", "62443-2-1 AVAIL 2.5", "62443-3-3 SR 7.3", "62443-3-3 SR 7.4", "CSF 2.0 PR.DS-11"]),
        ]),
    ]}),
    ("QS-REVIEW", {"name": "ICS/OT security review questions (network and asset)", "kind": "questions", "sections": [
        ("Architecture and network", ["Have security zones, architecture levels and conduits been defined and mapped?", "Has a testing zone and work bench area been included or created?",
                                      "Have safety zones been created?", "Have facilities, fire, mass communication, physical access and other building-related control systems been included?",
                                      "Have tiers of logging, alarm management, types of protocols and segmentation been implemented?",
                                      "How are RF/wireless components in cabinets, and peripheral devices (e.g. laptops and phones), accounted for in architecture security zones?",
                                      "Are P&ID, network and process flow diagrams current and accurate? Do they identify devices, their conduits, protocols, systems, zones and locations?",
                                      "How are cloud and remote access accounted for?"]),
        ("Devices and components", ["Has a general inventory of types of devices been created?", "Are devices broken up into classes and levels?",
                                    "Have basic device features (e.g. conduit type, protocol, IP, MAC and ports) been captured?", "Are asset tags assigned?", "Are there spare parts?",
                                    "Are portable and peripheral assets accounted for (e.g. tablets, phones, ID badges, tokens, laptops, USB, etc.)?",
                                    "Have technical manuals and data sheets been collected from vendors and integrators?"]),
        ("Applications and systems", ["Has a basic inventory and classification of types of applications and systems been created (e.g. types of DCS, SCADA, PLC, historian, HMI software, operating systems, etc.)?",
                                      "Have ports, protocols, services and APIs been captured?", "Has a patch management process including testing, rollback and deployment been created?",
                                      "Have alarming and notifications been defined and mapped? For which applications and systems? How do they communicate on the network?"]),
        ("Users, roles and responsibilities", ["Have users been defined and documented (e.g. employee vs. contractor vs. third-party OEM, etc.)?", "Has role-based access control been implemented?",
                                               "Have configuration, maintenance and changes been tracked, defined and understood? Is there a detailed work order process that tracks date, time, system, person, role, etc. for changes?",
                                               "Have continuity of operations and emergency ad hoc roles or privilege changes been considered, defined and tested (e.g. emergency stop roles, ad hoc changes in privileges, etc.)?"]),
    ]}),
    ("QS-PRE", {"name": "Pre-assessment request list", "kind": "requests", "sections": [
        ("Data needed before onsite", ["Plant points of contact (e.g. control systems engineers, production engineers, plant maintenance for control systems, project engineering, physical security/HSE/ERT; for non-integrated sites, HR and onsite IT support)",
                                       "Configuration, services, ports, protocols and software list for machines, workstations and devices (e.g. switches, upstream or downstream switches, serial-to-Ethernet devices, PLCs, programmable VFDs, HMIs, workstations, etc.)",
                                       "Existing documentation, and people who understand it, to walk the assessor through plant operations, the processes of each line and the products produced: network diagrams, system diagrams, PDF exports of PLC and VFD logic (ladder, function block, etc.), process and instrument diagrams, etc.",
                                       "Line drawings, network diagrams and plant layout diagrams",
                                       "Network packet captures of plant-level and line, field panel or zone-level traffic (less than 1 GB per snapshot), or arrangements for the assessor to capture sample traffic from mirror ports",
                                       "Policies, procedures and playbooks (configuration management, incident response, access control, asset and inventory management, requirements and specification documents such as EQ/FRM/URS/HDS/SRS, change control, acceptance testing)",
                                       "Existing policies and procedures for access control, system support SLAs and configuration management (including supply chain access to operations and assets)"]),
        ("Interviews and walkdown access while onsite", ["An overview of the company, plant operations, product lines, products, processes, zones and locations in scope",
                                                         "The people in charge of OEM relationships, and OEM onsite support representatives if they are onsite that week",
                                                         "The people who run the plant and each of the lines",
                                                         "An understanding of the safety program, particularly safety risk on each production line and within the plant (with any policies and procedures to share)",
                                                         "Someone from maintenance for insight on facilities support to the plant (e.g. climate, environmental, lighting, backup power, CCTV, badge systems, etc.)",
                                                         "Someone from corporate IT knowledgeable of support within the plant",
                                                         "Someone with local administrator or configuration rights to machines, workstations and devices",
                                                         "Permission to take screenshots or photos of configurations, installed software, running services, user accounts, conduits and process machines connected to controllers",
                                                         "Permission, and someone with local administrator access, to run approved scripts that list running ports, services, installed software and users on Windows systems, with the scripts given to the customer for inspection beforehand"]),
    ]}),
])


def _qs_index(qs_id, qs):
    out = []
    for si, (sec, qs_) in enumerate(qs["sections"]):
        for qi, q in enumerate(qs_):
            text, maps = (q if isinstance(q, tuple) else (q, []))
            out.append({"id": "%s-%d-%02d" % (qs_id, si + 1, qi + 1), "section": sec, "text": text, "maps": maps})
    return out


RECORDS_SCHEMA = """
CREATE TABLE IF NOT EXISTS records (project TEXT NOT NULL, id TEXT PRIMARY KEY, kind TEXT NOT NULL, scope TEXT NOT NULL, key TEXT NOT NULL, data TEXT, updated TEXT, UNIQUE(project, kind, scope, key));
CREATE INDEX IF NOT EXISTS records_kind ON records(kind, scope);
"""
SCHEMA += RECORDS_SCHEMA
PROJECT_TABLES.append("records")

SCOPES = {"gov": ("organization", "region", "site"), "csms": ("organization", "region", "site"), "cmmi": ("organization", "region", "site"),
          "bp": ("organization", "region", "site"), "csf": ("organization", "region", "site"), "csf_tier": ("organization", "region", "site"),
          "zone": ("zone", "conduit"), "sr": ("zone", "conduit"), "zcr": ("suc",), "tr84": ("suc",), "kpi": ("organization",),
          "qresp": ("organization", "region", "site", "system_type", "suc", "zone", "conduit"), "qset": ("project",),
          "sspreq": ("suc",), "sspinfo": ("suc",),
          "poamitem": ("organization", "region", "site", "system_type", "suc", "zone", "conduit", "function"), "rtemplate": ("project",)}
ACTION_KINDS = ("csms", "cmmi", "bp", "csf", "sr", "zone", "zcr", "tr84", "qresp", "sspreq", "poamitem", "ovitem")
POAM_SOURCES = ["Audit finding", "Assessment finding", "Penetration test", "Vulnerability assessment", "Incident lesson learned", "Exercise or drill",
                "KPI", "Governance", "Regulatory requirement", "Customer or contract requirement", "Other"]
SSP_STATUSES = ["Not assessed", "Implemented", "Partially implemented", "Planned", "Alternative implementation", "Not applicable"]
SSP_ORIGINS = ["", "System-specific", "Common (inherited)", "Hybrid", "Service provider"]
FIPS_LEVELS = ["", "Low", "Moderate", "High"]


def _choice(v, allowed, default=""):
    return v if v in allowed else default


def _intr(v, lo, hi):
    try:
        i = int(v)
    except (TypeError, ValueError):
        return 0
    return i if lo <= i <= hi else 0


def _date(v):
    v = clean_text(v, 10)
    if v and not re.match(r"^\d{4}-\d{2}-\d{2}$", v):
        raise ValueError("dates are YYYY-MM-DD")
    return v


def clean_refs(v):
    """Requirement references from any framework, as "<framework>|<id>" (unknown ones are dropped)."""
    fw, out = ssp_frameworks(), []
    for x in (v or [])[:50]:
        if isinstance(x, str) and x not in out:
            f, _, rid = x.partition("|")
            if rid in fw.get(f, {}).get("index", {}):
                out.append(x)
    return out


def ref_label(ref):
    f, _, rid = ref.partition("|")
    fw = ssp_frameworks().get(f)
    return f"{fw['short']} {rid}" if fw else ref


def _clean_action(a):
    """A POA&M action attached to a gap or requirement in any framework, or a standalone remediation task."""
    if not isinstance(a, dict) or not clean_text(a.get("text"), 500):
        return None
    st = a.get("status") if a.get("status") in MITIGATION_STATUSES else "Planned"
    return {"text": clean_text(a.get("text"), 500), "owner": clean_text(a.get("owner"), 200), "due": _date(a.get("due")), "status": st,
            "priority": _intr(a.get("priority"), 1, 5), "milestones": clean_text(a.get("milestones"), 2000), "resources": clean_text(a.get("resources"), 500),
            "cost": _money(a.get("cost")), "actual_cost": _money(a.get("actual_cost")), "completed": _date(a.get("completed")),
            "comments": clean_text(a.get("comments"), 2000), "weakness": clean_text(a.get("weakness"), 500), "refs": clean_refs(a.get("refs")),
            "opened": _date(a.get("opened")) or (datetime.date.today().isoformat() if st in POAM_OPEN else "")}


def _rows(items, fields, limit=200):
    out = []
    for it in (items or [])[:limit]:
        if not isinstance(it, dict):
            continue
        d = {"id": clean_text(it.get("id"), 40) or new_id("r")}
        for k, f in fields.items():
            v = it.get(k)
            if isinstance(f, (list, tuple)):
                d[k] = _choice(v, f, f[0] if f else "")
            elif f == "date":
                d[k] = _date(v)
            elif f == "int":
                d[k] = _intr(v, 0, 9)
            elif f == "members":
                d[k] = _rows(v, {"name": "text", "title": "text", "org": "text", "role": MEMBER_ROLES, "contact": "text"}, 100)
            else:
                d[k] = clean_text(v, 4000)
        out.append(d)
    return out


def clean_record(kind, key, d):
    d = d if isinstance(d, dict) else {}
    if kind == "gov":
        ch = d.get("charter") or {}
        return {"model": _choice(d.get("model"), GOV_MODELS), "model_notes": clean_text(d.get("model_notes"), 4000),
                "charter": dict({k: clean_text(ch.get(k), 6000) for k in ("title", "purpose", "mission", "scope", "authority", "objectives", "membership", "meetings",
                                                                         "decision_making", "reporting", "amendments", "approved_by")},
                                effective=_date(ch.get("effective")), review=_date(ch.get("review"))),
                "committees": _rows(d.get("committees"), {"name": "text", "type": COMMITTEE_TYPES, "chair": "text", "cadence": "text", "purpose": "text",
                                                          "authority": "text", "decision_rights": "text", "quorum": "text", "reports_to": "text", "members": "members"}, 50),
                "roles": _rows(d.get("roles"), {"role": "text", "person": "text", "org": "text", "responsibilities": "text", "raci": "text"}),
                "approvals": _rows(d.get("approvals"), {"band": ["2", "3", "4", "1"], "approver": "text", "committee": "text", "notes": "text"}),
                "policies": _rows(d.get("policies"), {"name": "text", "owner": "text", "status": POLICY_STATUSES, "approved": "date", "next_review": "date", "reference": "text"}),
                "reporting": _rows(d.get("reporting"), {"obligation": "text", "regulation": "text", "reporter": "text", "recipient": "text", "deadline": "text", "notes": "text"})}
    if kind == "csms":
        if key not in {r[0] for r in CSMS_REQS}:
            raise ValueError("unknown 62443-2-1 requirement")
        st = _choice(d.get("status"), CSMS_STATUSES, "Not assessed")
        if st == "Not applicable" and not clean_text(d.get("justification")):
            raise ValueError("a requirement marked not applicable needs a justification")
        return {"status": st, "ml": _intr(d.get("ml"), 1, 4), "evidence": clean_text(d.get("evidence"), 4000), "justification": clean_text(d.get("justification"), 4000),
                "notes": clean_text(d.get("notes"), 4000), "action": _clean_action(d.get("action"))}
    if kind == "cmmi":
        if key not in {x[0] for x in CMMI_DOMAINS}:
            raise ValueError("unknown CMMI domain")

        def score(v):
            if v in (None, "", "na"):
                return None
            try:
                f = float(v)
            except (TypeError, ValueError):
                raise ValueError("a CMMI score is 0 to 5 in steps of 0.25")
            if not 0 <= f <= 5 or abs(f * 4 - round(f * 4)) > 1e-9:
                raise ValueError("a CMMI score is 0 to 5 in steps of 0.25")
            return f
        items = []
        for it in (d.get("items") or [])[:100]:
            if isinstance(it, dict):
                items.append({"id": clean_text(it.get("id"), 40) or new_id("i"), "text": clean_text(it.get("text"), 1000), "score": score(it.get("score")), "na": bool(it.get("na"))})
        return {"items": items, "score": score(d.get("score")), "na": bool(d.get("na")), "comments": clean_text(d.get("comments"), 4000),
                "recommendations": clean_text(d.get("recommendations"), 4000), "action": _clean_action(d.get("action"))}
    if kind == "bp":
        if key not in {x[0] for x in BP_PRACTICES}:
            raise ValueError("unknown best practice")
        ml = d.get("ml")
        return {"ml": _intr(ml, 0, 3) if ml not in (None, "") else None, "coverage": _choice(d.get("coverage"), [x[0] for x in BP_COVERAGE]),
                "notes": clean_text(d.get("notes"), 4000), "action": _clean_action(d.get("action"))}
    if kind == "csf_tier":
        return {"current": _intr(d.get("current"), 1, 4), "target": _intr(d.get("target"), 1, 4), "notes": clean_text(d.get("notes"), 4000)}
    if kind == "csf":
        if key not in CSF_SUBS:
            raise ValueError("unknown CSF 2.0 subcategory")
        return {"current": _intr(d.get("current"), 1, 5), "target": _intr(d.get("target"), 1, 5), "na": bool(d.get("na")),
                "notes": clean_text(d.get("notes"), 4000), "action": _clean_action(d.get("action"))}
    if kind == "zone":
        slt = d.get("sl_t") or {}
        return {"sl_t": {fr: _intr(slt.get(fr), 1, 4) for fr in FRS}, "spr_t": _intr(d.get("spr_t"), 1, 4), "ml": _intr(d.get("ml"), 1, 4),
                "ml_source": _choice(d.get("ml_source"), ["auto", "csms", "cmmi", "manual"], "auto"),
                "chars": {k: clean_text((d.get("chars") or {}).get(k), 4000) for k in ZONE_CHARS}, "notes": clean_text(d.get("notes"), 4000),
                "action": _clean_action(d.get("action"))}
    if kind == "sr":
        if key not in SR_IDS:
            raise ValueError("unknown 62443-3-3 system requirement")
        v = str(d.get("sl_a") if d.get("sl_a") is not None else "")
        return {"sl_a": int(v) if v in ("0", "1", "2", "3", "4") else None, "na": bool(d.get("na")),
                "evidence": clean_text(d.get("evidence"), 4000), "notes": clean_text(d.get("notes"), 4000), "action": _clean_action(d.get("action"))}
    if kind == "zcr":
        if key not in {z[0] for z in ZCRS}:
            raise ValueError("unknown ZCR")
        return {"status": _choice(d.get("status"), STAGE_STATUSES, "Not started"), "date": _date(d.get("date")), "notes": clean_text(d.get("notes"), 4000),
                "action": _clean_action(d.get("action"))}
    if kind == "tr84":
        if key not in {t[0] for t in TR84_STAGES}:
            raise ValueError("unknown lifecycle stage")
        return {"status": _choice(d.get("status"), STAGE_STATUSES, "Not started"), "date": _date(d.get("date")), "owner": clean_text(d.get("owner"), 200),
                "notes": clean_text(d.get("notes"), 4000), "action": _clean_action(d.get("action"))}
    if kind == "poamitem":
        act = _clean_action(d.get("action"))
        if not act:
            raise ValueError("describe the remediation task")
        return {"source": clean_text(d.get("source"), 120) or "Other", "action": act}
    if kind == "kpi":
        vals = {}
        known = {k["id"] for k in KPIS}
        for kid, v in (d.get("values") or {}).items():
            if kid in known and isinstance(v, dict):
                def num(x):
                    if x in (None, ""):
                        return None
                    try:
                        f = float(x)
                    except (TypeError, ValueError):
                        raise ValueError("KPI values are numbers")
                    if f < 0:
                        raise ValueError("KPI values are zero or more")
                    return f
                vals[kid] = {"num": num(v.get("num")), "den": num(v.get("den")), "na": bool(v.get("na")), "notes": clean_text(v.get("notes"), 1000),
                             "manual": bool(v.get("manual"))}
        targets = {}
        for kid, t in (d.get("targets") or {}).items():
            if kid in known and t not in (None, ""):
                try:
                    targets[kid] = float(t)
                except (TypeError, ValueError):
                    raise ValueError("KPI targets are numbers")
        if not clean_text(d.get("period"), 40):
            raise ValueError("name the period (for example 2026-Q4)")
        return {"period": clean_text(d.get("period"), 40), "date": _date(d.get("date")) or datetime.date.today().isoformat(), "values": vals, "targets": targets}
    if kind == "qresp":
        st_all = set(Q_STATUSES) | set(REQ_STATUSES)
        return {"status": _choice(d.get("status"), sorted(st_all), ""), "answer": clean_text(d.get("answer"), 6000), "expected": clean_text(d.get("expected"), 4000),
                "captured": clean_text(d.get("captured"), 6000), "assessor": clean_text(d.get("assessor"), 300), "poc": clean_text(d.get("poc"), 300),
                "evidence": clean_text(d.get("evidence"), 4000), "due": _date(d.get("due")), "notes": clean_text(d.get("notes"), 4000),
                "action": _clean_action(d.get("action"))}
    if kind == "qset":
        name = clean_text(d.get("name"), 200)
        if not name:
            raise ValueError("name the questionnaire")
        secs = []
        for s in (d.get("sections") or [])[:50]:
            if isinstance(s, dict) and clean_text(s.get("name"), 200):
                secs.append({"name": clean_text(s.get("name"), 200),
                             "questions": [{"id": clean_text(q.get("id"), 40) or new_id("q"), "text": clean_text(q.get("text"), 2000)}
                                           for q in (s.get("questions") or [])[:200] if isinstance(q, dict) and clean_text(q.get("text"), 2000)]})
        return {"name": name, "kind": _choice(d.get("kind"), ["questions", "requests"], "questions"), "sections": secs}
    if kind == "sspreq":
        fw, _, rid = key.partition("|")
        if rid not in ssp_frameworks().get(fw, {}).get("index", {}):
            raise ValueError("unknown framework requirement")
        st = _choice(d.get("status"), SSP_STATUSES, "Not assessed")
        if st == "Not applicable" and not clean_text(d.get("justification")):
            raise ValueError("a control marked not applicable needs a justification")
        return {"status": st, "origin": _choice(d.get("origin"), SSP_ORIGINS), "role": clean_text(d.get("role"), 300),
                "description": clean_text(d.get("description"), 8000), "justification": clean_text(d.get("justification"), 4000),
                "maps": clean_text(d.get("maps"), 500), "action": _clean_action(d.get("action"))}
    if kind == "sspinfo":
        out = {k: clean_text(d.get(k), 6000) for k in ("system_name", "system_id", "owner", "authorizing_official", "security_contact", "operational_status",
                                                     "system_type", "description", "environment", "users", "interconnections", "laws", "boundary", "data_types",
                                                     "cui_categories", "prepared_by", "version")}
        for k in ("confidentiality", "integrity", "availability"):
            out[k] = _choice(d.get(k), FIPS_LEVELS)
        out["date"] = _date(d.get("date"))
        out["frameworks"] = [f for f in (d.get("frameworks") or []) if f in ssp_frameworks()]
        return out
    if kind == "rtemplate":
        return clean_template(d)
    raise ValueError("unknown record kind")


CSF_SUBS = {s[0]: (f[0], c[0], s[1]) for f in CSF2 for c in f[2] for s in c[3]}


# -- storage
def records(store, kind, scope=None):
    q, a = "SELECT * FROM records WHERE project=? AND kind=?", [store.pid, kind]
    if scope is not None:
        q += " AND scope=?"
        a.append(scope)
    return {r["key"] if scope is not None else (r["scope"], r["key"]): dict(r, data=json.loads(r["data"] or "{}")) for r in store.db.execute(q, a)}


def put_record(store, kind, scope, key, data):
    if kind not in SCOPES:
        raise ValueError("unknown record kind")
    if scope != "project":
        n = store.node(scope)
        if not n or n["type"] not in SCOPES[kind]:
            raise ValueError("that assessment belongs to: " + ", ".join(NODE_TYPES[t]["label"] for t in SCOPES[kind] if t in NODE_TYPES))
    elif "project" not in SCOPES[kind]:
        raise ValueError("choose where this assessment applies")
    key = clean_text(key, 80) or "main"
    if kind == "qset":
        key = key if key.startswith("UQ-") else "UQ-" + secrets.token_hex(3).upper()
    if kind == "poamitem":
        key = key if key.startswith("T-") else "T-" + secrets.token_hex(4).upper()
    if kind == "kpi":
        key = "P:" + clean_text((data or {}).get("period"), 40)
    if kind == "qresp" and ":" not in key:
        raise ValueError("unknown question")
    clean = clean_record(kind, key, data)
    with store.lock:
        r = store.db.execute("SELECT id FROM records WHERE project=? AND kind=? AND scope=? AND key=?", (store.pid, kind, scope, key)).fetchone()
        rid = r["id"] if r else new_id("rec")
        if r:
            store.db.execute("UPDATE records SET data=?, updated=? WHERE project=? AND id=?", (json.dumps(clean), now_iso(), store.pid, rid))
        else:
            store.db.execute("INSERT INTO records VALUES (?,?,?,?,?,?,?)", (store.pid, rid, kind, scope, key, json.dumps(clean), now_iso()))
        store.audit(kind, f"{key} @ {scope}")
        store.save()
    return {"id": rid, "key": key, "data": clean}


def delete_record(store, kind, scope, key):
    with store.lock:
        store.db.execute("DELETE FROM records WHERE project=? AND kind=? AND scope=? AND key=?", (store.pid, kind, scope, key))
        store.audit("delete", f"{kind} {key} @ {scope}")
        store.save()


_orig_delete_node2 = ProjectStore.delete_node


def _delete_node_with_records(self, nid, actor=""):
    doomed = _orig_delete_node2(self, nid, actor)
    with self.lock:
        for d in doomed:
            self.db.execute("DELETE FROM records WHERE project=? AND scope=?", (self.pid, d))
        self.save()
    return doomed


ProjectStore.delete_node = _delete_node_with_records


# -- summaries
def csms_summary(store, scope):
    recs = records(store, "csms", scope)
    by_spe = OrderedDict()
    for r in CSMS_REQS:
        d = (recs.get(r[0]) or {}).get("data") or {}
        s = by_spe.setdefault(r[5], {"spe": r[5], "title": r[6], "total": 0, "counts": collections.Counter(), "mls": []})
        s["total"] += 1
        s["counts"][d.get("status") or "Not assessed"] += 1
        if d.get("ml") and d.get("status") not in ("Not applicable", "Not assessed", None):
            s["mls"].append(d["ml"])
    out = []
    allml = []
    for s in by_spe.values():
        allml += s["mls"]
        out.append({"spe": s["spe"], "title": s["title"], "total": s["total"], "counts": dict(s["counts"]),
                    "avg_ml": round(sum(s["mls"]) / len(s["mls"]), 2) if s["mls"] else None, "min_ml": min(s["mls"]) if s["mls"] else None})
    tot = collections.Counter()
    for s in out:
        tot.update(s["counts"])
    return {"by_spe": out, "counts": dict(tot), "avg_ml": round(sum(allml) / len(allml), 2) if allml else None, "min_ml": min(allml) if allml else None,
            "assessed": sum(v for k, v in tot.items() if k != "Not assessed")}


def cmmi_domain_score(d):
    if d.get("na"):
        return None
    sc = [i["score"] for i in d.get("items", []) if not i.get("na") and i.get("score") is not None]
    if sc:
        return round(sum(sc) / len(sc), 2)
    return d.get("score")


def cmmi_summary(store, scope):
    recs = records(store, "cmmi", scope)
    rows = []
    for did, name, hint in CMMI_DOMAINS:
        d = (recs.get(did) or {}).get("data") or {}
        rows.append({"id": did, "name": name, "score": cmmi_domain_score(d), "na": bool(d.get("na"))})
    sc = [r["score"] for r in rows if r["score"] is not None]
    return {"domains": rows, "total": round(sum(sc) / len(sc), 2) if sc else None, "scored": len(sc)}


def cmmi_to_ml(score):
    """CMMI 0-5 to the 62443-2-1 ML 1-4 scale (ML 4 combines CMMI 4 and 5)."""
    if score is None:
        return 0
    return max(1, min(4, int(math.floor(score))))


def csf_summary(store, scope):
    recs = records(store, "csf", scope)
    funcs = []
    for f in CSF2:
        cats = []
        fc, ft = [], []
        for c in f[2]:
            cc, ct = [], []
            for s in c[3]:
                d = (recs.get(s[0]) or {}).get("data") or {}
                if d.get("na"):
                    continue
                if d.get("current"):
                    cc.append(d["current"])
                if d.get("target"):
                    ct.append(d["target"])
            avg = lambda x: round(sum(x) / len(x), 2) if x else None
            cats.append({"id": c[0], "title": c[1], "current": avg(cc), "target": avg(ct)})
            fc += cc
            ft += ct
        funcs.append({"id": f[0], "title": f[1], "current": round(sum(fc) / len(fc), 2) if fc else None,
                      "target": round(sum(ft) / len(ft), 2) if ft else None, "categories": cats})
    tier = (records(store, "csf_tier", scope).get("tier") or {}).get("data") or {}
    return {"functions": funcs, "tier": tier, "assessed": sum(1 for r in recs.values() if r["data"].get("current"))}


def spr_combine(sl, ml):
    """ISA-TR84.00.09-2024 Annex I rule for combining SL and ML into SPR."""
    if not sl or not ml:
        return 0
    if ml == 1:
        return 0
    if ml == 2:
        return 1 if sl <= 2 else 2
    if ml == 3:
        return min(sl, 3)
    return sl


def _level(v):
    m = re.search(r"(\d)", str(v or ""))
    return int(m.group(1)) if m else 0


def org_maturity(store, nid, index):
    """Nearest assessed maturity at or above an item: 62443-2-1 (lowest ML of applicable assessed requirements) and CMMI (total)."""
    chain = [nid] + list(reversed(ancestors(store, nid, index)))
    out = {"csms_ml": 0, "csms_scope": "", "cmmi": None, "cmmi_ml": 0, "cmmi_scope": ""}
    for a in chain:
        if index.get(a, {}).get("type") not in ("organization", "region", "site"):
            continue
        if not out["csms_ml"]:
            s = csms_summary(store, a)
            if s["min_ml"]:
                out["csms_ml"], out["csms_scope"] = s["min_ml"], a
        if out["cmmi"] is None:
            c = cmmi_summary(store, a)
            if c["total"] is not None:
                out["cmmi"], out["cmmi_ml"], out["cmmi_scope"] = c["total"], cmmi_to_ml(c["total"]), a
    return out


def zone_summary(store, zid, index=None, scored=None):
    index = index or {x["id"]: x for x in store.nodes()}
    z = index.get(zid)
    if not z or z["type"] not in ("zone", "conduit"):
        raise ValueError("choose a zone or conduit")
    rec = (records(store, "zone", zid).get("sl") or {}).get("data") or clean_record("zone", "sl", {})
    srs = records(store, "sr", zid)
    scored = scored if scored is not None else scored_scenarios(store)
    mine = [s for s in scored if s["data"].get("zone") == zid]
    hack = [s for s in mine if s["score"]["hackable"]]
    spr_t_auto = max([_level(s["data"].get("spr_t")) for s in hack] or [0])
    sl_t_auto = max([_level(s["data"].get("sl_t")) for s in hack] or [0])
    sl_t = {fr: rec["sl_t"].get(fr) or sl_t_auto for fr in FRS}
    fr = {}
    for f in FRS:
        vals, na, open_ = [], 0, 0
        for sid, ffr, _t in SRS:
            if ffr != f:
                continue
            d = (srs.get(sid) or {}).get("data") or {}
            if d.get("na"):
                na += 1
            elif d.get("sl_a") is None:
                open_ += 1
            else:
                vals.append(d["sl_a"])
        sla = min(vals) if vals else None
        fr[f] = {"sl_t": sl_t[f], "sl_a": sla, "assessed": len(vals), "na": na, "open": open_,
                 "gap": (sl_t[f] - sla) if (sl_t[f] and sla is not None and sla < sl_t[f]) else 0}
    techs = [v["sl_a"] for v in fr.values() if v["sl_a"] is not None]
    tech = min(techs) if techs else None
    mat = org_maturity(store, zid, index)
    src = rec.get("ml_source") or "auto"
    ml = rec.get("ml") if src == "manual" else mat["csms_ml"] if src == "csms" else mat["cmmi_ml"] if src == "cmmi" else (mat["csms_ml"] or mat["cmmi_ml"])
    spr_t = rec.get("spr_t") or spr_t_auto
    spr = spr_combine(tech, ml) if tech is not None else 0
    warn = []
    if z["type"] == "conduit":
        ends = [l["dst"] for l in store.links(kind="connects") if l["src"] == zid and index.get(l["dst"], {}).get("type") == "zone"]
        ez = max([(((records(store, "zone", e).get("sl") or {}).get("data") or {}).get("spr_t") or
                   max([_level(s["data"].get("spr_t")) for s in scored if s["data"].get("zone") == e and s["score"]["hackable"]] or [0])) for e in ends] or [0])
        if ez and spr_t < ez:
            warn.append(f"a conduit's SPR-T should be at least the highest SPR-T of the zones it connects ({ez})")
    actions = sum(1 for r in srs.values() if (r["data"].get("action") or {}).get("status") in POAM_OPEN)
    return {"id": zid, "type": z["type"], "name": z["name"], "path": path_name(store, zid, index), "record": rec, "fr": fr,
            "sl_t_auto": sl_t_auto, "spr_t_auto": spr_t_auto, "sl_t": max([v for v in sl_t.values() if v] or [0]), "spr_t": spr_t,
            "sl_a": tech, "ml": ml or 0, "ml_detail": mat, "spr": spr, "spr_gap": bool(spr_t and spr < spr_t),
            "fr_gaps": sum(1 for v in fr.values() if v["gap"]), "scenarios": len(mine), "hackable": len(hack), "warnings": warn, "open_actions": actions,
            "srs": {k: v["data"] for k, v in srs.items()}}


def suc_zones(store, suc):
    index = {x["id"]: x for x in store.nodes()}
    zones = [x for x in index.values() if x["type"] == "zone" and x["parent"] == suc]
    zids = {z["id"] for z in zones} | {suc}
    cons = {l["src"] for l in store.links(kind="connects") if l["dst"] in zids}
    conduits = [x for x in index.values() if x["type"] == "conduit" and (x["parent"] == suc or x["id"] in cons)]
    scored = scored_scenarios(store)
    return [zone_summary(store, z["id"], index, scored) for z in sorted(zones, key=lambda x: x["name"]) + sorted(conduits, key=lambda x: x["name"])]


def lifecycle(store, suc):
    recs = records(store, "tr84", suc)
    index = {x["id"]: x for x in store.nodes()}
    scored = scored_scenarios(store, suc)
    zones = [x for x in index.values() if x["type"] == "zone" and x["parent"] == suc]
    auto = {"T063": "%d scenario(s) scored for unmitigated risk" % sum(1 for s in scored if s["score"]["unmitigated"]) if scored else "",
            "T064": "%d zone(s) recorded" % len(zones) if zones else "",
            "T066": "%d scenario(s) with residual risk" % sum(1 for s in scored if s["score"]["residual"] and s["stage"] == "detailed") if any(s["stage"] == "detailed" for s in scored) else "",
            "T095": ""}
    zs = [zone_summary(store, z["id"], index) for z in zones] if zones else []
    if zs:
        done = sum(1 for z in zs if z["sl_a"] is not None)
        auto["T095"] = "%d of %d zone(s) with SPR verified (SL-A recorded)" % (done, len(zs)) if done else ""
    return [{"id": t[0], "clause": t[1], "title": t[2], "data": (recs.get(t[0]) or {}).get("data") or {"status": "Not started"}, "auto": auto.get(t[0], "")} for t in TR84_STAGES]


def kpi_computed(store):
    scored = scored_scenarios(store)
    total = [s for s in scored if s["score"]["residual"]]
    acc = [s for s in scored if s["data"].get("resolution", {}).get("status") == "Approved"]
    summ = risk_summary(store, scored)
    index = {x["id"]: x for x in store.nodes()}
    sucs = [x for x in index.values() if x["type"] == "suc"]
    crit = criteria(store)
    by_suc = collections.defaultdict(list)
    for s in scored:
        by_suc[s["suc"]].append(s)
    assessed = [u for u in sucs if any(x["score"]["unmitigated"] for x in by_suc[u["id"]])]
    high = [u for u in sucs if max([x["score"]["band_u"] for x in by_suc[u["id"]]] or [0]) > int(crit.get("tolerable_band", 2))]
    dcra = [u for u in high if any(x["stage"] == "detailed" and x["score"]["residual"] for x in by_suc[u["id"]])]
    zs = [zone_summary(store, z["id"], index, scored) for z in index.values() if z["type"] in ("zone", "conduit")]
    documented = [z for z in zs if all((z["record"].get("chars") or {}).get(k) for k in ZONE_CHARS)]
    with_slt = [z for z in zs if z["sl_t"]]
    met = [z for z in with_slt if z["sl_a"] is not None and not z["fr_gaps"]]
    today = datetime.date.today()
    items = poam(store)
    due = [r for r in items if r.get("due") and r["due"] <= today.isoformat() and r["status"] != "Risk accepted"]
    on_time = [r for r in due if r["status"] == "In place" and r.get("completed") and r["completed"] <= r["due"]]
    open_ = [r for r in items if r["open"] and r.get("opened")]
    days = sum((today - datetime.date.fromisoformat(r["opened"])).days for r in open_)
    return {"L.2.1": {"num": len(assessed), "den": len(sucs), "source": "SuCs with scored risk / SuCs"},
            "L.2.2": {"num": len(dcra), "den": len(high), "source": "high-risk SuCs (unmitigated risk above tolerable) with a detailed assessment / high-risk SuCs"},
            "L.3.1": {"num": len(documented), "den": len(zs), "source": "zones and conduits with all ZCR 6.4 characteristics recorded / zones and conduits"},
            "L.3.2": {"num": len(met), "den": len(with_slt), "source": "zones and conduits with SL-A at or above SL-T in every FR / those with an SL-T"},
            "L.10.4": {"num": len(on_time), "den": len(due), "source": "POA&M items closed by their due date / items due by today"},
            "L.10.5": {"num": days, "den": len(open_), "source": "days open, summed / open POA&M items"},
"L.2.4": {"num": sum(1 for s in total if s["score"]["tolerable"]), "den": len(total), "source": "risks with tolerable residual risk / risks with residual risk scored"},
            "L.2.5": {"num": sum(1 for s in acc if s["data"]["resolution"].get("approver") and s["data"]["resolution"].get("date")), "den": len(acc),
                      "source": "approved risks with approver and date / approved risks"},
            "L.2.6": {"num": summ["hce_analyzed"], "den": summ["hce_total"], "source": "HCEs with residual risk analyzed / HCEs"}}


def kpi_value(k, v):
    if not v or v.get("na") or v.get("num") is None or not v.get("den"):
        return None
    x = v["num"] / v["den"]
    return round(x * 100, 2) if k["unit"] == "%" else round(x, 2)


def kpi_status(k, val, target):
    if val is None:
        return ""
    t = target if target is not None else k["target"]
    if k["dir"] == "gte":
        return "On target" if val >= t else ("Near target" if val >= t * 0.9 else "Off target")
    return "On target" if val <= t else ("Near target" if val <= t * 1.1 else "Off target")


def kpi_history(store, org):
    snaps = sorted((r["data"] for r in records(store, "kpi", org).values()), key=lambda d: (d.get("date", ""), d.get("period", "")))
    out = []
    for d in snaps:
        vals = {}
        for k in KPIS:
            v = d["values"].get(k["id"])
            val = kpi_value(k, v)
            vals[k["id"]] = {"value": val, "status": kpi_status(k, val, d.get("targets", {}).get(k["id"]))}
        out.append({"period": d["period"], "date": d["date"], "values": vals, "raw": d})
    return out


# -- POA&M items from gap actions in any framework, and standalone remediation tasks
def record_actions(store, index=None):
    index = index or {x["id"]: x for x in store.nodes()}
    today = datetime.date.today().isoformat()
    labels = {"csms": "62443-2-1", "cmmi": "CMMI", "bp": "Best practice", "csf": "CSF 2.0", "sr": "62443-3-3", "qresp": "Questionnaire",
              "sspreq": "SSP", "zone": "62443-3-3 zone", "zcr": "62443-3-2", "tr84": "TR84", "poamitem": "Remediation task", "ovitem": "Overlay"}
    own_ref = {"csms": "iec62443_2_1", "cmmi": "cmmi", "bp": "bp10", "csf": "csf2", "sr": "iec62443_3_3", "zcr": "iec62443_3_2"}
    qtext = {q["id"] + ":" + x["id"]: x["text"] for q in questionnaires(store) for x in q["questions"]}
    names = {"csms": {r[0]: r[1] for r in CSMS_REQS}, "cmmi": {d[0]: d[1] for d in CMMI_DOMAINS}, "bp": {b[0]: b[1] for b in BP_PRACTICES},
             "csf": {k: v[2] for k, v in CSF_SUBS.items()}, "sr": {s[0]: s[2] for s in SRS}, "qresp": qtext,
             "sspreq": {}, "zcr": {z[0]: z[1] for z in ZCRS}, "tr84": {t[0]: t[2] for t in TR84_STAGES},
             "zone": {}, "poamitem": {}, "ovitem": {}}
    tr84_clause = {t[0]: "Clause " + t[1] for t in TR84_STAGES}
    out = []
    for kind in ACTION_KINDS:
        for (scope, key), r in records(store, kind).items():
            a = r["data"].get("action")
            if not a:
                continue
            if scope not in index:
                continue
            refs = list(a.get("refs") or [])
            if kind == "sspreq":
                fw_, _, rid_ = key.partition("|")
                f_ = ssp_frameworks().get(fw_)
                if not f_ or rid_ not in f_["index"]:
                    continue
                ref = f"{f_['short']} {rid_}"
                names[kind][key] = f_["index"][rid_]["title"]
                own = key
            elif kind == "ovitem":
                ok_, _, iid_ = key.partition("|")
                ov_ = OVERLAY_INDEX.get(ok_)
                if not ov_ or iid_ not in ov_["index"]:
                    continue
                ref = f"{ov_['short']} {iid_}"
                names[kind][key] = ov_["index"][iid_]["title"]
                own = "ov_" + key
            elif kind == "poamitem":
                ref = r["data"].get("source") or "Other"
                names[kind][key] = a.get("text", "")
                own = None
            elif kind == "zone":
                ref = "Zone " + index[scope]["name"]
                names[kind][key] = "security level and SPR gaps"
                own = None
            elif kind == "tr84":
                ref = f"TR84 {tr84_clause.get(key, key)}"
                own = "tr84|" + tr84_clause[key] if key in tr84_clause else None
            else:
                ref = f"{labels[kind]}: {names[kind].get(key, key)}" if kind in ("cmmi", "bp", "qresp") else f"{labels[kind]} {key}"
                own = own_ref[kind] + "|" + key if kind in own_ref else None
            if own and own not in refs:
                refs.insert(0, own)
            open_ = a.get("status") in POAM_OPEN
            suc = next((x for x in [scope] + list(reversed(ancestors(store, scope, index))) if index.get(x, {}).get("type") == "suc"), "")
            out.append({"scenario": None, "record": r["id"], "kind": kind, "key": key, "scope": scope, "suc": suc, "list": "record", "id": r["id"],
                        "type": ref if kind == "poamitem" else (f_["short"] if kind == "sspreq" else ov_["short"] if kind == "ovitem" else labels[kind]) + " gap",
                        "refs": refs, "requirements": [ref_label(x) for x in refs], "own_ref": own or "", "mitigation": a["text"], "weakness": a.get("weakness") or (ref[:300] if kind in ("cmmi", "bp", "qresp") else f"{ref}: {names[kind].get(key, '')}"[:300]),
                        "hazard": ref, "suc_path": path_name(store, scope, index), "where": "", "effectiveness": 0, "status": a["status"], "open": open_,
                        "owner": a.get("owner", ""), "due": a.get("due", ""), "overdue": bool(open_ and a.get("due") and a["due"] < today),
                        "milestones": a.get("milestones", ""), "resources": a.get("resources", ""), "priority": a.get("priority", 0), "cost": a.get("cost"),
                        "actual_cost": a.get("actual_cost"), "completed": a.get("completed", ""), "comments": a.get("comments", ""), "opened": a.get("opened", ""),
                        "currency": effective_currency(store, scope, index), "residual": 0, "band_r": 0, "target": 0, "band_t": 0})
    return out


_orig_poam = poam


def poam(store):
    rows = _orig_poam(store) + record_actions(store)
    rows.sort(key=lambda x: (not x["open"], -(x["band_r"] or 0), x["due"] or "9999"))
    return rows


_orig_save_poam_item = save_poam_item


def save_poam_item(store, b):
    if b.get("list") != "record":
        return _orig_save_poam_item(store, b)
    with store.lock:
        r = store.db.execute("SELECT * FROM records WHERE project=? AND id=?", (store.pid, b.get("id"))).fetchone()
        if not r:
            raise ValueError("item not found")
        d = json.loads(r["data"] or "{}")
        a = dict(d.get("action") or {})
        upd = {k: v for k, v in (b.get("data") or {}).items() if k in ("text", "owner", "due", "status", "priority", "milestones", "resources", "cost",
                                                                        "actual_cost", "completed", "comments", "weakness", "opened", "refs")}
        if "text" not in upd:
            upd["text"] = a.get("text")
        new = _clean_action(dict(a, **upd))
        if new and new["status"] == "In place" and a.get("status") in POAM_OPEN and not new["completed"]:
            new["completed"] = datetime.date.today().isoformat()
        d["action"] = new
        store.db.execute("UPDATE records SET data=?, updated=? WHERE project=? AND id=?", (json.dumps(d), now_iso(), store.pid, r["id"]))
        store.audit("poam", f"{r['kind']} {r['key']} {new['status'] if new else 'removed'}")
        store.save()


_orig_finance = finance_summary


def finance_summary(store):
    """Adds gap-action POA&M costs (in the currency of the item they sit on)."""
    out = _orig_finance(store)
    acts = record_actions(store)
    if not acts:
        return out
    index = {x["id"]: x for x in store.nodes()}
    by = {c["currency"]: c for c in out["currencies"]}
    for a in acts:
        b, act = (a.get("cost") or {}).get("amount") or 0, (a.get("actual_cost") or {}).get("amount") or 0
        if not (b or act):
            continue
        cur = a["currency"]
        c = by.get(cur)
        if not c:
            c = by[cur] = {"currency": cur, "totals": {k: 0.0 for k in ("exposure", "mitigation_in_place", "poam_budget", "poam_actual", "poam_open_budget")},
                           "detail": {}, "by_site": [], "by_suc": [], "by_month": [], "compare": [], "values": {"totals": {}, "by_site": [], "items": []}}
            out["currencies"].append(c)
        t = c["totals"]
        t["poam_budget"] = round(t["poam_budget"] + b, 2)
        t["poam_actual"] = round(t["poam_actual"] + act, 2)
        if a["open"]:
            t["poam_open_budget"] = round(t["poam_open_budget"] + b, 2)
        site = a["scope"] if index.get(a["scope"], {}).get("type") == "site" else next((x for x in ancestors(store, a["scope"], index) if index.get(x, {}).get("type") == "site"), "")
        row = next((r for r in c["by_site"] if r["id"] == site), None)
        if not row:
            row = {"id": site, "name": index[site]["name"] if site in index else "Not under a site", "exposure": 0.0, "mitigation_in_place": 0.0,
                   "poam_budget": 0.0, "poam_actual": 0.0, "poam_open_budget": 0.0}
            c["by_site"].append(row)
        row["poam_budget"] = round(row["poam_budget"] + b, 2)
        row["poam_actual"] = round(row["poam_actual"] + act, 2)
        if a["open"]:
            row["poam_open_budget"] = round(row["poam_open_budget"] + b, 2)
        month = (a.get("due") or "")[:7] or "No due date"
        m = next((x for x in c["by_month"] if x["month"] == month), None)
        if not m:
            m = {"month": month, "budget": 0.0, "actual": 0.0}
            c["by_month"].append(m)
            c["by_month"].sort(key=lambda x: x["month"])
        m["budget"] = round(m["budget"] + b, 2)
        m["actual"] = round(m["actual"] + act, 2)
    out["any"] = bool(out["currencies"])
    return out


def program_summary(store):
    """Organization-level program view for the dashboard."""
    index = {x["id"]: x for x in store.nodes()}
    org = next((n for n in index.values() if n["type"] == "organization"), None)
    if not org:
        return {}
    zones = [x for x in index.values() if x["type"] in ("zone", "conduit")]
    scored = scored_scenarios(store)
    zs = [zone_summary(store, z["id"], index, scored) for z in zones]
    hist = kpi_history(store, org["id"])
    last = hist[-1] if hist else None
    kc = collections.Counter(v["status"] for v in last["values"].values() if v["status"]) if last else {}
    return {"org": org["id"], "csms": csms_summary(store, org["id"]), "cmmi": cmmi_summary(store, org["id"]), "csf": csf_summary(store, org["id"]),
            "zones": {"total": len(zs), "with_slt": sum(1 for z in zs if z["sl_t"]), "with_sla": sum(1 for z in zs if z["sl_a"] is not None),
                      "fr_gaps": sum(z["fr_gaps"] for z in zs), "spr_gaps": sum(1 for z in zs if z["spr_gap"]),
                      "meeting": sum(1 for z in zs if z["sl_t"] and z["sl_a"] is not None and all(not v["gap"] for v in z["fr"].values()))},
            "kpi": {"period": last["period"] if last else "", "counts": dict(kc)}}


def questionnaires(store):
    out = []
    for qid, q in QUESTIONNAIRES.items():
        out.append({"id": qid, "name": q["name"], "kind": q["kind"], "builtin": True, "questions": _qs_index(qid, q)})
    for key, r in records(store, "qset", "project").items():
        d = r["data"]
        qs = [{"id": "%s-%s" % (key, q["id"]), "section": s_["name"], "text": q["text"]} for s_ in d["sections"] for q in s_["questions"]]
        out.append({"id": key, "name": d["name"], "kind": d["kind"], "builtin": False, "questions": qs, "sections": d["sections"]})
    return out


# -- system security plans: any framework's requirements, recorded per SuC (records kind "sspreq", key "<framework>|<id>")
_SSP_FW = None


def ssp_frameworks():
    """Every framework whose requirements can go into a system security plan. Phase 6 overlays add theirs here too."""
    global _SSP_FW
    if _SSP_FW is not None:
        return _SSP_FW
    fw = OrderedDict()

    def add(key, name, short, label, groups, items, note=""):
        items = [dict({"text": "", "note": "", "tag": ""}, **i) for i in items]
        fw[key] = {"key": key, "name": name, "short": short, "label": label, "groups": OrderedDict(groups), "items": items,
                   "index": {i["id"]: i for i in items}, "note": note}
    add("sp800_53_ot", "NIST SP 800-53 Rev. 5 moderate baseline (SP 800-82 Rev. 3 OT overlay)", "SP 800-53", "Control", SSP_53_FAMILIES,
        [{"id": r[0], "title": r[1], "group": r[2], "tag": r[3], "note": r[4]} for r in SSP_53_OT_MOD],
        "Controls: NIST SP 800-53 Rev. 5 (release %s) moderate baseline as tailored by the NIST SP 800-82 Rev. 3 OT overlay." % SSP_VERSIONS["sp800_53"])
    add("sp800_171", "NIST SP 800-171 Rev. 3 (CUI)", "SP 800-171", "Requirement", SSP_171_FAMILIES,
        [{"id": r[0], "title": r[1], "group": r[2]} for r in SSP_171], "Requirements: NIST SP 800-171 Rev. 3.")
    add("iec62443_2_1", "ISA/IEC 62443-2-1:2024 security program requirements", "62443-2-1", "Requirement", [(r[3], r[4]) for r in CSMS_REQS],
        [{"id": r[0], "title": r[1], "group": r[3], "text": r[2]} for r in CSMS_REQS],
        "Requirements: ISA/IEC 62443-2-1:2024 (IDs and titles; summaries are paraphrased, not the standard's text).")
    add("iec62443_3_2", "ISA/IEC 62443-3-2:2020 zone and conduit requirements (ZCR)", "62443-3-2", "Requirement", [(r[3], r[4]) for r in ZCRS],
        [{"id": r[0], "title": r[1], "group": r[3], "text": r[2], "tag": "Recommendation" if r[5] else ""} for r in ZCRS],
        "Requirements: ISA/IEC 62443-3-2:2020 (IDs and titles; summaries are paraphrased, not the standard's text).")
    add("iec62443_3_3", "ISA/IEC 62443-3-3 system security requirements (SR)", "62443-3-3", "Requirement", FRS,
        [{"id": r[0], "title": r[2], "group": r[1]} for r in SRS], "Requirements: ISA/IEC 62443-3-3 system security requirements (IDs and titles).")
    add("csf2", "NIST Cybersecurity Framework (CSF) 2.0", "CSF 2.0", "Subcategory", [(c[0], c[1]) for f in CSF2 for c in f[2]],
        [{"id": x[0], "title": x[1], "group": c[0]} for f in CSF2 for c in f[2] for x in c[3]], "Outcomes: NIST CSF 2.0 subcategories.")
    add("tr84", "ISA-TR84.00.09-2024 cybersecurity lifecycle", "TR84", "Clause", [("TR84", "Lifecycle clauses")],
        [{"id": "Clause " + r[1], "title": r[2], "group": "TR84"} for r in TR84_STAGES], "Lifecycle: ISA-TR84.00.09-2024 Part 1 (clause numbers and titles).")
    add("bp10", "10 universal best practices", "Best practices", "Practice", [("BP", "Best practices")],
        [{"id": r[0], "title": r[1], "group": "BP", "text": r[2]} for r in BP_PRACTICES])
    add("cmmi", "CMMI security program domains", "CMMI", "Domain", [("CMMI", "Security program domains")],
        [{"id": r[0], "title": r[1], "group": "CMMI", "text": r[2]} for r in CMMI_DOMAINS])
    _SSP_FW = fw
    return fw


def ssp_framework_list():
    return [{"key": f["key"], "name": f["name"], "short": f["short"], "label": f["label"], "count": len(f["items"])} for f in ssp_frameworks().values()]


def ssp_summary(store, suc, fw_key):
    fw = ssp_frameworks().get(fw_key)
    if not fw:
        raise ValueError("unknown framework")
    recs = records(store, "sspreq", suc)
    st = lambda i: (recs.get(fw_key + "|" + i["id"]) or {}).get("data", {}).get("status") or "Not assessed"
    counts = collections.Counter(st(i) for i in fw["items"])
    by_grp = OrderedDict()
    for i in fw["items"]:
        g = by_grp.setdefault(i["group"], {"family": i["group"], "title": fw["groups"].get(i["group"], i["group"]), "total": 0, "counts": collections.Counter()})
        g["total"] += 1
        g["counts"][st(i)] += 1
    return {"framework": fw_key, "name": fw["name"], "total": len(fw["items"]), "counts": dict(counts),
            "families": [dict(v, counts=dict(v["counts"])) for v in by_grp.values()],
            "info": (records(store, "sspinfo", suc).get("main") or {}).get("data") or {}}

# ===============================================================================
# SECTION 4g: REGULATORY OVERLAYS - enable per organization, region, site or system type; derived met/gap status
#   One answer, many regulations: an overlay item that crosswalks to core requirements takes its status from the
#   assessment already recorded for them (62443-2-1, 62443-3-2 ZCRs, 62443-3-3 SRs per zone, CSF 2.0, TR84, CMMI,
#   best practices and system security plan records). Items with no core equivalent are answered on the overlay.
#   Records: "overlay" (enable + scope attributes), "ovattr" (per-SuC attributes), "ovitem" (override, evidence, action).
# ===============================================================================

OVERLAY_INDEX = {o["key"]: dict(o, index={i["id"]: i for i in o["items"]}) for o in OVERLAYS}
OVERLAY_SCOPES = ("organization", "region", "site", "system_type")
OV_STATUSES = ["Met", "Partially met", "Not met", "Not applicable"]
OV_LABEL = {"met": "Met", "partial": "Partially met", "gap": "Not met", "na": "Not applicable", "none": "Not assessed"}
OV_CODE = {v: k for k, v in OV_LABEL.items()}
WHERE_NAMES = {"gov.roles": "Governance: roles", "gov.policies": "Governance: policies", "gov.reporting": "Governance: reporting obligations",
               "gov.charter": "Governance: charter", "gov.committees": "Governance: committees", "risk.wizard": "Risk assessment wizard",
               "risk.dependencies": "Dependencies", "zones": "Zones and security levels", "poam": "POA&M tracker", "finance": "Costs and value"}
SCOPES.update({"overlay": OVERLAY_SCOPES, "ovattr": ("suc",), "ovitem": OVERLAY_SCOPES})
_TR84_BY_CLAUSE = {"Clause " + t[1]: t[0] for t in TR84_STAGES}

_orig_clean_record_ov = clean_record


def clean_record(kind, key, d):
    d = d if isinstance(d, dict) else {}
    if kind == "overlay":
        ov = OVERLAY_INDEX.get(key)
        if not ov:
            raise ValueError("unknown overlay")
        attrs = {a["key"]: _choice((d.get("attrs") or {}).get(a["key"]), a["options"]) for a in ov["attributes"] if a["level"] == "scope"}
        return {"enabled": bool(d.get("enabled")), "attrs": attrs, "notes": clean_text(d.get("notes"), 4000)}
    if kind == "ovattr":
        ov = OVERLAY_INDEX.get(key)
        if not ov:
            raise ValueError("unknown overlay")
        return {"attrs": {a["key"]: _choice((d.get("attrs") or {}).get(a["key"]), a["options"]) for a in ov["attributes"] if a["level"] == "suc"}}
    if kind == "ovitem":
        ok, _, iid = key.partition("|")
        if iid not in OVERLAY_INDEX.get(ok, {}).get("index", {}):
            raise ValueError("unknown overlay requirement")
        st = _choice(d.get("status"), OV_STATUSES)
        if st == "Not applicable" and not clean_text(d.get("justification")):
            raise ValueError("an item marked not applicable needs a justification")
        return {"status": st, "evidence": clean_text(d.get("evidence"), 4000), "justification": clean_text(d.get("justification"), 4000),
                "notes": clean_text(d.get("notes"), 4000), "action": _clean_action(d.get("action"))}
    return _orig_clean_record_ov(kind, key, d)


# -- overlays as system security plan frameworks (requirements from any framework, overlays included)
_orig_ssp_frameworks = ssp_frameworks


def ssp_frameworks():
    fw = _orig_ssp_frameworks()
    if "ov_" + OVERLAYS[0]["key"] not in fw:
        for o in OVERLAYS:
            items = [{"id": i["id"], "title": i["title"], "group": "OV", "text": i["summary"], "note": "", "tag": "" if i["refs"] else "Overlay-specific"} for i in o["items"]]
            fw["ov_" + o["key"]] = {"key": "ov_" + o["key"], "name": f"{o['name']} (overlay)", "short": o["short"], "label": "Requirement",
                                   "groups": OrderedDict([("OV", o["short"])]), "items": items, "index": {i["id"]: i for i in items},
                                   "note": f"Overlay: {o['short']}, {o['version']} (as of {o['as_of']}). {o['basis']}"}
    return fw


# -- status derivation
def _combine(sts):
    sts = [s for s in sts if s != "none"]
    if not sts:
        return "none"
    real = [s for s in sts if s != "na"]
    if not real:
        return "na"
    if all(s == "met" for s in real):
        return "met"
    if all(s == "gap" for s in real):
        return "gap"
    return "partial"


def _item_status(sts):
    """An overlay item is met only when every mapped core requirement is met; unassessed ones keep it partial."""
    if not sts or all(s == "none" for s in sts):
        return "none"
    c = _combine(sts)
    return "partial" if c == "met" and "none" in sts else c


class OverlayCtx:
    """Everything needed to derive overlay status for one scope, loaded once."""

    def __init__(self, store, scope, index=None):
        self.store, self.scope = store, scope
        self.index = index or {x["id"]: x for x in store.nodes()}
        self.chain = [scope] + ancestors(store, scope, self.index)
        self.org_chain = [n for n in self.chain if self.index.get(n, {}).get("type") in ("organization", "region", "site")]
        sub = _subtree(store, scope, self.index)
        self.sucs = [n for n in sub if self.index[n]["type"] == "suc"]
        self.zones = [n for n in sub if self.index[n]["type"] in ("zone", "conduit")]
        self.recs = {k: records(store, k) for k in ("csms", "csf", "cmmi", "bp", "sr", "zcr", "tr84", "sspreq")}
        self._zone = {}

    def _nearest(self, kind, key):
        for n in self.org_chain:
            r = self.recs[kind].get((n, key))
            if r:
                return r["data"]
        return None

    def zone(self, zid):
        if zid not in self._zone:
            try:
                self._zone[zid] = zone_summary(self.store, zid, self.index)
            except ValueError:
                self._zone[zid] = None
        return self._zone[zid]

    def ref_status(self, ref):
        fw, _, rid = ref.partition("|")
        sts = []
        if fw == "iec62443_2_1":
            d = self._nearest("csms", rid)
            if d:
                sts.append({"Met": "met", "Partially met": "partial", "Not met": "gap", "Not applicable": "na"}.get(d.get("status"), "none"))
        elif fw == "csf2":
            d = self._nearest("csf", rid)
            if d:
                if d.get("na"):
                    sts.append("na")
                elif d.get("current") and d.get("target"):
                    sts.append("met" if d["current"] >= d["target"] else "gap")
                elif d.get("current"):
                    sts.append("partial")
        elif fw == "cmmi":
            d = self._nearest("cmmi", rid)
            if d:
                if d.get("na"):
                    sts.append("na")
                elif d.get("score") is not None:
                    sts.append("met" if d["score"] >= 3 else "partial" if d["score"] >= 2 else "gap")
        elif fw == "bp10":
            d = self._nearest("bp", rid)
            if d and d.get("ml") is not None:
                sts.append("met" if d["ml"] >= 2 else "partial" if d["ml"] == 1 else "gap")
        elif fw == "iec62443_3_3":
            fr = SR_IDS.get(rid, (None, None))[1]
            for z in self.zones:
                d = (self.recs["sr"].get((z, rid)) or {}).get("data")
                if not d:
                    continue
                if d.get("na"):
                    sts.append("na")
                    continue
                zs = self.zone(z)
                slt = (zs or {}).get("fr", {}).get(fr, {}).get("sl_t") if zs else None
                if d.get("sl_a") is None:
                    continue
                sts.append("met" if (slt and d["sl_a"] >= slt) else "gap" if slt else "partial")
        elif fw in ("iec62443_3_2", "tr84"):
            kind, key = ("zcr", rid) if fw == "iec62443_3_2" else ("tr84", _TR84_BY_CLAUSE.get(rid))
            for s in self.sucs:
                d = (self.recs[kind].get((s, key)) or {}).get("data")
                if d:
                    sts.append({"Complete": "met", "In progress": "partial", "Not started": "gap", "Not applicable": "na"}.get(d.get("status"), "none"))
        for s in self.sucs:                       # system security plan records count too, for any framework
            d = (self.recs["sspreq"].get((s, ref)) or {}).get("data")
            if d:
                sts.append({"Implemented": "met", "Alternative implementation": "met", "Partially implemented": "partial", "Planned": "partial",
                            "Not applicable": "na"}.get(d.get("status"), "none"))
        return _combine(sts)


def ref_label_any(ref):
    return ref_label(ref)


def overlay_enabled(store, scope, index=None):
    """Overlays that apply at a node: enabled on it or on any ancestor. Returns {key: enabling node}."""
    index = index or {x["id"]: x for x in store.nodes()}
    chain = [scope] + ancestors(store, scope, index)
    out = {}
    recs = records(store, "overlay")
    for (sc, key), r in recs.items():
        if r["data"].get("enabled") and sc in chain and key in OVERLAY_INDEX:
            if key not in out or chain.index(sc) < chain.index(out[key]):
                out[key] = sc
    return out


def overlay_status(store, scope, key, ctx=None, index=None):
    ov = OVERLAY_INDEX.get(key)
    if not ov:
        raise ValueError("unknown overlay")
    index = index or {x["id"]: x for x in store.nodes()}
    ctx = ctx or OverlayCtx(store, scope, index)
    chain = [n for n in [scope] + ancestors(store, scope, index) if index.get(n, {}).get("type") in OVERLAY_SCOPES]
    allown = records(store, "ovitem")
    items, counts = [], collections.Counter()
    for it in ov["items"]:
        at = next((n for n in chain if (n, key + "|" + it["id"]) in allown), None)   # answered here, or inherited from the nearest level above
        rec = allown[(at, key + "|" + it["id"])]["data"] if at else {}
        refs = [{"ref": r, "label": ref_label(r), "status": ctx.ref_status(r)} for r in it["refs"]]
        ssp = ctx.ref_status("ov_" + key + "|" + it["id"])    # the requirement answered directly in a system security plan
        derived = _item_status([r["status"] for r in refs] + ([ssp] if ssp != "none" else []))
        final = OV_CODE.get(rec.get("status")) or derived
        counts[OV_LABEL[final]] += 1
        items.append(dict(it, refs=refs, derived=OV_LABEL[derived], status=OV_LABEL[final], override=rec.get("status", ""), unique=not it["refs"],
                          evidence=rec.get("evidence", ""), justification=rec.get("justification", ""), notes=rec.get("notes", ""),
                          action=rec.get("action"), where_name=WHERE_NAMES.get(it["where"], ""),
                          answered_at="" if at in (None, scope) else path_name(store, at, index)))
    enable = (records(store, "overlay", scope).get(key) or {}).get("data") or {}
    suc_attrs = {s: ((records(store, "ovattr", s).get(key) or {}).get("data") or {}).get("attrs", {}) for s in ctx.sucs}
    return {"key": key, "scope": scope, "overlay": {k: v for k, v in ov.items() if k not in ("items", "index")}, "items": items,
            "counts": {k: counts.get(k, 0) for k in ["Met", "Partially met", "Not met", "Not applicable", "Not assessed"]},
            "enable": enable, "sucs": [{"id": s, "path": path_name(store, s, index), "attrs": suc_attrs[s]} for s in ctx.sucs]}


def overlays_summary(store, scope):
    """Every overlay with whether it applies here (directly or inherited) and its status counts."""
    index = {x["id"]: x for x in store.nodes()}
    n = index.get(scope)
    if not n or n["type"] not in OVERLAY_SCOPES:
        raise ValueError("overlays are turned on for the organization, a region, a site or a system type")
    on = overlay_enabled(store, scope, index)
    ctx = OverlayCtx(store, scope, index)
    out = []
    for o in OVERLAYS:
        row = {k: o[k] for k in ("key", "name", "short", "continent", "country", "sector", "binding", "version", "as_of", "url")}
        row["items"] = len(o["items"])
        row["unique"] = sum(1 for i in o["items"] if not i["refs"])
        row["enabled_here"] = on.get(o["key"]) == scope
        row["inherited_from"] = path_name(store, on[o["key"]], index) if o["key"] in on and on[o["key"]] != scope else ""
        if o["key"] in on:
            row["counts"] = overlay_status(store, scope, o["key"], ctx, index)["counts"]
        out.append(row)
    return out


def overlays_enabled_list(store, within=None):
    """Every overlay turned on in the project (or within a part of the hierarchy), with its status where it was turned on."""
    index = {x["id"]: x for x in store.nodes()}
    ctxs, out = {}, []
    for (sc, key), r in sorted(records(store, "overlay").items(), key=lambda kv: (path_name(store, kv[0][0], index), kv[0][1])):
        if not r["data"].get("enabled") or key not in OVERLAY_INDEX or sc not in index or (within is not None and sc not in within):
            continue
        ctx = ctxs.setdefault(sc, OverlayCtx(store, sc, index))
        st = overlay_status(store, sc, key, ctx, index)
        out.append({"key": key, "scope": sc, "path": path_name(store, sc, index), "short": OVERLAY_INDEX[key]["short"], "name": OVERLAY_INDEX[key]["name"],
                    "counts": st["counts"], "status": st})
    return out


def overlays_in_project(store):
    """Overlay keys enabled anywhere in the project."""
    return sorted({k for (sc, k), r in records(store, "overlay").items() if r["data"].get("enabled") and k in OVERLAY_INDEX})


def overlay_refs_by_core(store):
    """Core requirement ref -> overlay item labels, for overlays enabled anywhere in the project."""
    out = collections.defaultdict(list)
    for k in overlays_in_project(store):
        o = OVERLAY_INDEX[k]
        for it in o["items"]:
            for r in it["refs"]:
                out[r].append(f"{o['short']} {it['id']}")
    return out


def add_overlay_reporting(store, scope, key):
    """Copy an overlay's reporting duties into the governance reporting obligations of the nearest organization, region or site."""
    ov = OVERLAY_INDEX.get(key)
    if not ov:
        raise ValueError("unknown overlay")
    index = {x["id"]: x for x in store.nodes()}
    target = next((n for n in [scope] + ancestors(store, scope, index) if index.get(n, {}).get("type") in ("organization", "region", "site")), None)
    if not target:
        raise ValueError("no organization, region or site to record the duties on")
    cur = (records(store, "gov", target).get("main") or {}).get("data") or {}
    rows = list(cur.get("reporting") or [])
    have = {(r.get("obligation"), r.get("regulation")) for r in rows}
    added = 0
    for d in ov["reporting"]:
        if (d["obligation"], ov["short"]) in have:
            continue
        rows.append({"obligation": d["obligation"], "regulation": ov["short"], "reporter": "", "recipient": d["recipient"], "deadline": d["deadline"],
                     "notes": f"From the {ov['short']} overlay ({ov['version']}; as of {ov['as_of']}). Confirm against the official text."})
        added += 1
    put_record(store, "gov", target, "main", dict(cur, reporting=rows))
    return {"added": added, "target": target, "target_path": path_name(store, target, index)}


# -- questionnaire questions show the enabled overlay items that share their core requirements
_QMAP = {"62443-2-1": "iec62443_2_1", "62443-3-2": "iec62443_3_2", "62443-3-3": "iec62443_3_3", "CSF 2.0": "csf2"}
_orig_questionnaires = questionnaires


def questionnaires(store):
    out = _orig_questionnaires(store)
    idx = overlay_refs_by_core(store)
    if not idx:
        return out
    for q in out:
        for x in q["questions"]:
            labs = []
            for m in x.get("maps") or []:
                for p, fw in _QMAP.items():
                    if m.startswith(p + " "):
                        labs += idx.get(fw + "|" + m[len(p) + 1:], [])
            x["overlays"] = list(OrderedDict.fromkeys(labs))
    return out

# ===============================================================================
# SECTION 4g: DIAGRAMS, DASHBOARD DATA AND RISK SNAPSHOTS
#   Diagrams are drawn here, on the server, with a small set of primitives (rect, path,
#   text, circle) so the same drawing serves the screen and the reports.
# ===============================================================================

BAND_HEX = {0: "#8a919c", 1: "#2e7d32", 2: "#b58100", 3: "#d1600f", 4: "#b3261e"}
SEV_BAND = {0: 0, 1: 1, 2: 1, 3: 2, 4: 3, 5: 4}          # 1-5 severity to color band
EFF_HEX = {0: "#8a919c", 1: "#d1600f", 2: "#d1600f", 3: "#b58100", 4: "#2e7d32", 5: "#2e7d32"}
STATUS_HEX = {"In place": "#2e7d32", "Planned": "#b58100", "In progress": "#1f5fae", "Risk accepted": "#8a919c"}
INK, MUTED, LINE, PAPER = "#17191d", "#5d6472", "#9aa1ad", "#ffffff"


class Canvas:
    """A tiny drawing model: primitives first, SVG out (and later other formats)."""

    def __init__(self):
        self.items = []
        self.w = self.h = 0

    def _grow(self, x, y):
        self.w, self.h = max(self.w, x), max(self.h, y)

    def rect(self, x, y, w, h, fill=PAPER, stroke=LINE, sw=1.5, rx=6, dash=None, nid=None, title=None):
        self.items.append(("rect", x, y, w, h, fill, stroke, sw, rx, dash, nid, title))
        self._grow(x + w, y + h)

    def path(self, d, stroke=LINE, sw=1.5, fill="none", dash=None, arrow=False):
        self.items.append(("path", d, stroke, sw, fill, dash, arrow))

    def circle(self, cx, cy, r, fill, stroke="none"):
        self.items.append(("circle", cx, cy, r, fill, stroke))
        self._grow(cx + r, cy + r)

    def text(self, x, y, s, size=12, weight="normal", anchor="start", fill=INK):
        self.items.append(("text", x, y, str(s), size, weight, anchor, fill))
        self._grow(x + (len(str(s)) * size * 0.56 if anchor == "start" else len(str(s)) * size * 0.28), y + 4)

    def wrap(self, s, width, size=12, max_lines=3):
        per = max(4, int(width / (size * 0.56)))
        words, lines, cur = str(s or "").split(), [], ""
        for w in words:
            if len(cur) + len(w) + (1 if cur else 0) <= per:
                cur = (cur + " " + w).strip()
            else:
                if cur:
                    lines.append(cur)
                cur = w[:per]
            if len(lines) == max_lines:
                break
        if cur and len(lines) < max_lines:
            lines.append(cur)
        if len(lines) == max_lines and len(" ".join(lines)) < len(str(s or "")):
            lines[-1] = lines[-1][:max(1, per - 3)].rstrip() + "..."
        return lines or [""]

    def box(self, x, y, w, h, label, fill=PAPER, stroke=LINE, sw=1.5, size=12, weight="normal", sub=None, nid=None, dash=None, title=None, color=INK):
        """A labeled box, kept as one shape (rect plus its text) so exports get real shapes with text."""
        lines = self.wrap(label, w - 14, size, 3 if not sub else 2)
        if sub:
            per = max(6, int((w - 14) / ((size - 2) * 0.54)))
            sub = sub if len(sub) <= per else sub[:per - 3].rstrip() + "..."
        self.items.append(("box", x, y, w, h, fill, stroke, sw, dash, nid, title or label, lines, sub, size, weight, color, str(label or "")))
        self._grow(x + w, y + h)

    def expanded(self):
        """Primitives with boxes expanded into a rect and text lines (for SVG and PDF)."""
        for it in self.items:
            if it[0] != "box":
                yield it
                continue
            _, x, y, w, h, fill, stroke, sw, dash, nid, title, lines, sub, size, weight, color, full = it
            yield ("rect", x, y, w, h, fill, stroke, sw, 6, dash, nid, title)
            total = len(lines) * (size + 3) + (size if sub else 0)
            ty = y + (h - total) / 2 + size - 1
            for ln in lines:
                yield ("text", x + 7, ty, ln, size, weight, "start", color)
                ty += size + 3
            if sub:
                yield ("text", x + 7, ty, sub, size - 2, "normal", "start", MUTED)

    def svg(self, pad=16, scale_hint=None):
        e = html.escape
        W, H = int(self.w + pad), int(self.h + pad)
        out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" font-family="Segoe UI, Roboto, Helvetica, Arial, sans-serif" class="dg">',
               '<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="#5d6472"/></marker></defs>',
               f'<rect x="0" y="0" width="{W}" height="{H}" fill="{PAPER}"/>']
        for it in self.expanded():
            if it[0] == "rect":
                _, x, y, w, h, fill, stroke, sw, rx, dash, nid, title = it
                da = f' stroke-dasharray="{dash}"' if dash else ""
                g = f' data-id="{e(nid)}" style="cursor:pointer"' if nid else ""
                t = f"<title>{e(title)}</title>" if title else ""
                out.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{da}{g}>{t}</rect>')
            elif it[0] == "path":
                _, d, stroke, sw, fill, dash, arrow = it
                da = f' stroke-dasharray="{dash}"' if dash else ""
                ar = ' marker-end="url(#ah)"' if arrow else ""
                out.append(f'<path d="{d}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{da}{ar}/>')
            elif it[0] == "circle":
                _, cx, cy, r, fill, stroke = it
                out.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r}" fill="{fill}" stroke="{stroke}"/>')
            else:
                _, x, y, s, size, weight, anchor, fill = it
                out.append(f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" font-weight="{weight}" text-anchor="{anchor}" fill="{fill}" pointer-events="none">{e(s)}</text>')
        out.append("</svg>")
        return "".join(out)


def path_segments(d):
    """Parse the path strings this module writes (M, L, C, Z) into [("M", x, y), ("L", x, y), ("C", x1, y1, x2, y2, x, y), ("Z",)]."""
    out = []
    for cmd, args in re.findall(r"([MLCZ])([^MLCZ]*)", d):
        nums = [float(v) for v in re.findall(r"-?\d+(?:\.\d+)?", args)]
        if cmd == "Z":
            out.append(("Z",))
        elif cmd == "C":
            for i in range(0, len(nums) - 5, 6):
                out.append(("C",) + tuple(nums[i:i + 6]))
        else:
            for i in range(0, len(nums) - 1, 2):
                out.append((cmd, nums[i], nums[i + 1]))
    return out


def path_points(d, steps=12):
    """A path as a polyline (curves sampled), for formats without curves."""
    pts, cur = [], (0, 0)
    for sg in path_segments(d):
        if sg[0] in ("M", "L"):
            cur = (sg[1], sg[2])
            pts.append(cur)
        elif sg[0] == "C":
            x0, y0 = cur
            x1, y1, x2, y2, x3, y3 = sg[1:]
            for i in range(1, steps + 1):
                t = i / steps
                mt = 1 - t
                pts.append((mt ** 3 * x0 + 3 * mt * mt * t * x1 + 3 * mt * t * t * x2 + t ** 3 * x3, mt ** 3 * y0 + 3 * mt * mt * t * y1 + 3 * mt * t * t * y2 + t ** 3 * y3))
            cur = (x3, y3)
    return pts


def _curve(x1, y1, x2, y2):
    mx = (x1 + x2) / 2
    return f"M{x1:.1f} {y1:.1f}C{mx:.1f} {y1:.1f},{mx:.1f} {y2:.1f},{x2:.1f} {y2:.1f}"


def _subtree(store, scope, index):
    kids = collections.defaultdict(list)
    for n in index.values():
        if n["parent"]:
            kids[n["parent"]].append(n["id"])
    out, stack = set(), [scope]
    while stack:
        c = stack.pop()
        if c in out:
            continue
        out.add(c)
        stack.extend(kids.get(c, []))
    return out


def _band_of(score, mode):
    return (score["band_r"] or score["band_u"]) if mode == "residual" else score["band_u"]


def _val_of(score, mode):
    return (score["residual"] or score["unmitigated"]) if mode == "residual" else score["unmitigated"]


def scoped_scenarios(store, scope, scored=None, index=None):
    """Scenarios that roll up to an item (the same paths as risk roll-up)."""
    scored = scored if scored is not None else scored_scenarios(store)
    if not scope:
        return scored
    roll = rollup(store, risk_items_from(store)).get(scope)
    ids = set((roll or {}).get("items", []))
    return [s for s in scored if s["id"] in ids]


# -- tree layout (left to right)
def _tree_draw(c, root, colw=230, boxw=200, boxh=46, gap=10, x0=16, y0=16):
    """root: {"label", "sub", "fill", "stroke", "id", "children": [...]}; returns the canvas height used."""
    def leaves(n):
        ch = n.get("children") or []
        n["_leaves"] = sum(leaves(k) for k in ch) if ch else 1
        return n["_leaves"]
    leaves(root)

    def place(n, depth, top):
        n["_x"] = x0 + depth * colw
        span = n["_leaves"] * (boxh + gap)
        n["_y"] = top + span / 2 - boxh / 2
        t = top
        for k in n.get("children") or []:
            place(k, depth + 1, t)
            t += k["_leaves"] * (boxh + gap)
    place(root, 0, y0)

    def draw(n):
        for k in n.get("children") or []:
            c.path(_curve(n["_x"] + boxw, n["_y"] + boxh / 2, k["_x"], k["_y"] + boxh / 2), stroke=k.get("edge", LINE), sw=1.6)
            draw(k)
        c.box(n["_x"], n["_y"], boxw, boxh, n["label"], fill=n.get("fill", PAPER), stroke=n.get("stroke", LINE), sw=n.get("sw", 2),
              sub=n.get("sub"), nid=n.get("id"), weight=n.get("weight", "normal"), dash=n.get("dash"), title=n.get("title"))
        if n.get("collapsed"):
            c.circle(n["_x"] + boxw, n["_y"] + boxh / 2, 7, MUTED)
            c.text(n["_x"] + boxw, n["_y"] + boxh / 2 + 4, "+", 11, "bold", "middle", PAPER)
    draw(root)
    return root["_leaves"] * (boxh + gap)


def _tint(hexc, a=0.12):
    h = hexc.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    return "#%02x%02x%02x" % tuple(int(255 - (255 - v) * a) for v in (r, g, b))


def mindmap(store, scope, mode="residual", collapsed=(), show_measures=True):
    index = {x["id"]: x for x in store.nodes()}
    root_n = index.get(scope)
    if not root_n:
        raise ValueError("choose an item")
    scored = scored_scenarios(store)
    sub = _subtree(store, scope, index)
    hz = {h["id"]: h for h in hazards(store) if h["suc"] in sub}
    if root_n["type"] in ("zone", "conduit", "function", "resource"):
        mine = {s["hazard"] for s in scoped_scenarios(store, scope, scored)}
        hz = {k: v for k, v in hazards_by_id(store).items() if k in mine}
    by_h = collections.defaultdict(list)
    for s in scored:
        if s["hazard"] in hz:
            by_h[s["hazard"]].append(s)
    impacts = all_impacts(store)
    fn_ids = {n["id"] for n in index.values() if n["type"] == "function" and n["parent"] in sub}
    for h in hz.values():
        for c in h["data"].get("consequences", []):
            fn_ids.update(f for f in c.get("functions", []) if f in index)
    collapsed = set(collapsed or ())

    def hz_band(hid):
        return max([_band_of(s["score"], mode) for s in by_h[hid]] or [0])

    def hz_val(hid):
        return max([_val_of(s["score"], mode) for s in by_h[hid]] or [0])

    def node(nid, label, band=None, sub_=None, kind="", hexc=None, children=None, weight="normal"):
        col = hexc or BAND_HEX.get(band or 0)
        n = {"id": nid, "label": label, "sub": sub_, "stroke": col, "fill": _tint(col), "children": children or [], "weight": weight, "title": kind + ": " + label}
        if nid in collapsed and n["children"]:
            n["children"], n["collapsed"] = [], True
        return n

    def hazard_node(fid, h):
        meas = []
        if show_measures:
            seen = set()
            for s in by_h[h["id"]]:
                for lst in ("safeguards", "measures"):
                    for m in s["data"].get(lst, []):
                        if m.get("text") and m["text"] not in seen:
                            seen.add(m["text"])
                            meas.append(node(f"{fid}|{h['id']}|m|{m['id']}", m["text"], hexc=EFF_HEX.get(m.get("effectiveness") or 0),
                                             sub_=f"{'Safeguard' if lst == 'safeguards' else 'Security measure'} · eff. {m.get('effectiveness') or '-'} · {m.get('status', 'In place')}", kind="Mitigation"))
        v = hz_val(h["id"])
        return node(f"{fid}|{h['id']}", h["data"].get("name", ""), hz_band(h["id"]), f"Hazard · {mode} {v or '-'}", "Hazard", children=meas)

    groups = []
    for fid in sorted(fn_ids, key=lambda f: index[f]["name"]):
        imp_children = collections.OrderedDict()
        for h in hz.values():
            for c in h["data"].get("consequences", []):
                if fid not in c.get("functions", []):
                    continue
                for t in (c.get("impact_types") or ["_none"]):
                    imp_children.setdefault(t, []).append((c, h))
        groups.append((fid, imp_children))
    unlinked = collections.OrderedDict()
    for h in hz.values():
        for c in h["data"].get("consequences", []):
            if not [f for f in c.get("functions", []) if f in fn_ids]:
                for t in (c.get("impact_types") or ["_none"]):
                    unlinked.setdefault(t, []).append((c, h))
    if unlinked:
        groups.append(("_unlinked", unlinked))

    kids = []
    for fid, imps in groups:
        fchildren, fband, fval = [], 0, 0
        for t, pairs in imps.items():
            cons_nodes, iband = [], 0
            for c, h in pairs:
                hn = hazard_node(f"{fid}|{t}|{c['id']}", h)
                iband = max(iband, hz_band(h["id"]))
                fval = max(fval, hz_val(h["id"]))
                sev = max([c.get("severity") or 0] + list((c.get("impact_scores") or {}).values()))
                cons_nodes.append(node(f"{fid}|{t}|{c['id']}", c.get("text") or "(consequence)", SEV_BAND.get(sev, 0),
                                       f"Consequence · severity {sev or '-'}{' · HCE' if c.get('hce') else ''}", "Consequence", children=[hn]))
            fband = max(fband, iband)
            iname = impacts.get(t, {}).get("name", "No impact type") if t != "_none" else "No impact type"
            fchildren.append(node(f"{fid}|{t}", (t + " " if t in IMPACT_TYPES else "") + iname, iband, "Impact", "Impact", children=cons_nodes))
        if fid == "_unlinked":
            kids.append(node(fid, "Not linked to a function", 0, "Consequences with no function", "Function", hexc=MUTED, children=fchildren))
        else:
            f = index[fid]
            kids.append(node(fid, f["name"], fband, f"{FUNCTION_KINDS.get(f['attrs'].get('kind', ''), 'Function')} · {mode} {fval or '-'}", "Function", children=fchildren))
    roll = rollup(store, risk_items_from(store)).get(scope, {})
    rb = (roll.get("band_r") if mode == "residual" else roll.get("band_u")) or 0
    rv = (roll.get("residual") if mode == "residual" else roll.get("unmitigated")) or 0
    root = node(scope, root_n["name"], rb, f"{NODE_TYPES[root_n['type']]['label']} · {mode} {rv or '-'}", "Item", children=kids, weight="bold")
    root.pop("collapsed", None)
    root["children"] = kids
    c = Canvas()
    if not kids:
        c.box(16, 16, 360, 50, root_n["name"] + ": no functions or consequences to map yet", sub="Record functions and link consequences to them in the risk assessment.")
        return {"_canvas": c, "svg": c.svg(), "empty": True}
    _tree_draw(c, root)
    return {"_canvas": c, "svg": c.svg(), "empty": False}


def hazards_by_id(store):
    return {h["id"]: h for h in hazards(store)}


def dependency_diagram(store, scope, show_structure=True):
    index = {x["id"]: x for x in store.nodes()}
    if scope not in index:
        raise ValueError("choose an item")
    sub = _subtree(store, scope, index)
    deps = [l for l in store.links(kind="depends_on") if l["src"] in sub or l["dst"] in sub]
    ids = set(x for x in sub if index[x]["type"] in ("function", "resource", "region", "site", "system_type", "suc")) | {l["src"] for l in deps} | {l["dst"] for l in deps}
    if not show_structure:
        ids = {i for i in ids if index[i]["type"] in ("function", "resource")} | {l["src"] for l in deps} | {l["dst"] for l in deps}
    roll = rollup(store, risk_items_from(store))
    cols = [("function", "Functions"), ("resource", "Resources"), ("region", "Regions"), ("site", "Sites"), ("system_type", "System types"), ("suc", "Systems under consideration"),
            ("zone", "Zones"), ("conduit", "Conduits"), ("organization", "Organization")]
    colw, boxw, boxh, gap = 250, 210, 48, 12
    pos = {}
    c = Canvas()
    x = 16
    used = [(t, l) for t, l in cols if any(index[i]["type"] == t for i in ids)]
    for t, label in used:
        members = sorted([i for i in ids if index[i]["type"] == t], key=lambda i: (index[i]["attrs"].get("kind", ""), path_name(store, i, index)))
        c.text(x, 24, label, 13, "bold", fill=MUTED)
        y = 40
        for i in members:
            pos[i] = (x, y)
            y += boxh + gap
        x += colw
    for l in deps:
        if l["src"] not in pos or l["dst"] not in pos:
            continue
        (x1, y1), (x2, y2) = pos[l["src"]], pos[l["dst"]]
        d = (l.get("attrs") or {}).get("direction", "")
        col = {"upstream": "#1f5fae", "downstream": "#8e44ad", "shared": "#b58100"}.get(d, "#5d6472")
        if x2 > x1:
            p = _curve(x1 + boxw, y1 + boxh / 2, x2 - 2, y2 + boxh / 2)
        elif x2 < x1:
            p = _curve(x1, y1 + boxh / 2, x2 + boxw + 2, y2 + boxh / 2)
        else:
            bx = x1 + boxw + 30
            p = f"M{x1 + boxw:.1f} {y1 + boxh / 2:.1f}C{bx:.1f} {y1 + boxh / 2:.1f},{bx:.1f} {y2 + boxh / 2:.1f},{x2 + boxw + 2:.1f} {y2 + boxh / 2:.1f}"
        c.path(p, stroke=col, sw=1.8, arrow=True, dash="6 4" if d == "shared" else None)
    for i, (px, py) in pos.items():
        n = index[i]
        r = roll.get(i, {})
        band = r.get("band_r") or 0
        outside = i not in sub
        col = BAND_HEX.get(band) if r.get("count") else LINE
        kind = n["attrs"].get("kind", "")
        sub_ = (FUNCTION_KINDS.get(kind) if n["type"] == "function" else RESOURCE_KINDS.get(kind) if n["type"] == "resource" else NODE_TYPES[n["type"]]["label"]) or NODE_TYPES[n["type"]]["label"]
        if r.get("count"):
            sub_ += f" · residual {r['residual']}"
        if outside:
            sub_ += " · outside this scope"
        c.box(px, py, boxw, boxh, n["name"], fill=_tint(col) if r.get("count") else PAPER, stroke=col, sw=2, sub=sub_, nid=i, dash="4 3" if outside else None,
              title=path_name(store, i, index))
    if not pos:
        c.box(16, 16, 380, 50, "No functions, resources or dependencies recorded here yet.")
    legend_y = max(c.h + 20, 60)
    lx = 16
    for lab, col in (("depends on: upstream", "#1f5fae"), ("downstream", "#8e44ad"), ("shared", "#b58100"), ("no direction", "#5d6472")):
        c.path(f"M{lx} {legend_y}L{lx + 30} {legend_y}", stroke=col, sw=2, arrow=True, dash="6 4" if lab == "shared" else None)
        c.text(lx + 36, legend_y + 4, lab, 11, fill=MUTED)
        lx += 60 + len(lab) * 6.5
    return {"_canvas": c, "svg": c.svg(), "empty": not pos, "count": len(pos), "links": len(deps)}


def hce_list(store, scope=None):
    index = {x["id"]: x for x in store.nodes()}
    sub = _subtree(store, scope, index) if scope else None
    out = []
    for h in hazards(store):
        if sub is not None and h["suc"] not in sub:
            continue
        for c in h["data"].get("consequences", []):
            if c.get("hce"):
                out.append({"hazard": h["id"], "consequence": c["id"], "label": f"{c.get('text') or '(consequence)'} ({h['data'].get('name', '')})",
                            "suc": path_name(store, h["suc"], index)})
    return out


def bowtie(store, hazard_id, consequence_id=None):
    h = hazards_by_id(store).get(hazard_id)
    if not h:
        raise ValueError("choose a hazard")
    scored = [s for s in scored_scenarios(store) if s["hazard"] == hazard_id]
    cons = h["data"].get("consequences", [])
    c = Canvas()
    causew, barw, boxh = 230, 120, 54
    rowh = 92
    n_left = max(1, len(scored))
    top_y = 50
    # prevention barriers per cause
    max_prev = max([len([m for lst in ("safeguards", "measures") for m in s["data"].get(lst, []) if m.get("side", "prevention") != "mitigation"]) for s in scored] or [0])
    prev_cols = min(max(max_prev, 1), 4)
    cx_top = 16 + causew + 30 + prev_cols * (barw + 10) + 90
    topw = 220
    height = max(n_left, len(cons), 1) * rowh
    cy = top_y + height / 2
    c.text(16, 30, "Causes (cyber)", 13, "bold", fill=MUTED)
    c.text(16 + causew + 30, 30, "Prevention barriers", 13, "bold", fill=MUTED)
    c.text(cx_top, 30, "Top event", 13, "bold", fill=MUTED)
    for i, s in enumerate(scored):
        y = top_y + i * (height / n_left) + (height / n_left - boxh) / 2
        sc = s["score"]
        band = sc["band_r"] or sc["band_u"]
        bend = 16 + causew + 30 + prev_cols * (barw + 10)
        c.path(f"M{16 + causew:.1f} {y + boxh / 2:.1f}L{bend:.1f} {y + boxh / 2:.1f}" + _curve(bend, y + boxh / 2, cx_top, cy)[_curve(bend, y + boxh / 2, cx_top, cy).index("C"):], stroke=LINE, sw=2)
        c.box(16, y, causew, boxh, s["data"].get("cause") or s["data"].get("cyber_node") or "cause", fill=_tint(BAND_HEX[band]), stroke=BAND_HEX[band], sw=2,
              sub=f"{'hackable' if s['data'].get('cause_hackable', True) else 'not hackable'} · U {sc['unmitigated'] or '-'} → R {sc['residual'] or '-'}", nid="sc:" + s["id"])
        prev = [(lst, m) for lst in ("safeguards", "measures") for m in s["data"].get(lst, []) if m.get("side", "prevention") != "mitigation"]
        for j, (lst, m) in enumerate(prev[:prev_cols]):
            bx = 16 + causew + 20 + j * (barw + 10)
            by = y + boxh / 2 - 22
            col = STATUS_HEX.get(m.get("status", "In place"), MUTED)
            c.box(bx, by, barw, 44, m.get("text") or "(barrier)", fill=PAPER, stroke=col, sw=2.2, size=10, dash=None if m.get("status", "In place") == "In place" else "5 3",
                  sub=f"{'SG' if lst == 'safeguards' else 'SM'} · e{m.get('effectiveness') or '-'}{' · H' if m.get('hackable') else ''}", title=f"{m.get('text')} ({m.get('status', 'In place')})")
        if len(prev) > prev_cols:
            c.text(16 + causew + 20 + prev_cols * (barw + 10) - 6, y + boxh + 10, f"+{len(prev) - prev_cols} more", 10, anchor="end", fill=MUTED)
    if not scored:
        c.box(16, cy - boxh / 2, causew, boxh, "No cyber causes recorded yet", stroke=LINE, dash="4 3")
        c.path(_curve(16 + causew, cy, cx_top, cy), stroke=LINE, sw=2)
    hb = max([s["score"]["band_r"] or s["score"]["band_u"] for s in scored] or [0])
    c.box(cx_top, cy - 40, topw, 80, h["data"].get("event") or h["data"].get("name"), fill=_tint(BAND_HEX[hb], .2), stroke=BAND_HEX[hb], sw=3, weight="bold",
          sub=h["data"].get("name") if h["data"].get("event") else "Hazardous event")
    # mitigation barriers (shared across causes)
    mit = []
    seen = set()
    for s in scored:
        for lst in ("safeguards", "measures"):
            for m in s["data"].get(lst, []):
                if m.get("side") == "mitigation" and m.get("text") not in seen:
                    seen.add(m.get("text"))
                    mit.append((lst, m))
    mx0 = cx_top + topw + 40
    c.text(mx0, 30, "Mitigation barriers", 13, "bold", fill=MUTED)
    mcols = min(max(len(mit), 1), 3)
    consx = mx0 + mcols * (barw + 10) + 30
    c.path(f"M{cx_top + topw:.1f} {cy:.1f}L{consx - 30:.1f} {cy:.1f}", stroke=LINE, sw=2)
    for j, (lst, m) in enumerate(mit[:mcols]):
        col = STATUS_HEX.get(m.get("status", "In place"), MUTED)
        c.box(mx0 + j * (barw + 10), cy - 22, barw, 44, m.get("text") or "(barrier)", stroke=col, sw=2.2, size=10, dash=None if m.get("status", "In place") == "In place" else "5 3",
              sub=f"{'SG' if lst == 'safeguards' else 'SM'} · e{m.get('effectiveness') or '-'}")
    if len(mit) > mcols:
        c.text(mx0, cy + 38, f"+{len(mit) - mcols} more", 10, fill=MUTED)
    c.text(consx, 30, "Consequences", 13, "bold", fill=MUTED)
    for i, cc in enumerate(cons):
        y = top_y + i * (height / max(1, len(cons))) + (height / max(1, len(cons)) - boxh) / 2
        sev = max([cc.get("severity") or 0] + list((cc.get("impact_scores") or {}).values()))
        col = BAND_HEX[SEV_BAND.get(sev, 0)]
        sel = cc["id"] == consequence_id
        c.path(_curve(consx - 30, cy, consx, y + boxh / 2), stroke=LINE, sw=2)
        c.box(consx, y, 250, boxh, cc.get("text") or "(consequence)", fill=_tint(col, .25 if sel else .1), stroke=col, sw=3.5 if sel else 2,
              sub=f"{CONSEQUENCE_CATEGORIES.get(cc.get('category'), '')} · severity {sev or '-'}{' · HCE' if cc.get('hce') else ''}", weight="bold" if sel else "normal")
    ly = c.h + 24
    lx = 16
    for lab, col, dash in (("In place", STATUS_HEX["In place"], None), ("Planned", STATUS_HEX["Planned"], "5 3"), ("In progress", STATUS_HEX["In progress"], "5 3"), ("Risk accepted", STATUS_HEX["Risk accepted"], "5 3")):
        c.rect(lx, ly - 10, 22, 14, PAPER, col, 2, 3, dash)
        c.text(lx + 28, ly + 1, lab, 11, fill=MUTED)
        lx += 40 + len(lab) * 6.5
    c.text(lx + 10, ly + 1, "SG safeguard · SM security measure · e effectiveness · H hackable", 11, fill=MUTED)
    return {"_canvas": c, "svg": c.svg()}


def spread_chart(store, hazard_id):
    """How a hazard spreads: hazard -> consequences -> impacts -> functions -> functions that depend on them."""
    index = {x["id"]: x for x in store.nodes()}
    h = hazards_by_id(store).get(hazard_id)
    if not h:
        raise ValueError("choose a hazard")
    impacts = all_impacts(store)
    cons = h["data"].get("consequences", [])
    imp = collections.OrderedDict()
    fns = collections.OrderedDict()
    for c_ in cons:
        for t in c_.get("impact_types", []):
            imp.setdefault(t, set()).add(c_["id"])
        for f in c_.get("functions", []):
            if f in index:
                fns.setdefault(f, set()).add(c_["id"])
    dependents = collections.OrderedDict()
    deps = store.links(kind="depends_on")
    frontier = set(fns)
    for hop in (1, 2):
        nxt = set()
        for l in deps:
            if l["dst"] in frontier and l["src"] in index and l["src"] not in fns and l["src"] not in dependents:
                dependents[l["src"]] = (hop, l["dst"])
                nxt.add(l["src"])
        frontier = nxt
    sc = [s for s in scored_scenarios(store) if s["hazard"] == hazard_id]
    hb = max([s["score"]["band_r"] or s["score"]["band_u"] for s in sc] or [0])
    c = Canvas()
    colw, bw, bh, gap = 250, 210, 50, 12
    columns = [("Hazard", [("hz", h["data"].get("name"), hb, "Hazardous event")]),
               ("Consequences", [("c:" + x["id"], x.get("text") or "(consequence)", SEV_BAND.get(max([x.get("severity") or 0] + list((x.get("impact_scores") or {}).values())), 0),
                                  f"{CONSEQUENCE_SCOPES.get(x.get('scope'), 'Scope not set')}{' · HCE' if x.get('hce') else ''}") for x in cons]),
               ("Impacts", [("i:" + t, (t + " " if t in IMPACT_TYPES else "") + impacts.get(t, {}).get("name", t), 0, "Impact type") for t in imp]),
               ("Functions affected", [("f:" + f, index[f]["name"], 0, FUNCTION_KINDS.get(index[f]["attrs"].get("kind", ""), "Function")) for f in fns]),
               ("Depend on them", [("d:" + d, index[d]["name"], 0, f"{NODE_TYPES[index[d]['type']]['label']} · {'direct' if hop == 1 else 'second-order'}") for d, (hop, via) in dependents.items()])]
    columns = [col for i, col in enumerate(columns) if col[1] or i < 2]
    pos = {}
    for ci, (title, items) in enumerate(columns):
        x = 16 + ci * colw
        c.text(x, 24, title, 13, "bold", fill=MUTED)
        for i, (k, lab, band, sub_) in enumerate(items):
            pos[k] = (x, 40 + i * (bh + gap))
    edges = [("hz", "c:" + x["id"]) for x in cons]
    edges += [("c:" + cid, "i:" + t) for t, cids in imp.items() for cid in cids]
    edges += [("c:" + cid, "f:" + f) for f, cids in fns.items() for cid in cids if not any(cid in v for v in imp.values())]
    edges += [("i:" + t, "f:" + f) for t, cids in imp.items() for f, fc in fns.items() if cids & fc]
    edges += [("f:" + via if ("f:" + via) in pos else "d:" + via, "d:" + d) for d, (hop, via) in dependents.items()]
    for a, b in edges:
        if a in pos and b in pos:
            (x1, y1), (x2, y2) = pos[a], pos[b]
            c.path(_curve(x1 + bw, y1 + bh / 2, x2 - 2, y2 + bh / 2), stroke=LINE, sw=1.6, arrow=True)
    for ci, (title, items) in enumerate(columns):
        for k, lab, band, sub_ in items:
            x, y = pos[k]
            fn = k.startswith(("f:", "d:"))
            col = BAND_HEX.get(band) if band else ("#1f5fae" if fn else LINE)
            c.box(x, y, bw, bh, lab, fill=_tint(col) if band or fn else PAPER, stroke=col, sw=2, sub=sub_)
    return {"_canvas": c, "svg": c.svg()}


def treatment_flow(store, scope=None):
    scored = scoped_scenarios(store, scope)
    crit = criteria(store)
    n = len(scored)
    unm = sum(1 for s in scored if s["score"]["unmitigated"])
    sec = sum(1 for s in scored if s["data"].get("measures") or s["data"].get("safeguards"))
    res = sum(1 for s in scored if s["score"]["residual"])
    tol = sum(1 for s in scored if s["score"]["residual"] and s["score"]["tolerable"])
    ntol = res - tol
    appr = sum(1 for s in scored if s["data"].get("resolution", {}).get("status") == "Approved")
    rework = sum(1 for s in scored if s["data"].get("resolution", {}).get("status") in ("Recommendations made", "Not tolerable: rework"))
    open_p = sum(s["score"]["open_poam"] for s in scored)
    c = Canvas()
    bw, bh = 230, 64
    steps = [("Identify", f"{n} scenario(s)", "Hazards and cyber causes (steps 3 to 5)"), ("Assess", f"{unm} scored unmitigated", "Worst severity x likelihood (step 7)"),
             ("Secure", f"{sec} with safeguards or measures", "Safeguards and security measures (steps 6, 8)"), ("Residual", f"{res} scored residual", "Mitigations in place (step 8)")]
    x = 16
    y = 120
    for i, (t, v, sub_) in enumerate(steps):
        c.box(x, y, bw, bh, f"{t}: {v}", fill="#e8f0fb", stroke="#1f5fae", sw=2, sub=sub_, weight="bold")
        if i < len(steps) - 1:
            c.path(f"M{x + bw:.1f} {y + bh / 2:.1f}L{x + bw + 38:.1f} {y + bh / 2:.1f}", stroke="#5d6472", sw=2, arrow=True)
        x += bw + 40
    dx, dy = x + 10, y + bh / 2
    c.path(f"M{x - 40:.1f} {dy:.1f}L{dx - 2:.1f} {dy:.1f}", stroke="#5d6472", sw=2, arrow=True)
    c.path(f"M{dx:.1f} {dy:.1f}L{dx + 70:.1f} {dy - 50:.1f}L{dx + 140:.1f} {dy:.1f}L{dx + 70:.1f} {dy + 50:.1f}Z", stroke="#5d6472", sw=2, fill="#fff8e1")
    c.text(dx + 70, dy - 4, "Tolerable?", 12, "bold", "middle")
    c.text(dx + 70, dy + 12, f"band <= {BANDS[int(crit.get('tolerable_band', 2))]}", 10, anchor="middle", fill=MUTED)
    ax = dx + 180
    c.path(f"M{dx + 140:.1f} {dy:.1f}L{ax - 2:.1f} {dy - 60:.1f}", stroke="#2e7d32", sw=2, arrow=True)
    c.text(dx + 118, dy - 44, f"Yes ({tol})", 11, anchor="end", fill="#2e7d32")
    c.box(ax, dy - 92, 290, 64, f"Approve: {appr} approved", fill="#e6f4e7", stroke="#2e7d32", sw=2, sub="Risk owner per the governance approval authority (step 9)", weight="bold")
    c.path(f"M{dx + 70:.1f} {dy + 50:.1f}L{dx + 70:.1f} {dy + 110:.1f}L{ax - 2:.1f} {dy + 110:.1f}", stroke="#b3261e", sw=2, arrow=True)
    c.text(dx + 78, dy + 80, f"No ({ntol})", 11, fill="#b3261e")
    c.box(ax, dy + 78, 290, 64, f"Rework: {rework} with recommendations", fill="#fbe9e7", stroke="#b3261e", sw=2, sub=f"More measures, POA&M ({open_p} open item(s)), another round", weight="bold")
    back_x = 16 + 2 * (bw + 40) + bw / 2
    c.path(f"M{ax + 145:.1f} {dy + 142:.1f}L{ax + 145:.1f} {dy + 175:.1f}L{back_x:.1f} {dy + 175:.1f}L{back_x:.1f} {y + bh + 2:.1f}", stroke="#b3261e", sw=1.8, dash="6 4", arrow=True)
    c.text(back_x + 8, dy + 168, "re-evaluate", 11, fill="#b3261e")
    return {"_canvas": c, "svg": c.svg(), "counts": {"identified": n, "unmitigated": unm, "secured": sec, "residual": res, "tolerable": tol, "not_tolerable": ntol, "approved": appr, "rework": rework}}


# -- dashboard data for any level
def dashboard_data(store, scope=None):
    index = {x["id"]: x for x in store.nodes()}
    scored = scored_scenarios(store)
    mine = scoped_scenarios(store, scope, scored) if scope else scored
    summ = risk_summary(store, mine)
    roll = rollup(store, risk_items_from(store))
    sub = _subtree(store, scope, index) if scope else set(index)

    def rows(t):
        out = []
        for n in index.values():
            if n["type"] != t or n["id"] not in sub:
                continue
            r = roll.get(n["id"], {})
            out.append({"id": n["id"], "name": n["name"], "path": path_name(store, n["id"], index), "kind": n["attrs"].get("kind", ""),
                        "count": r.get("count", 0), "residual": r.get("residual", 0), "band_r": r.get("band_r", 0), "unmitigated": r.get("unmitigated", 0), "band_u": r.get("band_u", 0)})
        return sorted(out, key=lambda x: (-(x["band_r"] or 0), -(x["residual"] or 0), x["name"]))
    dist = {"severity_u": [0] * 6, "likelihood_u": [0] * 6, "severity_r": [0] * 6, "likelihood_r": [0] * 6, "band_u": [0] * 5, "band_r": [0] * 5, "band_t": [0] * 5}
    for s in mine:
        sc = s["score"]
        for k in ("severity_u", "likelihood_u", "severity_r", "likelihood_r"):
            if sc.get(k):
                dist[k][sc[k]] += 1
        for k in ("band_u", "band_r", "band_t"):
            if sc.get(k):
                dist[k][sc[k]] += 1
    reduction = sorted(({"id": s["id"], "suc": s["suc"], "hazard": s["hazard_name"], "cause": s["data"].get("cause", ""), "unmitigated": s["score"]["unmitigated"],
                         "residual": s["score"]["residual"], "target": s["score"]["target"], "reduction": (s["score"]["unmitigated"] or 0) - (s["score"]["residual"] or s["score"]["unmitigated"] or 0)}
                        for s in mine if s["score"]["unmitigated"]), key=lambda x: -x["reduction"])
    by_hcat = collections.Counter()
    hz = hazards_by_id(store)
    for s in mine:
        dev = (hz.get(s["hazard"]) or {}).get("data", {}).get("deviation") or "Not set"
        by_hcat[dev] += 1
    pm = [r for r in poam(store) if not scope or r.get("suc") in sub or r.get("scope") in sub]
    today = datetime.date.today().isoformat()
    return {"scope": scope or "", "summary": summ, "by_function": rows("function"), "by_region": rows("region"), "by_site": rows("site"),
            "by_system_type": rows("system_type"), "by_suc": rows("suc"), "distribution": dist, "reduction": reduction[:15],
            "by_hazard_category": dict(by_hcat), "awaiting": [{"id": s["id"], "suc": s["suc"], "hazard": s["hazard_name"], "cause": s["data"].get("cause", ""),
                                                             "residual": s["score"]["residual"], "band_r": s["score"]["band_r"], "status": s["data"].get("resolution", {}).get("status", "Open")}
                                                            for s in mine if s["score"]["residual"] and s["data"].get("resolution", {}).get("status") != "Approved"][:20],
            "poam": {"open": sum(1 for r in pm if r["open"]), "overdue": sum(1 for r in pm if r["overdue"]), "closed": sum(1 for r in pm if not r["open"]),
                     "due_30": sum(1 for r in pm if r["open"] and r.get("due") and today <= r["due"] <= (datetime.date.today() + datetime.timedelta(days=30)).isoformat())}}


# -- risk snapshots over time
SCOPES["snap"] = ("project",)


def take_snapshot(store, label):
    label = clean_text(label, 80) or datetime.date.today().isoformat()
    scored = scored_scenarios(store)
    summ = risk_summary(store, scored)
    index = {x["id"]: x for x in store.nodes()}
    roll = rollup(store, risk_items_from(store))
    bands = {k: [0] * 5 for k in ("u", "r", "t")}
    for s in scored:
        for k, f in (("u", "band_u"), ("r", "band_r"), ("t", "band_t")):
            if s["score"][f]:
                bands[k][s["score"][f]] += 1
    nodes = {n["id"]: {"name": n["name"], "type": n["type"], "residual": roll.get(n["id"], {}).get("residual", 0), "band_r": roll.get(n["id"], {}).get("band_r", 0),
                       "count": roll.get(n["id"], {}).get("count", 0)} for n in index.values() if n["type"] in ("organization", "region", "site", "function", "suc")}
    data = {"label": label, "taken": now_iso(), "count": len(scored), "bands": bands, "not_tolerable": summ["not_tolerable"], "open_poam": summ["open_poam"],
            "scenarios": {s["id"]: [s["score"]["unmitigated"], s["score"]["residual"], s["score"]["target"]] for s in scored}, "nodes": nodes,
            "highest_residual": max([s["score"]["residual"] for s in scored] or [0])}
    key = "S:" + now_iso()
    with store.lock:
        store.db.execute("INSERT INTO records VALUES (?,?,?,?,?,?,?)", (store.pid, new_id("rec"), "snap", "project", key, json.dumps(data), now_iso()))
        store.audit("snapshot", label)
        store.save()
    return {"key": key, "label": label}


def snapshots(store):
    out = []
    for key, r in sorted(records(store, "snap", "project").items()):
        d = r["data"]
        out.append({"key": key, "label": d["label"], "taken": d["taken"], "count": d["count"], "bands": d["bands"], "not_tolerable": d["not_tolerable"],
                    "open_poam": d["open_poam"], "highest_residual": d["highest_residual"], "nodes": d["nodes"]})
    return out


def hazard_list(store, scope=None):
    index = {x["id"]: x for x in store.nodes()}
    sub = _subtree(store, scope, index) if scope else None
    return [{"id": h["id"], "name": h["data"].get("name", ""), "suc": path_name(store, h["suc"], index)} for h in hazards(store) if sub is None or h["suc"] in sub]

# ===============================================================================
# SECTION 5: LOCAL WEB SERVER (127.0.0.1 only; the interface, never a network client)
# ===============================================================================

MAX_BODY = 2 * 1024 * 1024
MAX_UPLOAD = 96 * 1024 * 1024          # the decrypt tool takes a protected export (base64) in the request body


class App:
    def __init__(self, folder, port):
        self.folder = folder
        self.port = port
        self.token = secrets.token_urlsafe(24)
        self.store = None
        self.lock = threading.RLock()
        self.database = None if Database.locked(folder) else Database(folder)

    # -- the database and its projects
    def state(self):
        s, d = self.store, self.database
        return {"app": APP, "version": VERSION, "python": sys.version.split()[0], "encryption_available": sys.version_info >= (3, 11),
                "folder": self.folder, "db_file": os.path.join(self.folder, DB_NAME + (".enc" if Database.locked(self.folder) else "")),
                "locked": d is None, "db_protected": Database.locked(self.folder), "projects": d.projects() if d else [], "label_schemes": LABEL_SCHEMES,
                "project": None if not s else {"id": s.pid, "name": s.meta("project_name"), "encrypted": s.encrypted, "label_scheme": s.meta("label_scheme", "off"),
                                               "label": s.meta("project_label", ""), "created": s.meta("created"),
                                               "labels": effective_labels(s), "custom_labels": custom_labels(s), "currency": project_currency(s)},
                "label_scheme_names": LABEL_SCHEME_NAMES}

    def need_db(self):
        if not self.database:
            raise ValueError("unlock the OTRiskGRC database first")
        return self.database

    def unlock(self, b):
        with self.lock:
            if not self.database:
                self.database = Database(self.folder, secret=b.get("secret") or None, secret_kind=b.get("kind") or "password",
                                         recovery_key=b.get("recovery_key") or None)
                self.database.audit_app("database", "unlocked")
        return {"ok": True, "state": self.state()}

    def protect(self, b):
        with self.lock:
            rk = self.need_db().protect(b.get("secret") or "", b.get("kind") or "password")
        return {"ok": True, "recovery_key": rk, "state": self.state()}

    def create_project(self, b):
        extra = [clean_text(x, 40) for x in (b.get("custom_labels") or []) if clean_text(x, 40)]
        pcur = clean_currency(b.get("currency")) or "USD"
        with self.lock:
            st = self.need_db().create_project(b.get("name"), b.get("label_scheme") or "off")
            if extra:
                st.set_meta("custom_labels", json.dumps(list(OrderedDict.fromkeys(extra))))
            st.set_meta("currency", pcur)
            st.save()
            self.store = st
        return {"ok": True, "state": self.state()}

    def open_project(self, b):
        with self.lock:
            self.store = self.need_db().project(b.get("id"))
            self.store.audit("project", "opened")
        return {"ok": True, "state": self.state()}

    def close_project(self):
        with self.lock:
            if self.store:
                self.store.audit("project", "closed")
                self.store.save()
                self.store = None
        return {"ok": True, "state": self.state()}

    def delete_project(self, b):
        with self.lock:
            pid = str(b.get("id") or "")
            self.need_db().project(pid)
            if self.store and self.store.pid == pid:
                self.store = None
            self.database.delete_project(pid)
        return {"ok": True, "state": self.state()}

    def need(self):
        self.need_db()
        if not self.store:
            raise ValueError("open or create a project first")
        return self.store

    # -- model
    def model(self):
        return {"node_types": NODE_TYPES, "structure_types": STRUCTURE_TYPES, "function_kinds": FUNCTION_KINDS, "resource_kinds": RESOURCE_KINDS,
                "system_type_categories": SYSTEM_TYPE_CATEGORIES, "conduit_kinds": CONDUIT_KINDS, "assessment_stages": ASSESSMENT_STAGES, "link_kinds": LINK_KINDS,
                "directions": DEPENDENCY_DIRECTIONS, "impact_types": IMPACT_TYPES, "consequence_categories": CONSEQUENCE_CATEGORIES,
                "consequence_scopes": CONSEQUENCE_SCOPES, "severity_names": SEVERITY_NAMES, "likelihood_names": LIKELIHOOD_NAMES,
                "bands": BANDS, "matrix": RISK_MATRIX, "resolution_statuses": RESOLUTION_STATUSES, "effectiveness_names": EFFECTIVENESS_NAMES, "currencies": CURRENCIES, "value_bases": VALUE_BASES, "mitigation_statuses": MITIGATION_STATUSES, "poam_sources": POAM_SOURCES, "frameworks": ssp_framework_list(), "sl_levels": SL_LEVELS, "spr_levels": SPR_LEVELS,
                "library": {"sources": LIB_SOURCES, "injects": LIB_INJECTS, "deviations": LIB_DEVIATIONS, "examples": LIB_EXAMPLES},
                "program": {"csms": CSMS_REQS, "zcrs": ZCRS, "csf": CSF2, "frs": FRS, "srs": SRS, "zone_chars": ZONE_CHARS, "tr84": TR84_STAGES,
                            "kpis": KPIS, "kpi_categories": KPI_CATEGORIES, "cmmi_domains": CMMI_DOMAINS, "cmmi_levels": CMMI_LEVELS,
                            "bp": BP_PRACTICES, "bp_mls": BP_MLS, "bp_coverage": BP_COVERAGE, "stage_statuses": STAGE_STATUSES,
                            "csms_statuses": CSMS_STATUSES, "ml_names": ML_NAMES, "csf_scale": CSF_SCALE, "csf_tiers": CSF_TIERS, "gov_models": GOV_MODELS,
                            "committee_types": COMMITTEE_TYPES, "member_roles": MEMBER_ROLES, "policy_statuses": POLICY_STATUSES,
                            "q_statuses": Q_STATUSES, "req_statuses": REQ_STATUSES}}

    def risk_items(self):
        return risk_items_from(self.need())

    def suc_payload(self, suc):
        st = self.need()
        n = st.node(suc)
        if not n or n["type"] != "suc":
            raise ValueError("choose a system under consideration (SuC)")
        index = {x["id"]: x for x in st.nodes()}
        zones = [x for x in index.values() if x["type"] == "zone" and x["parent"] == suc]
        zids = {z["id"] for z in zones} | {suc}
        cons = {l["src"] for l in st.links(kind="connects") if l["dst"] in zids}
        conduits = [x for x in index.values() if x["type"] == "conduit" and (x["parent"] == suc or x["id"] in cons)]
        chain = set(ancestors(st, suc, index)) | {suc}
        local_fns = [x for x in index.values() if x["type"] == "function" and x["parent"] in chain]
        all_fns = [x for x in index.values() if x["type"] == "function"]
        deps = [dict(l, other_name=path_name(st, l["dst"] if l["src"] == suc else l["src"], index), out=l["src"] == suc)
                for l in st.links(kind="depends_on", node=suc)]
        scored = {x["id"]: x for x in scored_scenarios(st, suc)}
        return {"suc": n, "path": path_name(st, suc, index), "criteria": criteria(st), "stage": suc_stage(st, suc), "currency": effective_currency(st, suc, index),
                "zones": [{"id": z["id"], "name": z["name"]} for z in zones],
                "conduits": [{"id": c["id"], "name": path_name(st, c["id"], index)} for c in conduits],
                "functions_local": [{"id": f["id"], "name": f["name"], "kind": f["attrs"].get("kind", ""), "path": path_name(st, f["id"], index)} for f in local_fns],
                "functions": [{"id": f["id"], "name": f["name"], "path": path_name(st, f["id"], index)} for f in all_fns], "dependencies": deps,
                "hazards": hazards(st, suc),
                "scenarios": [dict(sc, score=scored[sc["id"]]["score"]) if sc["id"] in scored else sc for sc in scenarios(st, suc)],
                "summary": risk_summary(st, list(scored.values()))}

    def rollup_items(self, nid):
        st = self.need()
        roll = rollup(st, self.risk_items()).get(nid)
        if roll is None:
            raise KeyError(nid)
        index = {x["id"]: x for x in st.nodes()}
        by = {x["id"]: x for x in scored_scenarios(st)}
        out = []
        for i in roll["items"]:
            sc = by.get(i)
            if sc:
                s = sc["score"]
                out.append({"id": i, "suc": sc["suc"], "suc_path": path_name(st, sc["suc"], index), "hazard": sc["hazard_name"],
                            "where": path_name(st, sc["data"].get("zone"), index) if sc["data"].get("zone") else "",
                            "cause": sc["data"].get("cause", ""), "unmitigated": s["unmitigated"], "band_u": s["band_u"],
                            "residual": s["residual"], "band_r": s["band_r"], "status": sc["data"].get("resolution", {}).get("status", "Open")})
        out.sort(key=lambda x: (-(x["band_r"] or x["band_u"]), -(x["residual"] or x["unmitigated"])))
        return {"node": nid, "path": path_name(st, nid, index), "rollup": {k: roll[k] for k in ("count", "residual", "band_r", "unmitigated", "band_u")}, "items": out}

    def tree_payload(self):
        st = self.need()
        roll = rollup(st, self.risk_items())
        index = {n["id"]: n for n in st.nodes()}
        return {"tree": tree(st), "links": st.links(), "rollup": {k: {x: v[x] for x in ("count", "residual", "band_r", "unmitigated", "band_u")} for k, v in roll.items()},
                "paths": {nid: path_name(st, nid, index) for nid in index}, "counts": collections.Counter(n["type"] for n in index.values())}

    def node_payload(self, nid):
        st = self.need()
        n = st.node(nid)
        if not n:
            raise KeyError(nid)
        index = {x["id"]: x for x in st.nodes()}
        roll = rollup(st, self.risk_items()).get(nid, {})
        links = []
        for l in st.links(node=nid):
            other = l["dst"] if l["src"] == nid else l["src"]
            links.append(dict(l, direction_from_here="out" if l["src"] == nid else "in", other=other,
                              other_name=path_name(st, other, index), other_type=index.get(other, {}).get("type", "")))
        return {"node": n, "path": path_name(st, nid, index), "ancestors": ancestors(st, nid, index), "currency": effective_currency(st, nid, index),
                "inherited_currency": effective_currency(st, n["parent"], index) if n["parent"] else project_currency(st),
                "children": [c for c in st.nodes(parent=nid)], "links": links, "rollup": roll}

    def save_node(self, b):
        st = self.need()
        ntype = b.get("type")
        nid = b.get("id") or None
        if nid:
            cur = st.node(nid)
            if not cur:
                raise ValueError("that item no longer exists")
            ntype = cur["type"]
        parent = b.get("parent") or None
        validate_node(st, ntype, parent, nid)
        name = clean_text(b.get("name"), 200)
        if not name:
            raise ValueError("give it a name")
        attrs = {clean_text(k, 60): clean_text(v, 4000) for k, v in (b.get("attrs") or {}).items() if isinstance(v, (str, int, float))}
        if "values" in (b.get("attrs") or {}):
            attrs["values"] = clean_values(b["attrs"]["values"])
        if "currency" in attrs:
            attrs["currency"] = clean_currency(attrs["currency"])
            if attrs["currency"] and ntype not in ("region", "site", "system_type", "suc"):
                raise ValueError("a currency can be set on a region, site, system type or SuC")
        return {"ok": True, "id": st.put_node(nid, ntype, parent, name, attrs, b.get("sort") or 0)}

    def save_link(self, b):
        st = self.need()
        kind, src, dst = b.get("kind"), b.get("src"), b.get("dst")
        validate_link(st, kind, src, dst)
        attrs = {}
        if kind == "depends_on":
            d = b.get("direction") or ""
            if d and d not in DEPENDENCY_DIRECTIONS:
                raise ValueError("direction must be upstream, downstream or shared")
            attrs = {"direction": d, "note": clean_text(b.get("note"), 1000)}
        return {"ok": True, "id": st.put_link(None, kind, src, dst, attrs)}


class Handler(http.server.BaseHTTPRequestHandler):
    app = None
    server_version = f"{APP}/{VERSION}"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else (json.dumps(body, default=str).encode() if ctype == "application/json" else body.encode())
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if not ctype.startswith("image") else ""))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(data)

    def _send_file(self, name, data):
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % re.sub(r'[^A-Za-z0-9._ -]', "_", name))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _host_ok(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def _auth(self):
        return hmac.compare_digest(self.headers.get("X-OTRG-Token", ""), self.app.token)

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, {"error": "forbidden"})
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path == "/":
            if not hmac.compare_digest((q.get("token") or [""])[0], self.app.token):
                return self._send(403, "<!doctype html><title>OTRiskGRC</title><p style='font-family:sans-serif'>Open OTRiskGRC from its launcher "
                                       "or the link printed in its window.</p>", "text/html")
            return self._send(200, WEB_UI_HTML.replace("__OTRG_TOKEN__", self.app.token), "text/html")
        if not u.path.startswith("/api/") or not self._auth():
            return self._send(403, {"error": "forbidden"})
        try:
            with self.app.lock:              # one request at a time: the project database connection is shared
                if u.path == "/api/export/file":
                    name, data = export_data(self.app.need(), (q.get("id") or [""])[0])
                    return self._send_file(name, data)
                res = self.get_api(u.path, q)
            return self._send(200, res)
        except KeyError as e:
            return self._send(404, {"error": f"not found: {e}"})
        except (ValueError, RuntimeError) as e:
            return self._send(400, {"error": str(e)})

    def do_POST(self):
        if not self._host_ok() or not self._auth():
            return self._send(403, {"error": "forbidden"})
        n = int(self.headers.get("Content-Length") or 0)
        if n > (MAX_UPLOAD if urllib.parse.urlparse(self.path).path == "/api/decrypt" else MAX_BODY):
            return self._send(413, {"error": "request too large"})
        try:
            b = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(b, dict):
                raise ValueError("bad request")
            with self.app.lock:
                res = self.post_api(urllib.parse.urlparse(self.path).path, b)
            return self._send(200, res)
        except KeyError as e:
            return self._send(404, {"error": f"not found: {e}"})
        except (ValueError, RuntimeError) as e:
            return self._send(400, {"error": str(e)})

    def diagram_api(self, p, q):
        app = self.app
        one = lambda k: (q.get(k) or [""])[0]
        st, kind = app.need(), p.rsplit("/", 1)[1]
        if kind == "mindmap":
            try:
                col = json.loads(one("collapsed") or "[]")
            except ValueError:
                col = []
            return mindmap(st, one("scope"), one("mode") or "residual", col if isinstance(col, list) else [], one("measures") != "0")
        if kind == "dependency":
            return dependency_diagram(st, one("scope"), one("structure") != "0")
        if kind == "hazards":
            return hazard_list(st, one("scope") or None)
        if kind == "hces":
            return hce_list(st, one("scope") or None)
        if kind == "bowtie":
            return bowtie(st, one("hazard"), one("consequence") or None)
        if kind == "spread":
            return spread_chart(st, one("hazard"))
        if kind == "treatment":
            return treatment_flow(st, one("scope") or None)
        raise KeyError(p)

    def get_api(self, p, q):
        app = self.app
        one = lambda k: (q.get(k) or [""])[0]
        if p == "/api/state":
            return app.state()
        if p == "/api/model":
            return app.model()
        if p == "/api/tree":
            return app.tree_payload()
        if p == "/api/node":
            return app.node_payload(one("id"))
        if p == "/api/audit":
            return app.need().audit_log()
        if p == "/api/search":
            st, term = app.need(), one("q").lower()
            index = {n["id"]: n for n in st.nodes()}
            return [{"id": n["id"], "type": n["type"], "path": path_name(st, n["id"], index)} for n in index.values()
                    if term in (n["name"] + " " + json.dumps(n["attrs"])).lower()][:200]
        if p == "/api/layout":
            return app.need().layout(one("name"))
        if p == "/api/risk/suc":
            return app.suc_payload(one("id"))
        if p == "/api/risk/summary":
            return risk_summary(app.need())
        if p == "/api/risk/criteria":
            return criteria(app.need())
        if p == "/api/finance":
            return finance_summary(app.need())
        if p.startswith("/api/diagram/"):
            r = self.diagram_api(p, q)
            if isinstance(r, dict):
                r.pop("_canvas", None)
            return r
        if p == "/api/dashboard":
            return dashboard_data(app.need(), one("scope") or None)
        if p == "/api/snapshots":
            return snapshots(app.need())
        if p == "/api/records":
            st, sc = app.need(), one("scope")
            return {k: v["data"] for k, v in records(st, one("kind"), sc).items()}
        if p == "/api/program":
            return program_summary(app.need())
        if p == "/api/overlays":
            st = app.need()
            return {"overlays": overlays_summary(st, one("scope")), "statuses": OV_STATUSES, "as_of": max(o["as_of"] for o in OVERLAYS)}
        if p == "/api/overlays/enabled":
            return [{k: v for k, v in x.items() if k != "status"} for x in overlays_enabled_list(app.need())]
        if p == "/api/overlay":
            return overlay_status(app.need(), one("scope"), one("key"))
        if p == "/api/program/summary":
            st, sc, what = app.need(), one("scope"), one("what")
            return {"csms": csms_summary, "cmmi": cmmi_summary, "csf": csf_summary}[what](st, sc)
        if p == "/api/zones":
            return suc_zones(app.need(), one("suc"))
        if p == "/api/zone":
            return zone_summary(app.need(), one("id"))
        if p == "/api/lifecycle":
            st = app.need()
            return {"stages": lifecycle(st, one("suc")), "zcr": {k: v["data"] for k, v in records(st, "zcr", one("suc")).items()}}
        if p == "/api/kpis":
            st = app.need()
            org = next((n["id"] for n in st.nodes(ntype="organization")), None)
            return {"org": org, "computed": kpi_computed(st), "history": kpi_history(st, org) if org else []}
        if p == "/api/questionnaires":
            return questionnaires(app.need())
        if p == "/api/maturity":
            st = app.need()
            index = {x["id"]: x for x in st.nodes()}
            return org_maturity(st, one("id"), index)
        if p == "/api/poam":
            return poam(app.need())
        if p == "/api/risk/register":
            return risk_register(app.need())
        if p == "/api/library":
            return library(app.need())
        if p == "/api/rollup/items":
            return app.rollup_items(one("id"))
        if p == "/api/reports/model":
            st = app.need()
            return {"sections": REPORT_SECTIONS, "types": REPORT_TYPES, "diagrams": DIAGRAM_TYPES, "formats": EXPORT_FORMATS,
                    "project_templates": [v["data"] for v in records(st, "rtemplate", "project").values()], "shared_templates": shared_templates(st.database),
                    "recipients": [{k: r.get(k, "") for k in ("name", "organization", "kid", "added")} for r in recipients(st.database)],
                    "db_file": app.state()["db_file"], "frameworks": ssp_framework_list()}
        if p == "/api/exports":
            return list_exports(app.need())
        if p == "/api/recipient/public":
            r = next((x for x in recipients(app.need_db()) if x["kid"] == one("kid")), None)
            if not r:
                raise KeyError("recipient")
            return {"name": safe_filename(r["name"]) + PUB_EXT, "data": base64.b64encode(public_key_file(r)).decode()}
        if p == "/api/ssp":
            st, fwk = app.need(), one("fw")
            fw = ssp_frameworks().get(fwk)
            if not fw:
                raise ValueError("choose a framework")
            return dict(ssp_summary(st, one("suc"), fwk), items=fw["items"], groups=fw["groups"], label=fw["label"], short=fw["short"], note=fw["note"],
                        records={k.partition("|")[2]: v["data"] for k, v in records(st, "sspreq", one("suc")).items() if k.startswith(fwk + "|")},
                        frameworks=ssp_framework_list(), statuses=SSP_STATUSES, origins=SSP_ORIGINS, fips=FIPS_LEVELS)
        if p == "/api/ssp/frameworks":
            return ssp_framework_list()
        if p == "/api/framework":
            fw = ssp_frameworks().get(one("fw"))
            if not fw:
                raise ValueError("choose a framework")
            return {"key": fw["key"], "name": fw["name"], "short": fw["short"], "label": fw["label"], "groups": fw["groups"],
                    "items": [{"id": i["id"], "title": i["title"], "group": i["group"]} for i in fw["items"]]}
        raise KeyError(p)

    def post_api(self, p, b):
        app = self.app
        if p == "/api/project/create":
            return app.create_project(b)
        if p == "/api/project/open":
            return app.open_project(b)
        if p == "/api/project/close":
            return app.close_project()
        if p == "/api/project/delete":
            return app.delete_project(b)
        if p == "/api/db/unlock":
            return app.unlock(b)
        if p == "/api/db/protect":
            return app.protect(b)
        if p == "/api/project/settings":
            st = app.need()
            if "project_name" in b:
                nm = clean_text(b["project_name"], 80)
                app.need_db().rename_project(st.pid, nm)
                st.set_meta("project_name", nm)
            if "label_scheme" in b:
                if b["label_scheme"] not in LABEL_SCHEMES:
                    raise ValueError("unknown label scheme")
                st.set_meta("label_scheme", b["label_scheme"])
                if b["label_scheme"] == "off":
                    st.set_meta("project_label", "")
            if "currency" in b:
                c = clean_currency(b["currency"])
                if not c:
                    raise ValueError("choose the project currency")
                st.set_meta("currency", c)
            if "add_label" in b:
                lab = clean_text(b["add_label"], 40)
                if not lab:
                    raise ValueError("type the label to add")
                cl = custom_labels(st)
                if lab in cl or lab in LABEL_SCHEMES.get(st.meta("label_scheme", "off"), []):
                    raise ValueError("that label already exists")
                st.set_meta("custom_labels", json.dumps(cl + [lab]))
            if "remove_label" in b:
                lab = b["remove_label"]
                st.set_meta("custom_labels", json.dumps([x for x in custom_labels(st) if x != lab]))
                if st.meta("project_label") == lab:
                    st.set_meta("project_label", "")
            if "move_label" in b:
                cl, lab, d = custom_labels(st), b["move_label"], int(b.get("direction") or 0)
                if lab in cl:
                    i = cl.index(lab)
                    j = max(0, min(len(cl) - 1, i + d))
                    cl[i], cl[j] = cl[j], cl[i]
                    st.set_meta("custom_labels", json.dumps(cl))
            if "label" in b:
                lab = b["label"] or ""
                if lab and lab not in effective_labels(st):
                    raise ValueError("that label is not in the project's labels")
                st.set_meta("project_label", lab)
            st.audit("settings", json.dumps({k: v for k, v in b.items()}))
            st.save()
            return {"ok": True, "state": app.state()}
        if p == "/api/report/preview":
            return {"html": preview_html(app.need(), b.get("cfg") or {})}
        if p == "/api/export/generate":
            return generate_exports(app.need(), b.get("cfg") or {}, b.get("protect") or None)
        if p == "/api/export/delete":
            delete_export(app.need(), b.get("id"))
            return {"ok": True}
        if p == "/api/templates/shared/save":
            d = app.need_db()
            return {"ok": True, "template": save_shared_template(d, b.get("template") or {}, b.get("replace") or None), "shared_templates": shared_templates(d)}
        if p == "/api/templates/shared/delete":
            delete_shared_template(app.need_db(), b.get("name"))
            return {"ok": True, "shared_templates": shared_templates(app.need_db())}
        if p == "/api/keys/generate":
            k = generate_key_pair(b.get("name"), b.get("organization"), b.get("secret"), b.get("kind") or "password")
            if b.get("add", True):
                add_recipient(app.need_db(), k["name"], k["organization"], k["public"])
            return {"name": safe_filename(k["name"]) + KEY_EXT, "data": base64.b64encode(k["private_file"]).decode(), "recovery_key": k["recovery_key"],
                    "public_name": safe_filename(k["name"]) + PUB_EXT,
                    "public": base64.b64encode(public_key_file({"name": k["name"], "organization": k["organization"], "public": k["public"]})).decode()}
        if p == "/api/recipients/add":
            r = add_recipient(app.need_db(), b.get("name"), b.get("organization"), b.get("public"))
            return {"ok": True, "kid": r["kid"]}
        if p == "/api/recipients/remove":
            remove_recipient(app.need_db(), b.get("kid"))
            return {"ok": True}
        if p == "/api/decrypt":
            try:
                blob = base64.b64decode(b.get("data") or "")
                key_blob = base64.b64decode(b["key_data"]) if b.get("key_data") else None
            except (ValueError, TypeError):
                raise ValueError("the file could not be read")
            r = decrypt_upload(blob, b.get("secret"), b.get("kind"), b.get("recovery_key"), key_blob, b.get("key_secret"), b.get("key_recovery"))
            return {"name": r["name"], "label": r["label"], "data": base64.b64encode(r["data"]).decode()}
        if p == "/api/node":
            return app.save_node(b)
        if p == "/api/node/delete":
            return {"ok": True, "deleted": app.need().delete_node(b.get("id"))}
        if p == "/api/link":
            return app.save_link(b)
        if p == "/api/link/delete":
            app.need().delete_link(b.get("id"))
            return {"ok": True}
        if p == "/api/layout":
            app.need().set_layout(clean_text(b.get("name"), 80), b.get("data") or {})
            return {"ok": True}
        if p == "/api/risk/criteria":
            return save_criteria(app.need(), b)
        if p == "/api/snapshot":
            return dict(take_snapshot(app.need(), b.get("label")), ok=True)
        if p == "/api/snapshot/delete":
            delete_record(app.need(), "snap", "project", b.get("key") or "")
            return {"ok": True}
        if p == "/api/record":
            return dict(put_record(app.need(), b.get("kind"), b.get("scope") or "", b.get("key") or "", b.get("data") or {}), ok=True)
        if p == "/api/overlay/reporting":
            return dict(add_overlay_reporting(app.need(), b.get("scope") or "", b.get("key") or ""), ok=True)
        if p == "/api/record/delete":
            delete_record(app.need(), b.get("kind"), b.get("scope") or "", b.get("key") or "")
            return {"ok": True}
        if p == "/api/poam/item":
            save_poam_item(app.need(), b)
            return {"ok": True}
        if p == "/api/library/item":
            return {"ok": True, "id": save_library_item(app.need(), b)}
        if p == "/api/library/delete":
            delete_library_item(app.need(), b.get("kind"), b.get("id"))
            return {"ok": True}
        if p == "/api/risk/hazard":
            return {"ok": True, "id": save_hazard(app.need(), b)}
        if p == "/api/risk/hazard/delete":
            delete_hazard(app.need(), b.get("id"))
            return {"ok": True}
        if p == "/api/risk/scenario":
            return {"ok": True, "id": save_scenario(app.need(), b)}
        if p == "/api/risk/scenario/delete":
            delete_scenario(app.need(), b.get("id"))
            return {"ok": True}
        raise KeyError(p)


class LocalServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_server(app, port):
    for p in range(port, port + 40):
        try:
            srv = LocalServer(("127.0.0.1", p), Handler)
            app.port = p
            return srv
        except OSError:
            continue
    raise RuntimeError(f"no free local port between {port} and {port + 39}")

# ===============================================================================
# SECTION 6: WEB INTERFACE (single page, no external resources)
# ===============================================================================

WEB_UI_HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>OTRiskGRC</title><style>
:root{--bg:#f5f6f8;--panel:#fff;--fg:#17191d;--muted:#5d6472;--line:#dde1e8;--accent:#1f5fae;--accent2:#e8f0fb;--crit:#b3261e;--high:#d1600f;--med:#b58100;--low:#2e7d32;--ok:#2e7d32}
@media (prefers-color-scheme:dark){:root{--bg:#111317;--panel:#191c21;--fg:#e7e9ec;--muted:#a1a8b3;--line:#2a2e36;--accent:#6ea8ff;--accent2:#1b2738;--crit:#ff6b60;--high:#ff9a4d;--med:#e0b400;--low:#6fcf73;--ok:#6fcf73}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--fg)}
#top{position:fixed;top:0;left:0;right:0;height:48px;display:flex;align-items:center;gap:12px;padding:0 16px;background:var(--panel);border-bottom:1px solid var(--line);z-index:5}
#top b{font-size:16px}#top .muted{font-size:13px}#lab{margin-left:auto;font-weight:600;font-size:12px;padding:2px 8px;border:1px solid var(--line);border-radius:6px}
#nav{position:fixed;top:48px;left:0;bottom:0;width:200px;background:var(--panel);border-right:1px solid var(--line);padding:8px;overflow:auto}
#nav a{display:block;padding:8px 10px;border-radius:8px;color:var(--fg);text-decoration:none;cursor:pointer}#nav a.on{background:var(--accent2);color:var(--accent);font-weight:600}
#main{margin:48px 0 0 200px;padding:20px 24px;max-width:1400px}#main.full{margin-left:0;max-width:980px;margin-right:auto;margin-left:auto}
h2{margin:4px 0 12px;font-size:22px}h3{margin:16px 0 8px;font-size:16px}.muted{color:var(--muted)}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:0 0 14px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.grid2{display:grid;grid-template-columns:minmax(280px,380px) 1fr;gap:16px;align-items:start}
button{font:inherit;padding:7px 12px;border-radius:8px;border:1px solid var(--accent);background:var(--accent);color:#fff;cursor:pointer}button.sec{background:var(--accent2);color:var(--accent);border-color:transparent}
button.danger{background:none;color:var(--crit);border-color:var(--crit)}button:disabled{opacity:.5;cursor:default}
input,select,textarea{font:inherit;padding:7px 9px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--fg);min-width:0}
textarea{width:100%;min-height:70px}label.f{display:flex;flex-direction:column;gap:4px;font-size:13px;color:var(--muted);margin:0 0 10px}label.f input,label.f select{width:100%}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{font-weight:600;color:var(--muted);font-size:13px}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px}.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px;cursor:pointer}
.card .n{font-size:26px;font-weight:700}.card .t{color:var(--muted);font-size:13px}
.tree ul{list-style:none;margin:0;padding-left:16px}.tree>ul{padding-left:0}.tree li{margin:1px 0}
.tn{display:flex;gap:6px;align-items:center;padding:4px 6px;border-radius:6px;cursor:pointer}.tn:hover{background:var(--accent2)}.tn.on{background:var(--accent2);outline:1px solid var(--accent)}
.ty{font-size:11px;color:var(--muted);border:1px solid var(--line);border-radius:5px;padding:0 5px;white-space:nowrap}
.badge{font-size:11px;font-weight:700;border-radius:5px;padding:1px 6px;color:#fff}.b-Critical{background:var(--crit)}.b-High{background:var(--high)}.b-Medium{background:var(--med)}.b-Low{background:var(--low)}
.pill{display:inline-block;font-size:12px;padding:2px 8px;border-radius:999px;background:var(--accent2);color:var(--accent);margin:2px}
#toast{position:fixed;bottom:18px;right:18px;max-width:420px;padding:10px 14px;border-radius:10px;background:var(--fg);color:var(--bg);display:none;z-index:20}
#modal{position:fixed;inset:0;background:rgba(0,0,0,.35);display:none;align-items:center;justify-content:center;z-index:15}#modal .panel{max-width:520px;width:92%;max-height:calc(100vh - 32px);overflow:auto}
.kbd{font-family:ui-monospace,monospace;font-size:13px;background:var(--accent2);padding:2px 6px;border-radius:5px;word-break:break-all}
</style></head><body>
<div id="top"><b>OTRiskGRC</b><span class="muted" id="ver"></span><span class="muted" id="proj"></span><span id="lab" style="display:none"></span></div>
<div id="nav"></div><div id="main"><p class="muted">Loading...</p></div><div id="toast" role="status"></div>
<div id="modal" role="dialog" aria-modal="true"><div class="panel" id="modalbody"></div></div>
<script>
const TOKEN="__OTRG_TOKEN__";history.replaceState(null,"","/");
const E=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const api=async(p,b)=>{const r=await fetch(p,{method:b?"POST":"GET",headers:{"X-OTRG-Token":TOKEN,"Content-Type":"application/json"},body:b?JSON.stringify(b):undefined,keepalive:!!(window.AS_KEEP&&b)});const j=await r.json();if(!r.ok)throw new Error(j.error||("HTTP "+r.status));return j;};
let ST=null,M=null,T=null,page="dashboard",sel=null,filt={};
const toast=(m,ok)=>{const t=document.getElementById("toast");t.textContent=m;t.style.display="block";clearTimeout(t._h);t._h=setTimeout(()=>t.style.display="none",ok?2500:6000);};
function modal(h,as){const b=document.getElementById("modalbody");b.innerHTML=h;if(as){b.dataset.as=as.k;b.dataset.asArgs=JSON.stringify(as.a||[]);}else{delete b.dataset.as;delete b.dataset.asArgs;}document.getElementById("modal").style.display=h?"flex":"none";}
function confirmBox(msg,yes){modal(`<h3>Please confirm</h3><p>${E(msg)}</p><div class="row"><button class="danger" id="cyes">Delete</button><button class="sec" onclick="modal('')">Cancel</button></div>`);document.getElementById("cyes").onclick=async()=>{modal("");await yes();}};
const PAGES=[["dashboard","Dashboard"],["hierarchy","Hierarchy"],["dependencies","Dependencies"],["settings","Settings"],["help","Help"]];
const BN=r=>["","Low","Medium","High","Critical"][r||0]||"";
function nav(){const n=document.getElementById("nav");if(!ST||!ST.project){n.style.display="none";document.getElementById("main").className="full";return;}
 n.style.display="block";document.getElementById("main").className="";n.innerHTML=PAGES.map(([k,t])=>k=="#"?`<div class="navh">${t}</div>`:`<a id="nav-${k}" class="${k==page?"on":""}" onclick='go("${k}")'>${t}</a>`).join("")+`<hr style="border:0;border-top:1px solid var(--line)"><a onclick="closeProject()">Close project</a>`;}
function header(){document.getElementById("ver").textContent="v"+ST.version;const p=ST.project;document.getElementById("proj").textContent=p?"| "+p.name+(p.encrypted?" (protected)":""):"";
 const l=document.getElementById("lab");if(p&&p.label){l.textContent=p.label;l.style.display="inline";}else l.style.display="none";}
async function go(p,f){page=p;filt=f||{};nav();await render();}
async function boot(){try{ST=await api("/api/state");M=await api("/api/model");if(typeof curList=="function")curList();header();nav();await render();}catch(e){document.getElementById("main").innerHTML=`<p>${E(e.message)}</p>`;}}
async function render(){const m=document.getElementById("main");try{if(!ST.project){m.innerHTML=projectsView();return;}if(page!="help"&&page!="settings")T=await api("/api/tree");m.innerHTML=await R[page]();if(R[page+"_after"])R[page+"_after"]();}catch(e){m.innerHTML=`<p style="color:var(--crit)">${E(e.message)}</p>`;}}
const R={};
// ---------- projects
function projectsView(){if(ST.locked)return `<h2>Unlock OTRiskGRC</h2><div class="panel" id="unlockpanel"><p class="muted">The OTRiskGRC database is protected: <span class="kbd">${E(ST.db_file)}</span>. Unlock it to see your projects.</p>
<div class="grid2b"><label class="f">Password or passphrase<input id="ul-secret" type="password" autocomplete="current-password"></label><label class="f">Kind<select id="ul-kind"><option value="password">Password</option><option value="passphrase">Passphrase</option></select></label></div><label class="f">Or recovery key<input id="ul-rk" autocomplete="off"></label>
<button onclick="unlockDb()">Unlock</button></div>`;
 const ps=ST.projects;return `<h2>OTRiskGRC projects</h2><p class="muted">Every project and all of OTRiskGRC's data live in one database in the application folder, next to OTRiskGRC.py and the launchers: <span class="kbd">${E(ST.db_file)}</span></p>
<div class="panel" id="openpanel"><h3>Open a project</h3>${ps.length?`<table><tr><th>Project</th><th>Items</th><th>Created</th><th>Last changed</th><th></th></tr>${ps.map(p=>`<tr><td>${E(p.name)}</td><td>${p.items}</td><td>${E((p.created||"").slice(0,10))}</td><td>${E((p.modified||"").replace("T"," ").slice(0,16))}</td><td class="nw"><button onclick='doOpen({id:${E(JSON.stringify(p.id))}})'>Open</button> <button class="danger" onclick='delProject(${E(JSON.stringify(p.id))},${E(JSON.stringify(p.name))})'>Delete</button></td></tr>`).join("")}</table>`:`<p class="muted">No projects yet.</p>`}</div>
<div class="panel" id="newpanel"><h3>Create a project</h3><label class="f">Project name<input id="np-name" placeholder="for example North Plant 2027 assessment"></label>
<label class="f">Data classification labels<select id="np-labels">${Object.keys(ST.label_schemes).map(k=>`<option value="${k}">${E(ST.label_scheme_names[k])}</option>`).join("")}</select></label>
<label class="f">Project currency (optional cost tracking; three-letter code)<input id="np-cur" list="curlist" maxlength="3" value="USD"></label>
<label class="f">Your own additional labels (optional, comma-separated, least to most restricted)<input id="np-custom" placeholder="for example Customer Confidential, Export Controlled"></label>
<button onclick="createProject()">Create project</button></div>
<div class="panel" id="dbpanel"><h3>Database protection</h3>${ST.db_protected?`<p>The database is protected: encrypted at rest with AES-256-GCM and opened in memory only.</p>`:`<p class="muted">Protect the whole database (every project, template, recipient and exported file) with a password or passphrase. It is encrypted at rest with AES-256-GCM and opened in memory only; a recovery key is shown once. ${ST.encryption_available?"":"<b>Protection needs Python 3.11 or later; this computer has Python "+E(ST.python)+".</b>"}</p>
<div class="grid2b"><label class="f">Protect with<select id="pd-kind"><option value="password">Password</option><option value="passphrase">Passphrase</option></select></label><label class="f">Password or passphrase (12 or more characters)<input id="pd-secret" type="password" autocomplete="new-password"></label></div><button onclick="protectDb()">Protect the database</button>`}</div>`;}
async function unlockDb(){try{const r=await api("/api/db/unlock",{secret:document.getElementById("ul-secret").value,kind:document.getElementById("ul-kind").value,recovery_key:document.getElementById("ul-rk").value});ST=r.state;header();nav();await render();}catch(e){toast(e.message);}}
async function protectDb(){try{const r=await api("/api/db/protect",{secret:document.getElementById("pd-secret").value,kind:document.getElementById("pd-kind").value});ST=r.state;await render();
 modal(`<h3>Recovery key</h3><p>Keep this recovery key somewhere safe and separate from the database. It unlocks OTRiskGRC if the password is lost. It is shown only now.</p><p class="kbd" id="rk">${E(r.recovery_key)}</p><button onclick="modal('')">I have saved it</button>`);}catch(e){toast(e.message);}}
function delProject(id,name){confirmBox(`Delete the project "${name}" and everything in it (hierarchy, risk assessment, program records, templates and exported files)? This cannot be undone.`,async()=>{try{const r=await api("/api/project/delete",{id});ST=r.state;await render();}catch(e){toast(e.message);}});}
async function createProject(){try{const r=await api("/api/project/create",{name:document.getElementById("np-name").value,label_scheme:document.getElementById("np-labels").value,custom_labels:document.getElementById("np-custom").value.split(",").map(x=>x.trim()).filter(Boolean),currency:document.getElementById("np-cur").value});ST=r.state;header();page="hierarchy";nav();await render();}catch(e){toast(e.message);}}
async function doOpen(b){try{const r=await api("/api/project/open",b);modal("");ST=r.state;header();page="dashboard";nav();await render();}catch(e){toast(e.message);}}
async function closeProject(){const r=await api("/api/project/close",{});ST=r.state;sel=null;header();nav();await render();}
// ---------- dashboard
R.dashboard=async()=>{const c=T.counts||{},o=T.tree[0];const card=(k,t)=>`<div class="card" onclick='go("hierarchy")'><div class="n">${c[k]||0}</div><div class="t">${t}</div></div>`;
 const r=o?T.rollup[o.id]:null;
 return `<h2>Dashboard</h2>${o?`<p class="muted">${E(o.name)}: the organization, its regions, sites, system types, systems under consideration, zones and conduits.</p>`:`<div class="panel"><b>Start here:</b> add your organization on the Hierarchy page, then its regions, sites, system types, systems under consideration (SuC), zones and conduits. <button onclick='go("hierarchy")'>Go to Hierarchy</button></div>`}
 <div class="cards" id="kpis">${card("organization","Organization")}${card("region","Regions")}${card("site","Sites")}${card("system_type","System types")}${card("suc","Systems under consideration")}${card("zone","Zones")}${card("conduit","Conduits")}${card("function","Functions")}${card("resource","Dependency resources")}<div class="card" onclick='go("dependencies")'><div class="n">${T.links.filter(l=>l.kind=="depends_on").length}</div><div class="t">Dependencies</div></div></div>
 <div class="panel" style="margin-top:14px" id="rollpanel"><h3>Organization risk roll-up</h3>${r&&r.count?`<p>Highest residual risk: <span class="badge b-${BN(r.band_r)}">${r.residual} ${BN(r.band_r)}</span> from <a style="cursor:pointer;text-decoration:underline" onclick='drill(${E(JSON.stringify(o.id))})'>${r.count} scored item(s)</a>.</p>`:`<p class="muted">Risk rolls up here once hazards and scenarios are assessed: each level shows the highest residual risk among everything linked below it, with counts.</p>`}</div>`;};
// ---------- hierarchy
const FIELDS={organization:[["description","Description","area"],["sector","Sector(s)"],["country","Headquarters country"]],region:[["description","Description","area"],["countries","Countries"],["currency","Currency for costs (optional; blank = inherit)","cur"]],
 site:[["description","Description","area"],["country","Country"],["location","Location"],["site_type","Site type"],["currency","Currency for costs (optional; blank = inherit)","cur"]],system_type:[["category","Category","sel:system_type_categories"],["description","Description","area"],["currency","Currency for costs (optional; blank = inherit)","cur"]],
 suc:[["description","Description","area"],["scope","Scope and assumptions","area"],["owner","Owner"],["assessment_stage","Assessment stage","sel:assessment_stages"],["currency","Currency for costs (optional; blank = inherit)","cur"]],zone:[["description","Description","area"]],conduit:[["conduit_kind","Conduit kind","sel:conduit_kinds"],["description","Description","area"]],
 function:[["kind","Function kind","sel:function_kinds"],["description","Description","area"]],resource:[["kind","Resource kind","sel:resource_kinds"],["description","Description","area"],["provider","Provider or owner"]]};
const TL=t=>M.node_types[t].label;
function childTypes(t){return M.structure_types.filter(c=>M.node_types[c].parents.includes(t));}
function treeHTML(nodes){return `<ul>${nodes.map(n=>{const r=T.rollup[n.id]||{};return `<li><div class="tn ${sel==n.id?"on":""}" data-id="${n.id}" onclick='pick(${E(JSON.stringify(n.id))})'><span class="ty">${n.type=="suc"?"SuC":E(TL(n.type))}</span><span>${E(n.name)}</span>${r.count?`<span class="badge b-${BN(r.band_r)}" title="highest residual risk: ${BN(r.band_r)}">${r.residual}</span>`:""}${n.functions.length?`<span class="muted" title="functions">&#9670;${n.functions.length}</span>`:""}</div>${n.children.length?treeHTML(n.children):""}</li>`;}).join("")}</ul>`;}
R.hierarchy=async()=>{if(!sel&&T.tree[0])sel=T.tree[0].id;return `<h2>Hierarchy</h2><p class="muted">Work top down: organization, regions, sites, system types, systems under consideration (SuC), then zones and conduits. Functions and the resources they depend on attach at any level.</p>
 <div class="grid2"><div class="panel tree" id="tree">${T.tree.length?treeHTML(T.tree):`<p class="muted">No organization yet.</p><button onclick='newNode("organization",null)'>Add the organization</button>`}</div><div id="editor">${sel?"<p class='muted'>Loading...</p>":"<div class='panel muted'>Select an item in the tree.</div>"}</div></div>`;};
R.hierarchy_after=()=>{if(sel)editor(sel);};
function pick(id){sel=id;document.querySelectorAll(".tn").forEach(x=>x.classList.toggle("on",x.dataset.id==id));editor(id);}
function fieldsHTML(t,a){return (FIELDS[t]||[]).map(([k,l,kind])=>kind=="cur"?`<label class="f">${l}<input id="fa-${k}" list="curlist" maxlength="3" value="${E(a[k]||"")}" placeholder="${E(ST.project.currency)}"></label>`:kind=="area"?`<label class="f">${l}<textarea id="fa-${k}">${E(a[k]||"")}</textarea></label>`:kind&&kind.startsWith("sel:")?`<label class="f">${l}<select id="fa-${k}"><option value=""></option>${(()=>{const src=M[kind.slice(4)];return Array.isArray(src)?src.map(v=>`<option ${a[k]==v?"selected":""}>${E(v)}</option>`).join(""):Object.entries(src).map(([v,t])=>`<option value="${v}" ${a[k]==v?"selected":""}>${E(t)}</option>`).join("");})()}</select></label>`:`<label class="f">${l}<input id="fa-${k}" value="${E(a[k]||"")}"></label>`).join("");}
function readAttrs(t){const a={};(FIELDS[t]||[]).forEach(([k,l,kind])=>{const el=document.getElementById("fa-"+k);if(el)a[k]=kind=="cur"?el.value.trim().toUpperCase():el.value;});return a;}
function newNode(type,parent){sel=null;const d=document.getElementById("editor");const fk="n"+Date.now();d.innerHTML=`<div class="panel" id="nodeform" data-as="nodeNew" data-as-args='${E(JSON.stringify([type,parent,fk]))}'><h3>New ${E(TL(type).toLowerCase())}</h3>${parent?`<p class="muted">Under: ${E(T.paths[parent])}</p>`:""}<label class="f">Name<input id="fa-name"></label>${fieldsHTML(type,{})}<div class="row"><button onclick='saveNew(${E(JSON.stringify(type))},${E(JSON.stringify(parent))})'>Save</button><button class="sec" onclick="render()">Cancel</button></div></div>`;document.getElementById("fa-name").focus();}
async function saveNew(type,parent){try{const r=await api("/api/node",{type,parent,name:document.getElementById("fa-name").value,attrs:readAttrs(type)});sel=["function","resource"].includes(type)?parent:r.id;toast("Saved",1);await render();}catch(e){toast(e.message);}}
async function editor(id){const d=document.getElementById("editor");let x;try{x=await api("/api/node?id="+encodeURIComponent(id));}catch(e){d.innerHTML=`<div class="panel">${E(e.message)}</div>`;return;}
 const n=x.node,t=n.type,ch=childTypes(t),fns=x.children.filter(c=>c.type=="function"),res=x.children.filter(c=>c.type=="resource");
 const out=x.links.filter(l=>l.kind=="depends_on"&&l.direction_from_here=="out"),inc=x.links.filter(l=>l.kind=="depends_on"&&l.direction_from_here=="in"),con=x.links.filter(l=>l.kind=="connects");
 const others=Object.entries(T.paths).filter(([k])=>k!=id).sort((a,b)=>a[1].localeCompare(b[1]));
 const ends=others.filter(([k])=>{const ty=(findNode(k)||{}).type;return ["zone","suc","system_type","site","region"].includes(ty);});
 d.innerHTML=`<div class="panel" id="nodeform" data-as="node" data-as-args='${E(JSON.stringify([id]))}'><div class="row"><h3 style="margin:0">${E(n.name)}</h3><span class="ty">${E(TL(t))}</span>${x.rollup.count?`<span class="badge b-${BN(x.rollup.band_r)}">${x.rollup.residual} ${BN(x.rollup.band_r)}</span><a class="muted" style="cursor:pointer;text-decoration:underline" onclick='drill(${E(JSON.stringify(id))})'>${x.rollup.count} scored item(s): drill down</a>`:""}</div><p class="muted">${E(x.path)}</p>
 <label class="f">Name<input id="fa-name" value="${E(n.name)}"></label>${fieldsHTML(t,n.attrs)}<div class="row"><button onclick='saveEdit(${E(JSON.stringify(id))})'>Save changes</button><button class="danger" onclick='delNode(${E(JSON.stringify(id))},${E(JSON.stringify(n.name))})'>Delete</button></div></div>
 ${typeof valuesPanel=="function"?valuesPanel(n,x.currency):""}
 ${ch.length?`<div class="panel" id="addchild"><h3>Add under ${E(n.name)}</h3><div class="row">${ch.map(c=>`<button class="sec" onclick='newNode("${c}",${E(JSON.stringify(id))})'>Add ${E(TL(c).toLowerCase())}</button>`).join("")}</div></div>`:""}
 ${t=="conduit"?`<div class="panel" id="conduitends"><h3>What this conduit connects</h3>${con.length?`<table>${con.map(l=>`<tr><td>${E(l.other_name)}</td><td><span class="ty">${E(TL(l.other_type))}</span></td><td><button class="sec" onclick='unlink("${l.id}")'>Remove</button></td></tr>`).join("")}</table>`:`<p class="muted">No endpoints yet. A conduit connects two or more zones, SuCs, system types, sites or regions, and its risk rolls up to every end.</p>`}
  <div class="row"><select id="ce-dst" style="flex:1">${ends.map(([k,p])=>`<option value="${k}">${E(p)}</option>`).join("")}</select><button onclick='addLink("connects",${E(JSON.stringify(id))},document.getElementById("ce-dst").value)'>Add endpoint</button></div></div>`:""}
 ${["organization","region","site","system_type","suc"].includes(t)?`<div class="panel" id="fnpanel"><h3>Functions at this level</h3>${fns.length?`<table>${fns.map(f=>`<tr><td><a href="#" onclick='pick(${E(JSON.stringify(f.id))});return false'>${E(f.name)}</a></td><td class="muted">${E(M.function_kinds[f.attrs.kind]||"")}</td></tr>`).join("")}</table>`:`<p class="muted">No functions yet. Record the mission, business, process and essential functions this level performs.</p>`}<button class="sec" onclick='newNode("function",${E(JSON.stringify(id))})'>Add function</button>
  <h3>Dependency resources at this level</h3>${res.length?`<table>${res.map(f=>`<tr><td><a href="#" onclick='pick(${E(JSON.stringify(f.id))});return false'>${E(f.name)}</a></td><td class="muted">${E(M.resource_kinds[f.attrs.kind]||"")}</td></tr>`).join("")}</table>`:`<p class="muted">No resources yet: processes, roles, suppliers, services, technologies, networks, utilities or data that functions rely on.</p>`}<button class="sec" onclick='newNode("resource",${E(JSON.stringify(id))})'>Add resource</button></div>`:""}
 ${t!="conduit"?`<div class="panel" id="deppanel"><h3>${E(n.name)} depends on</h3>${out.length?`<table>${out.map(l=>`<tr><td>${E(l.other_name)}</td><td class="muted">${E(l.attrs.direction||"")}</td><td class="muted">${E(l.attrs.note||"")}</td><td><button class="sec" onclick='unlink("${l.id}")'>Remove</button></td></tr>`).join("")}</table>`:`<p class="muted">Nothing recorded yet.</p>`}
  <div class="row"><select id="dep-dst" style="flex:1;min-width:200px">${others.map(([k,p])=>`<option value="${k}">${E(p)}</option>`).join("")}</select><select id="dep-dir"><option value="">Direction</option>${M.directions.map(d=>`<option>${d}</option>`).join("")}</select><input id="dep-note" placeholder="Note"><button onclick='addDep(${E(JSON.stringify(id))})'>Add dependency</button></div>
  ${inc.length?`<h3>Depended on by</h3><table>${inc.map(l=>`<tr><td>${E(l.other_name)}</td><td class="muted">${E(l.attrs.direction||"")}</td></tr>`).join("")}</table>`:""}</div>`:""}`;}
function findNode(id){let f=null;const walk=ns=>ns.forEach(n=>{if(n.id==id)f=n;walk(n.children);n.functions.forEach(x=>{if(x.id==id)f={...x,type:"function"};});n.resources.forEach(x=>{if(x.id==id)f={...x,type:"resource"};});});walk(T.tree);return f;}
async function saveEdit(id){const n=findNode(id);try{const cur=(await api("/api/node?id="+encodeURIComponent(id))).node;await api("/api/node",{id,name:document.getElementById("fa-name").value,attrs:{...cur.attrs,...readAttrs(n.type)},parent:cur.parent});toast("Saved",1);await render();}catch(e){toast(e.message);}}
function delNode(id,name){confirmBox(`Delete ${name}, everything under it, and every dependency that touches them?`,async()=>{try{await api("/api/node/delete",{id});sel=null;toast("Deleted",1);await render();}catch(e){toast(e.message);}});}
async function addLink(kind,src,dst){try{await api("/api/link",{kind,src,dst});toast("Added",1);T=await api("/api/tree");editor(src);}catch(e){toast(e.message);}}
async function addDep(src){try{await api("/api/link",{kind:"depends_on",src,dst:document.getElementById("dep-dst").value,direction:document.getElementById("dep-dir").value,note:document.getElementById("dep-note").value});toast("Added",1);T=await api("/api/tree");editor(src);}catch(e){toast(e.message);}}
async function unlink(lid){try{await api("/api/link/delete",{id:lid});T=await api("/api/tree");if(page=="hierarchy"&&sel)editor(sel);else render();}catch(e){toast(e.message);}}
// ---------- dependencies
R.dependencies=async()=>{const deps=T.links.filter(l=>l.kind=="depends_on"),cons=T.links.filter(l=>l.kind=="connects"),q=(filt.q||"").toLowerCase();
 const conduits={};cons.forEach(l=>(conduits[l.src]=conduits[l.src]||[]).push(l.dst));
 const rows=deps.filter(l=>!q||(T.paths[l.src]+" "+T.paths[l.dst]+" "+(l.attrs.note||"")).toLowerCase().includes(q));
 return `<h2>Dependencies</h2><p class="muted">Every recorded dependency across the organization, regions, sites, system types and SuCs, and every conduit with what it connects. Risk on what an item depends on rolls up to the item; a conduit's risk rolls up to every end.</p>
 <div class="row" style="margin-bottom:10px"><input placeholder="Search" value="${E(filt.q||"")}" onchange="filt.q=this.value;render()"></div>
 <div class="panel" id="deptable"><h3>Dependencies (${rows.length})</h3>${rows.length?`<table><tr><th>Item</th><th>Depends on</th><th>Direction</th><th>Note</th><th></th></tr>${rows.map(l=>`<tr><td>${E(T.paths[l.src])}</td><td>${E(T.paths[l.dst])}</td><td>${E(l.attrs.direction||"")}</td><td>${E(l.attrs.note||"")}</td><td><button class="sec" onclick='unlink("${l.id}")'>Remove</button></td></tr>`).join("")}</table>`:`<p class="muted">None yet. Add them from an item's page on the Hierarchy page.</p>`}</div>
 <div class="panel" id="contable"><h3>Conduits (${Object.keys(conduits).length})</h3>${Object.keys(conduits).length?`<table><tr><th>Conduit</th><th>Connects</th></tr>${Object.entries(conduits).map(([c,ds])=>`<tr><td>${E(T.paths[c])}</td><td>${ds.map(d=>`<span class="pill">${E(T.paths[d])}</span>`).join("")}</td></tr>`).join("")}</table>`:`<p class="muted">No conduit endpoints recorded yet.</p>`}</div>`;};
// ---------- settings
R.settings=async()=>{const p=ST.project,log=await api("/api/audit"),labels=p.labels||[];
 return `<h2>Settings</h2><div class="panel" id="projset" data-as="settings"><h3>Project</h3><label class="f">Project name<input id="ps-name" value="${E(p.name)}"></label>
 <label class="f">Project currency (optional cost tracking)<input id="ps-cur" list="curlist" maxlength="3" value="${E(p.currency||"USD")}"></label>
 <label class="f">Data classification labels<select id="ps-scheme">${Object.keys(ST.label_schemes).map(k=>`<option value="${k}" ${p.label_scheme==k?"selected":""}>${E(ST.label_scheme_names[k])}</option>`).join("")}</select></label>
 ${labels.length?`<label class="f">Project label<select id="ps-label"><option value="">None</option>${labels.map(l=>`<option ${p.label==l?"selected":""}>${E(l)}</option>`).join("")}</select></label>`:""}
 <button onclick="saveSettings()">Save settings</button><p class="muted">Stored in the OTRiskGRC database: ${E(ST.db_file)} &middot; ${p.encrypted?"Protected: encrypted with AES-256-GCM, opened in memory only.":"Not protected. To protect the database, close the project and use Database protection on the projects screen."}</p></div>
 <div class="panel" id="customlabels"><h3>Your own classification labels</h3><p class="muted">Added after the built-in labels of the chosen scheme, in order from least to most restricted. With the Custom scheme, only these labels are used. ${p.label_scheme=="off"?"<b>Labels are off: choose a scheme above to use them.</b>":""}</p>
 ${(p.custom_labels||[]).length?`<table>${p.custom_labels.map(l=>`<tr><td>${E(l)}</td><td><button class="sec" onclick='labelOp({move_label:${E(JSON.stringify(l))},direction:-1})'>Up</button> <button class="sec" onclick='labelOp({move_label:${E(JSON.stringify(l))},direction:1})'>Down</button> <button class="danger" onclick='labelOp({remove_label:${E(JSON.stringify(l))}})'>Remove</button></td></tr>`).join("")}</table>`:`<p class="muted">None added yet.</p>`}
 <div class="row"><input id="cl-new" placeholder="New label"><button onclick='labelOp({add_label:document.getElementById("cl-new").value})'>Add label</button></div></div>
 <div class="panel" id="auditlog"><h3>Audit log</h3><table><tr><th>Time</th><th>User</th><th>Action</th><th>Detail</th></tr>${log.map(a=>`<tr><td>${E(a.time.replace("T"," "))}</td><td>${E(a.actor)}</td><td>${E(a.action)}</td><td>${E(a.detail)}</td></tr>`).join("")}</table></div>`;};
async function labelOp(b){try{const r=await api("/api/project/settings",b);ST=r.state;header();toast("Saved",1);await render();}catch(e){toast(e.message);}}
async function saveSettings(){try{const b={project_name:document.getElementById("ps-name").value,label_scheme:document.getElementById("ps-scheme").value,currency:document.getElementById("ps-cur").value};const l=document.getElementById("ps-label");if(l&&b.label_scheme==ST.project.label_scheme)b.label=l.value;const r=await api("/api/project/settings",b);ST=r.state;header();toast("Saved",1);await render();}catch(e){toast(e.message);}}
// ---------- help
R.help=async()=>`<h2>Help</h2><div class="panel"><p>OTRiskGRC is a governance, risk and compliance assessment tool for ICS/OT/IoT cyber-physical systems. It never connects to, scans or reads from any system: everything comes from what assessors record.</p>
 <p><b>Start top down.</b> On the Hierarchy page add the organization, then regions, sites, system types, systems under consideration (SuC), zones and conduits. Record the mission, business, process and essential functions at each level and what they depend on.</p>
 <p><b>Keep files together.</b> OTRiskGRC.py, the launchers and the OTRiskGRC database (OTRiskGRC.db, or OTRiskGRC.db.enc when protected) stay in the same application folder. Every project is inside that one database.</p></div>`;
__RISK_UI__
__PROGRAM_UI__
__DIAGRAMS_UI__
__REPORTS_UI__
__OVERLAYS_UI__
__HELP_UI__
__AUTOSAVE_UI__
boot();
</script></body></html>"""

# ===============================================================================
# SECTION 6b: WEB INTERFACE - risk assessment wizard, risk register, library
# ===============================================================================

RISK_UI_JS = r"""
// ---------- risk assessment (ISA-TR84.00.09-2024 / CyberPHA terms; everything scored 1-5)
PAGES.splice(3,0,["wizard","Risk assessment"],["register","Risk register"],["poam","POA&M tracker"],["library","Library"]);
let FIN={project_currency:"USD",currencies:[],any:false},CUR="USD";
document.body.insertAdjacentHTML("beforeend",`<datalist id="curlist"></datalist>`);
async function finLoad(){try{FIN=await api("/api/finance");}catch(e){}return FIN;}
function curList(){const d=document.getElementById("curlist");if(d&&M&&M.currencies&&!d.options.length)d.innerHTML=Object.entries(M.currencies).map(([k,t])=>`<option value="${k}">${E(t)}</option>`).join("");}
const mset=(m,k,v)=>{if(v===""&&!(m&&m.basis))return null;m=m||{};m[k]=v;return m;};
const moneyIn=(m,expr,label,cur)=>`<label class="f">${label}<span class="row" style="gap:6px;flex-wrap:nowrap"><input type="number" min="0" step="0.01" style="flex:1" value="${m&&m.amount!=null?m.amount:""}" oninput="${expr}=mset(${expr},'amount',this.value)"><span class="kbd" title="Currency set for the project, or for the region, site, system type or SuC">${E(cur||CUR)}</span></span></label>`;
function money(v,c){if(v==null||v==="")return "";if(c=="__num")return String(Math.round(v*100)/100);try{return new Intl.NumberFormat("en-US",{style:"currency",currency:c||CUR,maximumFractionDigits:0}).format(v);}catch(e){return (c||"")+" "+Math.round(v).toLocaleString("en-US");}}
function cmoney(v,c){if(c=="__num")return String(Math.round(v*100)/100);try{return new Intl.NumberFormat("en-US",{style:"currency",currency:c||CUR,notation:"compact",maximumFractionDigits:1}).format(v);}catch(e){return Math.round(v)+"";}}
const mtxt=(m,c)=>m&&m.amount!=null?money(m.amount,c):"";
function bars(groups,series,h,cur,fixmax){h=h||240;const W0=Math.max(560,groups.length*series.length*26+groups.length*30+80),max=fixmax||Math.max(1,...groups.flatMap(g=>series.map(s=>g[s[0]]||0)));
 const gw=(W0-70)/Math.max(groups.length,1),bw=Math.min(26,(gw-16)/series.length);let g=`<svg viewBox="0 0 ${W0} ${h+60}" width="${W0}" class="chart" role="img">`;
 for(let i=0;i<=4;i++){const y=10+h-h*i/4;g+=`<line x1="60" x2="${W0}" y1="${y}" y2="${y}" class="gl"/><text x="56" y="${y+4}" text-anchor="end" class="ax">${E(cmoney(max*i/4,cur))}</text>`;}
 groups.forEach((gr,gi)=>{const x0=64+gi*gw+(gw-bw*series.length)/2;series.forEach((s,si)=>{const v=gr[s[0]]||0,bh=h*v/max;g+=`<rect x="${x0+si*bw}" y="${10+h-bh}" width="${bw-3}" height="${bh}" fill="${s[2]}" rx="2"><title>${E(gr.label)}: ${E(s[1])} ${E(money(v,cur))}</title></rect>`;});
  g+=`<text x="${64+gi*gw+gw/2}" y="${h+28}" text-anchor="middle" class="ax">${E(String(gr.label).slice(0,24))}</text>`;});
 return g+`</svg><div class="row">${series.map(s=>`<span class="lg"><i style="background:${s[2]}"></i>${E(s[1])}</span>`).join("")}</div>`;}
const FSER=[["exposure","Estimated loss exposure","#b3261e"],["mitigation_in_place","Mitigations in place","#2e7d32"],["poam_budget","POA&M budget","#1f5fae"],["poam_actual","POA&M actual","#d1600f"]];
function finPanel(F){if(!F.any)return "";return `<div class="panel" id="finpanel"><h3>Costs</h3><p class="muted">Optional cost tracking. Totals are kept for each currency in use and are never converted between currencies.</p>${F.currencies.map(f=>finCur(f)).join("")}</div>`;}
function finCur(f){const t=f.totals,c=f.currency,risk=FSER.some(s=>t[s[0]]);return `<div class="fincur"><h3>${E(c)} ${E(M.currencies[c]||"")}</h3>
 ${risk?`<div class="cards">${FSER.map(s=>`<div class="card"><div class="n" style="font-size:20px">${E(money(t[s[0]],c))}</div><div class="t">${E(s[1])}</div></div>`).join("")}<div class="card"><div class="n" style="font-size:20px">${E(money(t.poam_open_budget,c))}</div><div class="t">Open POA&amp;M budget</div></div></div>
 ${f.by_site.length?`<h3>By site</h3>${bars(f.by_site.map(x=>({...x,label:x.name})),FSER,240,c)}`:""}
 ${f.by_month.length?`<h3>POA&amp;M budget vs actual by due month</h3>${bars(f.by_month.map(x=>({...x,label:x.month})),[["budget","Budget","#1f5fae"],["actual","Actual","#d1600f"]],200,c)}`:""}
 ${f.by_suc.length?`<details><summary>By system under consideration</summary><table><tr><th>SuC</th>${FSER.map(s=>`<th>${E(s[1])}</th>`).join("")}<th>Open POA&amp;M budget</th></tr>${f.by_suc.map(x=>`<tr><td>${E(x.name)}</td>${FSER.map(s=>`<td class="nw">${E(money(x[s[0]],c))}</td>`).join("")}<td class="nw">${E(money(x.poam_open_budget,c))}</td></tr>`).join("")}</table></details>`:""}`:""}
 ${compareSection(f)}${valuesSection(f)}</div>`;}
let CMPB={};
function compareSection(f){const rows=f.compare||[],c=f.currency;if(!rows.length)return "";
 const counts={};rows.forEach(r=>Object.keys(r.values).forEach(k=>counts[k]=(counts[k]||0)+1));const bases=Object.keys(M.value_bases).filter(k=>counts[k]);
 const b=CMPB[c]&&bases.includes(CMPB[c])?CMPB[c]:bases.sort((x,y)=>counts[y]-counts[x])[0];const rs=rows.filter(r=>r.values[b]);
 const ser=[["value",M.value_bases[b],"#6b7280"],...FSER];
 return `<h3>Value vs risk costs</h3><p class="muted">Each item with a recorded value, next to the costs that roll up to it: hazards, consequences and impacts below it or affecting its functions (estimated loss exposure), and the safeguards, security measures and POA&amp;M items on those paths. Only ${E(c)} amounts are compared here.</p>
 <label class="f" style="max-width:340px">Compare against<select onchange='CMPB["${c}"]=this.value;render()'>${bases.map(k=>`<option value="${k}" ${k==b?"selected":""}>${E(M.value_bases[k])}</option>`).join("")}</select></label>
 ${rs.length?bars(rs.map(r=>({label:r.path.split(" / ").pop(),value:r.values[b],exposure:r.exposure,mitigation_in_place:r.mitigation_in_place,poam_budget:r.poam_budget,poam_actual:r.poam_actual})),ser,240,c):""}
 <div style="overflow:auto"><table><tr><th>Item</th><th>Recorded values</th>${FSER.map(s=>`<th>${E(s[1])}</th>`).join("")}<th>Exposure as % of ${E(M.value_bases[b].toLowerCase())}</th></tr>
 ${rows.map(r=>`<tr><td>${E(r.path)} <span class="ty">${E(TL(r.type))}</span></td><td>${Object.entries(r.values).map(([k,v])=>`${E(M.value_bases[k])}: <span class="nw">${E(money(v,c))}</span>`).join("<br>")}</td>${FSER.map(s=>`<td class="nw">${E(money(r[s[0]],c))}</td>`).join("")}<td class="nw">${r.values[b]?(100*r.exposure/r.values[b]).toFixed(1)+"%":"-"}</td></tr>${Object.keys(r.other_currencies).length?`<tr><td></td><td colspan="${FSER.length+2}" class="muted">Also reaching this item, in other currencies (not compared): ${Object.entries(r.other_currencies).map(([oc,d])=>`${E(oc)}: `+FSER.filter(s=>d[s[0]]).map(s=>`${E(s[1])} ${E(money(d[s[0]],oc))}`).join(", ")).join("; ")}</td></tr>`:""}`).join("")}</table></div>`;}
const STEPS=["SuC and risk criteria","Mission, business and essential functions","Major hazards and hazardous events","Consequences, impacts and HCEs","Cyber causes","Safeguards","Unmitigated risk","Security measures and residual risk","Risk resolution","Diagrams and review"];
let W={suc:null,step:1,hz:null,sc:null,X:null,h:null,s:null,lib:null};
const clone=o=>JSON.parse(JSON.stringify(o));
const rank=(l,s)=>(l&&s)?M.matrix[l][s]:0;
const sevOpts=(v,blank)=>(blank?`<option value="0">-</option>`:"")+[1,2,3,4,5].map(i=>`<option value="${i}" ${v==i?"selected":""}>${i} ${E(M.severity_names[i])}</option>`).join("");
const likOpts=v=>`<option value="0">-</option>`+[1,2,3,4,5].map(i=>`<option value="${i}" ${v==i?"selected":""}>${i} ${E(M.likelihood_names[i])}</option>`).join("");
const scoreBadge=(sc,b)=>sc?`<span class="badge b-${BN(b)}">${sc} ${BN(b)}</span>`:`<span class="muted">not scored</span>`;
function heat(grid,title){let h=`<div><b>${E(title)}</b><table class="heat"><tr><th>Likelihood \\ Severity</th>${[1,2,3,4,5].map(s=>`<th>${s}</th>`).join("")}</tr>`;
 for(let l=5;l>=1;l--){h+=`<tr><th>${l} ${E(M.likelihood_names[l])}</th>`+[1,2,3,4,5].map(s=>{const n=(grid[l]||{})[s]||0;return `<td class="hc b-${BN(M.matrix[l][s])}" title="${l} x ${s} = ${l*s}, ${BN(M.matrix[l][s])}">${n||""}</td>`;}).join("")+"</tr>";}
 return h+`</table></div>`;}
async function libLoad(){W.lib=await api("/api/library");return W.lib;}
async function drill(id){try{const r=await api("/api/rollup/items?id="+encodeURIComponent(id));
 modal(`<h3>Drill down: ${E(r.path)}</h3><p class="muted">${r.rollup.count} scored item(s) reach this level. Highest residual: ${scoreBadge(r.rollup.residual,r.rollup.band_r)}</p><div style="max-height:55vh;overflow:auto"><table><tr><th>SuC</th><th>Hazard</th><th>Cause</th><th>Unmitigated</th><th>Residual</th><th>Status</th></tr>${r.items.map(i=>`<tr style="cursor:pointer" onclick='modal("");openScenario(${E(JSON.stringify(i.suc))},${E(JSON.stringify(i.id))})'><td>${E(i.suc_path)}</td><td>${E(i.hazard)}</td><td>${E(i.cause)}</td><td>${scoreBadge(i.unmitigated,i.band_u)}</td><td>${scoreBadge(i.residual,i.band_r)}</td><td>${E(i.status)}</td></tr>`).join("")}</table></div><div class="row" style="margin-top:10px"><button class="sec" onclick="modal('')">Close</button></div>`);}catch(e){toast(e.message);}}
async function openScenario(suc,sid){W.suc=suc;await wload();const sc=W.X.scenarios.find(x=>x.id==sid);if(sc){W.hz=sc.hazard;W.h=null;W.sc=sid;W.s=null;}W.step=7;go("wizard");}
// dashboard: add heat maps and top risks
const _dash=R.dashboard;R.dashboard=async()=>{const h=await _dash();let s;try{s=await api("/api/risk/summary");await libLoad();await finLoad();}catch(e){return h;}
 return h+`<div class="panel" id="riskpanel"><h3>Risk: unmitigated vs residual</h3><p class="muted">${s.count} scenario(s); ${s.scored_r} with residual risk; ${s.not_tolerable} not tolerable; ${s.awaiting_approval} awaiting approval; <a style="cursor:pointer;text-decoration:underline" onclick='go("poam")'>${s.open_poam} open POA&amp;M item(s)</a>; ${s.hce_analyzed} of ${s.hce_total} high-consequence events (HCE) analyzed.</p>
 <div class="row" style="align-items:flex-start;gap:24px">${heat(s.heat_u,"Unmitigated risk")}${heat(s.heat_r,"Residual risk")}${heat(s.heat_t,"Target residual (after POA&M)")}</div>
 ${s.top.length?`<h3>Highest risks</h3><table><tr><th>Hazard</th><th>Cause</th><th>Unmitigated</th><th>Residual</th><th>Status</th></tr>${s.top.map(t=>`<tr style="cursor:pointer" onclick='openScenario(${E(JSON.stringify(t.suc))},${E(JSON.stringify(t.id))})'><td>${E(t.hazard)}</td><td>${E(t.cause)}</td><td>${scoreBadge(t.unmitigated,t.band_u)}</td><td>${scoreBadge(t.residual,t.band_r)}</td><td>${E(t.status)}</td></tr>`).join("")}</table>`:""}
 ${Object.keys(s.by_impact).length?`<h3>Scenarios by impact type</h3><p>${Object.entries(s.by_impact).sort((a,b)=>b[1]-a[1]).map(([k,n])=>`<span class="pill">${E(k)} ${E((M.impact_types[k]||(W.lib&&W.lib.impacts[k]||{}).name)||"")}: ${n}</span>`).join("")}</p>`:""}</div>${finPanel(FIN)}`;};
// ---------- wizard
async function wload(){if(!W.suc)return;W.X=await api("/api/risk/suc?id="+encodeURIComponent(W.suc));CUR=W.X.currency;if(!W.lib)await libLoad();
 try{const org=(T.tree[0]||{}).id;const g=org?(await api("/api/records?kind=gov&scope="+encodeURIComponent(org))).main:null;W.approvers=(g&&g.approvals||[]).filter(a=>a.approver);}catch(e){W.approvers=[];}}
function sucList(){const out=[];const walk=ns=>ns.forEach(n=>{if(n.type=="suc")out.push(n);walk(n.children);});walk(T.tree);return out;}
R.wizard=async()=>{const sucs=sucList();if(!sucs.length)return `<h2>Risk assessment</h2><div class="panel">Add a system under consideration (SuC) on the Hierarchy page first. <button onclick='go("hierarchy")'>Go to Hierarchy</button></div>`;
 if(!W.suc||!sucs.find(x=>x.id==W.suc)){W.suc=sucs[0].id;W.hz=W.sc=null;W.h=W.s=null;}
 await wload();const X=W.X;
 if(W.hz&&!X.hazards.find(h=>h.id==W.hz)){W.hz=null;W.h=null;}if(W.sc&&!X.scenarios.find(s=>s.id==W.sc)){W.sc=null;W.s=null;}
 if(!W.hz&&X.hazards.length)W.hz=X.hazards[0].id;
 if(W.hz&&(!W.h||W.h.id!=W.hz)){const h=X.hazards.find(x=>x.id==W.hz);W.h=h?clone({id:h.id,...h.data}):null;}
 const hs=X.scenarios.filter(s=>s.hazard==W.hz);if(W.sc&&!hs.find(s=>s.id==W.sc)){W.sc=null;W.s=null;}if(!W.sc&&hs.length)W.sc=hs[0].id;
 if(W.sc&&(!W.s||W.s.id!=W.sc)){const s=X.scenarios.find(x=>x.id==W.sc);W.s=s?clone({id:s.id,...s.data}):null;}
 return `<h2>Risk assessment</h2><div class="row"><label class="f" style="min-width:320px">System under consideration (SuC)<select onchange='W.suc=this.value;W.hz=W.sc=null;W.h=W.s=null;render()'>${sucs.map(s=>`<option value="${s.id}" ${s.id==W.suc?"selected":""}>${E(T.paths[s.id])}</option>`).join("")}</select></label><span class="pill">Stage: ${E(M.assessment_stages[X.stage]||X.stage)}</span></div>
 <div class="steps">${STEPS.map((t,i)=>`<a class="${W.step==i+1?"on":""}" onclick='W.step=${i+1};render()'><b>${i+1}</b> ${E(t)}</a>`).join("")}</div>
 <div id="wstep" data-as="wiz">${STEP[W.step]()}</div><div class="row">${W.step>1?`<button class="sec" onclick='W.step--;render()'>Back</button>`:""}${W.step<10?`<button class="sec" onclick='W.step++;render()'>Next: ${E(STEPS[W.step])}</button>`:""}</div>`;};
const STEP={};
function hzPicker(){const X=W.X;if(!X.hazards.length)return `<div class="panel">Add a major hazard in step 3 first. <button onclick='W.step=3;render()'>Go to step 3</button></div>`;
 return `<label class="f">Major hazard or hazardous event<select onchange='W.hz=this.value;W.h=null;W.sc=null;W.s=null;render()'>${X.hazards.map(h=>`<option value="${h.id}" ${h.id==W.hz?"selected":""}>${E(h.data.name)}</option>`).join("")}</select></label>`;}
function scPicker(){const hs=W.X.scenarios.filter(s=>s.hazard==W.hz);if(!hs.length)return `<div class="panel">Add a cyber cause (scenario) for this hazard in step 5 first. <button onclick='W.step=5;render()'>Go to step 5</button></div>`;
 return `<label class="f">Cyber cause (scenario)<select onchange='W.sc=this.value;W.s=null;render()'>${hs.map(s=>`<option value="${s.id}" ${s.id==W.sc?"selected":""}>${E(s.data.cause||s.data.cyber_node||s.id)}${s.score&&s.score.residual?" (residual "+s.score.residual+")":""}</option>`).join("")}</select></label>`;}
// 1. SuC and risk criteria
STEP[1]=()=>{const X=W.X,c=X.criteria,a=X.suc.attrs;
 return `<div class="panel"><h3>System under consideration</h3><p class="muted">${E(X.path)}</p><div class="grid2b">
 <label class="f">Assessment stage<select id="w-stage">${Object.entries(M.assessment_stages).map(([k,t])=>`<option value="${k}" ${X.stage==k?"selected":""}>${E(t)}</option>`).join("")}</select></label>
 <label class="f">PHA or HAZOP study this assessment draws on<input id="w-pha" value="${E(a.pha_study||"")}"></label></div>
 <label class="f">SuC boundary, scope and assumptions<textarea id="w-scope">${E(a.scope||"")}</textarea></label>
 <p class="muted">Initial assessment: likelihood is held at its highest value (5) so the result shows the worst case. Detailed assessment: likelihood is scored for each cyber cause.</p><button onclick="saveSuc()">Save SuC</button></div>
 <div class="panel"><h3>Risk criteria</h3><p class="muted">Reuse the organization's PHA risk criteria. Severity and likelihood are scored 1 to 5; risk = worst severity x likelihood (1 to 25), banded by the matrix below.</p>
 <label class="f" style="max-width:320px">Tolerable risk: residual risk at or below<select id="w-tol">${[1,2,3,4].map(b=>`<option value="${b}" ${c.tolerable_band==b?"selected":""}>${BN(b)}</option>`).join("")}</select></label>
 <div style="overflow:auto"><table><tr><th>Score</th>${Object.entries(M.consequence_categories).map(([k,t])=>`<th>${E(t)}</th>`).join("")}<th>Likelihood</th></tr>
 ${[0,1,2,3,4].map(i=>`<tr><th>${i+1} ${E(M.severity_names[i+1])}</th>${Object.keys(M.consequence_categories).map(k=>`<td><textarea class="crit" data-cat="${k}" data-i="${i}">${E(c.severity[k][i])}</textarea></td>`).join("")}<td><textarea class="crit" data-cat="_lik" data-i="${i}">${E(c.likelihood[i])}</textarea></td></tr>`).join("")}</table></div>
 <button onclick="saveCriteria()">Save risk criteria</button></div>
 <div class="panel">${heat({},"Risk matrix (bands)")}</div>`;};
async function saveSuc(){const n=W.X.suc;try{await api("/api/node",{id:n.id,parent:n.parent,name:n.name,attrs:{...n.attrs,assessment_stage:document.getElementById("w-stage").value,pha_study:document.getElementById("w-pha").value,scope:document.getElementById("w-scope").value}});toast("Saved",1);await render();}catch(e){toast(e.message);}}
async function saveCriteria(){const sev={},lik=[];document.querySelectorAll("textarea.crit").forEach(t=>{const k=t.dataset.cat,i=+t.dataset.i;if(k=="_lik")lik[i]=t.value;else (sev[k]=sev[k]||[])[i]=t.value;});
 try{await api("/api/risk/criteria",{tolerable_band:+document.getElementById("w-tol").value,severity:sev,likelihood:lik});toast("Saved",1);await render();}catch(e){toast(e.message);}}
// 2. functions
STEP[2]=()=>{const X=W.X;return `<div class="panel"><h3>Functions this SuC supports</h3><p class="muted">Mission, business, process and essential functions recorded at this SuC and the levels above it. Consequences in step 4 link to them, so risk rolls up to the functions it threatens.</p>
 ${X.functions_local.length?`<table><tr><th>Function</th><th>Kind</th><th>Where</th></tr>${X.functions_local.map(f=>`<tr><td>${E(f.name)}</td><td>${E(M.function_kinds[f.kind]||f.kind)}</td><td class="muted">${E(f.path)}</td></tr>`).join("")}</table>`:`<p class="muted">No functions recorded yet.</p>`}
 <h3>Add a function to this SuC</h3><div class="row"><input id="wf-name" placeholder="Function name" style="min-width:280px"><select id="wf-kind">${Object.entries(M.function_kinds).map(([k,t])=>`<option value="${k}">${E(t)}</option>`).join("")}</select><button onclick="addFn()">Add function</button></div></div>
 <div class="panel"><h3>Dependencies</h3>${X.dependencies.length?`<table><tr><th>Direction</th><th>With</th><th>Note</th></tr>${X.dependencies.map(d=>`<tr><td>${d.out?"This SuC depends on":"Depends on this SuC"}</td><td>${E(d.other_name)}</td><td>${E((d.attrs||{}).note||"")}</td></tr>`).join("")}</table>`:`<p class="muted">No dependencies recorded for this SuC.</p>`}<button class="sec" onclick='sel=W.suc;go("hierarchy")'>Edit in Hierarchy</button></div>`;};
async function addFn(){try{await api("/api/node",{type:"function",parent:W.suc,name:document.getElementById("wf-name").value,attrs:{kind:document.getElementById("wf-kind").value}});toast("Added",1);T=await api("/api/tree");await render();}catch(e){toast(e.message);}}
// 3. hazards
function libHazOpts(){const L=W.lib;return `<option value="">Start blank</option><optgroup label="Process deviations (built in)">${L.builtin.hazards.filter(h=>h.kind=="deviation").map(h=>`<option value="${h.id}">${E(h.name)}</option>`).join("")}</optgroup>
 <optgroup label="Public incident examples (built in, cited)">${L.builtin.hazards.filter(h=>h.kind=="example").map(h=>`<option value="${h.id}">${E(h.name)}</option>`).join("")}</optgroup>
 ${L.custom.hazards.length?`<optgroup label="Your own hazards">${L.custom.hazards.map(h=>`<option value="${h.id}">${E(h.name)} (score ${h.severity})</option>`).join("")}</optgroup>`:""}`;}
STEP[3]=()=>{const X=W.X,h=W.h;
 return `<div class="panel"><h3>Major hazards and hazardous events</h3><p class="muted">Start from the site's existing PHA or HAZOP: record the major hazards and the hazardous events that could follow. Pick from the library or add your own; your own entries are added on the Library page and keep their 1 to 5 score.</p>
 <div class="row">${X.hazards.map(x=>`<a class="pill" style="cursor:pointer;${x.id==W.hz?"outline:1px solid var(--accent)":""}" onclick='W.hz=${E(JSON.stringify(x.id))};W.h=null;W.sc=null;W.s=null;render()'>${E(x.data.name)}</a>`).join("")}<button class="sec" onclick="newHazard()">New hazard</button></div></div>
 ${h?hazardForm(h):""}`;};
function newHazard(){W.hz="__new";W.h={id:"",name:"",consequences:[]};W.sc=null;W.s=null;document.getElementById("wstep").innerHTML=STEP[3]();}
function hazardForm(h){return `<div class="panel" id="hzform"><h3>${h.id?"Edit hazard":"New hazard"}</h3>
 <label class="f">Start from the library<select onchange="fromLib(this.value)">${libHazOpts()}</select></label>
 <label class="f">Major hazard or hazardous event<input value="${E(h.name)}" oninput="W.h.name=this.value"></label>
 <div class="grid2b"><label class="f">Process deviation<input list="devlist" value="${E(h.deviation||"")}" oninput="W.h.deviation=this.value"><datalist id="devlist">${M.library.deviations.map(d=>`<option value="${E(d)}">`).join("")}</datalist></label>
 <label class="f">PHA or HAZOP node / reference<input value="${E(h.pha_ref||"")}" oninput="W.h.pha_ref=this.value"></label></div>
 <label class="f">Hazardous event<textarea oninput="W.h.event=this.value">${E(h.event||"")}</textarea></label>
 <label class="f">Description<textarea oninput="W.h.description=this.value">${E(h.description||"")}</textarea></label>
 <label class="f" style="max-width:320px">Hazard severity (1 to 5, optional; counts toward worst severity)<select onchange="W.h.severity=+this.value">${sevOpts(h.severity,true)}</select></label>
 <div style="max-width:420px">${moneyIn(h.cost,"W.h.cost","Estimated cost if the hazardous event occurs (optional)")}</div>
 <div class="row"><button onclick="saveHazard()">Save hazard</button>${h.id?`<button class="danger" onclick="delHazard()">Delete hazard</button>`:""}</div></div>`;}
function fromLib(id){if(!id)return;const L=W.lib,b=L.builtin.hazards.find(x=>x.id==id),c=L.custom.hazards.find(x=>x.id==id),h=W.h;
 if(c){h.name=c.name;h.deviation=c.deviation||"";h.description=c.description||"";h.severity=c.severity;h.library_ref=c.id;}
 else if(b&&b.kind=="deviation"){h.deviation=b.name;if(!h.name)h.name=b.name;h.library_ref=b.id;}
 else if(b){h.name=b.name;h.deviation=b.deviation;h.library_ref=b.id;h.description="Sources: "+b.sources.map(s=>M.library.sources[s].title).join("; ");
  if(!h.consequences.length)h.consequences.push({id:"c"+Date.now(),text:"",category:b.category,severity:0,scope:"",hce:false,impact_types:b.impacts.slice(),impact_scores:{},functions:[]});}
 document.getElementById("wstep").innerHTML=STEP[3]();}
async function saveHazard(){try{const h=W.h;const r=await api("/api/risk/hazard",{id:h.id||undefined,suc:W.suc,data:h});W.hz=r.id;W.h=null;toast("Saved",1);T=await api("/api/tree");await render();}catch(e){toast(e.message);}}
function delHazard(){confirmBox("Delete this hazard, its consequences and all its cyber causes (scenarios)?",async()=>{try{await api("/api/risk/hazard/delete",{id:W.h.id});W.hz=null;W.h=null;T=await api("/api/tree");toast("Deleted",1);await render();}catch(e){toast(e.message);}});}
// 4. consequences, impacts, HCEs
STEP[4]=()=>{const p=hzPicker();if(!W.h||!W.h.id)return p;const h=W.h,L=W.lib,imps=L.impacts,fns=W.X.functions;
 return p+`<div class="panel"><h3>Consequences, impacts and high-consequence events (HCE)</h3><p class="muted">Score each consequence 1 to 5 against the risk criteria. Tick the impact types it involves and score them too: the worst score across the hazard, its consequences and impacts is the severity used for risk. Mark HCEs (CCE phase 1).</p>
 ${h.consequences.map((c,i)=>`<div class="panel" style="background:var(--bg)"><div class="row"><b>Consequence ${i+1}</b>${c.hce?`<span class="badge b-Critical">HCE</span>`:""}<button class="danger" style="margin-left:auto" onclick="W.h.consequences.splice(${i},1);rs()">Remove</button></div>
 ${L.custom.consequences.length?`<label class="f">From your library<select onchange="conFromLib(${i},this.value)"><option value=""></option>${L.custom.consequences.map(x=>`<option value="${x.id}">${E(x.name)} (score ${x.severity})</option>`).join("")}</select></label>`:""}
 <label class="f">Consequence<textarea oninput="W.h.consequences[${i}].text=this.value">${E(c.text)}</textarea></label>
 <div class="grid3"><label class="f">Category<select onchange="W.h.consequences[${i}].category=this.value;rs()"><option value=""></option>${Object.entries(M.consequence_categories).map(([k,t])=>`<option value="${k}" ${c.category==k?"selected":""}>${E(t)}</option>`).join("")}</select></label>
 <label class="f">Severity (1 to 5)<select title="${c.category?E(W.X.criteria.severity[c.category].map((d,j)=>(j+1)+": "+d).join("\n")):""}" onchange="W.h.consequences[${i}].severity=+this.value">${sevOpts(c.severity,true)}</select></label>
 <label class="f">Who is affected<select onchange="W.h.consequences[${i}].scope=this.value"><option value=""></option>${Object.entries(M.consequence_scopes).map(([k,t])=>`<option value="${k}" ${c.scope==k?"selected":""}>${E(t)}</option>`).join("")}</select></label></div>
 <div style="max-width:420px">${moneyIn(c.cost,`W.h.consequences[${i}].cost`,"Estimated cost of this consequence (optional)")}</div>
 <label class="row" style="margin-bottom:8px"><input type="checkbox" ${c.hce?"checked":""} onchange="W.h.consequences[${i}].hce=this.checked;rs()"> High-consequence event (HCE)</label>
 <b>Impact types</b> <span class="muted">(ATT&amp;CK for ICS Impact techniques, then your own)</span><div class="imps">${Object.entries(imps).map(([k,v])=>{const on=c.impact_types.includes(k);return `<div class="imp ${on?"on":""}"><label><input type="checkbox" ${on?"checked":""} onchange="togImp(${i},'${k}',this.checked)"> ${v.builtin?E(k)+" ":""}${E(v.name)}${v.builtin?"":" <i class='muted'>(yours)</i>"}</label>${on?`<select onchange="W.h.consequences[${i}].impact_scores['${k}']=+this.value">${sevOpts((c.impact_scores||{})[k],true)}</select>`:""}</div>`;}).join("")}</div>
 ${c.impact_types.length?`<details style="margin-top:6px"><summary>Impact costs (optional)</summary><div class="grid3">${c.impact_types.map(k=>moneyIn((c.impact_costs||{})[k],`W.h.consequences[${i}].impact_costs['${k}']`,E((M.impact_types[k]?k+" ":"")+(imps[k]?imps[k].name:k)))).join("")}</div></details>`:""}
 <label class="f" style="margin-top:8px">Functions affected<select multiple size="4" onchange="W.h.consequences[${i}].functions=[...this.selectedOptions].map(o=>o.value)">${fns.map(f=>`<option value="${f.id}" ${c.functions.includes(f.id)?"selected":""}>${E(f.path)}</option>`).join("")}</select></label></div>`).join("")}
 <div class="row"><button class="sec" onclick='W.h.consequences.push({id:"c"+Date.now(),text:"",category:"",severity:0,scope:"",hce:false,impact_types:[],impact_scores:{},impact_costs:{},functions:[]});rs()'>Add consequence</button><button onclick="saveHazard()">Save consequences</button></div></div>`;};
const rs=()=>{document.getElementById("wstep").innerHTML=STEP[W.step]();if(typeof fillDiagrams=="function")fillDiagrams();};
function togImp(i,k,on){const c=W.h.consequences[i];c.impact_scores=c.impact_scores||{};c.impact_costs=c.impact_costs||{};if(on){if(!c.impact_types.includes(k))c.impact_types.push(k);const d=W.lib.impacts[k];if(d&&d.severity&&!c.impact_scores[k])c.impact_scores[k]=d.severity;}else{c.impact_types=c.impact_types.filter(x=>x!=k);delete c.impact_scores[k];delete c.impact_costs[k];}rs();}
function conFromLib(i,id){const x=W.lib.custom.consequences.find(y=>y.id==id);if(!x)return;const c=W.h.consequences[i];c.text=x.name+(x.description?": "+x.description:"");c.category=x.category||c.category;c.severity=x.severity;c.library_ref=x.id;rs();}
// 5-9: scenario
function newScenario(){W.sc="__new";W.s={id:"",zone:"",cyber_node:"",threat:"",threat_vector:"",cause:"",inject:"",cause_hackable:true,safeguards:[],likelihood_u:0,measures:[],sl_t:"",spr_t:"",likelihood_r:0,residual_severity:{},resolution:{status:"Open"}};rs();}
async function saveScenario(){try{const s=W.s;const r=await api("/api/risk/scenario",{id:s.id||undefined,hazard:W.hz,data:s});W.sc=r.id;W.s=null;toast("Saved",1);T=await api("/api/tree");await render();}catch(e){toast(e.message);}}
function delScenario(){confirmBox("Delete this cyber cause (scenario) and its scores?",async()=>{try{await api("/api/risk/scenario/delete",{id:W.s.id});W.sc=null;W.s=null;T=await api("/api/tree");toast("Deleted",1);await render();}catch(e){toast(e.message);}});}
const locOpts=v=>`<option value="">Whole SuC</option><optgroup label="Zones">${W.X.zones.map(z=>`<option value="${z.id}" ${v==z.id?"selected":""}>${E(z.name)}</option>`).join("")}</optgroup><optgroup label="Conduits">${W.X.conduits.map(z=>`<option value="${z.id}" ${v==z.id?"selected":""}>${E(z.name)}</option>`).join("")}</optgroup>`;
const scSave=()=>`<div class="row"><button onclick="saveScenario()">Save</button>${W.s&&W.s.id?`<button class="danger" onclick="delScenario()">Delete scenario</button>`:""}</div>`;
function curScore(){const sc=W.X.scenarios.find(x=>x.id==W.sc);return sc&&sc.score;}
STEP[5]=()=>{const p=hzPicker();if(!W.h||!W.h.id)return p;const hs=W.X.scenarios.filter(s=>s.hazard==W.hz),s=W.s;
 return p+`<div class="panel"><h3>Cyber causes</h3><p class="muted">For each way the hazardous event could be caused by cyber means, record the cyber node, threat, threat vector and cause, and whether the cause is hackable. Each one is a scenario scored in steps 7 and 8.</p>
 <div class="row">${hs.map(x=>`<a class="pill" style="cursor:pointer;${x.id==W.sc?"outline:1px solid var(--accent)":""}" onclick='W.sc=${E(JSON.stringify(x.id))};W.s=null;render()'>${E(x.data.cause||x.data.cyber_node||x.id)}</a>`).join("")}<button class="sec" onclick="newScenario()">New cyber cause</button></div></div>
 ${s?`<div class="panel"><div class="grid2b"><label class="f">Location (zone or conduit)<select onchange="W.s.zone=this.value">${locOpts(s.zone)}</select></label>
 <label class="f">Cyber node<input value="${E(s.cyber_node)}" oninput="W.s.cyber_node=this.value" placeholder="for example BPCS controller, SIS engineering workstation"></label>
 <label class="f">Threat<input value="${E(s.threat)}" oninput="W.s.threat=this.value"></label><label class="f">Threat vector<input value="${E(s.threat_vector)}" oninput="W.s.threat_vector=this.value"></label></div>
 <label class="f">Cyber inject (library)<select onchange="injPick(this.value)"><option value=""></option>${M.library.injects.map(j=>`<option value="${j.id}" ${s.inject==j.id?"selected":""}>${E(j.id+" "+j.name)}</option>`).join("")}</select></label>
 <label class="f">Cause<textarea oninput="W.s.cause=this.value">${E(s.cause)}</textarea></label>
 <label class="row"><input type="checkbox" ${s.cause_hackable?"checked":""} onchange="W.s.cause_hackable=this.checked"> Cause is hackable</label>${scSave()}</div>`:""}`;};
function injPick(id){W.s.inject=id;const j=M.library.injects.find(x=>x.id==id);if(j&&!W.s.cause)W.s.cause=j.name;rs();}
function mitRows(lst,label){const s=W.s,L=W.lib,libm=L.custom.mitigations.filter(m=>m.mitigation_kind==(lst=="safeguards"?"safeguard":"measure"));
 return s[lst].map((g,i)=>`<div class="panel" style="background:var(--bg)"><div class="row"><b>${label} ${i+1}</b>${g.status&&g.status!="In place"?`<span class="pill">${E(g.status)}${["Planned","In progress"].includes(g.status)?" (POA&amp;M)":""}</span>`:""}<button class="danger" style="margin-left:auto" onclick="W.s.${lst}.splice(${i},1);rs()">Remove</button></div>
 ${libm.length?`<label class="f">From your library<select onchange="mitFromLib('${lst}',${i},this.value)"><option value=""></option>${libm.map(m=>`<option value="${m.id}">${E(m.name)} (effectiveness ${m.severity})</option>`).join("")}</select></label>`:""}
 <label class="f">${label}<input value="${E(g.text)}" oninput="W.s.${lst}[${i}].text=this.value"></label>
 <div class="grid3"><label class="f">Effectiveness (1 to 5)<select onchange="W.s.${lst}[${i}].effectiveness=+this.value;rs()">${effOpts(g.effectiveness)}</select></label>
 <label class="f">Barrier position (bowtie)<select onchange="W.s.${lst}[${i}].side=this.value">${optList([["prevention","Prevention: before the hazardous event"],["mitigation","Mitigation: after it, limits consequences"]],g.side||"prevention")}</select></label>
 <label class="f">Status<select onchange="W.s.${lst}[${i}].status=this.value;rs()">${M.mitigation_statuses.map(v=>`<option ${(g.status||"In place")==v?"selected":""}>${E(v)}</option>`).join("")}</select></label>
 <label class="f">Location<select onchange="W.s.${lst}[${i}].zone=this.value">${locOpts(g.zone)}</select></label></div>
 <div class="grid2b">${moneyIn(g.cost,`W.s.${lst}[${i}].cost`,"Estimated cost (optional; POA&amp;M budget)")}${moneyIn(g.actual_cost,`W.s.${lst}[${i}].actual_cost`,"Actual cost to date (optional)")}</div>
 ${lst=="safeguards"?`<label class="row" style="margin-bottom:8px"><input type="checkbox" ${g.hackable?"checked":""} onchange="W.s.${lst}[${i}].hackable=this.checked"> Hackable (the same cyber cause could defeat it)</label>`:""}
 ${g.status&&g.status!="In place"?`<details ${["Planned","In progress"].includes(g.status)?"open":""}><summary>POA&amp;M details</summary><div class="grid3"><label class="f">Owner<input value="${E(g.owner||"")}" oninput="W.s.${lst}[${i}].owner=this.value"></label><label class="f">Due date<input type="date" value="${E(g.due||"")}" oninput="W.s.${lst}[${i}].due=this.value"></label><label class="f">Priority (1 to 5)<select onchange="W.s.${lst}[${i}].priority=+this.value">${[0,1,2,3,4,5].map(v=>`<option value="${v}" ${(g.priority||0)==v?"selected":""}>${v||"-"}</option>`).join("")}</select></label></div>
 <label class="f">Weakness (leave blank to use the hazard and cause)<input value="${E(g.weakness||"")}" oninput="W.s.${lst}[${i}].weakness=this.value"></label><label class="f">Milestones<textarea oninput="W.s.${lst}[${i}].milestones=this.value">${E(g.milestones||"")}</textarea></label>
 <div class="grid2b"><label class="f">Resources<input value="${E(g.resources||"")}" oninput="W.s.${lst}[${i}].resources=this.value"></label><label class="f">Completed on<input type="date" value="${E(g.completed||"")}" oninput="W.s.${lst}[${i}].completed=this.value"></label></div>
 <label class="f">Comments<textarea oninput="W.s.${lst}[${i}].comments=this.value">${E(g.comments||"")}</textarea></label></details>`:""}</div>`).join("")+
 `<button class="sec" onclick='W.s.${lst}.push({id:"m"+Date.now(),text:"",zone:"",hackable:false,effectiveness:0,status:"${lst=="safeguards"?"In place":"Planned"}"});rs()'>Add ${label.toLowerCase()}</button>`;}
const effOpts=v=>`<option value="0">-</option>`+[1,2,3,4,5].map(i=>`<option value="${i}" ${v==i?"selected":""}>${i} ${E(M.effectiveness_names[i])}</option>`).join("");
function mitFromLib(lst,i,id){const m=W.lib.custom.mitigations.find(x=>x.id==id);if(!m)return;const g=W.s[lst][i];g.text=m.name;g.effectiveness=m.severity;g.library_ref=m.id;rs();}
const MITNOTE=`<p class="muted">Score each mitigation's effectiveness 1 to 5 (1 Negligible ... 5 Very high): it lowers the likelihood by 0 to 4 steps. The strongest mitigation counts fully, the next half, the third a quarter. Mitigations <b>in place</b> give the residual risk; <b>planned</b> and <b>in progress</b> ones give the target residual risk and go on the POA&amp;M tracker.</p>`;
STEP[6]=()=>{const p=hzPicker()+(W.h&&W.h.id?scPicker():"");if(!W.s)return p;
 return p+`<div class="panel"><h3>Safeguards</h3><p class="muted">Safeguards from the PHA (alarms, interlocks, SIS functions, relief devices, procedures). Mark each as hackable or not hackable: a not-hackable safeguard (for example a mechanical relief valve) still works when the cyber cause succeeds.</p>${MITNOTE}
 ${mitRows("safeguards","Safeguard")}${scSave()}</div>`;};
STEP[7]=()=>{const p=hzPicker()+(W.h&&W.h.id?scPicker():"");if(!W.s)return p;const s=W.s,sc=curScore()||{},init=W.X.stage=="initial";
 return p+`<div class="panel"><h3>Unmitigated risk</h3><p class="muted">Worst severity (from the hazard, its consequences and impacts) x likelihood of the cyber cause succeeding before credit for safeguards and security measures.${init?" Initial assessment: likelihood is held at 5.":""}</p>
 <div class="grid3"><div><div class="muted">Worst severity</div><div class="n">${sc.severity_u||"-"}</div></div>
 <label class="f">Likelihood (1 to 5)<select ${init?"disabled":""} onchange="W.s.likelihood_u=+this.value">${likOpts(init?5:s.likelihood_u)}</select></label>
 <div><div class="muted">Unmitigated risk</div>${scoreBadge(sc.unmitigated,sc.band_u)}</div></div>
 <p class="muted">${sc.hackable===false?"At least one safeguard is not hackable, or the cause is not hackable: the scenario may not lead to the hazardous event by cyber means alone.":"The cause and every safeguard are hackable."}</p>${scSave()}</div>
 <div class="panel">${heat(W.X.summary.heat_u,"Unmitigated risk, this SuC")}</div>`;};
STEP[8]=()=>{const p=hzPicker()+(W.h&&W.h.id?scPicker():"");if(!W.s)return p;const s=W.s,sc=curScore()||{};
 const cons=[...(W.h.severity?[{id:"_hazard",text:"Hazard severity",severity:W.h.severity}]:[]),...W.h.consequences];
 return p+`<div class="panel"><h3>Security measures</h3>${MITNOTE}${mitRows("measures","Security measure")}
 <div class="grid3" style="margin-top:10px"><label class="f">SL-T<select onchange="W.s.sl_t=this.value">${M.sl_levels.map(v=>`<option ${s.sl_t==v?"selected":""}>${v}</option>`).join("")}</select></label>
 <label class="f">SPR-T<select onchange="W.s.spr_t=this.value">${M.spr_levels.map(v=>`<option ${s.spr_t==v?"selected":""}>${v}</option>`).join("")}</select></label>
 <label class="f">Residual likelihood override (optional; calculated: ${sc.likelihood_r_calc||"-"})<select onchange="W.s.likelihood_r=+this.value">${likOpts(s.likelihood_r)}</select></label></div>
 <details><summary>Residual severity (optional, only where a mitigation changes the outcome)</summary>${cons.map(c=>`<div class="row"><span style="flex:1">${E(c.text||"(consequence)")} <span class="muted">unmitigated ${c.severity||"-"}</span></span><select onchange="if(+this.value)W.s.residual_severity['${c.id}']=+this.value;else delete W.s.residual_severity['${c.id}']">${sevOpts((s.residual_severity||{})[c.id],true)}</select></div>`).join("")}</details>
 <p class="muted">Scores update when you save.</p><div class="grid3" style="margin-top:10px"><div><div class="muted">Unmitigated</div>${scoreBadge(sc.unmitigated,sc.band_u)}</div><div><div class="muted">Residual (in place)${sc.likelihood_r_override?" - override":""}</div>${scoreBadge(sc.residual,sc.band_r)} ${sc.residual?(sc.tolerable?"tolerable":"<b style='color:var(--crit)'>not tolerable</b>"):""}</div><div><div class="muted">Target residual (with ${sc.open_poam||0} POA&amp;M item(s))</div>${scoreBadge(sc.target,sc.band_t)}</div></div>${scSave()}</div>
 <div class="panel"><div class="row" style="align-items:flex-start;gap:24px">${heat(W.X.summary.heat_u,"Unmitigated risk, this SuC")}${heat(W.X.summary.heat_r,"Residual risk, this SuC")}${heat(W.X.summary.heat_t,"Target residual, this SuC")}</div></div>`;};
STEP[9]=()=>{const p=hzPicker()+(W.h&&W.h.id?scPicker():"");if(!W.s)return p;const s=W.s,r=s.resolution,sc=curScore()||{};
 return p+`<div class="panel"><h3>Risk resolution</h3><p class="muted">Residual ${scoreBadge(sc.residual,sc.band_r)}: ${sc.residual?(sc.tolerable?"within tolerable risk.":"<b>not tolerable</b>: recommend further security measures or design changes, or record the risk owner's decision."):"score the residual risk in step 8 first."}</p>
 <div class="grid3"><label class="f">Status<select onchange="W.s.resolution.status=this.value">${M.resolution_statuses.map(v=>`<option ${r.status==v?"selected":""}>${E(v)}</option>`).join("")}</select></label>
 <label class="f">Approved by (risk owner)<input list="approvers" value="${E(r.approver||"")}" oninput="W.s.resolution.approver=this.value"><datalist id="approvers">${(W.approvers||[]).map(a=>`<option value="${E(a.approver)}">${E((["","Low","Medium","High","Critical"][+a.band]||"")+" residual risk"+(a.committee?" · "+a.committee:""))}</option>`).join("")}</datalist></label><label class="f">Date<input type="date" value="${E(r.date||"")}" oninput="W.s.resolution.date=this.value"></label></div>
 <label class="f">Recommendations<textarea oninput="W.s.resolution.recommendations=this.value">${E(r.recommendations||"")}</textarea></label>${scSave()}</div>`;};
function bowtie(h){const scs=W.X.scenarios.filter(s=>s.hazard==h.id),cons=h.data.consequences;const n=Math.max(scs.length,cons.length,1),H=Math.max(160,n*58+30),cx=470,cy=H/2;
 let g=`<svg viewBox="0 0 940 ${H}" class="bt" role="img" aria-label="Bowtie for ${E(h.data.name)}"><rect x="${cx-95}" y="${cy-32}" width="190" height="64" rx="10" class="btc"/><foreignObject x="${cx-90}" y="${cy-28}" width="180" height="56"><div class="btt"><b>${E(h.data.name)}</b></div></foreignObject>`;
 scs.forEach((s,i)=>{const y=(i+.5)*H/Math.max(scs.length,1);const sc=s.score||{};g+=`<path d="M210 ${y} C300 ${y},300 ${cy},${cx-95} ${cy}" class="btl"/><rect x="8" y="${y-24}" width="200" height="48" rx="8" class="btb b-${BN(sc.band_r||sc.band_u)}"/><foreignObject x="12" y="${y-22}" width="192" height="44"><div class="btt">${E(s.data.cause||s.data.cyber_node||"cause")}</div></foreignObject>`;
  const sg=s.data.safeguards.length+s.data.measures.length;if(sg)g+=`<rect x="${255}" y="${(y+cy)/2-11}" width="76" height="22" rx="4" class="btg"/><text x="${293}" y="${(y+cy)/2+4}" text-anchor="middle" class="btx">${s.data.safeguards.length} SG / ${s.data.measures.length} SM</text>`;});
 cons.forEach((c,i)=>{const y=(i+.5)*H/Math.max(cons.length,1);g+=`<path d="M${cx+95} ${cy} C${cx+180} ${cy},${cx+180} ${y},730 ${y}" class="btl"/><rect x="730" y="${y-24}" width="202" height="48" rx="8" class="btb ${c.hce?"b-Critical":""}"/><foreignObject x="734" y="${y-22}" width="194" height="44"><div class="btt"><span>${c.hce?"<b>HCE</b>&nbsp;":""}${E(c.text||"consequence")} (severity ${c.severity||"-"})</span></div></foreignObject>`;});
 return g+`</svg>`;}
STEP[10]=()=>{const X=W.X,s=X.summary;
 return `<div class="panel"><h3>Review: ${E(X.path)}</h3><div class="row" style="align-items:flex-start;gap:24px">${heat(s.heat_u,"Unmitigated risk")}${heat(s.heat_r,"Residual risk")}${heat(s.heat_t,"Target residual")}</div></div>
 <div class="panel"><h3>Scenarios</h3><table><tr><th>Hazard</th><th>Cyber cause</th><th>Unmitigated</th><th>Residual</th><th>Target</th><th>Tolerable</th><th>Status</th></tr>${X.scenarios.map(sc=>{const h=X.hazards.find(x=>x.id==sc.hazard),r=sc.score||{};return `<tr style="cursor:pointer" onclick='W.hz=${E(JSON.stringify(sc.hazard))};W.h=null;W.sc=${E(JSON.stringify(sc.id))};W.s=null;W.step=8;render()'><td>${E(h?h.data.name:"")}</td><td>${E(sc.data.cause)}</td><td>${scoreBadge(r.unmitigated,r.band_u)}</td><td>${scoreBadge(r.residual,r.band_r)}</td><td>${scoreBadge(r.target,r.band_t)}</td><td>${r.residual?(r.tolerable?"Yes":"No"):"-"}</td><td>${E(sc.data.resolution.status)}</td></tr>`;}).join("")}</table></div>
 ${X.hazards.map(h=>`<div class="panel"><h3>Bowtie: ${E(h.data.name)}</h3><p class="muted">Cyber causes (left, colored by residual band) lead to the hazardous event; safeguards (SG) and security measures (SM) sit on each path; consequences on the right, with HCEs marked. Full risk mind maps, dependency diagrams and flow charts come with the diagrams module.</p>${bowtie(h)}</div>`).join("")}`;};
// ---------- risk register
R.register=async()=>{const rows=await api("/api/risk/register"),f=filt||{};let v=rows;if(f.band)v=v.filter(r=>BN(r.score.band_r||r.score.band_u)==f.band);if(f.status)v=v.filter(r=>r.status==f.status);if(f.q){const q=f.q.toLowerCase();v=v.filter(r=>JSON.stringify(r).toLowerCase().includes(q));}
 v.sort((a,b)=>((b.score.band_r||b.score.band_u)-(a.score.band_r||a.score.band_u))||((b.score.residual||b.score.unmitigated)-(a.score.residual||a.score.unmitigated)));
 return `<h2>Risk register</h2><div class="row"><input placeholder="Search" value="${E(f.q||"")}" onchange='filt.q=this.value;render()'><select onchange='filt.band=this.value;render()'><option value="">All bands</option>${[4,3,2,1].map(b=>`<option ${f.band==BN(b)?"selected":""}>${BN(b)}</option>`).join("")}</select><select onchange='filt.status=this.value;render()'><option value="">All statuses</option>${M.resolution_statuses.map(s=>`<option ${f.status==s?"selected":""}>${E(s)}</option>`).join("")}</select><span class="muted">${v.length} of ${rows.length}</span></div>
 <div class="panel" style="margin-top:10px;overflow:auto"><table><tr><th>SuC</th><th>Hazard</th><th>Where</th><th>Cyber cause</th><th>Worst severity</th><th>Unmitigated</th><th>Residual</th><th>Target</th><th>Tolerable</th><th>Status</th></tr>${v.map(r=>`<tr style="cursor:pointer" onclick='openScenario(${E(JSON.stringify(r.suc))},${E(JSON.stringify(r.id))})'><td>${E(r.suc_path)}</td><td>${E(r.hazard)}${r.score.hce?' <span class="badge b-Critical">HCE</span>':""}</td><td>${E(r.where)}</td><td>${E(r.cause)}</td><td>${r.score.severity_u||"-"}</td><td>${scoreBadge(r.score.unmitigated,r.score.band_u)}</td><td>${scoreBadge(r.score.residual,r.score.band_r)}</td><td>${scoreBadge(r.score.target,r.score.band_t)}</td><td>${r.score.residual?(r.score.tolerable?"Yes":"No"):"-"}</td><td>${E(r.status)}</td></tr>`).join("")}</table>${rows.length?"":`<p class="muted">No scenarios yet. Use Risk assessment to add hazards and cyber causes.</p>`}</div>`;};
// ---------- values and costs on hierarchy items
let NV={id:null,values:[]};
function valuesPanel(n,cur){if(NV.id!=n.id)NV={id:n.id,values:clone(n.attrs.values||[])};
 return `<div class="panel" id="valpanel" data-as="values"><h3>Values and costs</h3><p class="muted">Optional. Record what this ${E(TL(n.type).toLowerCase())} is worth or costs, in ${E(cur)}: replacement value, revenue or output, downtime cost, operating or capital cost. Totals per type appear on the dashboard and in reports.</p>
 ${NV.values.map((v,i)=>`<div class="row" style="margin-bottom:6px;align-items:flex-end"><label class="f" style="margin:0;min-width:230px">Type<select onchange="NV.values[${i}].basis=this.value">${Object.entries(M.value_bases).map(([k,t])=>`<option value="${k}" ${v.basis==k?"selected":""}>${E(t)}</option>`).join("")}</select></label><div style="width:260px">${moneyIn(v,`NV.values[${i}]`,"Amount",cur)}</div><label class="f" style="margin:0;flex:1;min-width:160px">Note<input value="${E(v.note||"")}" oninput="NV.values[${i}].note=this.value"></label><button class="danger" onclick="NV.values.splice(${i},1);editor(NV.id)">Remove</button></div>`).join("")}
 <div class="row"><button class="sec" onclick='NV.values.push({id:"v"+Date.now(),basis:"replacement",amount:"",note:""});editor(NV.id)'>Add value or cost</button><button onclick="saveValues()">Save values</button></div>${(()=>{const f=(FIN.currencies||[]).find(x=>x.currency==cur),r=f&&(f.compare||[]).find(x=>x.id==n.id);return r?`<p class="muted" style="margin-top:10px">Risk costs reaching this ${E(TL(n.type).toLowerCase())}: ${FSER.map(s=>`${E(s[1])} <b>${E(money(r[s[0]],cur))}</b>`).join(" · ")}</p>`:"";})()}</div>`;}
async function saveValues(){try{const cur=(await api("/api/node?id="+encodeURIComponent(NV.id))).node;await api("/api/node",{id:cur.id,parent:cur.parent,name:cur.name,attrs:{...cur.attrs,values:NV.values.filter(v=>v.amount!==""&&v.amount!=null)}});NV.id=null;toast("Saved",1);T=await api("/api/tree");editor(cur.id);}catch(e){toast(e.message);}}
const _hier=R.hierarchy;R.hierarchy=async()=>{curList();NV.id=null;await finLoad();return _hier();};
function valuesSection(f){const v=f.values,c=f.currency;if(!v.items.length)return "";
 return `<h3>Recorded values (hierarchy)</h3><p class="muted">Listed per item and not added together, because a site's or organization's value may already include the systems under it.</p>
 <table><tr><th>Item</th><th>Type</th><th>Amount</th><th>Note</th></tr>${v.items.map(x=>`<tr><td>${E(x.path)} <span class="ty">${E(TL(x.type))}</span></td><td>${E(M.value_bases[x.basis])}</td><td class="nw">${E(money(x.amount,c))}</td><td>${E(x.note)}</td></tr>`).join("")}</table>`;}
// ---------- POA&M tracker
R.poam=async()=>{const rows=await api("/api/poam"),f=filt||{};await finLoad();let v=rows;if(f.state=="open")v=v.filter(r=>r.open);if(f.state=="closed")v=v.filter(r=>!r.open);if(f.state=="overdue")v=v.filter(r=>r.overdue);if(f.q){const q=f.q.toLowerCase();v=v.filter(r=>JSON.stringify(r).toLowerCase().includes(q));}if(f.fw)v=v.filter(r=>(r.refs||[]).some(x=>x.split("|")[0]==f.fw));if(f.type)v=v.filter(r=>r.type==f.type);
 const n=k=>rows.filter(k).length;W.poam=rows;
 return `<h2>POA&amp;M tracker</h2><p class="muted">Plan of action and milestones for everything that needs remediation: planned or in-progress safeguards and security measures from the risk assessment; remediation actions recorded against a gap or requirement in any framework in OTRiskGRC (62443-2-1, 62443-3-2, 62443-3-3 and zones, CSF 2.0, ISA-TR84.00.09-2024, CMMI, the best practices, system security plan requirements, questionnaire answers); and standalone remediation tasks such as audit or test findings. Any item can be linked to requirements from any framework. Setting a risk mitigation to <b>In place</b> closes it and lowers the residual risk.</p>
 <div class="cards"><div class="card" onclick='filt.state="open";render()'><div class="n">${n(r=>r.open)}</div><div class="t">Open</div></div><div class="card" onclick='filt.state="overdue";render()'><div class="n" style="color:var(--crit)">${n(r=>r.overdue)}</div><div class="t">Overdue</div></div><div class="card" onclick='filt.state="closed";render()'><div class="n">${n(r=>!r.open)}</div><div class="t">Closed</div></div><div class="card" onclick='filt.state="";render()'><div class="n">${rows.length}</div><div class="t">All</div></div></div>
 <div class="row" style="margin-top:10px"><input placeholder="Search" value="${E(f.q||"")}" onchange='filt.q=this.value;render()'><select onchange='filt.fw=this.value;render()'>${optList(M.frameworks.map(x=>[x.key,x.name]),f.fw||"","Any framework")}</select><select onchange='filt.type=this.value;render()'>${optList([...new Set(rows.map(r=>r.type))].sort(),f.type||"","Any source")}</select><span class="muted">${v.length} shown</span><button onclick="poamAdd()">Add remediation task</button></div>
 ${FIN.currencies.filter(c=>c.totals.poam_budget||c.totals.poam_actual).map(c=>`<p class="muted">${E(c.currency)}: open budget ${E(money(c.totals.poam_open_budget,c.currency))} · total budget ${E(money(c.totals.poam_budget,c.currency))} · actual ${E(money(c.totals.poam_actual,c.currency))}</p>`).join("")}
 <div class="panel" style="margin-top:10px;overflow:auto"><table><tr><th>Weakness</th><th>Mitigation</th><th>Requirements</th><th>SuC / where</th><th>Owner</th><th>Due</th><th>Priority</th><th>Status</th><th>Budget</th><th>Actual</th><th>Residual now</th><th>Target</th></tr>
 ${v.map((r,i)=>`<tr style="cursor:pointer" onclick='poamEdit(${rows.indexOf(r)})'><td>${E(r.weakness)}</td><td>${E(r.mitigation)} <span class="muted">(${E(r.type)}${r.effectiveness?", effectiveness "+r.effectiveness:""})</span></td><td>${(r.requirements||[]).map(x=>`<span class="pill">${E(x)}</span>`).join("")}</td><td>${E(r.suc_path)}${r.where?"<br><span class='muted'>"+E(r.where.startsWith(r.suc_path+" / ")?r.where.slice(r.suc_path.length+3):r.where)+"</span>":""}</td><td>${E(r.owner)}</td><td class="nw">${E(r.due)}${r.overdue?' <span class="badge b-Critical">overdue</span>':""}</td><td>${r.priority||"-"}</td><td class="nw">${E(r.status)}${r.completed?"<br><span class='muted'>"+E(r.completed)+"</span>":""}</td><td class="nw">${E(mtxt(r.cost,r.currency))}</td><td class="nw">${E(mtxt(r.actual_cost,r.currency))}</td><td>${r.list=="record"?"-":scoreBadge(r.residual,r.band_r)}</td><td>${r.list=="record"?"-":scoreBadge(r.target,r.band_t)}</td></tr>`).join("")}</table>${rows.length?"":`<p class="muted">No POA&amp;M items yet. Add a planned safeguard or security measure in the risk assessment (steps 6 and 8), a POA&amp;M action on any framework gap, or a remediation task here.</p>`}</div>`;};
let PMC={};function poamEdit(i){const r=W.poam[i];PMC={cost:r.cost,actual_cost:r.actual_cost};modal(`<h3>POA&amp;M item</h3><p class="muted">${E(r.suc_path)}: ${E(r.hazard)}</p><p><b>${E(r.mitigation)}</b></p>
 <div class="grid2b"><label class="f">Status<select id="pm-status">${M.mitigation_statuses.map(v=>`<option ${r.status==v?"selected":""}>${E(v)}</option>`).join("")}</select></label>${r.list=="record"?`<div></div>`:`<label class="f">Effectiveness<select id="pm-eff">${effOpts(r.effectiveness)}</select></label>`}
 <label class="f">Owner<input id="pm-owner" value="${E(r.owner)}"></label><label class="f">Due date<input id="pm-due" type="date" value="${E(r.due)}"></label>
 <label class="f">Priority (1 to 5)<select id="pm-pri">${[0,1,2,3,4,5].map(v=>`<option value="${v}" ${(r.priority||0)==v?"selected":""}>${v||"-"}</option>`).join("")}</select></label><label class="f">Completed on<input id="pm-done" type="date" value="${E(r.completed)}"></label></div>
 <label class="f">Weakness<input id="pm-weak" value="${E(r.weakness)}"></label>${refBox(r.refs||[],r.own_ref)}<label class="f">Milestones<textarea id="pm-ms">${E(r.milestones)}</textarea></label><div class="grid2b">${moneyIn(r.cost,"PMC.cost","Budget (estimated cost)",r.currency)}${moneyIn(r.actual_cost,"PMC.actual_cost","Actual cost to date",r.currency)}</div><label class="f">Resources<input id="pm-res" value="${E(r.resources)}"></label><label class="f">Comments<textarea id="pm-com">${E(r.comments)}</textarea></label>
 <div class="row"><button onclick="poamSave(${i})">Save</button>${r.list=="record"?`<button class="sec" onclick='modal("");openRecord(${E(JSON.stringify(r))})'>Open where it was found</button>`:`<button class="sec" onclick='modal("");openScenario(${E(JSON.stringify(r.suc))},${E(JSON.stringify(r.scenario))})'>Open in risk assessment</button>`}${r.kind=="poamitem"?`<button class="danger" onclick="poamDel(${i})">Delete task</button>`:""}<button class="sec" onclick="modal('')">Cancel</button></div>`,{k:"poam",a:[i]});}
async function poamSave(i){const r=W.poam[i],g=k=>document.getElementById(k).value;try{await api("/api/poam/item",{scenario:r.scenario,list:r.list,id:r.id,data:{status:g("pm-status"),effectiveness:document.getElementById("pm-eff")?+g("pm-eff"):0,owner:g("pm-owner"),due:g("pm-due"),priority:+g("pm-pri"),completed:g("pm-done"),weakness:g("pm-weak"),milestones:g("pm-ms"),resources:g("pm-res"),comments:g("pm-com"),cost:PMC.cost,actual_cost:PMC.actual_cost,refs:REFS.filter(x=>x!=r.own_ref)}});modal("");toast("Saved",1);T=await api("/api/tree");await render();}catch(e){toast(e.message);}}
// ---------- library
R.library=async()=>{const L=await libLoad(),C=L.custom;
 const own=(kind,label,extra)=>`<div class="panel"><h3>Your own ${E(label.toLowerCase())}</h3><p class="muted">Added to this project's choices. Each one is scored 1 to 5; the score fills in when it is picked and can still be changed for each use.</p>
 ${C[kind].length?`<table><tr><th>Name</th>${kind=="consequences"?"<th>Category</th>":""}${kind=="hazards"?"<th>Deviation</th>":""}${kind=="mitigations"?"<th>Type</th>":""}<th>${kind=="mitigations"?"Effectiveness":"Score"}</th><th>Description</th><th>Source</th><th></th></tr>${C[kind].map(x=>`<tr><td>${E(x.name)}</td>${kind=="consequences"?`<td>${E(M.consequence_categories[x.category]||"")}</td>`:""}${kind=="hazards"?`<td>${E(x.deviation||"")}</td>`:""}${kind=="mitigations"?`<td>${x.mitigation_kind=="safeguard"?"Safeguard":"Security measure"}</td>`:""}<td>${x.severity} ${E((kind=="mitigations"?M.effectiveness_names:M.severity_names)[x.severity])}</td><td>${E(x.description||"")}</td><td>${E(x.source||"")}</td><td><button class="sec" onclick='libEdit("${kind}",${E(JSON.stringify(x.id))})'>Edit</button> <button class="danger" onclick='libDel("${kind}",${E(JSON.stringify(x.id))})'>Delete</button></td></tr>`).join("")}</table>`:`<p class="muted">None yet.</p>`}
 <button onclick='libEdit("${kind}")'>Add ${E(label.toLowerCase().replace(/s$/,""))}</button></div>`;
 return `<h2>Library</h2><p class="muted">Built-in choices are cited and read only. Add your own hazards, consequences, impacts and mitigations below; they appear next to the built-in choices in the risk assessment wizard.</p>
 <h3>Hazards</h3>${own("hazards","Hazards")}<div class="panel"><h3>Built in: process deviations</h3><p>${L.builtin.hazards.filter(h=>h.kind=="deviation").map(h=>`<span class="pill">${E(h.name)}</span>`).join("")}</p>
 <h3>Built in: public incident examples</h3><table><tr><th>Example</th><th>Sources</th></tr>${L.builtin.hazards.filter(h=>h.kind=="example").map(h=>`<tr><td>${E(h.name)}</td><td>${h.sources.map(s=>srcLink(s)).join("<br>")}</td></tr>`).join("")}</table></div>
 <h3>Consequences</h3>${own("consequences","Consequences")}
 <h3>Impacts</h3>${own("impacts","Impacts")}<div class="panel"><h3>Built in: ATT&amp;CK for ICS Impact techniques (v20.1)</h3><p>${L.builtin.impacts.map(i=>`<span class="pill">${E(i.id)} ${E(i.name)}</span>`).join("")}</p><p class="muted">Source: ${srcLink("attack_impact")}</p></div>
 <h3>Mitigations</h3>${own("mitigations","Mitigations")}
 <h3>Cyber injects</h3><div class="panel"><table><tr><th>ID</th><th>Inject</th><th>Impact types</th><th>Sources</th></tr>${L.builtin.injects.map(j=>`<tr><td>${E(j.id)}</td><td>${E(j.name)}</td><td>${j.impacts.map(k=>E(k+" "+M.impact_types[k])).join("<br>")}</td><td>${j.sources.map(s=>srcLink(s)).join("<br>")}</td></tr>`).join("")}</table></div>`;};
function srcLink(k){const s=M.library.sources[k];return s?E(s.title)+(s.url?` <span class="kbd">${E(s.url)}</span>`:""):E(k);}
function libEdit(kind,id){const x=id?W.lib.custom[kind].find(y=>y.id==id):{};const lab={hazards:"hazard",consequences:"consequence",impacts:"impact",mitigations:"mitigation"}[kind];
 modal(`<h3>${id?"Edit":"Add"} ${lab}</h3><label class="f">Name<input id="lb-name" value="${E(x.name||"")}"></label>
 ${kind=="consequences"?`<label class="f">Category<select id="lb-cat"><option value=""></option>${Object.entries(M.consequence_categories).map(([k,t])=>`<option value="${k}" ${x.category==k?"selected":""}>${E(t)}</option>`).join("")}</select></label>`:""}
 ${kind=="hazards"?`<label class="f">Process deviation<input id="lb-dev" list="devlist2" value="${E(x.deviation||"")}"><datalist id="devlist2">${M.library.deviations.map(d=>`<option value="${E(d)}">`).join("")}</datalist></label>`:""}
 ${kind=="mitigations"?`<label class="f">Type<select id="lb-mk"><option value="safeguard" ${x.mitigation_kind=="safeguard"?"selected":""}>Safeguard</option><option value="measure" ${x.mitigation_kind!="safeguard"?"selected":""}>Security measure</option></select></label><label class="f">Effectiveness (1 to 5)<select id="lb-sev">${effOpts(x.severity)}</select></label>`:`<label class="f">Score (1 to 5)<select id="lb-sev">${sevOpts(x.severity,true)}</select></label>`}
 <label class="f">Description<textarea id="lb-desc">${E(x.description||"")}</textarea></label><label class="f">Source or reference (optional)<input id="lb-src" value="${E(x.source||"")}"></label>
 <div class="row"><button onclick='libSave("${kind}",${E(JSON.stringify(id||""))})'>Save</button><button class="sec" onclick="modal('')">Cancel</button></div>`,{k:"lib",a:[kind,id||"","l"+Date.now()]});document.getElementById("lb-name").focus();}
async function libSave(kind,id){const g=k=>{const e=document.getElementById(k);return e?e.value:"";};try{await api("/api/library/item",{kind,id:id||undefined,data:{name:g("lb-name"),category:g("lb-cat"),deviation:g("lb-dev"),severity:+g("lb-sev"),mitigation_kind:g("lb-mk"),description:g("lb-desc"),source:g("lb-src")}});modal("");toast("Saved",1);await render();}catch(e){toast(e.message);}}
function libDel(kind,id){confirmBox("Delete this library entry? Hazards and consequences already recorded keep their text and scores.",async()=>{try{await api("/api/library/delete",{kind,id});toast("Deleted",1);await render();}catch(e){toast(e.message);}});}
"""

RISK_UI_CSS = """.steps{display:flex;flex-wrap:wrap;gap:6px;margin:6px 0 14px}.steps a{padding:6px 10px;border:1px solid var(--line);border-radius:8px;cursor:pointer;font-size:13px;background:var(--panel)}.steps a.on{background:var(--accent);color:#fff;border-color:var(--accent)}
.grid2b{display:grid;grid-template-columns:1fr 1fr;gap:0 14px}.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:0 14px;align-items:end}.n{font-size:26px;font-weight:700}
table.heat{width:auto;border-collapse:separate;border-spacing:3px}table.heat th{font-size:11px;white-space:nowrap;padding:4px 5px}td.hc{width:38px;height:30px;text-align:center;font-weight:700;color:#fff;border-radius:5px;opacity:.9}
textarea.crit{min-height:54px;font-size:12px;min-width:130px}.imps{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:4px;margin-top:4px}.imp{display:flex;gap:6px;align-items:center;justify-content:space-between;border:1px solid var(--line);border-radius:6px;padding:3px 6px;font-size:13px}.imp.on{border-color:var(--accent);background:var(--accent2)}.imp select{padding:2px 4px;font-size:12px;flex-shrink:0;width:132px}.badge{white-space:nowrap}td.nw{white-space:nowrap}
svg.bt{width:100%;height:auto}svg.chart{max-width:100%;height:auto}.gl{stroke:var(--line)}.ax{font-size:11px;fill:var(--muted)}.lg{font-size:12px;color:var(--muted);display:inline-flex;align-items:center;gap:5px;margin-right:12px}.lg i{width:11px;height:11px;border-radius:2px;display:inline-block}.btl{fill:none;stroke:var(--muted);stroke-width:1.5}.btc{fill:var(--accent2);stroke:var(--accent);stroke-width:2}.btb{fill:var(--panel);stroke:var(--line);stroke-width:1.5}.btb.b-Critical,.btb.b-High,.btb.b-Medium,.btb.b-Low{fill-opacity:.18;stroke-width:2}.btb.b-Critical{stroke:var(--crit)}.btb.b-High{stroke:var(--high)}.btb.b-Medium{stroke:var(--med)}.btb.b-Low{stroke:var(--low)}
.btg{fill:var(--accent2);stroke:var(--accent)}.btx{font-size:10px;fill:var(--accent)}.btt{font-size:12px;line-height:1.25;color:var(--fg);overflow:hidden;height:100%;display:flex;align-items:center}
"""

WEB_UI_HTML = WEB_UI_HTML.replace("__RISK_UI__", RISK_UI_JS).replace("</style></head>", RISK_UI_CSS + "</style></head>")

# ===============================================================================
# SECTION 6c: WEB INTERFACE - governance, security program and maturity, CSF 2.0,
#             zones and security levels, TR84 lifecycle, KPIs, questionnaires
# ===============================================================================

PROGRAM_UI_JS = r"""
// ---------- navigation groups
(()=>{const lab=Object.fromEntries(PAGES);const L=(k,t)=>[k,t||lab[k]||k];
 PAGES.splice(0,PAGES.length,L("dashboard"),L("hierarchy"),L("dependencies"),["#","Risk"],L("wizard"),L("zones","Zones and security levels"),L("register"),L("poam"),
  ["#","Governance and program"],L("governance","Governance"),L("maturity","Security program and maturity"),L("csf","NIST CSF 2.0"),L("lifecycle","TR84 lifecycle"),L("kpis","KPIs"),L("questionnaires","Questionnaires"),L("overlays","Regulatory overlays"),
  ["#","Project"],L("library"),L("settings"),L("help"));})();
const P=()=>M.program;
let RC={},SCOPE={},TAB={};
function nodesOf(types){const out=[];const walk=ns=>ns.forEach(n=>{if(types.includes(n.type))out.push(n);walk(n.children);});walk(T.tree);return out;}
function scopeSel(id,types,label){const ns=nodesOf(types);if(!ns.length)return `<div class="panel">Add the organization on the Hierarchy page first. <button onclick='go("hierarchy")'>Go to Hierarchy</button></div>`;
 if(!SCOPE[id]||!ns.find(n=>n.id==SCOPE[id]))SCOPE[id]=ns[0].id;
 return `<label class="f" style="max-width:520px">${E(label||"Applies to")}<select onchange='SCOPE["${id}"]=this.value;render()'>${ns.map(n=>`<option value="${n.id}" ${n.id==SCOPE[id]?"selected":""}>${E(T.paths[n.id])} (${E(TL(n.type))})</option>`).join("")}</select></label>`;}
const tabs=(id,list)=>{if(!TAB[id])TAB[id]=list[0][0];return `<div class="steps">${list.map(([k,t])=>`<a class="${TAB[id]==k?"on":""}" onclick='TAB["${id}"]="${k}";render()'>${E(t)}</a>`).join("")}</div>`;};
async function recLoad(kind,scope){RC[kind+"@"+scope]=await api(`/api/records?kind=${kind}&scope=${encodeURIComponent(scope)}`);return RC[kind+"@"+scope];}
const recGet=(kind,scope,key)=>(RC[kind+"@"+scope]||{})[key]||{};
async function recSave(kind,scope,key,patch,quiet){const cur=clone(recGet(kind,scope,key));const data=Object.assign(cur,patch);try{const r=await api("/api/record",{kind,scope,key,data});(RC[kind+"@"+scope]=RC[kind+"@"+scope]||{})[r.key]=r.data;if(!quiet)toast("Saved",1);return r;}catch(e){toast(e.message);throw e;}}
async function recSaveRender(kind,scope,key,patch){const y=window.scrollY;try{await recSave(kind,scope,key,patch,true);await render();window.scrollTo(0,y);}catch(e){}}
const optList=(vals,cur,blank)=>(blank!==undefined?`<option value="">${E(blank)}</option>`:"")+vals.map(v=>Array.isArray(v)?`<option value="${E(v[0])}" ${String(cur)==String(v[0])?"selected":""}>${E(v[1])}</option>`:`<option ${cur==v?"selected":""}>${E(v)}</option>`).join("");
const badgeAct=a=>a&&a.text?`<span class="pill" title="${E(a.text)}">POA&amp;M: ${E(a.status)}</span>`:"";
function bar15(v,max,col){max=max||5;return v==null?`<span class="muted">-</span>`:`<span class="mbar"><i style="width:${Math.max(2,100*v/max)}%;background:${col||"var(--accent)"}"></i></span> <b>${v}</b>`;}
// action editor inside a details modal
let ACT=null;
function actionHTML(a,cur){ACT=clone(a||{text:"",status:"Planned"});return `<details ${a&&a.text?"open":""}><summary><b>POA&amp;M action</b> (optional): a remediation task for this gap</summary>
 <label class="f">Action<input value="${E(ACT.text||"")}" oninput="ACT.text=this.value"></label>
 <div class="grid3"><label class="f">Status<select onchange="ACT.status=this.value">${optList(M.mitigation_statuses,ACT.status||"Planned")}</select></label><label class="f">Owner<input value="${E(ACT.owner||"")}" oninput="ACT.owner=this.value"></label><label class="f">Due date<input type="date" value="${E(ACT.due||"")}" oninput="ACT.due=this.value"></label>
 <label class="f">Priority (1 to 5)<select onchange="ACT.priority=+this.value">${optList([[0,"-"],[1,"1"],[2,"2"],[3,"3"],[4,"4"],[5,"5"]],ACT.priority||0)}</select></label>${moneyIn(ACT.cost,"ACT.cost","Budget (optional)",cur)}${moneyIn(ACT.actual_cost,"ACT.actual_cost","Actual cost (optional)",cur)}</div>
 <label class="f">Milestones<textarea oninput="ACT.milestones=this.value">${E(ACT.milestones||"")}</textarea></label></details>`;}
const actOut=()=>ACT&&ACT.text&&ACT.text.trim()?ACT:null;
async function curOf(id){try{return (await api("/api/node?id="+encodeURIComponent(id))).currency;}catch(e){return ST.project.currency;}}
// open the place a POA&M gap action came from
async function openRecord(r){const map={csms:["maturity","csms"],cmmi:["maturity","cmmi"],bp:["maturity","bp"],csf:["csf"],sr:["zones"],qresp:["questionnaires"]};const m=map[r.kind]||["dashboard"];
 if(r.kind=="sr"){ZS.suc=r.suc;ZS.zone=r.scope;}else{SCOPE[m[0]]=r.scope;if(m[1])TAB.mat=m[1];if(r.kind=="qresp")QS.set=r.key.split(":")[0];}go(m[0]);}

// ---------- governance
let G=null,GS=null;
function govDefault(){return {model:"",model_notes:"",charter:{},committees:[],roles:[],approvals:[],policies:[],reporting:[]};}
R.governance=async()=>{const sel=scopeSel("governance",["organization","region","site"],"Governance for");if(!SCOPE.governance)return `<h2>Governance</h2>${sel}`;const sc=SCOPE.governance;
 if(GS!=sc||!G){await recLoad("gov",sc);G=Object.assign(govDefault(),clone(recGet("gov",sc,"main")));GS=sc;}
 const t=tabs("gov",[["model","Model and charter"],["committees","Committees"],["roles","Roles"],["approvals","Risk approval authority"],["policies","Policies"],["reporting","Reporting duties"]]);
 return `<h2>Governance</h2><p class="muted">Governance structure, committees, roles, the charter, risk approval authority, policies and reporting duties. Record it at the organization level; regions and sites can have their own where the model is matrixed or federated.</p>${sel}${t}<div class="panel" id="govpanel" data-as="gov">${GOVTAB[TAB.gov]()}</div><div class="row"><button onclick="saveGov()">Save governance</button></div>`;};
const GOVTAB={};
const gIn=(path,v,label,area)=>area?`<label class="f">${E(label)}<textarea oninput="${path}=this.value">${E(v||"")}</textarea></label>`:`<label class="f">${E(label)}<input value="${E(v||"")}" oninput="${path}=this.value"></label>`;
GOVTAB.model=()=>{const c=G.charter;return `<div class="grid2b"><label class="f">Governance model<select onchange="G.model=this.value">${optList(P().gov_models,G.model,"")}</select></label><div></div></div>${gIn("G.model_notes",G.model_notes,"How the model works (who decides what, across organization, regions and sites)",1)}
 <h3>Charter</h3><div class="grid2b">${gIn("G.charter.title",c.title,"Charter title")}${gIn("G.charter.approved_by",c.approved_by,"Approved by")}<label class="f">Effective date<input type="date" value="${E(c.effective||"")}" oninput="G.charter.effective=this.value"></label><label class="f">Next review<input type="date" value="${E(c.review||"")}" oninput="G.charter.review=this.value"></label></div>
 ${[["purpose","Purpose"],["mission","Mission and objectives"],["scope","Scope"],["authority","Authority"],["membership","Membership"],["meetings","Meetings and cadence"],["decision_making","Decision making and quorum"],["reporting","Reporting and escalation"],["amendments","Amendments"]].map(([k,l])=>gIn("G.charter."+k,c[k],l,1)).join("")}`;};
function listTab(key,cols,blank,intro){const rows=G[key];return `<p class="muted">${intro}</p>${rows.length?`<table><tr>${cols.map(c=>`<th>${E(c[1])}</th>`).join("")}<th></th></tr>${rows.map((r,i)=>`<tr>${cols.map(([k,l,kind])=>`<td>${Array.isArray(kind)?`<select onchange="G.${key}[${i}].${k}=this.value">${optList(kind,r[k])}</select>`:kind=="date"?`<input type="date" value="${E(r[k]||"")}" oninput="G.${key}[${i}].${k}=this.value">`:kind=="area"?`<textarea oninput="G.${key}[${i}].${k}=this.value">${E(r[k]||"")}</textarea>`:`<input value="${E(r[k]||"")}" oninput="G.${key}[${i}].${k}=this.value">`}</td>`).join("")}<td><button class="danger" onclick="G.${key}.splice(${i},1);document.getElementById('govpanel').innerHTML=GOVTAB[TAB.gov]()">Remove</button></td></tr>`).join("")}</table>`:`<p class="muted">None yet.</p>`}
 <button class="sec" onclick='G.${key}.push(${JSON.stringify(blank)});document.getElementById("govpanel").innerHTML=GOVTAB[TAB.gov]()'>Add</button>`;}
GOVTAB.roles=()=>listTab("roles",[["role","Role"],["person","Person"],["org","Organization or unit"],["responsibilities","Responsibilities","area"],["raci","RACI"]],{role:"",person:"",org:"",responsibilities:"",raci:""},"Security roles and who holds them (62443-2-1 ORG 1.3).");
GOVTAB.approvals=()=>listTab("approvals",[["band","Residual risk band",[["2","Medium"],["3","High"],["4","Critical"],["1","Low"]]],["approver","Approver"],["committee","Committee"],["notes","Notes","area"]],{band:"3",approver:"",committee:"",notes:""},"Who approves residual risk above tolerable risk, by band. The approvers appear as choices in risk resolution (wizard step 9).");
GOVTAB.policies=()=>listTab("policies",[["name","Policy"],["owner","Owner"],["status","Status",P().policy_statuses],["approved","Approved","date"],["next_review","Next review","date"],["reference","Reference"]],{name:"",owner:"",status:"Draft",approved:"",next_review:"",reference:""},"Policies and standards that apply.");
GOVTAB.reporting=()=>listTab("reporting",[["obligation","Obligation"],["regulation","Regulation or contract"],["reporter","Who reports"],["recipient","To whom"],["deadline","Deadline"],["notes","Notes","area"]],{obligation:"",regulation:"",reporter:"",recipient:"",deadline:"",notes:""},"Incident and other reporting duties: who reports, to whom, within what deadline. Incident response itself is out of scope.");
GOVTAB.committees=()=>`<p class="muted">Executive and technical committees, councils and boards, with their members.</p>${G.committees.map((c,i)=>`<div class="panel" style="background:var(--bg)"><div class="row"><b>${E(c.name||"Committee "+(i+1))}</b><button class="danger" style="margin-left:auto" onclick="G.committees.splice(${i},1);document.getElementById('govpanel').innerHTML=GOVTAB.committees()">Remove</button></div>
 <div class="grid3">${gIn(`G.committees[${i}].name`,c.name,"Name")}<label class="f">Type<select onchange="G.committees[${i}].type=this.value">${optList(P().committee_types,c.type)}</select></label>${gIn(`G.committees[${i}].chair`,c.chair,"Chair")}${gIn(`G.committees[${i}].cadence`,c.cadence,"Meeting cadence")}${gIn(`G.committees[${i}].quorum`,c.quorum,"Quorum")}${gIn(`G.committees[${i}].reports_to`,c.reports_to,"Reports to")}</div>
 ${gIn(`G.committees[${i}].purpose`,c.purpose,"Purpose",1)}<div class="grid2b">${gIn(`G.committees[${i}].authority`,c.authority,"Authority",1)}${gIn(`G.committees[${i}].decision_rights`,c.decision_rights,"Decision rights",1)}</div>
 <b>Members</b>${(c.members||[]).length?`<table><tr><th>Name</th><th>Title</th><th>Organization</th><th>Role</th><th>Contact</th><th></th></tr>${c.members.map((m,j)=>`<tr>${["name","title","org"].map(k=>`<td><input value="${E(m[k]||"")}" oninput="G.committees[${i}].members[${j}].${k}=this.value"></td>`).join("")}<td><select onchange="G.committees[${i}].members[${j}].role=this.value">${optList(P().member_roles,m.role)}</select></td><td><input value="${E(m.contact||"")}" oninput="G.committees[${i}].members[${j}].contact=this.value"></td><td><button class="danger" onclick="G.committees[${i}].members.splice(${j},1);document.getElementById('govpanel').innerHTML=GOVTAB.committees()">Remove</button></td></tr>`).join("")}</table>`:""}
 <button class="sec" onclick="(G.committees[${i}].members=G.committees[${i}].members||[]).push({name:'',title:'',org:'',role:'Member',contact:''});document.getElementById('govpanel').innerHTML=GOVTAB.committees()">Add member</button></div>`).join("")}
 <button class="sec" onclick="G.committees.push({name:'',type:'Executive committee',chair:'',cadence:'',purpose:'',authority:'',decision_rights:'',quorum:'',reports_to:'',members:[]});document.getElementById('govpanel').innerHTML=GOVTAB.committees()">Add committee</button>`;
async function saveGov(){try{await recSave("gov",SCOPE.governance,"main",G);G=null;await render();}catch(e){}}

// ---------- security program and maturity (62443-2-1, CMMI, best practices)
R.maturity=async()=>{const sel=scopeSel("maturity",["organization","region","site"],"Assessment for");const sc=SCOPE.maturity;if(!sc)return `<h2>Security program and maturity</h2>${sel}`;
 const t=tabs("mat",[["csms","62443-2-1 security program"],["cmmi","CMMI maturity by domain"],["bp","10 universal best practices"]]);
 return `<h2>Security program and maturity</h2><p class="muted">The asset owner's security program against ISA/IEC 62443-2-1:2024 (status and maturity level per requirement), CMMI maturity by security practice domain (0 to 5), and the 10 universal best practices matrix. The lowest 62443-2-1 maturity level (or the CMMI total) feeds each zone's security protection rating (SPR).</p>${sel}${t}${await MATTAB[TAB.mat](sc)}`;};
const MATTAB={};
MATTAB.csms=async sc=>{await recLoad("csms",sc);const sm=await api(`/api/program/summary?what=csms&scope=${encodeURIComponent(sc)}`);const f=filt.csms||"";
 const groups=[];P().csms.forEach(r=>{let g=groups.find(x=>x.spe==r[5]);if(!g){g={spe:r[5],title:r[6],rows:[]};groups.push(g);}g.rows.push(r);});
 return `<div class="panel"><div class="row" style="gap:24px;align-items:flex-start"><div><div class="muted">Assessed</div><div class="n">${sm.assessed} / 87</div></div><div><div class="muted">Average ML</div><div class="n">${sm.avg_ml??"-"}</div></div><div><div class="muted">Lowest ML (feeds SPR)</div><div class="n">${sm.min_ml??"-"}</div></div>
 <div>${P().csms_statuses.map(s=>`<span class="pill">${E(s)}: ${sm.counts[s]||0}</span>`).join("")}</div></div>
 <table style="margin-top:10px"><tr><th>Element</th><th>Average ML</th><th>Met</th><th>Partially</th><th>Not met</th><th>N/A</th></tr>${sm.by_spe.map(s=>`<tr><td>${E(s.spe)} ${E(s.title)}</td><td>${bar15(s.avg_ml,4)}</td><td>${s.counts["Met"]||0}</td><td>${s.counts["Partially met"]||0}</td><td>${s.counts["Not met"]||0}</td><td>${s.counts["Not applicable"]||0}</td></tr>`).join("")}</table></div>
 <div class="row"><select onchange='filt.csms=this.value;render()'>${optList([["","All requirements"],["open","Not assessed"],["gap","Partially met or not met"]],f)}</select></div>
 ${groups.map(g=>`<div class="panel"><h3>${E(g.spe)} ${E(g.title)}</h3><table><tr><th>Requirement</th><th>Status</th><th>Maturity level</th><th></th></tr>${g.rows.filter(r=>{const d=recGet("csms",sc,r[0]);return !f||(f=="open"&&!(d.status&&d.status!="Not assessed"))||(f=="gap"&&["Partially met","Not met"].includes(d.status));}).map(r=>{const d=recGet("csms",sc,r[0]);return `<tr><td><b>${E(r[0])}</b> ${E(r[1])}<div class="muted" style="font-size:12px">${E(r[2])}</div></td>
  <td><select onchange='csmsQuick(${E(JSON.stringify(r[0]))},{status:this.value})'>${optList(P().csms_statuses,d.status||"Not assessed")}</select></td>
  <td><select onchange='csmsQuick(${E(JSON.stringify(r[0]))},{ml:+this.value})'>${optList([0,1,2,3,4].map(i=>[i,P().ml_names[i]]),d.ml||0)}</select></td>
  <td class="nw">${d.evidence?`<span class="pill">evidence</span>`:""}${badgeAct(d.action)}<button class="sec" onclick='csmsEdit(${E(JSON.stringify(r[0]))})'>Details</button></td></tr>`;}).join("")}</table></div>`).join("")}`;};
async function csmsQuick(id,patch){const sc=SCOPE.maturity;if(patch.status=="Not applicable"&&!recGet("csms",sc,id).justification){csmsEdit(id,patch);return;}await recSaveRender("csms",sc,id,patch);}
async function csmsEdit(id,pre){const sc=SCOPE.maturity,r=P().csms.find(x=>x[0]==id),d=Object.assign(clone(recGet("csms",sc,id)),pre||{}),cur=await curOf(sc);
 modal(`<h3>${E(id)} ${E(r[1])}</h3><p class="muted">${E(r[2])}</p><div class="grid2b"><label class="f">Status<select id="cs-st">${optList(P().csms_statuses,d.status||"Not assessed")}</select></label><label class="f">Maturity level<select id="cs-ml">${optList([0,1,2,3,4].map(i=>[i,P().ml_names[i]]),d.ml||0)}</select></label></div>
 <label class="f">Evidence (policy, procedure, training record, configuration, log, interview)<textarea id="cs-ev">${E(d.evidence||"")}</textarea></label><label class="f">Justification (required when not applicable)<textarea id="cs-ju">${E(d.justification||"")}</textarea></label><label class="f">Notes<textarea id="cs-no">${E(d.notes||"")}</textarea></label>
 ${actionHTML(d.action,cur)}<div class="row"><button onclick='csmsSave(${E(JSON.stringify(id))})'>Save</button><button class="sec" onclick="modal('')">Cancel</button></div>`,{k:"csms",a:[id]});}
async function csmsSave(id){const g=k=>document.getElementById(k).value;try{await recSave("csms",SCOPE.maturity,id,{status:g("cs-st"),ml:+g("cs-ml"),evidence:g("cs-ev"),justification:g("cs-ju"),notes:g("cs-no"),action:actOut()});modal("");await render();}catch(e){}}
const CMMI_STEPS=[];for(let i=0;i<=20;i++)CMMI_STEPS.push(i/4);
const cmmiOpts=v=>`<option value="">-</option>`+CMMI_STEPS.map(x=>`<option value="${x}" ${v!=null&&+v==x?"selected":""}>${x.toFixed(2)}${Number.isInteger(x)?" "+(P().cmmi_levels.find(l=>l[0]==String(x))||[,""])[1]:""}</option>`).join("");
MATTAB.cmmi=async sc=>{await recLoad("cmmi",sc);const sm=await api(`/api/program/summary?what=cmmi&scope=${encodeURIComponent(sc)}`);
 return `<div class="panel"><div class="row" style="gap:24px"><div><div class="muted">Total security program CMMI score</div><div class="n">${sm.total??"-"}</div><div class="muted">average of ${sm.scored} scored domain(s)</div></div><div class="muted" style="max-width:620px">Levels: ${P().cmmi_levels.map(l=>`<b>${E(l[0])}</b> ${E(l[1])}`).join(" · ")}. Quarter steps (for example 1.25, 1.5, 1.75) show progress toward the next level.</div></div>
 ${bars(sm.domains.filter(d=>d.score!=null).map(d=>({label:d.name.replace(/ &.*| Program$/,""),score:d.score})),[["score","CMMI score","#1f5fae"]],200,"__num",5)}</div>
 <div class="panel"><table><tr><th>Security practice domain</th><th>Score</th><th></th></tr>${P().cmmi_domains.map(([id,name,hint])=>{const d=recGet("cmmi",sc,id),s=sm.domains.find(x=>x.id==id);return `<tr><td><b>${E(name)}</b>${hint?`<div class="muted" style="font-size:12px">${E(hint)}</div>`:""}</td><td class="nw">${s.na?"N/A":bar15(s.score,5)}${(d.items||[]).length?` <span class="muted">(${d.items.length} item(s))</span>`:""}</td><td class="nw">${badgeAct(d.action)}<button class="sec" onclick='cmmiEdit("${id}")'>Score</button></td></tr>`;}).join("")}</table></div>`;};
let CMI=null;
async function cmmiEdit(id){const sc=SCOPE.maturity,dm=P().cmmi_domains.find(x=>x[0]==id);CMI=Object.assign({items:[],score:null,na:false,comments:"",recommendations:""},clone(recGet("cmmi",sc,id)));CMI._cur=await curOf(sc);cmmiModal(id,dm);}
function cmmiModal(id,dm){dm=dm||P().cmmi_domains.find(x=>x[0]==id);const a=CMI.action;
 modal(`<h3>${E(dm[1])}</h3>${dm[2]?`<p class="muted">${E(dm[2])}</p>`:""}<p class="muted">Score each item 0 to 5 (quarter steps); the domain score is their average. With no items, give the domain one score.</p>
 ${CMI.items.map((it,i)=>`<div class="row" style="margin-bottom:6px"><input style="flex:1" value="${E(it.text)}" placeholder="Item (for example a policy, procedure or practice)" oninput="CMI.items[${i}].text=this.value"><select onchange="CMI.items[${i}].score=this.value===''?null:+this.value">${cmmiOpts(it.score)}</select><label><input type="checkbox" ${it.na?"checked":""} onchange="CMI.items[${i}].na=this.checked"> N/A</label><button class="danger" onclick="CMI.items.splice(${i},1);cmmiModal('${id}')">Remove</button></div>`).join("")}
 <button class="sec" onclick="CMI.items.push({text:'',score:null,na:false});cmmiModal('${id}')">Add item</button>
 ${CMI.items.length?"":`<label class="f" style="margin-top:8px">Domain score<select onchange="CMI.score=this.value===''?null:+this.value">${cmmiOpts(CMI.score)}</select></label>`}
 <label class="row" style="margin:8px 0"><input type="checkbox" ${CMI.na?"checked":""} onchange="CMI.na=this.checked"> Domain not applicable</label>
 <label class="f">Comments, observations, findings<textarea oninput="CMI.comments=this.value">${E(CMI.comments||"")}</textarea></label><label class="f">Recommendations<textarea oninput="CMI.recommendations=this.value">${E(CMI.recommendations||"")}</textarea></label>
 ${actionHTML(a,CMI._cur)}<div class="row"><button onclick="cmmiSave('${id}')">Save</button><button class="sec" onclick="modal('')">Cancel</button></div>`,{k:"cmmi",a:[id]});}
async function cmmiSave(id){const d=clone(CMI);delete d._cur;d.action=actOut();try{await recSave("cmmi",SCOPE.maturity,id,d);modal("");await render();}catch(e){}}
MATTAB.bp=async sc=>{await recLoad("bp",sc);
 return `<div class="panel"><p class="muted">Rate each practice's maturity level and how widely it is implemented across ICS assets.</p><p>${P().bp_mls.map((m,i)=>`<span class="pill" title="${E(m)}">${E(m.split(" - ")[0])}</span>`).join("")} · Coverage: ${P().bp_coverage.map(c=>`<span class="pill" title="${E(c[1])}">${E(c[0])}</span>`).join("")}</p>
 <table><tr><th>Practice</th><th>Maturity level</th><th>Coverage</th><th></th></tr>${P().bp.map(([id,name,guide])=>{const d=recGet("bp",sc,id);return `<tr><td><b>${E(name)}</b><details><summary class="muted">Guidance</summary><div class="muted" style="font-size:13px">${E(guide)}</div></details></td>
 <td><select onchange='recSaveRender("bp",SCOPE.maturity,"${id}",{ml:this.value===""?null:+this.value})'>${optList(P().bp_mls.map((m,i)=>[i,m.split(" - ")[0]+" "+(m.split(" - ")[1]||"").slice(0,40)]),d.ml??"","-")}</select></td>
 <td><select onchange='recSaveRender("bp",SCOPE.maturity,"${id}",{coverage:this.value})'>${optList(P().bp_coverage.map(c=>[c[0],c[0]+": "+c[1].slice(0,48)+"..."]),d.coverage||"","-")}</select></td>
 <td class="nw">${badgeAct(d.action)}<button class="sec" onclick='bpEdit("${id}")'>Details</button></td></tr>`;}).join("")}</table></div>`;};
async function bpEdit(id){const sc=SCOPE.maturity,b=P().bp.find(x=>x[0]==id),d=recGet("bp",sc,id),cur=await curOf(sc);
 modal(`<h3>${E(b[1])}</h3><label class="f">Notes<textarea id="bp-no">${E(d.notes||"")}</textarea></label>${actionHTML(d.action,cur)}<div class="row"><button onclick='bpSave("${id}")'>Save</button><button class="sec" onclick="modal('')">Cancel</button></div>`,{k:"bp",a:[id]});}
async function bpSave(id){try{await recSave("bp",SCOPE.maturity,id,{notes:document.getElementById("bp-no").value,action:actOut()});modal("");await render();}catch(e){}}

// ---------- NIST CSF 2.0
R.csf=async()=>{const sel=scopeSel("csf",["organization","region","site"],"Profile for");const sc=SCOPE.csf;if(!sc)return `<h2>NIST CSF 2.0</h2>${sel}`;
 await recLoad("csf",sc);await recLoad("csf_tier",sc);const sm=await api(`/api/program/summary?what=csf&scope=${encodeURIComponent(sc)}`);const tier=recGet("csf_tier",sc,"tier");const f=filt.csf||"";
 const sOpt=v=>optList([0,1,2,3,4,5].map(i=>[i,i?i+" "+P().csf_scale[i]:"-"]),v||0);
 return `<h2>NIST CSF 2.0</h2><p class="muted">Current and target profiles across Govern, Identify, Protect, Detect, Respond and Recover. Each subcategory is scored 1 to 5 (1 Not implemented ... 5 Fully implemented and improving); the gap is target minus current.</p>${sel}
 <div class="panel"><div class="grid3"><label class="f">Current tier<select onchange='recSaveRender("csf_tier",SCOPE.csf,"tier",{current:+this.value})'>${optList([0,1,2,3,4].map(i=>[i,i?P().csf_tiers[i]:"-"]),tier.current||0)}</select></label><label class="f">Target tier<select onchange='recSaveRender("csf_tier",SCOPE.csf,"tier",{target:+this.value})'>${optList([0,1,2,3,4].map(i=>[i,i?P().csf_tiers[i]:"-"]),tier.target||0)}</select></label><div><div class="muted">Subcategories scored</div><div class="n">${sm.assessed} / 106</div></div></div>
 ${bars(sm.functions.map(x=>({label:x.title,current:x.current||0,target:x.target||0})),[["current","Current profile","#1f5fae"],["target","Target profile","#2e7d32"]],200,"__num",5)}</div>
 <div class="row"><select onchange='filt.csf=this.value;render()'>${optList([["","All subcategories"],["open","Not scored"],["gap","Gap (target above current)"]],f)}</select></div>
 ${P().csf.map(fn=>`<div class="panel"><h3>${E(fn[1])} (${E(fn[0])}) ${(()=>{const s=sm.functions.find(x=>x.id==fn[0]);return s.current!=null?`<span class="muted" style="font-weight:400">current ${s.current} · target ${s.target??"-"}</span>`:"";})()}</h3>
 ${fn[2].map(c=>{const rows=c[3].filter(s=>{const d=recGet("csf",sc,s[0]);return !f||(f=="open"&&!d.current&&!d.na)||(f=="gap"&&d.target&&d.current&&d.target>d.current);});if(!rows.length)return "";const cs=sm.functions.find(x=>x.id==fn[0]).categories.find(x=>x.id==c[0]);
  return `<details ${f?"open":""}><summary><b>${E(c[0])}</b> ${E(c[1])} ${cs.current!=null?`<span class="muted">current ${cs.current} · target ${cs.target??"-"}</span>`:""}</summary><p class="muted" style="font-size:13px">${E(c[2])}</p><table><tr><th>Subcategory</th><th>Current</th><th>Target</th><th>N/A</th><th></th></tr>
  ${rows.map(s=>{const d=recGet("csf",sc,s[0]);return `<tr><td><b>${E(s[0])}</b> ${E(s[1])}</td><td><select onchange='recSaveRender("csf",SCOPE.csf,"${s[0]}",{current:+this.value})'>${sOpt(d.current)}</select></td><td><select onchange='recSaveRender("csf",SCOPE.csf,"${s[0]}",{target:+this.value})'>${sOpt(d.target)}</select></td><td><input type="checkbox" ${d.na?"checked":""} onchange='recSaveRender("csf",SCOPE.csf,"${s[0]}",{na:this.checked})'></td><td class="nw">${badgeAct(d.action)}<button class="sec" onclick='csfEdit("${s[0]}")'>Details</button></td></tr>`;}).join("")}</table></details>`;}).join("")}</div>`).join("")}`;};
async function csfEdit(id){const sc=SCOPE.csf,d=recGet("csf",sc,id),cur=await curOf(sc);let txt="";P().csf.forEach(f=>f[2].forEach(c=>c[3].forEach(s=>{if(s[0]==id)txt=s[1];})));
 modal(`<h3>${E(id)}</h3><p class="muted">${E(txt)}</p><label class="f">Notes and evidence<textarea id="csf-no">${E(d.notes||"")}</textarea></label>${actionHTML(d.action,cur)}<div class="row"><button onclick='csfSave("${id}")'>Save</button><button class="sec" onclick="modal('')">Cancel</button></div>`,{k:"csf",a:[id]});}
async function csfSave(id){try{await recSave("csf",SCOPE.csf,id,{notes:document.getElementById("csf-no").value,action:actOut()});modal("");await render();}catch(e){}}

// ---------- zones and security levels (62443-3-2 / 62443-3-3 / TR84 SPR)
let ZS={suc:null,zone:null},ZR=null;
const slOpt=(v,auto)=>`<option value="0">${auto?"Auto ("+auto+")":"-"}</option>`+[1,2,3,4].map(i=>`<option value="${i}" ${v==i?"selected":""}>${i}</option>`).join("");
R.zones=async()=>{const sucs=sucList();if(!sucs.length)return `<h2>Zones and security levels</h2><div class="panel">Add a system under consideration (SuC) with zones and conduits on the Hierarchy page first.</div>`;
 if(!ZS.suc||!sucs.find(s=>s.id==ZS.suc))ZS.suc=sucs[0].id;const zl=await api("/api/zones?suc="+encodeURIComponent(ZS.suc));const lc=await api("/api/lifecycle?suc="+encodeURIComponent(ZS.suc));
 if(ZS.zone&&!zl.find(z=>z.id==ZS.zone))ZS.zone=null;
 return `<h2>Zones and security levels</h2><p class="muted">ISA/IEC 62443-3-2 zones and conduits with their target security level (SL-T, per foundational requirement) and target security protection rating (SPR-T); 62443-3-3 system requirements assessed per zone for the achieved level (SL-A); and the SPR from SL-A and organizational maturity (ISA-TR84.00.09-2024 Annex I).</p>
 <label class="f" style="max-width:520px">System under consideration (SuC)<select onchange='ZS.suc=this.value;ZS.zone=null;render()'>${sucs.map(s=>`<option value="${s.id}" ${s.id==ZS.suc?"selected":""}>${E(T.paths[s.id])}</option>`).join("")}</select></label>
 <div class="panel"><h3>Zones and conduits</h3>${zl.length?`<table><tr><th>Zone or conduit</th><th>SL-T</th><th>SL-A</th><th>FR gaps</th><th>ML</th><th>SPR-T</th><th>SPR</th><th>Hackable scenarios</th><th></th></tr>${zl.map(z=>`<tr ${z.id==ZS.zone?'style="background:var(--accent2)"':""}><td>${E(z.name)} <span class="ty">${E(TL(z.type))}</span>${z.warnings.map(w=>`<div style="color:var(--crit);font-size:12px">${E(w)}</div>`).join("")}</td><td>${z.sl_t||"-"}</td><td>${z.sl_a??"-"}</td><td>${z.fr_gaps?`<b style="color:var(--crit)">${z.fr_gaps}</b>`:"0"}</td><td>${z.ml||"-"}</td><td>${z.spr_t||"-"}</td><td>${z.spr_t||z.sl_a!=null?`<b style="color:${z.spr_gap?"var(--crit)":"var(--ok)"}">${z.spr}</b>`:"-"}</td><td>${z.hackable} of ${z.scenarios}</td><td><button class="sec" onclick='ZS.zone="${z.id}";ZR=null;render()'>Assess</button></td></tr>`).join("")}</table>`:`<p class="muted">No zones or conduits under this SuC yet.</p>`}</div>
 ${ZS.zone?await zonePanel(zl.find(z=>z.id==ZS.zone)):""}
 <div class="panel"><h3>62443-3-2 workflow (ZCR 1 to 7)</h3><p class="muted">Track each zone and conduit requirement for this SuC. ZCR 3.4 to 3.6 are recommendations.</p><details><summary>${(()=>{const c=Object.values(lc.zcr).filter(x=>x.status=="Complete").length;return c+" of 32 complete";})()}</summary><table><tr><th>ZCR</th><th>Status</th><th>Date</th><th>Notes</th><th></th></tr>
 ${P().zcrs.map(z=>{const d=lc.zcr[z[0]]||{};return `<tr><td><b>${E(z[0])}</b> ${E(z[1])}${z[5]?" <i class='muted'>(recommendation)</i>":""}<div class="muted" style="font-size:12px">${E(z[2])}</div></td><td><select onchange='zcrSave("${z[0]}",{status:this.value})'>${optList(P().stage_statuses,d.status||"Not started")}</select></td><td><input type="date" value="${E(d.date||"")}" onchange='zcrSave("${z[0]}",{date:this.value})'></td><td><input value="${E(d.notes||"")}" onchange='zcrSave("${z[0]}",{notes:this.value})'></td><td class="nw">${badgeAct(d.action)}<button class="sec" onclick='gapAction("zcr",ZS.suc,"${z[0]}",${E(JSON.stringify(z[0]+" "+z[1]))})'>POA&amp;M</button></td></tr>`;}).join("")}</table></details></div>`;};
async function zcrSave(id,patch){RC["zcr@"+ZS.suc]=(await api("/api/lifecycle?suc="+encodeURIComponent(ZS.suc))).zcr;await recSave("zcr",ZS.suc,id,patch,true);}
async function zonePanel(z){if(!ZR||ZR.id!=z.id)ZR={id:z.id,rec:clone(z.record),srs:clone(z.srs)};RC["sr@"+z.id]=ZR.srs;const r=ZR.rec,cur=await curOf(z.id);ZCUR=cur;const md=z.ml_detail;
 return `<div class="panel" id="zonepanel" data-as="zone"><h3>${E(z.name)} <span class="ty">${E(TL(z.type))}</span></h3><p class="muted">${E(z.path)}</p>
 <div class="row" style="gap:24px;margin-bottom:8px"><div><div class="muted">SL-T</div><div class="n">${z.sl_t||"-"}</div></div><div><div class="muted">SL-A (technical rating: lowest SR)</div><div class="n">${z.sl_a??"-"}</div></div><div><div class="muted">ML</div><div class="n">${z.ml||"-"}</div></div><div><div class="muted">SPR-T</div><div class="n">${z.spr_t||"-"}</div></div><div><div class="muted">SPR</div><div class="n" style="color:${z.spr_gap?"var(--crit)":"inherit"}">${z.sl_a!=null?z.spr:"-"}</div></div></div>
 <h3>Targets</h3><p class="muted">From the risk assessment: highest SL-T ${z.sl_t_auto||"-"} and SPR-T ${z.spr_t_auto||"-"} of the hackable scenarios located here. Set values to override.</p>
 <table class="frt"><tr><th></th>${Object.keys(P().frs).map(f=>`<th title="${E(P().frs[f])}">${f}</th>`).join("")}</tr><tr><th>SL-T</th>${Object.keys(P().frs).map(f=>`<td><select onchange="ZR.rec.sl_t.${f}=+this.value">${slOpt(r.sl_t[f],z.sl_t_auto)}</select></td>`).join("")}</tr>
 <tr><th>SL-A</th>${Object.keys(P().frs).map(f=>`<td>${z.fr[f].sl_a??"-"}${z.fr[f].open?` <span class="muted" title="SRs not yet assessed">(${z.fr[f].open} open)</span>`:""}</td>`).join("")}</tr><tr><th>Gap</th>${Object.keys(P().frs).map(f=>`<td>${z.fr[f].gap?`<b style="color:var(--crit)">${z.fr[f].gap}</b>`:"-"}</td>`).join("")}</tr></table>
 <div class="grid3"><label class="f">SPR-T<select onchange="ZR.rec.spr_t=+this.value">${slOpt(r.spr_t,z.spr_t_auto)}</select></label>
 <label class="f">Maturity level used for SPR<select onchange="ZR.rec.ml_source=this.value;document.getElementById('zml').style.display=this.value=='manual'?'':'none'">${optList([["auto","Automatic (62443-2-1, else CMMI)"],["csms","62443-2-1 lowest ML ("+(md.csms_ml||"-")+")"],["cmmi","CMMI total "+(md.cmmi??"-")+" (ML "+(md.cmmi_ml||"-")+")"],["manual","Set manually"]],r.ml_source||"auto")}</select></label>
 <label class="f" id="zml" style="${r.ml_source=="manual"?"":"display:none"}">Maturity level<select onchange="ZR.rec.ml=+this.value">${optList([1,2,3,4].map(i=>[i,P().ml_names[i]]),r.ml||1)}</select></label></div>
 <h3>62443-3-3 system requirements</h3><p class="muted">Record the security level each requirement achieves in this zone (0 to 4) or mark it not applicable. Each FR's SL-A is the lowest of its requirements.</p>
 ${Object.entries(P().frs).map(([f,fn])=>`<details ${z.fr[f].gap?"open":""}><summary><b>${f}</b> ${E(fn)} · SL-T ${z.fr[f].sl_t||"-"} · SL-A ${z.fr[f].sl_a??"-"}</summary><table><tr><th>Requirement</th><th>SL-A</th><th>Evidence</th><th></th></tr>${P().srs.filter(s=>s[1]==f).map(s=>{const d=ZR.srs[s[0]]||{};return `<tr><td><b>${E(s[0])}</b> ${E(s[2])}</td><td><select onchange='srQuick("${s[0]}",this.value)'><option value="">-</option>${[0,1,2,3,4].map(i=>`<option value="${i}" ${d.sl_a===i&&!d.na?"selected":""}>${i}</option>`).join("")}<option value="na" ${d.na?"selected":""}>N/A</option></select></td><td>${d.evidence?E(d.evidence.slice(0,60)):""}</td><td class="nw">${badgeAct(d.action)}<button class="sec" onclick='srEdit("${s[0]}")'>Details</button></td></tr>`;}).join("")}</table></details>`).join("")}
 <h3>Zone and conduit characteristics (ZCR 6.4)</h3><div class="grid2b">${Object.entries(P().zone_chars).map(([k,l])=>`<label class="f">${k}) ${E(l)}<textarea oninput="ZR.rec.chars.${k}=this.value">${E(r.chars[k]||"")}</textarea></label>`).join("")}</div>
 <label class="f">Notes<textarea oninput="ZR.rec.notes=this.value">${E(r.notes||"")}</textarea></label>
 <div class="row"><button onclick="zoneSave()">Save zone</button>${badgeAct(ZR.rec.action)}<button class="sec" onclick='gapAction("zone",ZS.zone,"sl",${E(JSON.stringify("Zone "+z.name+" (security level and SPR gaps)"))})'>POA&amp;M action</button><button class="sec" onclick="ZS.zone=null;render()">Close</button></div></div>`;}
let ZCUR="USD";
async function zoneSave(){try{await recSave("zone",ZS.zone,"sl",ZR.rec);ZR=null;await render();}catch(e){}}
async function srQuick(id,v){const patch=v=="na"?{na:true,sl_a:null}:{na:false,sl_a:v===""?null:+v};const y=window.scrollY;try{const r=await recSave("sr",ZS.zone,id,patch,true);ZR.srs[id]=r.data;const keep=ZR.rec;ZR=null;await render();if(ZR)ZR.rec=keep;window.scrollTo(0,y);}catch(e){}}
function srEdit(id){const s=P().srs.find(x=>x[0]==id),d=ZR.srs[id]||{};
 modal(`<h3>${E(id)} ${E(s[2])}</h3><label class="f">Evidence<textarea id="sr-ev">${E(d.evidence||"")}</textarea></label><label class="f">Notes<textarea id="sr-no">${E(d.notes||"")}</textarea></label>${actionHTML(d.action,ZCUR)}<div class="row"><button onclick='srSave("${id}")'>Save</button><button class="sec" onclick="modal('')">Cancel</button></div>`,{k:"sr",a:[id]});}
async function srSave(id){try{const r=await recSave("sr",ZS.zone,id,{evidence:document.getElementById("sr-ev").value,notes:document.getElementById("sr-no").value,action:actOut()});ZR.srs[id]=r.data;modal("");const keep=ZR.rec;ZR=null;await render();if(ZR)ZR.rec=keep;}catch(e){}}

// ---------- TR84 lifecycle
R.lifecycle=async()=>{const sucs=sucList();if(!sucs.length)return `<h2>TR84 lifecycle</h2><div class="panel">Add a system under consideration (SuC) on the Hierarchy page first.</div>`;
 if(!ZS.suc||!sucs.find(s=>s.id==ZS.suc))ZS.suc=sucs[0].id;const lc=await api("/api/lifecycle?suc="+encodeURIComponent(ZS.suc));RC["tr84@"+ZS.suc]=Object.fromEntries(lc.stages.map(s=>[s.id,s.data]));
 const done=lc.stages.filter(s=>s.data.status=="Complete").length,na=lc.stages.filter(s=>s.data.status=="Not applicable").length;
 return `<h2>ISA-TR84.00.09-2024 lifecycle</h2><p class="muted">Track each lifecycle stage for the SuC, from management and scope through the initial and detailed cybersecurity risk assessments, requirements, the five cybersecurity stage assessments (CSSA 1 to 5), SPR verification, implementation, operation and change. Indicators show what OTRiskGRC already holds for a stage. Clause numbers follow the ballot copy; confirm them against the published edition.</p>
 <label class="f" style="max-width:520px">System under consideration (SuC)<select onchange='ZS.suc=this.value;render()'>${sucs.map(s=>`<option value="${s.id}" ${s.id==ZS.suc?"selected":""}>${E(T.paths[s.id])}</option>`).join("")}</select></label>
 <div class="panel"><p><b>${done}</b> of ${lc.stages.length-na} applicable stages complete</p><span class="mbar" style="width:320px"><i style="width:${100*done/Math.max(1,lc.stages.length-na)}%;background:var(--ok)"></i></span></div>
 <div class="panel"><table><tr><th>Clause</th><th>Stage</th><th>In OTRiskGRC</th><th>Status</th><th>Date</th><th>Owner</th><th>Notes</th><th></th></tr>${lc.stages.map(s=>`<tr><td>${E(s.clause)}</td><td>${E(s.title)}</td><td class="muted">${E(s.auto)}</td><td><select onchange='recSave("tr84",ZS.suc,"${s.id}",{status:this.value})'>${optList(P().stage_statuses,s.data.status||"Not started")}</select></td><td><input type="date" value="${E(s.data.date||"")}" onchange='recSave("tr84",ZS.suc,"${s.id}",{date:this.value})'></td><td><input value="${E(s.data.owner||"")}" onchange='recSave("tr84",ZS.suc,"${s.id}",{owner:this.value},true)'></td><td><input value="${E(s.data.notes||"")}" onchange='recSave("tr84",ZS.suc,"${s.id}",{notes:this.value},true)'></td><td class="nw">${badgeAct(s.data.action)}<button class="sec" onclick='gapAction("tr84",ZS.suc,"${s.id}",${E(JSON.stringify("Clause "+s.clause+" "+s.title))})'>POA&amp;M</button></td></tr>`).join("")}</table></div>`;};

// ---------- KPIs (ISA-TR84.00.09-2024 Annex L)
let KP=null;
R.kpis=async()=>{const k=await api("/api/kpis");if(!k.org)return `<h2>KPIs</h2><div class="panel">Add the organization on the Hierarchy page first.</div>`;RC["kpi@"+k.org]={};k.history.forEach(h=>RC["kpi@"+k.org]["P:"+h.period]=h.raw);
 const t=tabs("kpi",[["entry","Record a period"],["trend","Trends"]]);
 return `<h2>KPIs</h2><p class="muted">The 54 cybersecurity KPIs of ISA-TR84.00.09-2024 Annex L in 10 categories, saved for each period so you can track them over time. L.2.1, L.2.2, L.2.4, L.2.5, L.2.6, L.3.1, L.3.2, L.10.4 and L.10.5 are calculated from the data in OTRiskGRC and filled in for a new period; you can change any of them, and switch back to the calculated value.</p>${t}${TAB.kpi=="entry"?`<div data-as="kpi">${kpiEntry(k)}</div>`:kpiTrend(k)}`;};
function kpiVal(kd,v){if(!v||v.na||v.num===""||v.num==null||!+v.den)return null;const x=v.num/v.den;return kd.unit=="%"?Math.round(x*10000)/100:Math.round(x*100)/100;}
function kpiStat(kd,val,t){if(val==null)return "";t=t===""||t==null?kd.target:+t;return kd.dir=="gte"?(val>=t?"On target":val>=t*.9?"Near target":"Off target"):(val<=t?"On target":val<=t*1.1?"Near target":"Off target");}
const kpiCls=s=>s=="On target"?"b-Low":s=="Near target"?"b-Medium":s=="Off target"?"b-Critical":"";
let KCOMP={};
function kpiEntry(k){KCOMP=k.computed;if(!KP){const last=k.history[k.history.length-1];KP={period:"",date:new Date().toISOString().slice(0,10),values:{},targets:last?clone(last.raw.targets||{}):{},_new:true};}
 if(KP._new)Object.entries(k.computed).forEach(([id,c])=>{const v=KP.values[id]||{};if(!v.manual)KP.values[id]=Object.assign(v,{num:c.num,den:c.den,manual:false});});
 return `<div class="panel"><div class="grid3"><label class="f">Period (for example 2026-Q4)<input value="${E(KP.period)}" oninput="KP.period=this.value"></label><label class="f">Date<input type="date" value="${E(KP.date)}" oninput="KP.date=this.value"></label>
 <label class="f">Start from a saved period<select data-noas onchange="kpiLoad(this.value)">${optList(k.history.map(h=>[h.period,h.period+" ("+h.date+")"]),"","New period")}</select></label></div></div>
 ${P().kpi_categories.map(([cid,cn])=>`<div class="panel"><h3>${E(cid)} ${E(cn)}</h3><table><tr><th>KPI</th><th>Numerator</th><th>Denominator</th><th>Value</th><th>Target</th><th>Status</th><th>N/A</th></tr>${P().kpis.filter(x=>x.cat==cid).map(kd=>{const v=KP.values[kd.id]||{},comp=k.computed[kd.id],val=kpiVal(kd,v),st=v.na?"":kpiStat(kd,val,KP.targets[kd.id]);
  return `<tr><td><b>${E(kd.id)}</b> ${E(kd.name)}<div class="muted" style="font-size:12px">${comp?`Calculated: ${E(comp.source)} = <b>${comp.num} / ${comp.den}</b>${v.manual?` · <span style="color:var(--high)">entered manually</span> <a style="cursor:pointer;text-decoration:underline" onclick="kpiCalc('${kd.id}')">use calculated</a>`:""}`:`${E(kd.num)} / ${E(kd.den)}`}</div></td>
  <td><input id="kn-${kd.id.replace(/\./g,"_")}" type="number" min="0" step="any" style="width:110px" title="${E(kd.num)}" placeholder="0" value="${v.num??""}" oninput="kpiSet('${kd.id}','num',this.value)"></td>
  <td><input id="kd-${kd.id.replace(/\./g,"_")}" type="number" min="0" step="any" style="width:110px" title="${E(kd.den)}" placeholder="0" value="${v.den??""}" oninput="kpiSet('${kd.id}','den',this.value)"></td>
  <td class="nw" id="kv-${kd.id.replace(/\./g,"_")}">${val==null?"-":val+" "+E(kd.unit)}</td><td class="nw">${kd.dir=="gte"?"&ge;":"&le;"} <input type="number" step="any" style="width:80px" value="${KP.targets[kd.id]??kd.target}" oninput="KP.targets['${kd.id}']=this.value;kpiRow('${kd.id}')"> ${E(kd.unit)}</td>
  <td id="ks-${kd.id.replace(/\./g,"_")}">${st?`<span class="badge ${kpiCls(st)}">${st}</span>`:""}</td><td><input type="checkbox" ${v.na?"checked":""} onchange="kpiSet('${kd.id}','na',this.checked)"></td></tr>`;}).join("")}</table></div>`).join("")}
 <div class="row"><button onclick="kpiSave()">Save period</button></div>`;}
function kpiSet(id,k,v){KP.values[id]=KP.values[id]||{};KP.values[id][k]=v;if(KCOMP[id]&&k!="na")KP.values[id].manual=true;kpiRow(id);}
function kpiCalc(id){const c=KCOMP[id];KP.values[id]=Object.assign(KP.values[id]||{},{num:c.num,den:c.den,manual:false});render();}
function kpiRow(id){const kd=P().kpis.find(x=>x.id==id),v=KP.values[id]||{},val=kpiVal(kd,v),st=v.na?"":kpiStat(kd,val,KP.targets[id]),s=id.replace(/\./g,"_");document.getElementById("kv-"+s).textContent=val==null?"-":val+" "+kd.unit;document.getElementById("ks-"+s).innerHTML=st?`<span class="badge ${kpiCls(st)}">${st}</span>`:"";}
function kpiLoad(period){const org=nodesOf(["organization"])[0].id;const raw=(RC["kpi@"+org]||{})["P:"+period];KP=raw?clone(raw):null;render();}
async function kpiSave(){const org=nodesOf(["organization"])[0].id;const d=clone(KP);delete d._new;try{await recSave("kpi",org,"",d);KP=null;await render();}catch(e){}}
let KSEL="L.2.4";
function kpiTrend(k){const h=k.history;if(!h.length)return `<div class="panel muted">No periods saved yet.</div>`;const last=h[h.length-1];const cnt={};Object.values(last.values).forEach(v=>{if(v.status)cnt[v.status]=(cnt[v.status]||0)+1;});const kd=P().kpis.find(x=>x.id==KSEL);
 const pts=h.map(x=>({label:x.period,value:x.values[KSEL].value}));const target=(last.raw.targets||{})[KSEL]??kd.target;
 return `<div class="panel"><h3>Latest period: ${E(last.period)}</h3><p>${["On target","Near target","Off target"].map(s=>`<span class="badge ${kpiCls(s)}">${s}: ${cnt[s]||0}</span>`).join(" ")} <span class="muted">${54-Object.values(cnt).reduce((a,b)=>a+b,0)} not recorded</span></p>
 <table><tr><th>Category</th><th>On target</th><th>Near</th><th>Off</th></tr>${P().kpi_categories.map(([c,n])=>{const ks=P().kpis.filter(x=>x.cat==c).map(x=>last.values[x.id].status);return `<tr><td>${E(c)} ${E(n)}</td><td>${ks.filter(x=>x=="On target").length}</td><td>${ks.filter(x=>x=="Near target").length}</td><td>${ks.filter(x=>x=="Off target").length}</td></tr>`;}).join("")}</table></div>
 <div class="panel"><label class="f" style="max-width:520px">KPI<select onchange="KSEL=this.value;render()">${optList(P().kpis.map(x=>[x.id,x.id+" "+x.name]),KSEL)}</select></label>${lineChart(pts,target,kd.unit)}</div>`;}
function lineChart(pts,target,unit){const W0=Math.max(480,pts.length*90),H=220,vals=pts.map(p=>p.value).filter(v=>v!=null);if(!vals.length)return `<p class="muted">No values recorded for this KPI yet.</p>`;const max=Math.max(target||0,...vals)*1.1||1;const x=i=>60+i*(W0-90)/Math.max(1,pts.length-1),y=v=>10+H-H*v/max;
 let g=`<svg viewBox="0 0 ${W0} ${H+50}" width="${W0}" class="chart">`;for(let i=0;i<=4;i++){const v=max*i/4;g+=`<line x1="56" x2="${W0}" y1="${y(v)}" y2="${y(v)}" class="gl"/><text x="52" y="${y(v)+4}" text-anchor="end" class="ax">${Math.round(v*10)/10}</text>`;}
 if(target!=null)g+=`<line x1="56" x2="${W0}" y1="${y(target)}" y2="${y(target)}" stroke="#2e7d32" stroke-dasharray="5 4"/><text x="${W0-4}" y="${y(target)-4}" text-anchor="end" class="ax">target ${target} ${E(unit)}</text>`;
 const p=pts.map((q,i)=>q.value==null?null:[x(i),y(q.value)]).filter(Boolean);g+=`<polyline fill="none" stroke="#1f5fae" stroke-width="2" points="${p.map(q=>q.join(",")).join(" ")}"/>`+p.map(q=>`<circle cx="${q[0]}" cy="${q[1]}" r="4" fill="#1f5fae"/>`).join("");
 pts.forEach((q,i)=>g+=`<text x="${x(i)}" y="${H+30}" text-anchor="middle" class="ax">${E(q.label)}</text>`);return g+`</svg>`;}

// ---------- questionnaires
let QS={set:null},QL=null;
R.questionnaires=async()=>{QL=await api("/api/questionnaires");if(!QS.set||!QL.find(q=>q.id==QS.set))QS.set=QL[0].id;const q=QL.find(x=>x.id==QS.set);
 const sel=scopeSel("questionnaires",["organization","region","site","system_type","suc","zone","conduit"],"Answers for");const sc=SCOPE.questionnaires;if(!sc)return `<h2>Questionnaires</h2>${sel}`;
 await recLoad("qresp",sc);const st=q.kind=="requests"?P().req_statuses:P().q_statuses;const secs=[...new Set(q.questions.map(x=>x.section))];
 const answered=q.questions.filter(x=>{const d=recGet("qresp",sc,q.id+":"+x.id);return d.status&&!["Not started","Not requested"].includes(d.status);}).length;
 return `<h2>Questionnaires</h2><p class="muted">Questions and data requests, with answers and evidence, used to fill the assessment. Answers are kept per item, so the same questionnaire can be used for the organization, a site or a system.</p>
 <div class="row" style="align-items:flex-end"><label class="f" style="min-width:380px">Questionnaire<select onchange='QS.set=this.value;render()'>${QL.map(x=>`<option value="${x.id}" ${x.id==QS.set?"selected":""}>${E(x.name)}${x.builtin?"":" (yours)"}</option>`).join("")}</select></label><button class="sec" onclick="qsetEdit()">Add your own questionnaire</button>${q.builtin?"":`<button class="sec" onclick='qsetEdit("${q.id}")'>Edit</button><button class="danger" onclick='qsetDel("${q.id}")'>Delete</button>`}</div>${sel}
 <div class="panel"><p><b>${answered}</b> of ${q.questions.length} ${q.kind=="requests"?"items requested or received":"questions answered"}</p></div>
 ${secs.map(s=>`<div class="panel"><h3>${E(s)}</h3><table><tr><th>${q.kind=="requests"?"Request":"Question"}</th><th>Status</th><th>${q.kind=="requests"?"Notes":"Answer"}</th><th></th></tr>${q.questions.filter(x=>x.section==s).map(x=>{const key=q.id+":"+x.id,d=recGet("qresp",sc,key);return `<tr><td>${E(x.text)}${(x.maps||[]).length?`<div>${x.maps.map(m=>`<span class="pill" title="Maps to">${E(m)}</span>`).join("")}</div>`:""}${(x.overlays||[]).length?`<div>${x.overlays.map(m=>`<span class="pill ovp" title="A regulatory overlay turned on in this project has the same requirement">${E(m)}</span>`).join("")}</div>`:""}</td><td><select onchange='recSaveRender("qresp",SCOPE.questionnaires,${E(JSON.stringify(key))},{status:this.value})'>${optList(st,d.status||st[0])}</select></td><td style="min-width:260px"><textarea style="min-height:40px" onchange='recSave("qresp",SCOPE.questionnaires,${E(JSON.stringify(key))},{${q.kind=="requests"?"notes":"answer"}:this.value},true)'>${E(q.kind=="requests"?d.notes||"":d.answer||"")}</textarea></td><td class="nw">${badgeAct(d.action)}<button class="sec" onclick='qEdit(${E(JSON.stringify(key))},${E(JSON.stringify(x.text))})'>Details</button></td></tr>`;}).join("")}</table></div>`).join("")}`;};
async function qEdit(key,text){const d=recGet("qresp",SCOPE.questionnaires,key),cur=await curOf(SCOPE.questionnaires);const f=[["expected","Expected results, outputs or artifacts"],["captured","Captured results, outputs or artifacts"],["assessor","Security assessor"],["poc","Point of contact or information source"],["evidence","Evidence"],["notes","Notes"]];
 modal(`<h3>${E(text)}</h3>${f.map(([k,l])=>`<label class="f">${E(l)}<textarea id="qe-${k}">${E(d[k]||"")}</textarea></label>`).join("")}<label class="f">Due date<input type="date" id="qe-due" value="${E(d.due||"")}"></label>${actionHTML(d.action,cur)}<div class="row"><button onclick='qSave(${E(JSON.stringify(key))})'>Save</button><button class="sec" onclick="modal('')">Cancel</button></div>`,{k:"q",a:[key]});}
async function qSave(key){const p={};["expected","captured","assessor","poc","evidence","notes","due"].forEach(k=>p[k]=document.getElementById("qe-"+k).value);p.action=actOut();try{await recSave("qresp",SCOPE.questionnaires,key,p);modal("");await render();}catch(e){}}
function qsetEdit(id){const q=id?QL.find(x=>x.id==id):null;const txt=q?q.sections.map(s=>"## "+s.name+"\n"+s.questions.map(x=>x.text).join("\n")).join("\n\n"):"## Section name\nFirst question?\nSecond question?";
 modal(`<h3>${q?"Edit":"Add"} questionnaire</h3><label class="f">Name<input id="qs-name" value="${E(q?q.name:"")}"></label><label class="f">Type<select id="qs-kind">${optList([["questions","Questions"],["requests","Data requests"]],q?q.kind:"questions")}</select></label>
 <label class="f">Sections and questions: a line starting with ## starts a section; every other line is a question<textarea id="qs-body" style="min-height:220px">${E(txt)}</textarea></label><div class="row"><button onclick='qsetSave(${E(JSON.stringify(id||""))})'>Save</button><button class="sec" onclick="modal('')">Cancel</button></div>`,{k:"qset",a:[id||"","s"+Date.now()]});}
async function qsetSave(id){const secs=[];let cur=null;document.getElementById("qs-body").value.split("\n").forEach(l=>{l=l.trim();if(!l)return;if(l.startsWith("##")){cur={name:l.replace(/^#+\s*/,""),questions:[]};secs.push(cur);}else{if(!cur){cur={name:"Questions",questions:[]};secs.push(cur);}cur.questions.push({text:l});}});
 const q=id?QL.find(x=>x.id==id):null;if(q)secs.forEach(s=>s.questions.forEach(x=>{const old=(q.sections.find(o=>o.name==s.name)||{questions:[]}).questions.find(o=>o.text==x.text);if(old)x.id=old.id;}));
 try{const r=await api("/api/record",{kind:"qset",scope:"project",key:id||"",data:{name:document.getElementById("qs-name").value,kind:document.getElementById("qs-kind").value,sections:secs}});QS.set=r.key;modal("");toast("Saved",1);await render();}catch(e){toast(e.message);}}
function qsetDel(id){confirmBox("Delete this questionnaire? Answers already recorded are kept but no longer shown.",async()=>{try{await api("/api/record/delete",{kind:"qset",scope:"project",key:id});QS.set=null;toast("Deleted",1);await render();}catch(e){toast(e.message);}});}

// ---------- dashboard program panel and approvers in risk resolution
const _dash2=R.dashboard;R.dashboard=async()=>{const h=await _dash2();let p;try{p=await api("/api/program");}catch(e){return h;}if(!p||!p.org)return h;const c=p.csms,m=p.cmmi,f=p.csf,z=p.zones;
 return h+`<div class="panel" id="progpanel"><h3>Security program</h3><div class="cards">
 <div class="card" onclick='TAB.mat="csms";go("maturity")'><div class="n">${c.avg_ml??"-"}</div><div class="t">62443-2-1 average ML (${c.assessed} of 87 assessed)</div></div>
 <div class="card" onclick='TAB.mat="cmmi";go("maturity")'><div class="n">${m.total??"-"}</div><div class="t">CMMI total (${m.scored} of 15 domains)</div></div>
 <div class="card" onclick='go("zones")'><div class="n">${z.meeting} / ${z.with_slt}</div><div class="t">Zones meeting SL-T (${z.fr_gaps} FR gaps, ${z.spr_gaps} SPR gaps)</div></div>
 <div class="card" onclick='TAB.kpi="trend";go("kpis")'><div class="n">${(p.kpi.counts||{})["On target"]||0}</div><div class="t">KPIs on target${p.kpi.period?" ("+E(p.kpi.period)+")":""}</div></div></div>
 ${f.assessed?`<h3>NIST CSF 2.0 profile</h3>${bars(f.functions.map(x=>({label:x.title,current:x.current||0,target:x.target||0})),[["current","Current","#1f5fae"],["target","Target","#2e7d32"]],160,"__num",5)}`:""}</div>`;};
"""

PROGRAM_UI_CSS = """.navh{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);padding:12px 10px 4px}
.mbar{display:inline-block;width:110px;height:8px;background:var(--line);border-radius:4px;vertical-align:middle;overflow:hidden}.mbar i{display:block;height:100%}
table.frt{width:auto}#govpanel table input,#govpanel table select,#govpanel table textarea{width:100%;min-width:70px}table.frt td,table.frt th{text-align:center}
"""

WEB_UI_HTML = WEB_UI_HTML.replace("__PROGRAM_UI__", PROGRAM_UI_JS).replace("</style></head>", PROGRAM_UI_CSS + "</style></head>")

# ===============================================================================
# SECTION 6d: WEB INTERFACE - diagrams, dashboards at every level, risk snapshots
# ===============================================================================

DIAGRAMS_UI_JS = r"""
PAGES.splice(PAGES.findIndex(p=>p[0]=="register"),0,["diagrams","Diagrams"]);
// ---------- shared: load server-drawn diagrams into placeholders
async function fillDiagrams(root){for(const el of (root||document).querySelectorAll(".dgload[data-src]")){const src=el.dataset.src;el.removeAttribute("data-src");try{const r=await api(src);el.innerHTML=dgFrame(r.svg,el.dataset.name||"diagram");const v=el.querySelector(".dgview"),sv=v&&v.querySelector("svg");if(sv&&+sv.getAttribute("width")>v.clientWidth)dgZoom(v.id,0);}catch(e){el.innerHTML=`<p class="muted">${E(e.message)}</p>`;}}}
let DGZ={};
function dgFrame(svg,name){const id="dg"+Math.random().toString(36).slice(2,8);DGZ[id]=1;
 return `<div class="row dgtools"><button class="sec" onclick="dgZoom('${id}',1.25)" title="Zoom in">+</button><button class="sec" onclick="dgZoom('${id}',0.8)" title="Zoom out">&minus;</button><button class="sec" onclick="dgZoom('${id}',0)">Fit</button><button class="sec" onclick="dgSave('${id}','${E(name)}')">Download SVG</button></div><div class="dgview" id="${id}">${svg}</div>`;}
function dgZoom(id,f){const v=document.getElementById(id),s=v.querySelector("svg");if(!s)return;const w0=+s.getAttribute("width");if(!s.dataset.w0)s.dataset.w0=w0;const base=+s.dataset.w0,h0=+s.getAttribute("height")*base/w0;
 if(f===0){DGZ[id]=Math.max(.35,Math.min(1,(v.clientWidth-4)/base));}else DGZ[id]=Math.max(.2,Math.min(4,(DGZ[id]||1)*f));s.style.width=(base*DGZ[id])+"px";s.style.height="auto";}
function dgSave(id,name){const s=document.getElementById(id).querySelector("svg");if(!s)return;const b=new Blob([s.outerHTML],{type:"image/svg+xml"});const a=document.createElement("a");a.href=URL.createObjectURL(b);a.download=name.replace(/[^A-Za-z0-9 _.-]/g,"")+".svg";document.body.appendChild(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},500);}
const dgLoad=(src,name)=>`<div class="dgload" data-src="${E(src)}" data-name="${E(name||"diagram")}"><p class="muted">Drawing...</p></div>`;
const qs_=o=>Object.entries(o).map(([k,v])=>k+"="+encodeURIComponent(v)).join("&");

// ---------- diagrams page
let DG={tab:"mind",mode:"residual",measures:true,collapsed:[],hce:"",hazard:"",structure:true};
R.diagrams=async()=>{const types=["organization","region","site","system_type","suc","zone","conduit","function"];const sel=scopeSel("diagrams",types,"Show for");const sc=SCOPE.diagrams;if(!sc)return `<h2>Diagrams</h2>${sel}`;
 const t=tabs("dg",[["mind","Risk mind map"],["dep","Dependency diagram"],["bow","Bowtie per HCE"],["spread","Hazard spread"],["flow","Risk treatment flow"]]);let body="";
 if(TAB.dg=="mind"){body=`<p class="muted">Function → impact → consequence → hazard → safeguards and security measures, colored by 1 to 5 score. Click a box to fold or unfold it.</p>
  <div class="row"><select onchange="DG.mode=this.value;render()">${optList([["residual","Residual risk"],["unmitigated","Unmitigated risk"]],DG.mode)}</select><label><input type="checkbox" ${DG.measures?"checked":""} onchange="DG.measures=this.checked;render()"> Show safeguards and security measures</label>${DG.collapsed.length?`<button class="sec" onclick="DG.collapsed=[];render()">Unfold all</button>`:""}</div>
  <div id="mindbox">${dgLoad("/api/diagram/mindmap?"+qs_({scope:sc,mode:DG.mode,measures:DG.measures?1:0,collapsed:JSON.stringify(DG.collapsed)}),"risk mind map")}</div>`;}
 if(TAB.dg=="dep"){body=`<p class="muted">Mission dependencies: functions and the resources, regions, sites, system types and SuCs they rely on, with upstream, downstream and shared links. Borders show the residual risk that rolls up to each item. Click an item to open it.</p>
  <label><input type="checkbox" ${DG.structure?"checked":""} onchange="DG.structure=this.checked;render()"> Include regions, sites, system types and SuCs</label><div id="depbox">${dgLoad("/api/diagram/dependency?"+qs_({scope:sc,structure:DG.structure?1:0}),"dependency diagram")}</div>`;}
 if(TAB.dg=="bow"){const hl=await api("/api/diagram/hces?scope="+encodeURIComponent(sc));if(!hl.length)body=`<div class="panel muted">No high-consequence events (HCE) here yet. Mark consequences as HCE in wizard step 4.</div>`;else{if(!hl.find(h=>h.hazard+"|"+h.consequence==DG.hce))DG.hce=hl[0].hazard+"|"+hl[0].consequence;const [hz,cn]=DG.hce.split("|");
  body=`<p class="muted">One bowtie per HCE: cyber causes → prevention barriers → hazardous event → mitigation barriers → consequences, with each barrier's status. Set a barrier's position in wizard steps 6 and 8.</p><label class="f" style="max-width:700px">High-consequence event<select onchange="DG.hce=this.value;render()">${hl.map(h=>`<option value="${h.hazard}|${h.consequence}" ${h.hazard+"|"+h.consequence==DG.hce?"selected":""}>${E(h.label)} · ${E(h.suc)}</option>`).join("")}</select></label>${dgLoad("/api/diagram/bowtie?"+qs_({hazard:hz,consequence:cn}),"bowtie")}`;}}
 if(TAB.dg=="spread"){const hl=await api("/api/diagram/hazards?scope="+encodeURIComponent(sc));if(!hl.length)body=`<div class="panel muted">No hazards here yet.</div>`;else{if(!hl.find(h=>h.id==DG.hazard))DG.hazard=hl[0].id;
  body=`<p class="muted">How a hazard spreads to consequences, impact types and the mission functions they affect, and on to the functions and items that depend on those (two steps).</p><label class="f" style="max-width:700px">Hazard<select onchange="DG.hazard=this.value;render()">${hl.map(h=>`<option value="${h.id}" ${h.id==DG.hazard?"selected":""}>${E(h.name)} · ${E(h.suc)}</option>`).join("")}</select></label>${dgLoad("/api/diagram/spread?hazard="+encodeURIComponent(DG.hazard),"hazard spread")}`;}}
 if(TAB.dg=="flow")body=`<p class="muted">The risk treatment flow for everything that rolls up here: assess → secure → residual → approve or rework, with live counts.</p>${dgLoad("/api/diagram/treatment?scope="+encodeURIComponent(sc),"risk treatment flow")}`;
 return `<h2>Diagrams</h2>${sel}${t}<div class="panel">${body}</div>`;};
R.diagrams_after=async()=>{await fillDiagrams();const mb=document.getElementById("mindbox");if(mb)mb.onclick=e=>{const id=e.target.closest("[data-id]")?.dataset.id;if(!id||id==SCOPE.diagrams)return;const i=DG.collapsed.indexOf(id);if(i>=0)DG.collapsed.splice(i,1);else DG.collapsed.push(id);render();};
 const db=document.getElementById("depbox");if(db)db.onclick=e=>{const id=e.target.closest("[data-id]")?.dataset.id;if(id){sel=id;go("hierarchy");}};};

// ---------- dashboard for any level
let DSC="";
function stackBars(rows,keys,h){h=h||200;const W0=Math.max(480,rows.length*80+80),max=Math.max(1,...rows.map(r=>keys.reduce((a,k)=>a+(r[k[0]]||0),0)));const gw=(W0-70)/Math.max(1,rows.length),bw=Math.min(46,gw-20);
 let g=`<svg viewBox="0 0 ${W0} ${h+60}" width="${W0}" class="chart">`;for(let i=0;i<=4;i++){const y=10+h-h*i/4;g+=`<line x1="60" x2="${W0}" y1="${y}" y2="${y}" class="gl"/><text x="56" y="${y+4}" text-anchor="end" class="ax">${Math.round(max*i/4*10)/10}</text>`;}
 rows.forEach((r,i)=>{let y=10+h;const x=64+i*gw+(gw-bw)/2;keys.forEach(k=>{const v=r[k[0]]||0,bh=h*v/max;y-=bh;if(v)g+=`<rect x="${x}" y="${y}" width="${bw}" height="${bh}" fill="${k[2]}"><title>${E(r.label)}: ${E(k[1])} ${v}</title></rect>`;});g+=`<text x="${x+bw/2}" y="${h+28}" text-anchor="middle" class="ax">${E(String(r.label).slice(0,14))}</text>`;});
 return g+`</svg><div class="row">${keys.map(k=>`<span class="lg"><i style="background:${k[2]}"></i>${E(k[1])}</span>`).join("")}</div>`;}
const BKEYS=[["b1","Low","#2e7d32"],["b2","Medium","#b58100"],["b3","High","#d1600f"],["b4","Critical","#b3261e"]];
function rollTable(rows,title,kindMap){if(!rows.length)return "";return `<div class="panel"><h3>${E(title)}</h3><table><tr><th>Item</th><th>Highest residual</th><th>Highest unmitigated</th><th>Scored items</th><th></th></tr>${rows.map(r=>`<tr><td><a style="cursor:pointer" onclick='DSC="${r.id}";render()'>${E(r.name)}</a>${kindMap&&r.kind?` <span class="ty">${E(kindMap[r.kind]||r.kind)}</span>`:""}<div class="muted" style="font-size:12px">${E(r.path)}</div></td><td>${scoreBadge(r.residual,r.band_r)}</td><td>${scoreBadge(r.unmitigated,r.band_u)}</td><td>${r.count}</td><td class="nw">${r.count?`<button class="sec" onclick='drill("${r.id}")'>Drill down</button>`:""}<button class="sec" onclick='DSC="${r.id}";render()'>Dashboard</button></td></tr>`).join("")}</table></div>`;}
function progPanel(p){if(!p||!p.org)return "";const c=p.csms,m=p.cmmi,f=p.csf,z=p.zones;return `<div class="panel" id="progpanel"><h3>Security program</h3><div class="cards">
 <div class="card" onclick='TAB.mat="csms";go("maturity")'><div class="n">${c.avg_ml??"-"}</div><div class="t">62443-2-1 average ML (${c.assessed} of 87 assessed)</div></div>
 <div class="card" onclick='TAB.mat="cmmi";go("maturity")'><div class="n">${m.total??"-"}</div><div class="t">CMMI total (${m.scored} of 15 domains)</div></div>
 <div class="card" onclick='go("zones")'><div class="n">${z.meeting} / ${z.with_slt}</div><div class="t">Zones meeting SL-T (${z.fr_gaps} FR gaps, ${z.spr_gaps} SPR gaps)</div></div>
 <div class="card" onclick='TAB.kpi="trend";go("kpis")'><div class="n">${(p.kpi.counts||{})["On target"]||0}</div><div class="t">KPIs on target${p.kpi.period?" ("+E(p.kpi.period)+")":""}</div></div></div>
 ${f.assessed?`<h3>NIST CSF 2.0 profile</h3>${bars(f.functions.map(x=>({label:x.title,current:x.current||0,target:x.target||0})),[["current","Current","#1f5fae"],["target","Target","#2e7d32"]],160,"__num",5)}`:""}</div>`;}
R.dashboard=async()=>{const o=T.tree[0];if(!o)return `<h2>Dashboard</h2><div class="panel"><b>Start here:</b> add your organization on the Hierarchy page, then its regions, sites, system types, systems under consideration (SuC), zones and conduits. <button onclick='go("hierarchy")'>Go to Hierarchy</button></div>`;
 const all=nodesOf(["organization","region","site","system_type","suc","zone","conduit","function"]);if(DSC&&!all.find(n=>n.id==DSC))DSC="";const sc=DSC||o.id,isOrg=sc==o.id;
 const [d,p,snaps]=await Promise.all([api("/api/dashboard?scope="+encodeURIComponent(sc)),isOrg?api("/api/program"):null,isOrg?api("/api/snapshots"):[]]);await libLoad();if(isOrg)await finLoad();
 const s=d.summary,c=T.counts||{};
 const card=(k,t)=>`<div class="card" onclick='go("hierarchy")'><div class="n">${c[k]||0}</div><div class="t">${t}</div></div>`;
 const dist=(k1,k2,names)=>[1,2,3,4,5].map(i=>({label:i+" "+names[i],u:d.distribution[k1][i],r:d.distribution[k2][i]}));
 const catRows=Object.entries(s.by_category).map(([k,v])=>({label:M.consequence_categories[k]||k,n:v}));const impRows=Object.entries(s.by_impact).sort((a,b)=>b[1]-a[1]).map(([k,v])=>({label:(M.impact_types[k]?k:"")+" "+((M.impact_types[k])||(W.lib&&W.lib.impacts[k]||{}).name||k),n:v}));const hRows=Object.entries(d.by_hazard_category).sort((a,b)=>b[1]-a[1]).map(([k,v])=>({label:k,n:v}));
 const listBars=(rows)=>rows.length?`<table>${rows.map(r=>`<tr><td style="width:55%">${E(r.label)}</td><td>${bar15(r.n,Math.max(...rows.map(x=>x.n)),"#1f5fae")}</td></tr>`).join("")}</table>`:`<p class="muted">None yet.</p>`;
 return `<h2>Dashboard</h2><div class="row" style="align-items:flex-end"><label class="f" style="min-width:420px">Showing<select onchange="DSC=this.value;render()">${all.map(n=>`<option value="${n.id}" ${n.id==sc?"selected":""}>${E(T.paths[n.id])} (${E(TL(n.type))})</option>`).join("")}</select></label>${!isOrg?`<button class="sec" onclick='DSC="";render()'>Back to the organization</button>`:""}<button class="sec" onclick='SCOPE.diagrams="${sc}";go("diagrams")'>Diagrams for this item</button></div>
 ${isOrg?`<div class="cards" id="kpis">${card("region","Regions")}${card("site","Sites")}${card("system_type","System types")}${card("suc","Systems under consideration")}${card("zone","Zones")}${card("conduit","Conduits")}${card("function","Functions")}<div class="card" onclick='go("dependencies")'><div class="n">${T.links.filter(l=>l.kind=="depends_on").length}</div><div class="t">Dependencies</div></div></div>`:""}
 <div class="panel" id="riskpanel" style="margin-top:14px"><h3>Risk: unmitigated, residual and target</h3><p class="muted">${s.count} scenario(s) roll up here; ${s.scored_r} with residual risk; <b>${s.not_tolerable}</b> not tolerable; ${s.awaiting_approval} awaiting approval; ${s.hce_analyzed} of ${s.hce_total} high-consequence events (HCE) analyzed; <a style="cursor:pointer;text-decoration:underline" onclick='go("poam")'>${d.poam.open} open POA&amp;M item(s)</a>${d.poam.overdue?`, <b style="color:var(--crit)">${d.poam.overdue} overdue</b>`:""}${d.poam.due_30?`, ${d.poam.due_30} due within 30 days`:""}.</p>
 <div class="row" style="align-items:flex-start;gap:24px">${heat(s.heat_u,"Unmitigated risk")}${heat(s.heat_r,"Residual risk")}${heat(s.heat_t,"Target residual (after POA&M)")}</div></div>
 ${rollTable(d.by_function,"Risk by mission and business function",M.function_kinds)}${rollTable(d.by_region,"Risk by region")}${rollTable(d.by_site,"Risk by site")}${!isOrg?rollTable(d.by_system_type,"Risk by system type")+rollTable(d.by_suc,"Risk by SuC"):""}
 <div class="grid2c"><div class="panel"><h3>Severity (1 to 5)</h3>${stackBars(dist("severity_u","severity_r",M.severity_names).map(x=>({label:x.label,u:x.u})),[["u","Scenarios by worst severity","#b3261e"]],140)}</div>
 <div class="panel"><h3>Likelihood (1 to 5): unmitigated vs residual</h3>${bars(dist("likelihood_u","likelihood_r",M.likelihood_names).map(x=>({label:x.label,u:x.u,r:x.r})),[["u","Unmitigated","#d1600f"],["r","Residual","#1f5fae"]],140,"__num")}</div></div>
 <div class="panel"><h3>Scenarios by risk band</h3>${bars([1,2,3,4].map(b=>({label:BN(b),u:d.distribution.band_u[b],r:d.distribution.band_r[b],t:d.distribution.band_t[b]})),[["u","Unmitigated","#d1600f"],["r","Residual","#1f5fae"],["t","Target","#2e7d32"]],160,"__num")}</div>
 ${d.reduction.length?`<div class="panel"><h3>Risk reduction per item</h3><p class="muted">Unmitigated, residual and target risk (1 to 25) for the scenarios with the largest reduction.</p>${bars(d.reduction.map(r=>({label:(r.cause||r.hazard).slice(0,22),u:r.unmitigated,r:r.residual,t:r.target})),[["u","Unmitigated","#d1600f"],["r","Residual","#1f5fae"],["t","Target","#2e7d32"]],200,"__num",25)}</div>`:""}
 <div class="grid3c"><div class="panel"><h3>By consequence category</h3>${listBars(catRows)}</div><div class="panel"><h3>By hazard category (process deviation)</h3>${listBars(hRows)}</div><div class="panel"><h3>By impact type</h3>${listBars(impRows)}</div></div>
 <div class="panel"><h3>High-consequence events and approvals</h3><p>HCE coverage: <b>${s.hce_analyzed}</b> of ${s.hce_total} analyzed ${s.hce_total?bar15(Math.round(100*s.hce_analyzed/s.hce_total),100,"#2e7d32")+"%":""}</p>
 ${d.awaiting.length?`<h3>Residual risks awaiting approval</h3><table><tr><th>Hazard</th><th>Cause</th><th>Residual</th><th>Status</th></tr>${d.awaiting.map(a=>`<tr style="cursor:pointer" onclick='openScenario("${a.suc}","${a.id}")'><td>${E(a.hazard)}</td><td>${E(a.cause)}</td><td>${scoreBadge(a.residual,a.band_r)}</td><td>${E(a.status)}</td></tr>`).join("")}</table>`:`<p class="muted">Nothing awaiting approval.</p>`}</div>
 ${s.top.length?`<div class="panel"><h3>Highest risks</h3><table><tr><th>Hazard</th><th>Cause</th><th>Unmitigated</th><th>Residual</th><th>Status</th></tr>${s.top.map(t=>`<tr style="cursor:pointer" onclick='openScenario(${E(JSON.stringify(t.suc))},${E(JSON.stringify(t.id))})'><td>${E(t.hazard)}</td><td>${E(t.cause)}</td><td>${scoreBadge(t.unmitigated,t.band_u)}</td><td>${scoreBadge(t.residual,t.band_r)}</td><td>${E(t.status)}</td></tr>`).join("")}</table></div>`:""}
 ${isOrg?snapPanel(snaps):""}${isOrg?progPanel(p):""}${isOrg?finPanel(FIN):""}
 <div class="panel"><h3>Risk treatment flow</h3>${dgLoad("/api/diagram/treatment?scope="+encodeURIComponent(sc),"risk treatment flow")}</div>`;};
R.dashboard_after=()=>fillDiagrams();
function snapPanel(sn){const rows=sn.map(x=>({label:x.label,b1:x.bands.r[1],b2:x.bands.r[2],b3:x.bands.r[3],b4:x.bands.r[4]}));
 return `<div class="panel" id="snappanel"><h3>Risk over time</h3><p class="muted">Snapshots keep the scores of every scenario and the roll-up of the organization, regions, sites, functions and SuCs at a point in time.</p>
 <div class="row"><input id="snap-label" placeholder="Snapshot label, for example 2026-Q4 baseline" style="min-width:300px"><button onclick="snapTake()">Save snapshot</button></div>
 ${sn.length?`${stackBars(rows,BKEYS,170)}<table style="margin-top:8px"><tr><th>Snapshot</th><th>Taken</th><th>Scenarios</th><th>Not tolerable</th><th>Highest residual</th><th>Open POA&amp;M</th><th></th></tr>${sn.slice().reverse().map(x=>`<tr><td>${E(x.label)}</td><td>${E(x.taken.replace("T"," ").slice(0,16))}</td><td>${x.count}</td><td>${x.not_tolerable}</td><td>${x.highest_residual||"-"}</td><td>${x.open_poam}</td><td><button class="danger" onclick='snapDel(${E(JSON.stringify(x.key))})'>Delete</button></td></tr>`).join("")}</table>`:`<p class="muted">No snapshots yet.</p>`}</div>`;}
async function snapTake(){try{await api("/api/snapshot",{label:document.getElementById("snap-label").value});toast("Snapshot saved",1);await render();}catch(e){toast(e.message);}}
function snapDel(k){confirmBox("Delete this snapshot?",async()=>{try{await api("/api/snapshot/delete",{key:k});await render();}catch(e){toast(e.message);}});}

// ---------- wizard step 10: server bowties per HCE, mind map, funding per item
STEP[10]=()=>{const X=W.X,s=X.summary;
 const fund=sc=>{const t={b:0,a:0};["safeguards","measures"].forEach(l=>(sc.data[l]||[]).forEach(m=>{t.b+=(m.cost&&m.cost.amount)||0;t.a+=(m.actual_cost&&m.actual_cost.amount)||0;}));return t;};
 const hces=[];X.hazards.forEach(h=>(h.data.consequences||[]).forEach(c=>{if(c.hce)hces.push([h,c]);}));
 return `<div class="panel"><h3>Review: ${E(X.path)}</h3><div class="row" style="align-items:flex-start;gap:24px">${heat(s.heat_u,"Unmitigated risk")}${heat(s.heat_r,"Residual risk")}${heat(s.heat_t,"Target residual")}</div></div>
 <div class="panel"><h3>Scenarios</h3><table><tr><th>Hazard</th><th>Cyber cause</th><th>Unmitigated</th><th>Residual</th><th>Target</th><th>Tolerable</th><th>Funding (${E(CUR)})</th><th>Status</th></tr>${X.scenarios.map(sc=>{const h=X.hazards.find(x=>x.id==sc.hazard),r=sc.score||{},f=fund(sc);return `<tr style="cursor:pointer" onclick='W.hz=${E(JSON.stringify(sc.hazard))};W.h=null;W.sc=${E(JSON.stringify(sc.id))};W.s=null;W.step=8;render()'><td>${E(h?h.data.name:"")}</td><td>${E(sc.data.cause)}</td><td>${scoreBadge(r.unmitigated,r.band_u)}</td><td>${scoreBadge(r.residual,r.band_r)}</td><td>${scoreBadge(r.target,r.band_t)}</td><td>${r.residual?(r.tolerable?"Yes":"No"):"-"}</td><td class="nw">${f.b||f.a?E(money(f.b))+" budget"+(f.a?" · "+E(money(f.a))+" spent":""):"-"}</td><td>${E(sc.data.resolution.status)}</td></tr>`;}).join("")}</table></div>
 ${hces.length?hces.map(([h,c])=>`<div class="panel"><h3>Bowtie: ${E(c.text||"HCE")} <span class="muted" style="font-weight:400">(${E(h.data.name)})</span></h3>${dgLoad("/api/diagram/bowtie?"+qs_({hazard:h.id,consequence:c.id}),"bowtie")}</div>`).join(""):X.hazards.map(h=>`<div class="panel"><h3>Bowtie: ${E(h.data.name)}</h3><p class="muted">No consequence of this hazard is marked as an HCE.</p>${dgLoad("/api/diagram/bowtie?hazard="+encodeURIComponent(h.id),"bowtie")}</div>`).join("")}
 <div class="panel"><h3>Risk mind map for this SuC</h3>${dgLoad("/api/diagram/mindmap?"+qs_({scope:W.suc,mode:"residual"}),"risk mind map")}<p><button class="sec" onclick='SCOPE.diagrams=W.suc;go("diagrams")'>Open all diagrams for this SuC</button></p></div>`;};
R.wizard_after=()=>fillDiagrams();
"""

DIAGRAMS_UI_CSS = """.dgview{overflow:auto;border:1px solid var(--line);border-radius:8px;background:#fff;max-height:78vh}.dgview svg{display:block}.dgtools{margin:6px 0}.dgtools button{padding:4px 10px}
.grid2c{display:grid;grid-template-columns:1fr 1fr;gap:14px}.grid3c{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px}@media (max-width:1100px){.grid2c,.grid3c{grid-template-columns:1fr}}
"""

WEB_UI_HTML = WEB_UI_HTML.replace("__DIAGRAMS_UI__", DIAGRAMS_UI_JS).replace("</style></head>", DIAGRAMS_UI_CSS + "</style></head>")

# ===============================================================================
# SECTION 6e: WEB INTERFACE - report and diagram wizard, templates, system security plans,
#             exports, recipients and keys, decrypt tool
# ===============================================================================

REPORTS_UI_JS = r"""
(()=>{const i=PAGES.findIndex(p=>p[0]=="#"&&p[1]=="Project");PAGES.splice(i,0,["#","Reports and plans"],["reports","Report and diagram wizard"],["ssp","System security plans"],["exports","Exports, keys and decrypt"]);})();
let RM=null,RW=null,RPREV="",RGEN=null;
const RW0=()=>({kind:"report",report_type:"risk_assessment",title:"",subtitle:"",author:"",intro:"",sections:[],diagrams:[],frameworks:[],formats:["pdf","docx"],scope:"",suc:"",page_size:"Letter",orientation:"portrait",mode:"residual",label:true,step:1,
 protect:{on:false,secret:"",kind:"password",recipients:[],recovery:true},tname:""});
async function rmLoad(){RM=await api("/api/reports/model");if(!RW)RW=RW0();}
function b64Blob(b64){const s=atob(b64),u=new Uint8Array(s.length);for(let i=0;i<s.length;i++)u[i]=s.charCodeAt(i);return new Blob([u]);}
function saveBlob(blob,name){const a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download=name;document.body.appendChild(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},800);}
async function dlExport(id,name){try{const r=await fetch("/api/export/file?id="+encodeURIComponent(id),{headers:{"X-OTRG-Token":TOKEN}});if(!r.ok)throw new Error((await r.json()).error||"download failed");saveBlob(await r.blob(),name);}catch(e){toast(e.message);}}
const rwSecs=()=>RW.sections.length?RW.sections:RM.types[RW.report_type].sections;
const RSTEPS=[[1,"1 What to make"],[2,"2 Scope and title"],[3,"3 Sections"],[4,"4 Formats and page"],[5,"5 Protection"],[6,"6 Preview and generate"]];
function rwTemplateOut(){const t={};["kind","report_type","title","subtitle","author","intro","diagrams","frameworks","formats","scope","suc","page_size","orientation","mode","label"].forEach(k=>t[k]=RW[k]);t.sections=RW.sections.slice();return t;}
function rwApply(t){const p=RW.protect;RW=Object.assign(RW0(),JSON.parse(JSON.stringify(t)));RW.protect=p;RW.tname=t.name||"";RW.step=1;RPREV="";RGEN=null;}
R.reports=async()=>{await rmLoad();const W_=RW,types=RM.types;
 const tpl=`<div class="panel" id="tplpanel"><h3>Templates</h3><p class="muted">A template keeps your selections (what to make, scope, sections and their order, formats, page and title), never the assessment data. <b>This project</b> templates are saved inside this project. <b>Shared</b> templates are available to every project in the OTRiskGRC database (scope is left out, so you choose it again).</p>
 <div class="row" style="align-items:flex-end"><label class="f" style="min-width:320px">Load a template<select id="tpl-pick"><option value="">Choose...</option>${RM.project_templates.length?`<optgroup label="This project">${RM.project_templates.map((t,i)=>`<option value="p${i}">${E(t.name)} (${t.kind=="diagrams"?"diagram pack":E(types[t.report_type].name)})</option>`).join("")}</optgroup>`:""}${RM.shared_templates.length?`<optgroup label="Shared by every project">${RM.shared_templates.map((t,i)=>`<option value="s${i}">${E(t.name)} (${t.kind=="diagrams"?"diagram pack":E(types[t.report_type].name)})</option>`).join("")}</optgroup>`:""}</select></label>
 <button class="sec" onclick="tplLoad()">Load</button><button class="sec" onclick="tplDelete()">Delete selected</button>
 <label class="f" style="min-width:240px">Template name<input id="tpl-name" value="${E(W_.tname)}" placeholder="for example Monthly board pack"></label><button onclick="tplSave('project')">Save to this project</button><button class="sec" onclick="tplSave('shared')">Save as shared template</button><button class="sec" onclick="RW=RW0();render()">Start over</button></div></div>`;
 const steps=`<div class="steps">${RSTEPS.map(([k,t])=>`<a class="${W_.step==k?"on":""}" onclick="RW.step=${k};render()">${E(t)}</a>`).join("")}</div>`;
 let body="";
 if(W_.step==1){body=`<h3>What do you want to make?</h3><div class="row"><label><input type="radio" name="rk" ${W_.kind=="report"?"checked":""} onchange='RW.kind="report";RW.formats=["pdf","docx"];render()'> A report (Word, PDF, Excel, HTML; diagrams inside a report can also go to Visio and draw.io)</label><label><input type="radio" name="rk" ${W_.kind=="diagrams"?"checked":""} onchange='RW.kind="diagrams";RW.formats=["vsdx","drawio","pdf"];render()'> A diagram pack (Visio, draw.io, PDF, Word, HTML)</label></div>
  ${W_.kind=="report"?`<div class="rtypes">${Object.entries(types).map(([k,t])=>`<label class="rtype ${W_.report_type==k?"on":""}"><input type="radio" name="rt" ${W_.report_type==k?"checked":""} onchange='RW.report_type="${k}";RW.sections=[];render()'><b>${E(t.name)}</b><span class="muted">${t.sections.map(s=>E(RM.sections[s])).join(" · ")}</span></label>`).join("")}</div>`
  :`<p class="muted">Choose the diagrams. Bowties are drawn for every high-consequence event and hazard spreads for every hazard in the scope.</p>${Object.entries(RM.diagrams).map(([k,t])=>`<label style="display:block"><input type="checkbox" ${(!W_.diagrams.length||W_.diagrams.includes(k))?"checked":""} onchange="rwDiag('${k}',this.checked)"> ${E(t)}</label>`).join("")}`}`;}
 if(W_.step==2){const types2=["organization","region","site","system_type","suc","zone","conduit","function"];const ns=nodesOf(types2);if(!W_.scope||!ns.find(n=>n.id==W_.scope))W_.scope=ns.length?ns[0].id:"";const sucs=nodesOf(["suc"]);const ssp=rwSecs().includes("ssp")&&W_.kind=="report";
  body=`<h3>Scope and title</h3><label class="f" style="max-width:640px">Scope (everything that rolls up to this item)<select onchange="RW.scope=this.value;RPREV=''">${ns.map(n=>`<option value="${n.id}" ${n.id==W_.scope?"selected":""}>${E(T.paths[n.id])} (${E(TL(n.type))})</option>`).join("")}</select></label>
  ${ssp?`<label class="f" style="max-width:640px">System under consideration for the system security plan<select onchange="RW.suc=this.value">${optList(sucs.map(n=>[n.id,T.paths[n.id]]),W_.suc,"The first SuC in the scope")}</select></label>
  <p><b>Frameworks in the plan</b> <span class="muted">(none ticked = the frameworks chosen for that SuC on the System security plans page)</span></p>${RM.frameworks.map(x=>`<label style="display:block"><input type="checkbox" ${W_.frameworks.includes(x.key)?"checked":""} onchange="rwFw('${x.key}',this.checked)"> ${E(x.name)}</label>`).join("")}`:""}
  <label class="f" style="max-width:300px">Risk shown in mind maps<select onchange="RW.mode=this.value">${optList([["residual","Residual risk"],["unmitigated","Unmitigated risk"]],W_.mode)}</select></label>
  <div class="grid2b"><label class="f">Title (blank = the report type's name)<input value="${E(W_.title)}" oninput="RW.title=this.value"></label><label class="f">Subtitle (blank = the scope)<input value="${E(W_.subtitle)}" oninput="RW.subtitle=this.value"></label></div>
  <label class="f" style="max-width:640px">Prepared by<input value="${E(W_.author)}" oninput="RW.author=this.value"></label>
  ${W_.kind=="report"?`<label class="f">Introduction (optional; printed at the start of the executive summary)<textarea oninput="RW.intro=this.value">${E(W_.intro)}</textarea></label>`:""}`;}
 if(W_.step==3){if(W_.kind=="diagrams")body=`<p class="muted">A diagram pack has no sections. Go on to formats.</p>`;else{const cur=rwSecs(),rest=Object.keys(RM.sections).filter(k=>!cur.includes(k));
  body=`<h3>Sections and order</h3><p class="muted">Start from the report type's sections, then add, remove and reorder. ${RW.sections.length?`<button class="sec" onclick="RW.sections=[];render()">Back to the report type's sections</button>`:""}</p>
  <table class="secs">${cur.map((k,i)=>`<tr><td>${i+1}</td><td>${E(RM.sections[k])}</td><td class="nw"><button class="sec" title="Move up" onclick="rwMove(${i},-1)" ${i?"":"disabled"}>&uarr;</button><button class="sec" title="Move down" onclick="rwMove(${i},1)" ${i<cur.length-1?"":"disabled"}>&darr;</button><button class="sec" onclick="rwDel(${i})">Remove</button></td></tr>`).join("")}</table>
  ${rest.length?`<div class="row" style="margin-top:10px"><select id="rw-add">${rest.map(k=>`<option value="${k}">${E(RM.sections[k])}</option>`).join("")}</select><button class="sec" onclick="rwAdd()">Add section</button></div>`:""}`;}}
 if(W_.step==4){const okF=W_.kind=="diagrams"?["html","pdf","docx","vsdx","drawio"]:Object.keys(RM.formats);
  body=`<h3>Formats and page</h3>${Object.entries(RM.formats).filter(([k])=>okF.includes(k)).map(([k,t])=>`<label style="display:block"><input type="checkbox" ${W_.formats.includes(k)?"checked":""} onchange="rwFmt('${k}',this.checked)"> ${E(t)} <span class="muted">${E(FMTHELP[k])}</span></label>`).join("")}
  <div class="grid3" style="margin-top:10px"><label class="f">Page size<select onchange="RW.page_size=this.value">${optList(["Letter","A4"],W_.page_size)}</select></label><label class="f">Orientation<select onchange="RW.orientation=this.value">${optList([["portrait","Portrait"],["landscape","Landscape"]],W_.orientation)}</select></label>
  <label class="f">Classification label<select onchange="RW.label=this.value=='1'">${optList([["1","Print the project's label"+(ST.project.label?" ("+ST.project.label+")":"")],["0","Leave it off"]],W_.label?"1":"0")}</select></label></div>
  <p class="muted">PDF diagrams get a page sized to the drawing. Visio and draw.io files hold the diagrams as shapes you can edit; a report without diagrams skips them.</p>`;}
 if(W_.step==5){const P_=W_.protect;body=`<h3>Protection (optional)</h3><label><input type="checkbox" ${P_.on?"checked":""} onchange="RW.protect.on=this.checked;render()"> Encrypt the files (AES-256-GCM). Each file is saved as <span class="kbd">.otrgenc</span> and opened with the decrypt tool on the Exports page.</label>
  ${P_.on?`<div class="grid2b" style="margin-top:10px"><label class="f">Unlock with<select onchange="RW.protect.kind=this.value">${optList([["password","Password"],["passphrase","Passphrase"]],P_.kind)}</select></label><label class="f">Password or passphrase (12 or more characters; leave blank to use recipients only)<input type="password" autocomplete="new-password" value="${E(P_.secret)}" oninput="RW.protect.secret=this.value"></label></div>
  <h3>Recipients (post-quantum public keys, ML-KEM-768 + X25519)</h3>${RM.recipients.length?RM.recipients.map(r=>`<label style="display:block"><input type="checkbox" ${P_.recipients.includes(r.kid)?"checked":""} onchange="rwRec('${r.kid}',this.checked)"> ${E(r.name)}${r.organization?" · "+E(r.organization):""} <span class="ty">${E(r.kid)}</span></label>`).join(""):`<p class="muted">No recipients yet. Import a recipient's public key or make a key pair on the <a style="cursor:pointer;text-decoration:underline" onclick='go("exports")'>Exports, keys and decrypt</a> page.</p>`}
  <label style="display:block;margin-top:8px"><input type="checkbox" ${P_.recovery?"checked":""} onchange="RW.protect.recovery=this.checked"> Also make a recovery key (shown once after generating)</label>`:""}`;}
 if(W_.step==6){body=`<h3>Preview and generate</h3><div class="row"><button class="sec" onclick="rwPreview()">Preview</button><button onclick="rwGenerate()">Generate ${W_.formats.length} file(s)</button><span class="muted">Generated files are kept in the OTRiskGRC database with this project. Download them here or on the Exports page.</span></div>
  ${RGEN?`<div class="panel" id="genres"><h3>Generated</h3>${RGEN.recovery_key?`<p><b>Recovery key (shown once; keep it somewhere safe):</b> <span class="kbd">${E(RGEN.recovery_key)}</span></p>`:""}${RGEN.skipped&&RGEN.skipped.length?`<p class="muted">Skipped (nothing to put in them): ${RGEN.skipped.map(f=>E(RM.formats[f])).join(", ")}</p>`:""}<table>${RGEN.files.map(f=>`<tr><td>${E(f.name)}</td><td>${(f.size/1024).toFixed(0)} KB</td><td>${f.protected?"Protected":""}</td><td><button class="sec" onclick='dlExport(${E(JSON.stringify(f.id))},${E(JSON.stringify(f.name))})'>Download</button></td></tr>`).join("")}</table></div>`:""}
  <div id="rprev" class="rprev"></div>`;}
 const nav_=`<div class="row" style="margin-top:12px">${W_.step>1?`<button class="sec" onclick="RW.step--;render()">Back</button>`:""}${W_.step<6?`<button onclick="RW.step++;render()">Next</button>`:""}</div>`;
 return `<h2>Report and diagram wizard</h2><p class="muted">Build Word, Excel, PDF, HTML, Visio and draw.io files from this project's live data: risk, heat maps, dashboards, diagrams, program and maturity, KPIs, POA&amp;M, costs and system security plans.</p>${tpl}${steps}<div class="panel" id="rwpanel">${body}${nav_}</div>`;};
R.reports_after=()=>{if(RW&&RW.step==6&&RPREV)showPreview();};
const FMTHELP={html:"one web page; opens in any browser",pdf:"vector pages, diagrams on their own page",docx:"Word with native charts and editable diagram shapes",xlsx:"one sheet per table, native charts on a Charts sheet",vsdx:"Visio: one page per diagram",drawio:"draw.io / diagrams.net: one page per diagram"};
function rwDiag(k,on){let l=RW.diagrams.length?RW.diagrams.slice():Object.keys(RM.diagrams);l=l.filter(x=>x!=k);if(on)l.push(k);RW.diagrams=Object.keys(RM.diagrams).filter(x=>l.includes(x));}
function rwFmt(k,on){RW.formats=RW.formats.filter(x=>x!=k);if(on)RW.formats.push(k);}
function rwFw(k,on){RW.frameworks=RW.frameworks.filter(x=>x!=k);if(on)RW.frameworks.push(k);}
function rwRec(k,on){RW.protect.recipients=RW.protect.recipients.filter(x=>x!=k);if(on)RW.protect.recipients.push(k);}
function rwMove(i,d){const l=rwSecs().slice();const j=i+d;[l[i],l[j]]=[l[j],l[i]];RW.sections=l;render();}
function rwDel(i){const l=rwSecs().slice();l.splice(i,1);if(!l.length){toast("A report needs at least one section");return;}RW.sections=l;render();}
function rwAdd(){const k=document.getElementById("rw-add").value;RW.sections=rwSecs().concat([k]);render();}
function rwCfg(){const t=rwTemplateOut();t.name=RW.tname||"report";return t;}
async function rwPreview(){try{toast("Building preview...",1);RPREV=(await api("/api/report/preview",{cfg:rwCfg()})).html;showPreview();}catch(e){toast(e.message);}}
function showPreview(){const host=document.getElementById("rprev");if(!host)return;const sh=host.shadowRoot||host.attachShadow({mode:"open"});const m=RPREV.match(/<style>([\s\S]*?)<\/style>/),b=RPREV.match(/<body>([\s\S]*)<\/body>/);
 sh.innerHTML=`<style>:host{display:block;background:#fff;color:#17191d;border:1px solid #dde1e8;border-radius:8px;padding:6px 18px;margin-top:12px;max-height:75vh;overflow:auto}${m?m[1].replace(/body\{/,".rb{"):""}</style><div class="rb">${b?b[1]:""}</div>`;}
async function rwGenerate(){if(!RW.formats.length){toast("Choose at least one format (step 4)");return;}const P_=RW.protect;if(P_.on&&!P_.secret&&!P_.recipients.length){toast("Give a password or choose a recipient (step 5), or turn protection off");return;}
 try{toast("Generating...",1);RGEN=await api("/api/export/generate",{cfg:rwCfg(),protect:P_.on?{secret:P_.secret,kind:P_.kind,recipients:P_.recipients,recovery:P_.recovery}:null});await render();toast("Done",1);}catch(e){toast(e.message);}}
function tplPicked(){const v=document.getElementById("tpl-pick").value;if(!v)return null;return v[0]=="p"?["project",RM.project_templates[+v.slice(1)]]:["shared",RM.shared_templates[+v.slice(1)]];}
function tplLoad(){const t=tplPicked();if(!t){toast("Choose a template");return;}rwApply(t[1]);toast("Loaded "+t[1].name,1);render();}
async function tplSave(where){const name=document.getElementById("tpl-name").value.trim();if(!name){toast("Name the template");return;}const t=Object.assign(rwTemplateOut(),{name});
 try{if(where=="project")await api("/api/record",{kind:"rtemplate",scope:"project",key:name,data:t});else await api("/api/templates/shared/save",{template:t});RW.tname=name;toast(where=="project"?"Saved to this project":"Saved as a shared template",1);render();}catch(e){toast(e.message);}}
function tplDelete(){const t=tplPicked();if(!t){toast("Choose a template");return;}confirmBox(`Delete the template "${t[1].name}" from ${t[0]=="project"?"this project":"the shared templates"}?`,async()=>{try{if(t[0]=="project")await api("/api/record/delete",{kind:"rtemplate",scope:"project",key:t[1].name});else await api("/api/templates/shared/delete",{name:t[1].name});render();}catch(e){toast(e.message);}});}

// ---------- system security plans (requirements from any framework)
let SSPD=null;const SSPF={fam:"",st:"",fw:""};const plural=w=>w.endsWith("y")?w.slice(0,-1)+"ies":w+"s";
R.ssp=async()=>{const sel_=scopeSel("ssp",["suc"],"System under consideration (SuC)");const suc=SCOPE.ssp;if(!suc)return `<h2>System security plans</h2>${sel_}`;
 const FWL=await api("/api/ssp/frameworks");await recLoad("sspinfo",suc);const info=recGet("sspinfo",suc,"main"),chosen=(info.frameworks&&info.frameworks.length)?info.frameworks:["sp800_53_ot"];
 const t=tabs("ssp",[["info","System information and frameworks"],["req","Requirements"]]);let body="";
 if(TAB.ssp=="info"){const d=info;const f=(k,l,ta)=>`<label class="f">${E(l)}${ta?`<textarea id="si-${k}">${E(d[k]||"")}</textarea>`:`<input id="si-${k}" value="${E(d[k]||"")}">`}</label>`;
  const fips=k=>`<label class="f">${E(k[0].toUpperCase()+k.slice(1))} impact (FIPS 199)<select id="si-${k}">${optList(["","Low","Moderate","High"].map(x=>[x,x||"-"]),d[k]||"")}</select></label>`;
  body=`<div data-as="sspinfo"><h3>Frameworks in this plan</h3><p class="muted">Choose the frameworks whose requirements this system's plan covers. Each one gets its own implementation table in the plan; a requirement's status and description are recorded once for this SuC.</p>
  <div id="sspfw">${FWL.map(x=>`<label style="display:block"><input type="checkbox" value="${x.key}" ${chosen.includes(x.key)?"checked":""}> ${E(x.name)} <span class="muted">(${x.count} ${E(plural(x.label.toLowerCase()))})</span></label>`).join("")}</div>
  <h3>System information</h3><p class="muted">System name, owner and boundary default to this SuC when left blank.</p><div class="grid2b">${f("system_name","System name")}${f("system_id","System identifier")}${f("owner","System owner")}${f("authorizing_official","Authorizing official")}${f("security_contact","Security contact")}${f("operational_status","Operational status")}${f("system_type","System type")}${f("prepared_by","Prepared by")}${f("version","Plan version")}<label class="f">Plan date<input type="date" id="si-date" value="${E(d.date||"")}"></label></div>
  <div class="grid3">${fips("confidentiality")}${fips("integrity")}${fips("availability")}</div>${f("description","System description and purpose",1)}${f("environment","Operating environment",1)}${f("boundary","Authorization boundary",1)}${f("users","Users and roles",1)}${f("interconnections","Interconnections",1)}${f("data_types","Information types",1)}${f("cui_categories","CUI categories (when the plan covers CUI)",1)}${f("laws","Laws, regulations and policies",1)}
  <div class="row"><button onclick="sspInfoSave()">Save</button></div></div>`;}
 else{if(!SSPF.fw||!FWL.find(x=>x.key==SSPF.fw))SSPF.fw=chosen[0];const fw=SSPF.fw;SSPD=await api(`/api/ssp?fw=${fw}&suc=${encodeURIComponent(suc)}`);await recLoad("sspreq",suc);const c=SSPD.counts,tot=SSPD.total,done=tot-(c["Not assessed"]||0);
  const rec=id=>recGet("sspreq",suc,fw+"|"+id);const lab=SSPD.label;
  const rows=SSPD.items.filter(i=>(!SSPF.fam||i.group==SSPF.fam)&&(!SSPF.st||((rec(i.id).status)||"Not assessed")==SSPF.st));
  body=`<label class="f" style="max-width:640px">Framework<select onchange="SSPF.fw=this.value;SSPF.fam='';SSPF.st='';render()">${FWL.map(x=>`<option value="${x.key}" ${x.key==fw?"selected":""}>${E(x.name)}${chosen.includes(x.key)?" (in this plan)":""}</option>`).join("")}</select></label>
  ${chosen.includes(fw)?"":`<p class="muted">This framework is not in this SuC's plan yet. Tick it under System information and frameworks to include it.</p>`}
  <p class="muted">${tot} ${E(plural(lab.toLowerCase()))}. ${E(SSPD.note||"")} Record how each is implemented; a gap can carry a POA&amp;M action.</p>
  <div class="cards">${SSPD.statuses.map(s=>`<div class="card" onclick='SSPF.st=${E(JSON.stringify(s))};render()'><div class="n">${c[s]||0}</div><div class="t">${E(s)}</div></div>`).join("")}</div><p class="muted">${done} of ${tot} assessed.</p>
  ${SSPD.families.length>1?bars(SSPD.families.map(f=>({label:f.family,impl:(f.counts["Implemented"]||0),part:(f.counts["Partially implemented"]||0)+(f.counts["Planned"]||0),open:f.counts["Not assessed"]||0})),[["impl","Implemented","#2e7d32"],["part","Partially or planned","#b58100"],["open","Not assessed","#9aa3b0"]],170,"__num"):""}
  <div class="row">${SSPD.families.length>1?`<select onchange="SSPF.fam=this.value;render()">${optList(SSPD.families.map(f=>[f.family,f.family+" "+f.title]),SSPF.fam,"All groups")}</select>`:""}<select onchange="SSPF.st=this.value;render()">${optList(SSPD.statuses,SSPF.st,"Any status")}</select><span class="muted">${rows.length} shown</span></div>
  <table id="ssptable"><tr><th>${E(lab)}</th><th>Status</th><th>Origin</th><th></th></tr>${rows.map(i=>{const d=rec(i.id);return `<tr><td><b>${E(i.id)}</b> ${E(i.title)}${i.tag?` <span class="pill">${E(i.tag)}</span>`:""}<div class="muted" style="font-size:12px">${E(SSPD.groups[i.group]&&SSPD.families.length>1?i.group+" "+SSPD.groups[i.group]:"")}</div></td>
   <td><select onchange='sspQuick(${E(JSON.stringify(i.id))},this.value)'>${optList(SSPD.statuses,d.status||"Not assessed")}</select></td><td>${E(d.origin||"")}</td><td class="nw">${d.description?`<span class="pill">described</span>`:""}${badgeAct(d.action)}<button class="sec" onclick='sspEdit(${E(JSON.stringify(i.id))})'>Details</button></td></tr>`;}).join("")}</table>`;}
 return `<h2>System security plans</h2><p class="muted">Requirement implementation for a system under consideration, from any framework in the tool. Generate the plan from the Report and diagram wizard (report type "System security plan").</p>${sel_}${t}<div class="panel">${body}</div>`;};
async function sspInfoSave(){const d={};["system_name","system_id","owner","authorizing_official","security_contact","operational_status","system_type","prepared_by","version","date","confidentiality","integrity","availability","description","environment","boundary","users","interconnections","data_types","cui_categories","laws"].forEach(k=>d[k]=document.getElementById("si-"+k).value);
 d.frameworks=[...document.querySelectorAll("#sspfw input:checked")].map(x=>x.value);if(!d.frameworks.length){toast("Choose at least one framework");return;}
 try{await recSave("sspinfo",SCOPE.ssp,"main",d);}catch(e){}}
async function sspQuick(id,st){const suc=SCOPE.ssp,key=SSPF.fw+"|"+id;if(st=="Not applicable"&&!recGet("sspreq",suc,key).justification){sspEdit(id,{status:st});return;}await recSaveRender("sspreq",suc,key,{status:st});}
async function sspEdit(id,pre){const suc=SCOPE.ssp,i=SSPD.items.find(x=>x.id==id),d=Object.assign(clone(recGet("sspreq",suc,SSPF.fw+"|"+id)),pre||{}),cur=await curOf(suc);
 modal(`<h3>${E(SSPD.short)} ${E(id)} ${E(i.title)}</h3>${i.text?`<p class="muted">${E(i.text)}</p>`:""}${i.note?`<p class="muted"><b>OT discussion:</b> ${E(i.note)}</p>`:""}<div class="grid2b"><label class="f">Status<select id="sp-st">${optList(SSPD.statuses,d.status||"Not assessed")}</select></label><label class="f">Origin<select id="sp-or">${optList(SSPD.origins.map(x=>[x,x||"-"]),d.origin||"")}</select></label></div>
 <label class="f">Responsible role<input id="sp-ro" value="${E(d.role||"")}"></label><label class="f">Implementation description (how the system meets it)<textarea id="sp-de" style="min-height:110px">${E(d.description||"")}</textarea></label>
 <label class="f">Justification (required when not applicable; also for an alternative implementation)<textarea id="sp-ju">${E(d.justification||"")}</textarea></label><label class="f">Related requirements in other frameworks (for example 62443-3-3 SR 1.1, CSF PR.AA-01)<input id="sp-ma" value="${E(d.maps||"")}"></label>
 ${actionHTML(d.action,cur)}<div class="row"><button onclick='sspSave(${E(JSON.stringify(id))})'>Save</button><button class="sec" onclick="modal('')">Cancel</button></div>`,{k:"ssp",a:[id]});}
async function sspSave(id){const g=k=>document.getElementById(k).value;try{await recSave("sspreq",SCOPE.ssp,SSPF.fw+"|"+id,{status:g("sp-st"),origin:g("sp-or"),role:g("sp-ro"),description:g("sp-de"),justification:g("sp-ju"),maps:g("sp-ma"),action:actOut()});modal("");await render();}catch(e){}}
(()=>{const o=openRecord;openRecord=async r=>{if(r.kind=="sspreq"){SCOPE.ssp=r.scope;TAB.ssp="req";SSPF.fw=r.key.split("|")[0];SSPF.fam="";SSPF.st="";go("ssp");}else return o(r);};})();

// ---------- requirement references from any framework (POA&M items, remediation tasks)
let REFS=[],REFOWN="",FWI={},RFW="";
const fwShort=k=>(M.frameworks.find(x=>x.key==k)||{}).short||k;
const refLabel=r=>{const [f,i]=r.split("|");return fwShort(f)+" "+i;};
function refBox(list,own){REFS=(list||[]).slice();REFOWN=own||"";if(REFOWN&&!REFS.includes(REFOWN))REFS.unshift(REFOWN);return `<div id="refbox">${refInner()}</div>`;}
function refInner(){const it=RFW&&FWI[RFW];return `<label class="f" style="margin-bottom:2px">Requirements this item addresses (any framework)</label><div>${REFS.length?REFS.map(r=>`<span class="pill">${E(refLabel(r))}${r==REFOWN?"":` <a style="cursor:pointer" title="Remove" onclick='refDel(${E(JSON.stringify(r))})'>&times;</a>`}</span>`).join(""):`<span class="muted">None linked.</span>`}</div>
 <div class="row" style="margin-top:4px"><select id="rf-fw" onchange="refFw(this.value)">${optList(M.frameworks.map(x=>[x.key,x.name]),RFW,"Framework...")}</select>${it?`<select id="rf-id" style="max-width:420px">${it.items.map(i=>`<option value="${E(i.id)}">${E(i.id)} ${E(i.title.slice(0,90))}</option>`).join("")}</select><button class="sec" onclick="refAdd()">Link</button>`:""}</div>`;}
async function refFw(k){RFW=k;if(k&&!FWI[k])FWI[k]=await api("/api/framework?fw="+k);document.getElementById("refbox").innerHTML=refInner();}
function refAdd(){const id=document.getElementById("rf-id").value,r=RFW+"|"+id;if(!REFS.includes(r))REFS.push(r);document.getElementById("refbox").innerHTML=refInner();}
function refDel(r){REFS=REFS.filter(x=>x!=r);document.getElementById("refbox").innerHTML=refInner();}
// ---------- standalone remediation tasks
let PTC={};
async function poamAdd(){const ns=nodesOf(["organization","region","site","system_type","suc","zone","conduit","function"]);if(!ns.length){toast("Add the organization on the Hierarchy page first");return;}PTC={cost:null};
 modal(`<h3>Add a remediation task</h3><p class="muted">For anything to fix that is not already a risk mitigation or a framework gap action: an audit or assessment finding, a test result, an incident lesson learned, a KPI off target, a governance or regulatory item.</p>
 <label class="f">Applies to<select id="pt-scope">${ns.map(n=>`<option value="${n.id}">${E(T.paths[n.id])} (${E(TL(n.type))})</option>`).join("")}</select></label>
 <div class="grid2b"><label class="f">Source<select id="pt-src">${optList(M.poam_sources,"Assessment finding")}</select></label><label class="f">Status<select id="pt-st">${optList(M.mitigation_statuses,"Planned")}</select></label></div>
 <label class="f">Weakness or finding<input id="pt-weak"></label><label class="f">Remediation task<input id="pt-text"></label>
 <div class="grid3"><label class="f">Owner<input id="pt-owner"></label><label class="f">Due date<input id="pt-due" type="date"></label><label class="f">Priority (1 to 5)<select id="pt-pri">${optList([[0,"-"],[1,"1"],[2,"2"],[3,"3"],[4,"4"],[5,"5"]],0)}</select></label></div>
 ${moneyIn(null,"PTC.cost","Budget (optional; in the currency of the item it applies to)",ST.project.currency)}<label class="f">Milestones<textarea id="pt-ms"></textarea></label>${refBox([],"")}
 <div class="row"><button onclick="poamAddSave()">Add task</button><button class="sec" onclick="modal('')">Cancel</button></div>`,{k:"poamAdd",a:["t"+Date.now()]});}
async function poamAddSave(){const g=k=>document.getElementById(k).value;try{await api("/api/record",{kind:"poamitem",scope:g("pt-scope"),key:"new",data:{source:g("pt-src"),action:{text:g("pt-text"),weakness:g("pt-weak"),status:g("pt-st"),owner:g("pt-owner"),due:g("pt-due"),priority:+g("pt-pri"),milestones:g("pt-ms"),cost:PTC.cost,refs:REFS}}});modal("");toast("Added",1);await render();}catch(e){toast(e.message);}}
function poamDel(i){const r=W.poam[i];confirmBox(`Delete the remediation task "${r.mitigation}"?`,async()=>{try{await api("/api/record/delete",{kind:"poamitem",scope:r.scope,key:r.key});await render();}catch(e){toast(e.message);}});}
// ---------- POA&M actions on 62443-3-2 ZCRs, TR84 lifecycle clauses and zones
async function gapAction(kind,scope,key,title){await recLoad(kind,scope);const d=recGet(kind,scope,key),cur=await curOf(scope);
 modal(`<h3>POA&amp;M action: ${E(title)}</h3>${actionHTML(d.action,cur)}<div class="row"><button onclick='gapActionSave(${E(JSON.stringify(kind))},${E(JSON.stringify(scope))},${E(JSON.stringify(key))})'>Save</button><button class="sec" onclick="modal('')">Cancel</button></div>`,{k:"gap",a:[kind,scope,key]});
 const det=document.querySelector("#modalbody details");if(det)det.open=true;}
async function gapActionSave(kind,scope,key){try{const a=actOut();await recSave(kind,scope,key,{action:a});if(kind=="zone"&&ZR&&ZR.rec)ZR.rec.action=a;modal("");await render();}catch(e){}}
(()=>{const o=openRecord;openRecord=async r=>{if(r.kind=="zcr"){ZS.suc=r.scope;go("zones");}else if(r.kind=="tr84"){ZS.suc=r.scope;go("lifecycle");}else if(r.kind=="zone"){ZS.suc=r.suc;ZS.zone=r.scope;ZR=null;go("zones");}else if(r.kind=="poamitem"){go("poam");}else return o(r);};})();

// ---------- exports, recipients and keys, decrypt tool
let DEC={secret:"",recovery:"",key_secret:"",key_recovery:""};
R.exports=async()=>{await rmLoad();const ex=await api("/api/exports");
 return `<h2>Exports, keys and decrypt</h2>
 <div class="panel" id="expanel"><h3>Exported files</h3><p class="muted">Files made by the wizard are kept in the OTRiskGRC database with this project (encrypted with it when the database is protected) and leave it only when you download them. Files ending in .otrgenc are protected.</p>${ex.length?`<table><tr><th>File</th><th>Size</th><th>Made</th><th></th></tr>${ex.map(f=>`<tr><td>${E(f.name)}${f.protected?` <span class="pill">protected</span>`:""}</td><td>${(f.size/1024).toFixed(0)} KB</td><td>${E(f.modified)}</td><td class="nw"><button class="sec" onclick='dlExport(${E(JSON.stringify(f.id))},${E(JSON.stringify(f.name))})'>Download</button><button class="sec" onclick='exDel(${E(JSON.stringify(f.id))},${E(JSON.stringify(f.name))})'>Delete</button></td></tr>`).join("")}</table>`:`<p class="muted">Nothing exported yet. Use the <a style="cursor:pointer;text-decoration:underline" onclick='go("reports")'>Report and diagram wizard</a>.</p>`}</div>
 <div class="panel" id="recpanel"><h3>Recipients</h3><p class="muted">Public keys (ML-KEM-768 + X25519 hybrid, post-quantum) of the people who may open protected exports. The list is kept in the OTRiskGRC database, shared by every project, and holds public keys only. A private key is never kept by OTRiskGRC: its owner keeps the password-protected <span class="kbd">.otrgkey</span> file.</p>
 ${RM.recipients.length?`<table><tr><th>Name</th><th>Organization</th><th>Key ID</th><th>Added</th><th></th></tr>${RM.recipients.map(r=>`<tr><td>${E(r.name)}</td><td>${E(r.organization)}</td><td><span class="kbd">${E(r.kid)}</span></td><td>${E((r.added||"").slice(0,10))}</td><td class="nw"><button class="sec" onclick="recPub('${r.kid}')">Download public key</button><button class="sec" onclick='recDel("${r.kid}",${E(JSON.stringify(r.name))})'>Remove</button></td></tr>`).join("")}</table>`:`<p class="muted">No recipients yet.</p>`}
 <div class="grid2b"><div><h3>Import a public key</h3><label class="f">Public key file (.otrgpub)<input type="file" id="rp-file" accept=".otrgpub,.json"></label><label class="f">Name (blank = the name in the file)<input id="rp-name"></label><label class="f">Organization<input id="rp-org"></label><button onclick="recImport()">Import</button></div>
 <div><h3>Make a key pair</h3><p class="muted">For yourself or a colleague. The private key file downloads once, protected with the password you give here, and a recovery key is shown once. The public key is added to the recipients.</p><label class="f">Key owner name<input id="kg-name"></label><label class="f">Organization<input id="kg-org"></label><label class="f">Password for the private key file (12 or more characters)<input id="kg-pw" type="password" autocomplete="new-password"></label><button onclick="keyGen()">Make key pair</button><div id="kg-out"></div></div></div></div>
 <div class="panel" id="decpanel"><h3>Decrypt tool</h3><p class="muted">Open a protected export (.otrgenc) with its password or passphrase, its recovery key, or a recipient's private key file. The decrypted file downloads to this computer; nothing is sent anywhere.</p>
 <label class="f">Protected file (.otrgenc)<input type="file" id="dc-file" accept=".otrgenc"></label>
 <div class="grid2b"><label class="f">Password or passphrase<input id="dc-pw" type="password" autocomplete="off"></label><label class="f">or recovery key<input id="dc-rk" autocomplete="off"></label></div>
 <details><summary>or a private key file</summary><label class="f">Private key file (.otrgkey)<input type="file" id="dc-key" accept=".otrgkey"></label><div class="grid2b"><label class="f">Private key password<input id="dc-kpw" type="password" autocomplete="off"></label><label class="f">or the private key's recovery key<input id="dc-krk" autocomplete="off"></label></div></details>
 <div class="row" style="margin-top:8px"><button onclick="decRun()">Decrypt and download</button></div></div>`;};
const fileB64=f=>new Promise((ok,no)=>{const r=new FileReader();r.onload=()=>ok(String(r.result).split(",")[1]||"");r.onerror=()=>no(new Error("could not read the file"));r.readAsDataURL(f);});
const fileText=f=>new Promise((ok,no)=>{const r=new FileReader();r.onload=()=>ok(String(r.result));r.onerror=()=>no(new Error("could not read the file"));r.readAsText(f);});
function exDel(id,n){confirmBox(`Delete the exported file "${n}"?`,async()=>{try{await api("/api/export/delete",{id});render();}catch(e){toast(e.message);}});}
async function recPub(kid){try{const r=await api("/api/recipient/public?kid="+kid);saveBlob(b64Blob(r.data),r.name);}catch(e){toast(e.message);}}
function recDel(kid,n){confirmBox(`Remove ${n} from the recipients? Files already protected for this key can still be opened with its private key.`,async()=>{try{await api("/api/recipients/remove",{kid});render();}catch(e){toast(e.message);}});}
async function recImport(){const f=document.getElementById("rp-file").files[0];if(!f){toast("Choose the public key file");return;}try{await api("/api/recipients/add",{public:await fileText(f),name:document.getElementById("rp-name").value,organization:document.getElementById("rp-org").value});toast("Imported",1);render();}catch(e){toast(e.message);}}
async function keyGen(){const g=k=>document.getElementById(k).value;try{const r=await api("/api/keys/generate",{name:g("kg-name"),organization:g("kg-org"),secret:g("kg-pw"),kind:"password",add:true});saveBlob(b64Blob(r.data),r.name);
 await render();document.getElementById("kg-out").innerHTML=`<p><b>Private key file downloaded:</b> ${E(r.name)}. Give it only to its owner. <b>Recovery key for it (shown once):</b> <span class="kbd">${E(r.recovery_key)}</span></p><button class="sec" id="kg-pub">Download the public key (${E(r.public_name)})</button>`;document.getElementById("kg-pub").onclick=()=>saveBlob(b64Blob(r.public),r.public_name);}catch(e){toast(e.message);}}
async function decRun(){const g=k=>document.getElementById(k).value;const f=document.getElementById("dc-file").files[0],kf=document.getElementById("dc-key").files[0];if(!f){toast("Choose the protected file");return;}
 try{toast("Decrypting...",1);const r=await api("/api/decrypt",{data:await fileB64(f),secret:g("dc-pw"),recovery_key:g("dc-rk"),key_data:kf?await fileB64(kf):"",key_secret:g("dc-kpw"),key_recovery:g("dc-krk")});saveBlob(b64Blob(r.data),r.name);toast("Decrypted: "+r.name,1);}catch(e){toast(e.message);}}
"""

REPORTS_UI_CSS = """.rtypes{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:10px;margin-top:10px}.rtype{display:block;border:1px solid var(--line);border-radius:10px;padding:10px 12px;cursor:pointer;background:var(--panel)}
.rtype.on{border-color:var(--accent);box-shadow:0 0 0 2px var(--accent2)}.rtype input{margin-right:6px}.rtype .muted{display:block;font-size:12px;margin-top:4px}
table.secs td:first-child{width:30px;color:var(--muted)}table.secs button{padding:3px 9px;margin-left:3px}
"""

WEB_UI_HTML = WEB_UI_HTML.replace("__REPORTS_UI__", REPORTS_UI_JS).replace("</style></head>", REPORTS_UI_CSS + "</style></head>")

# ===============================================================================
# SECTION 5f: WEB UI - REGULATORY OVERLAYS
# ===============================================================================

OVERLAYS_UI_JS = r"""
// ---------- regulatory overlays (optional; turned on per organization, region, site or system type)
let OVS={key:null,f:"",q:"",show:"all"};
const OVC={"Met":"ovs-met","Partially met":"ovs-part","Not met":"ovs-gap","Not applicable":"ovs-na","Not assessed":"ovs-none"};
const OVK={met:"Met",partial:"Partially met",gap:"Not met",na:"Not applicable",none:"Not assessed"};
const OVORDER=["Met","Partially met","Not met","Not applicable","Not assessed"];
const ovPill=(s,t)=>`<span class="pill ${OVC[s]||""}" ${t?`title="${E(t)}"`:""}>${E(s)}</span>`;
const ovBar=c=>{const tot=OVORDER.reduce((a,k)=>a+(c[k]||0),0)||1;return `<span class="ovbar" title="${OVORDER.map(k=>k+": "+(c[k]||0)).join(", ")}">${OVORDER.map(k=>c[k]?`<i class="${OVC[k]}" style="width:${100*c[k]/tot}%"></i>`:"").join("")}</span>`;};
const OVWHERE={"gov.roles":"governance","gov.policies":"governance","gov.reporting":"governance","gov.charter":"governance","gov.committees":"governance","risk.wizard":"wizard","risk.dependencies":"dependencies","zones":"zones","poam":"poam"};
R.overlays=async()=>{const sel=scopeSel("overlays",["organization","region","site","system_type"],"Overlays for");const sc=SCOPE.overlays;
 const head=`<h2>Regulatory overlays</h2><p class="muted">Optional. Turn on the regulations, standards and guidelines that apply to the organization, a region, a site or a system type; everything below inherits them. One answer, many regulations: an obligation with the same intent as a core requirement takes its status from the answer you already recorded (62443-2-1, 62443-3-2, 62443-3-3, NIST CSF 2.0, TR84, CMMI, best practices or a system security plan). Obligations with no core equivalent are answered here. Summaries are OTRiskGRC's own words from official public sources at the version and date shown; they are not legal advice, so confirm each obligation against the official text.</p>`;
 if(!sc)return head+sel;
 if(OVS.key)return head+sel+await ovDetail(sc,OVS.key);
 const r=await api("/api/overlays?scope="+encodeURIComponent(sc));const q=OVS.q.toLowerCase();
 const list=r.overlays.filter(o=>(OVS.show!="on"||o.enabled_here||o.inherited_from)&&(!q||(o.name+" "+o.short+" "+o.country+" "+o.sector).toLowerCase().includes(q)));
 const groups=[...new Set(r.overlays.map(o=>o.continent))];const on=r.overlays.filter(o=>o.enabled_here||o.inherited_from);
 return head+sel+`<div class="panel"><div class="cards"><div class="card"><div class="n">${on.length}</div><div class="t">Overlays that apply here</div></div><div class="card"><div class="n">${r.overlays.length}</div><div class="t">Overlays in the catalog (sources as of ${E(r.as_of)})</div></div>
 <div class="card"><div class="n">${on.reduce((a,o)=>a+((o.counts||{})["Not met"]||0),0)}</div><div class="t">Obligations not met</div></div><div class="card"><div class="n">${on.reduce((a,o)=>a+((o.counts||{})["Partially met"]||0),0)}</div><div class="t">Obligations partially met</div></div></div></div>
 <div class="row"><input placeholder="Search name, country or sector" value="${E(OVS.q)}" onchange='OVS.q=this.value;render()' style="min-width:280px"><select onchange='OVS.show=this.value;render()'>${optList([["all","Every overlay"],["on","Only overlays that apply here"]],OVS.show)}</select></div>
 ${groups.map(g=>{const rows=list.filter(o=>o.continent==g);if(!rows.length)return "";return `<div class="panel"><h3>${E(g)}</h3><table><tr><th>Overlay</th><th>Jurisdiction and sector</th><th>Type</th><th>Version (as of)</th><th>Obligations</th><th>Status here</th><th>Turned on</th><th></th></tr>
 ${rows.map(o=>`<tr><td><b>${E(o.short)}</b><div class="muted" style="font-size:12px">${E(o.name)}</div></td><td>${E(o.country)}<div class="muted" style="font-size:12px">${E(o.sector)}</div></td><td>${E(o.binding)}</td><td>${E(o.version)}<div class="muted" style="font-size:12px">${E(o.as_of)}</div></td>
 <td>${o.items}${o.unique?` <span class="muted">(${o.unique} overlay-specific)</span>`:""}</td><td>${o.counts?ovBar(o.counts):`<span class="muted">-</span>`}</td>
 <td class="nw">${o.inherited_from?`<span class="pill" title="Turned on for ${E(o.inherited_from)}">Inherited</span>`:`<label class="nw"><input type="checkbox" ${o.enabled_here?"checked":""} onchange='ovEnable(${E(JSON.stringify(o.key))},this.checked)'> ${o.enabled_here?"On":"Off"}</label>`}</td>
 <td class="nw"><button class="sec" onclick='OVS.key=${E(JSON.stringify(o.key))};OVS.f="";render()'>Open</button></td></tr>`).join("")}</table></div>`;}).join("")}`;};
async function ovEnable(key,on){const sc=SCOPE.overlays;await recLoad("overlay",sc);await recSaveRender("overlay",sc,key,{enabled:on});}
async function ovDetail(sc,key){const r=await api(`/api/overlay?scope=${encodeURIComponent(sc)}&key=${encodeURIComponent(key)}`);const o=r.overlay,en=r.enable||{};await recLoad("overlay",sc);
 const applies=en.enabled||(await api("/api/overlays?scope="+encodeURIComponent(sc))).overlays.find(x=>x.key==key).inherited_from;
 const sa=o.attributes.filter(a=>a.level=="scope"),ua=o.attributes.filter(a=>a.level=="suc");const f=OVS.f;
 const items=r.items.filter(i=>!f||(f=="gap"&&["Not met","Partially met"].includes(i.status))||(f=="none"&&i.status=="Not assessed")||(f=="unique"&&i.unique)||(f=="poam"&&i.action));
 window.OVI=r.items;
 return `<div class="row"><button class="sec" onclick='OVS.key=null;render()'>Back to every overlay</button></div>
 <div class="panel" id="ovhead"><h3>${E(o.name)}</h3><div class="grid3"><div><div class="muted">Jurisdiction</div>${E(o.country)}</div><div><div class="muted">Sector</div>${E(o.sector)}</div><div><div class="muted">Type</div>${E(o.binding)}</div>
 <div><div class="muted">Version</div>${E(o.version)}</div><div><div class="muted">Sources as of</div>${E(o.as_of)}</div><div><div class="muted">Official source</div><a href="${E(o.url)}" target="_blank" rel="noopener noreferrer">${E(o.url.replace(/^https?:\/\//,"").slice(0,60))}</a></div></div>
 <p class="muted" style="font-size:13px">${E(o.basis)}${o.notes?" "+E(o.notes):""}</p>
 <div class="row" style="align-items:center"><label class="nw"><input type="checkbox" ${en.enabled?"checked":""} onchange='recSaveRender("overlay",SCOPE.overlays,${E(JSON.stringify(key))},{enabled:this.checked})'> Turned on for ${E(T.paths[sc])}</label>${!en.enabled&&applies?` <span class="pill">Inherited from a level above</span>`:""}</div>
 ${sa.length?`<div class="grid3">${sa.map(a=>`<label class="f">${E(a.name)}<select onchange='ovAttr(${E(JSON.stringify(key))},${E(JSON.stringify(a.key))},this.value)'>${optList(a.options,(en.attrs||{})[a.key]||"","-")}</select></label>`).join("")}</div>`:""}
 <label class="f">Notes on applicability<textarea onchange='recSave("overlay",SCOPE.overlays,${E(JSON.stringify(key))},{notes:this.value},true)'>${E(en.notes||"")}</textarea></label></div>
 ${ua.length?`<div class="panel"><h3>Ratings for each system under consideration</h3><p class="muted">Regulation-specific ratings are recorded as attributes; OTRiskGRC scoring stays on its 1 to 5 scales.</p>${r.sucs.length?`<table><tr><th>System under consideration</th>${ua.map(a=>`<th>${E(a.name)}</th>`).join("")}</tr>${r.sucs.map(s=>`<tr><td>${E(s.path)}</td>${ua.map(a=>`<td><select onchange='ovSucAttr(${E(JSON.stringify(s.id))},${E(JSON.stringify(key))},${E(JSON.stringify(a.key))},this.value)'>${optList(a.options,s.attrs[a.key]||"","-")}</select></td>`).join("")}</tr>`).join("")}</table>`:`<p class="muted">No system under consideration below this level yet.</p>`}</div>`:""}
 ${o.reporting.length?`<div class="panel"><h3>Reporting duties</h3><p class="muted">Recorded under governance reporting obligations. Incident response itself is outside OTRiskGRC.</p><table><tr><th>Obligation</th><th>Recipient</th><th>Deadline</th></tr>${o.reporting.map(d=>`<tr><td>${E(d.obligation)}</td><td>${E(d.recipient)}</td><td>${E(d.deadline)}</td></tr>`).join("")}</table><div class="row"><button class="sec" onclick='ovReporting(${E(JSON.stringify(key))})'>Add to governance reporting obligations</button></div></div>`:""}
 <div class="panel"><h3>Obligations</h3>${applies?"":`<p class="muted">This overlay is not turned on here, so it is shown for reference only.</p>`}<div class="cards">${OVORDER.map(k=>`<div class="card"><div class="n">${r.counts[k]}</div><div class="t">${ovPill(k)}</div></div>`).join("")}</div>
 <div class="row"><select onchange='OVS.f=this.value;render()'>${optList([["","Every obligation"],["gap","Not met or partially met"],["none","Not assessed"],["unique","Overlay-specific (no core equivalent)"],["poam","With a POA&M action"]],f)}</select></div>
 <table id="ovitems"><tr><th>Obligation</th><th>Answered by</th><th>Status</th><th></th></tr>${items.map(i=>`<tr><td><b>${E(i.id)}</b> ${E(i.title)}<div class="muted" style="font-size:12px">${E(i.summary)}</div></td>
 <td>${i.refs.length?i.refs.map(x=>`<span class="pill ${OVC[OVK[x.status]]}" title="${E(x.label+": "+OVK[x.status])}">${E(x.label)}</span>`).join(" "):`<span class="muted">Overlay-specific: answer here${i.where_name?" ("+E(i.where_name)+")":""}</span>`}</td>
 <td class="nw">${ovPill(i.status)}${i.override?`<div class="muted" style="font-size:12px">set on the overlay${i.answered_at?" for "+E(i.answered_at):""}</div>`:""}</td><td class="nw">${badgeAct(i.action)}<button class="sec" onclick='ovItem(${E(JSON.stringify(key))},${E(JSON.stringify(i.id))})'>Details</button></td></tr>`).join("")}</table></div>`;}
async function ovAttr(key,a,v){const sc=SCOPE.overlays;await recLoad("overlay",sc);const cur=recGet("overlay",sc,key);await recSaveRender("overlay",sc,key,{attrs:Object.assign({},cur.attrs||{},{[a]:v})});}
async function ovSucAttr(suc,key,a,v){await recLoad("ovattr",suc);const cur=recGet("ovattr",suc,key);await recSaveRender("ovattr",suc,key,{attrs:Object.assign({},cur.attrs||{},{[a]:v})});}
async function ovReporting(key){try{const r=await api("/api/overlay/reporting",{scope:SCOPE.overlays,key});toast(r.added?`${r.added} reporting ${r.added==1?"duty":"duties"} added for ${r.target_path}`:"Already recorded for "+r.target_path,1);}catch(e){toast(e.message);}}
async function ovItem(key,id){const sc=SCOPE.overlays,i=(window.OVI||[]).find(x=>x.id==id);if(!i)return;await recLoad("ovitem",sc);const d=recGet("ovitem",sc,key+"|"+id),cur=await curOf(sc);const pg=OVWHERE[i.where];
 modal(`<h3>${E(i.id)} ${E(i.title)}</h3><p>${E(i.summary)}</p>
 ${i.refs.length?`<h4>Answered by these core requirements</h4><table><tr><th>Requirement</th><th>Status here</th></tr>${i.refs.map(x=>`<tr><td>${E(x.label)}</td><td>${ovPill(OVK[x.status])}</td></tr>`).join("")}</table><p class="muted">Derived status: ${ovPill(i.derived)}. Set a status below only to override it.</p>`:`<p class="muted">No core requirement has the same intent, so answer this obligation here.${i.where_name?` Record the supporting detail under ${pg?`<a style="cursor:pointer;text-decoration:underline" onclick='modal("");go("${pg}")'>${E(i.where_name)}</a>`:E(i.where_name)}.`:""}</p>`}
 ${i.answered_at&&!d.status?`<p class="muted">Currently answered for ${E(i.answered_at)}; saving here answers it for ${E(T.paths[sc])}.</p>`:""}
 <label class="f">Status${i.refs.length?" (blank = derived)":""}<select id="ovi-st">${optList(["Met","Partially met","Not met","Not applicable"],d.status||"",i.refs.length?"Derived":"Not assessed")}</select></label>
 <label class="f">Evidence<textarea id="ovi-ev">${E(d.evidence||"")}</textarea></label><label class="f">Justification (needed when not applicable)<textarea id="ovi-ju">${E(d.justification||"")}</textarea></label><label class="f">Notes<textarea id="ovi-no">${E(d.notes||"")}</textarea></label>
 ${actionHTML(d.action,cur)}<div class="row"><button onclick='ovItemSave(${E(JSON.stringify(key))},${E(JSON.stringify(id))})'>Save</button><button class="sec" onclick="modal('')">Cancel</button></div>`,{k:"ovi",a:[key,id]});}
async function ovItemSave(key,id){const g=k=>document.getElementById(k).value;try{await recSave("ovitem",SCOPE.overlays,key+"|"+id,{status:g("ovi-st"),evidence:g("ovi-ev"),justification:g("ovi-ju"),notes:g("ovi-no"),action:actOut()});modal("");await render();}catch(e){}}
(()=>{const o=openRecord;openRecord=async r=>{if(r.kind=="ovitem"){SCOPE.overlays=r.scope;OVS.key=r.key.split("|")[0];OVS.f="";go("overlays");}else return o(r);};})();
const _dash3=R.dashboard;R.dashboard=async()=>{const h=await _dash3();let l;try{l=await api("/api/overlays/enabled");}catch(e){return h;}if(!l.length)return h;
 return h+`<div class="panel" id="ovpanel"><h3>Regulatory overlays</h3><table><tr><th>Overlay</th><th>Turned on for</th><th>Status</th><th>Not met</th><th>Partially met</th><th>Not assessed</th></tr>${l.map(x=>`<tr style="cursor:pointer" onclick='SCOPE.overlays=${E(JSON.stringify(x.scope))};OVS.key=${E(JSON.stringify(x.key))};go("overlays")'><td><b>${E(x.short)}</b></td><td>${E(x.path)}</td><td>${ovBar(x.counts)}</td><td>${x.counts["Not met"]}</td><td>${x.counts["Partially met"]}</td><td>${x.counts["Not assessed"]}</td></tr>`).join("")}</table></div>`;};
"""

OVERLAYS_UI_CSS = """.ovs-met{background:#e3f2e5!important;color:#1b5e20!important}.ovs-part{background:#fff4d6!important;color:#7a5300!important}.ovs-gap{background:#fde4e4!important;color:#8e1b1b!important}
.ovs-na{background:#eceff1!important;color:#455a64!important}.ovs-none{background:transparent!important;color:var(--muted)!important;border:1px dashed var(--line)}
.ovbar{display:inline-flex;width:140px;height:10px;border-radius:5px;overflow:hidden;border:1px solid var(--line);vertical-align:middle}.ovbar i{display:block;height:100%}
.ovbar i.ovs-met{background:#2e7d32!important}.ovbar i.ovs-part{background:#f9a825!important}.ovbar i.ovs-gap{background:#c62828!important}.ovbar i.ovs-na{background:#9e9e9e!important}.ovbar i.ovs-none{background:#cfd8dc!important;border:0}
.pill.ovp{background:#ede7f6;color:#4527a0}"""

WEB_UI_HTML = WEB_UI_HTML.replace("__OVERLAYS_UI__", OVERLAYS_UI_JS).replace("</style></head>", OVERLAYS_UI_CSS + "</style></head>")

# ===============================================================================
# SECTION 5g: WEB UI - IN-APP HELP AND "SHOW ME" WALKTHROUGHS
#   One help topic per page and wizard, plus getting started, data protection and costs.
#   Each topic has a "Show me" walkthrough that moves through the real page and highlights each part.
# ===============================================================================

HELP_UI_JS = r"""
// ---------- help topics: [id, title, page, html, walkthrough steps {p: page, s: selector, t: text, r: run before}]
const HELP=[
 {id:"start",title:"Getting started",page:"hierarchy",html:`<p>OTRiskGRC is a governance, risk and compliance (GRC) risk assessment tool for ICS/OT/IoT cyber-physical systems. It never connects to, scans or reads from any system: everything in it comes from what assessors record.</p>
 <ol><li><b>Create a project.</b> Every project lives in the one OTRiskGRC database (OTRiskGRC.db) in the application folder. Close a project with <i>Close project</i> at the bottom of the menu to see the project list.</li>
 <li><b>Build the hierarchy top down.</b> Organization, then regions, sites, system types, systems under consideration (SuC), zones and conduits. Record mission, business, process and essential functions and what they depend on.</li>
 <li><b>Set up governance and the security program.</b> Governance, 62443-2-1, CMMI, best practices, NIST CSF 2.0, KPIs and questionnaires.</li>
 <li><b>Assess risk for each SuC</b> with the 10-step risk assessment wizard, then zones and security levels and the TR84 lifecycle.</li>
 <li><b>Track remediation</b> on the POA&amp;M tracker, and turn on any regulatory overlays that apply.</li>
 <li><b>Report.</b> The report and diagram wizard writes HTML, PDF, Word, Excel, Visio and draw.io files, and can protect them with post-quantum encryption.</li></ol>
 <p><b>Your work saves itself.</b> Every change is saved to the database a moment after you stop typing or make a choice (see Autosave).</p>
 <p>Keep OTRiskGRC.py, the launchers and the database in the same folder. Install the latest Python from python.org (3.8 is the minimum); the launchers never install Python.</p>`,
  steps:[{p:"hierarchy",s:"#tree",t:"Start on the Hierarchy page. The tree holds the organization, regions, sites, system types, systems under consideration (SuC), zones and conduits."},
   {p:"hierarchy",s:"#addchild",t:"Add the next level under the selected item here. OTRiskGRC only offers the levels that belong under it."},
   {p:"wizard",s:"#main .steps",t:"Assess risk for each SuC with the 10-step risk assessment wizard."},
   {p:"poam",s:"#main .cards",t:"Everything that needs fixing, from any framework, ends up on the POA&M tracker."},
   {p:"reports",s:"#rwpanel",t:"The report and diagram wizard turns the project data into reports and diagrams in six formats."}]},
 {id:"dashboard",title:"Dashboard",page:"dashboard",html:`<p>The real-time dashboard rolls up everything recorded in the project. Click a card or a chart to drill down; <i>Drill down</i> and <i>Dashboard</i> buttons move between the organization, regions, sites, system types and SuCs.</p>
 <ul><li><b>Counts:</b> regions, sites, system types, SuCs, zones, conduits and functions.</li><li><b>Risk:</b> unmitigated against residual risk, heat maps, risk by function, region and site, severity, likelihood, risk bands, consequence and impact categories, HCEs and the highest risks.</li>
 <li><b>Risk over time:</b> snapshots you take of the residual risk picture, with an optional label.</li><li><b>Security program:</b> 62443-2-1 average maturity, CMMI, zones meeting their SL-T, KPIs and the CSF 2.0 profile.</li>
 <li><b>Costs:</b> recorded values and costs per currency, when the project uses them.</li><li><b>Regulatory overlays:</b> the status of each overlay that is turned on.</li></ul>`,
  steps:[{p:"dashboard",s:"#kpis",t:"Counts of everything in the hierarchy. Click a card to open it."},{p:"dashboard",s:"#riskpanel",t:"Unmitigated and residual risk, with heat maps and breakdowns by function, region, site, severity and likelihood."},
   {p:"dashboard",s:"#snappanel",t:"Take a snapshot to track residual risk over time."},{p:"dashboard",s:"#progpanel",t:"Security program roll-up: 62443-2-1 maturity, CMMI, zones meeting SL-T, KPIs and the CSF 2.0 profile."},
   {p:"dashboard",s:"#finpanel",t:"Optional costs and values, per currency, compared with risk."},{p:"dashboard",s:"#ovpanel",t:"Each regulatory overlay that is turned on, with its status."}]},
 {id:"hierarchy",title:"Hierarchy, functions and values",page:"hierarchy",html:`<p>The hierarchy is organization → region → site → system type → system under consideration (SuC) → zones and conduits. Conduits can also join sites or SuCs. Everything rolls up the tree.</p>
 <ul><li>Select an item in the tree to edit its name, description and attributes, and to add what goes under it.</li><li><b>Functions:</b> mission, business, process and essential (including essential safety) functions at any level.</li>
 <li><b>Dependency resources and dependencies:</b> utilities, people, suppliers and other resources, and what each item depends on.</li><li><b>Values and costs (optional):</b> replacement value, revenue, downtime cost and other amounts in the project currency or another currency.</li>
 <li>Deleting an item asks first and removes what is under it.</li></ul>`,
  steps:[{p:"hierarchy",s:"#tree",t:"The tree. Click any item to select it."},{p:"hierarchy",s:"#nodeform",t:"Edit the selected item's name, description and attributes. Changes save by themselves."},{p:"hierarchy",s:"#valpanel",t:"Optional values and costs for the item, in any currency."},
   {p:"hierarchy",s:"#addchild",t:"Add the next level under the selected item."},{p:"hierarchy",s:"#fnpanel",t:"Mission, business, process and essential functions recorded at this level."},{p:"hierarchy",s:"#deppanel",t:"What this item depends on, and in which direction."}]},
 {id:"dependencies",title:"Dependencies",page:"dependencies",html:`<p>Every dependency and conduit in the project in one list. Dependencies are recorded on the Hierarchy page; the dependency diagram on the Diagrams page draws them.</p>`,
  steps:[{p:"dependencies",s:"#deptable",t:"Every dependency: what depends on what, the direction and notes."},{p:"dependencies",s:"#contable",t:"Every conduit and what it connects."}]},
 {id:"wizard",title:"Risk assessment wizard",page:"wizard",html:`<p>Ten steps for each system under consideration (SuC), built on the process hazard analysis (PHA) and CyberPHA method, ISA/IEC 62443-3-2 and ISA-TR84.00.09-2024.</p>
 <ol><li><b>SuC and risk criteria:</b> initial (likelihood held at 5) or detailed assessment, the PHA it draws on, scope, and the 1 to 5 severity and likelihood criteria with the tolerable risk band.</li>
 <li><b>Mission, business and essential functions</b> the SuC supports.</li><li><b>Major hazards and hazardous events</b> from the library or your own.</li><li><b>Consequences, impacts and HCEs:</b> each scored 1 to 5; mark high-consequence events.</li>
 <li><b>Cyber causes:</b> how each hazard could be caused through the SuC, with the zone or conduit and the MITRE ATT&amp;CK for ICS impact technique.</li><li><b>Safeguards</b> already in place.</li>
 <li><b>Unmitigated risk:</b> worst severity × likelihood (1 to 25).</li><li><b>Security measures and residual risk:</b> mitigations scored for effectiveness, with POA&amp;M actions.</li>
 <li><b>Risk resolution:</b> tolerable or not, recommendations and approval by the governance approval authority.</li><li><b>Diagrams and review:</b> bowties for each HCE, the mind map and funding.</li></ol>
 <p>Scores are calculated, and every score can be changed by hand.</p>`,
  steps:[{p:"wizard",s:"#main select",t:"Choose the system under consideration (SuC) to assess."},{p:"wizard",s:"#main .steps",t:"The ten steps. Click any step to go to it; Next and Back buttons are at the bottom of each step."},
   {p:"wizard",s:"#w-tol",r:()=>{W.step=1;},t:"Step 1 sets the risk criteria and the tolerable risk band."},
   {p:"wizard",s:"#wstep .panel",r:()=>{W.step=3;},t:"Step 3: pick major hazards from the library or add your own."},
   {p:"wizard",s:"#wstep .panel",r:()=>{W.step=7;},t:"Step 7: unmitigated risk for each scenario, worst severity × likelihood."},
   {p:"wizard",s:"#wstep .panel",r:()=>{W.step=8;},t:"Step 8: security measures lower the likelihood or severity to give the residual risk; planned ones go to the POA&M."},
   {p:"wizard",s:"#wstep .panel",r:()=>{W.step=9;},t:"Step 9: risk resolution and approval."},{p:"wizard",s:"#wstep .panel",r:()=>{W.step=10;},t:"Step 10: bowties, the mind map and funding for review."}]},
 {id:"zones",title:"Zones and security levels",page:"zones",html:`<p>For each SuC: ISA/IEC 62443-3-2 zones and conduits with their target security level (SL-T) per foundational requirement and target security protection rating (SPR-T); the 62443-3-3 system requirements assessed per zone for the achieved level (SL-A); and the SPR from SL-A and organizational maturity (TR84).</p>
 <ul><li><i>Assess</i> opens a zone or conduit: SL-T, SPR-T, maturity source, characteristics and each SR's SL-A.</li><li>The 62443-3-2 workflow tracks ZCR 1 to 7 for the SuC; ZCR 3.4 to 3.6 are recommendations.</li><li>Any gap can carry a POA&amp;M action.</li></ul>`,
  steps:[{p:"zones",s:"#main select",t:"Choose the SuC."},{p:"zones",s:"#main table",t:"Each zone and conduit with SL-T, SL-A, FR gaps, maturity, SPR-T, SPR and hackable scenarios. Assess opens it."},
   {p:"zones",s:"#main .panel:last-child",t:"The 62443-3-2 workflow, ZCR 1 to 7, with status and POA&M actions."}]},
 {id:"diagrams",title:"Diagrams",page:"diagrams",html:`<p>Live diagrams drawn from the project: the risk mind map, the dependency diagram, a bowtie for each HCE, the hazard spread for each hazard and the risk treatment flow. Zoom with + and −, fit to the window, or download an SVG. The report and diagram wizard exports them to Visio and draw.io.</p>`,
  steps:[{p:"diagrams",s:"#main .steps",t:"Choose the diagram."},{p:"diagrams",s:"#mindbox",t:"The diagram. Use + / − / Fit to zoom and Download SVG to save it."}]},
 {id:"register",title:"Risk register",page:"register",html:`<p>Every scenario in the project with its SuC, hazard, zone or conduit, cyber cause, worst severity, unmitigated, residual and target risk, whether it is tolerable and its status. Filter by band and status; click a row to open it in the wizard.</p>`,
  steps:[{p:"register",s:"#main .row",t:"Filter by risk band and status."},{p:"register",s:"#main table",t:"Each scenario. Click a row to open it in the wizard."}]},
 {id:"poam",title:"POA&M tracker",page:"poam",html:`<p>The plan of action and milestones for everything that needs remediation: safeguards and security measures from the risk assessment; actions on gaps in any framework (62443-2-1, 62443-3-2, 62443-3-3 and zones, CSF 2.0, TR84, CMMI, best practices, system security plans, questionnaires and regulatory overlays); and standalone remediation tasks from audits, assessments, tests, lessons learned, KPIs, governance, regulations and other sources.</p>
 <p>Each item holds the action, owner, due date, status, priority, milestones, resources, budget and actual cost, and the requirements it addresses in any framework. Filter by status, framework and source.</p>`,
  steps:[{p:"poam",s:"#main .cards",t:"Open, overdue and closed items. Click a card to filter."},{p:"poam",s:"#main .row",t:"Filter by framework and source, or add a standalone remediation task."},{p:"poam",s:"#main table",t:"Each item. Click it to edit, link requirements or close it."}]},
 {id:"governance",title:"Governance",page:"governance",html:`<p>For the organization, a region or a site: the governance model and charter, committees and councils with members, roles and responsibilities (RACI), the risk approval authority by risk band, policies with review dates, and reporting duties (who reports what, to whom and by when). The charter feeds the governance committee and council charter report.</p>`,
  steps:[{p:"governance",s:"#main select",t:"Choose the organization, a region or a site."},{p:"governance",s:"#main .steps",t:"Model and charter, committees, roles, approval authority, policies and reporting duties."},{p:"governance",s:"#govpanel",t:"Edit anything here. Changes save by themselves."}]},
 {id:"maturity",title:"Security program and maturity",page:"maturity",html:`<p>Three views of the security program for the organization, a region or a site:</p><ul><li><b>ISA/IEC 62443-2-1:2024:</b> each of the 87 requirements with status, maturity level (1 to 4), evidence and justification.</li>
 <li><b>CMMI:</b> 15 security practice domains scored 0 to 5 in steps of 0.25, with items, comments and recommendations.</li><li><b>10 universal best practices:</b> maturity 0 to 3 and coverage.</li></ul><p>Requirement text is not reproduced; IDs and titles are cited and summaries are OTRiskGRC's own words.</p>`,
  steps:[{p:"maturity",s:"#main .steps",t:"62443-2-1, CMMI and the 10 universal best practices."},{p:"maturity",s:"#main .panel:last-child",t:"Score each item; Details opens evidence, notes and a POA&M action."}]},
 {id:"csf",title:"NIST CSF 2.0",page:"csf",html:`<p>Current and target profiles for the 106 subcategories across Govern, Identify, Protect, Detect, Respond and Recover, scored 1 to 5, with current and target tiers. Filter to unscored subcategories or gaps.</p>`,
  steps:[{p:"csf",s:"#main .panel",t:"Tiers and the current and target profile by function."},{p:"csf",s:"#main .row",t:"Show every subcategory, only unscored ones, or only gaps."}]},
 {id:"lifecycle",title:"TR84 lifecycle",page:"lifecycle",html:`<p>The ISA-TR84.00.09-2024 lifecycle for each SuC: management, scope, the initial and detailed cybersecurity risk assessments, requirements, the five cybersecurity stage assessments (CSSA 1 to 5), SPR verification, implementation, operation and change. The <i>In OTRiskGRC</i> column shows what the project already holds for each stage.</p>`,
  steps:[{p:"lifecycle",s:"#main select",t:"Choose the SuC."},{p:"lifecycle",s:"#main table",t:"Status, date, owner and notes for each stage, with POA&M actions for gaps."}]},
 {id:"kpis",title:"KPIs",page:"kpis",html:`<p>The key performance indicators of ISA-TR84.00.09-2024 Annex L, recorded by period (for example 2027-Q1) with targets, and shown as trends.</p>`,
  steps:[{p:"kpis",s:"#main .steps",t:"Record a period or see the trends."},{p:"kpis",s:"#main .panel",t:"Name the period, then enter each KPI's value. The period saves by itself once it has a name."}]},
 {id:"questionnaires",title:"Questionnaires",page:"questionnaires",html:`<p>Built-in question sets and data requests, plus your own. Answers are kept per item, so the same questionnaire can be used for the organization, a site or a system. Each built-in question shows the requirements it maps to and the regulatory overlay obligations that share them.</p>`,
  steps:[{p:"questionnaires",s:"#main select",t:"Choose a questionnaire, or add your own."},{p:"questionnaires",s:"#main table",t:"Status, answer and details for each question, including evidence and a POA&M action."}]},
 {id:"overlays",title:"Regulatory overlays",page:"overlays",html:`<p>Optional overlays for 26 regulations, standards and guidelines on six continents. Turn an overlay on for the organization, a region, a site or a system type; everything below inherits it.</p>
 <ul><li><b>One answer, many regulations:</b> an obligation with the same intent as a core requirement takes its status from the answer already recorded. It is Met only when every mapped core requirement is met.</li><li><b>Overlay-specific obligations</b> are answered on the overlay.</li>
 <li>Set a status by hand, with evidence and notes, to override the derived status.</li><li>Regulation-specific ratings are attributes; scoring stays 1 to 5.</li><li><i>Add to governance reporting obligations</i> copies the overlay's reporting duties.</li></ul>
 <p>Each overlay shows its version, the date its sources were checked and its official source. Summaries are OTRiskGRC's own words and are not legal advice: confirm every obligation against the official text.</p>`,
  steps:[{p:"overlays",s:"#main select",t:"Choose where overlays are turned on: the organization, a region, a site or a system type."},{p:"overlays",s:"#main .cards",t:"How many overlays apply here, and obligations not met or partially met."},
   {p:"overlays",s:"#main table",t:"Each overlay with its type, version, obligations and status. Tick Turned on, or Open it."},
   {p:"overlays",s:"#ovhead",r:()=>{OVS.key="nerc_cip";},t:"An open overlay: its source, version and applicability notes."},{p:"overlays",s:"#ovitems",r:()=>{OVS.key="nerc_cip";},t:"Each obligation, the core requirements that answer it, and its status. Details opens evidence, overrides and a POA&M action."},
   {p:"overlays",s:"#main h2",r:()=>{OVS.key=null;},t:"Back to every overlay."}]},
 {id:"reports",title:"Report and diagram wizard",page:"reports",html:`<p>Six steps: what to make, scope and title, sections, formats and page, protection, then preview and generate.</p>
 <ul><li><b>Report types:</b> risk assessment report, risk assessment scope, observations and recommendations, security roadmap and POA&amp;M, governance charter, security program and maturity, system security plan, regulatory compliance and custom. Diagram packs too.</li>
 <li><b>Formats:</b> HTML, PDF, Word, Excel, Visio and draw.io.</li><li><b>Templates:</b> save selections for this project or as shared templates every project can use.</li><li><b>Protection:</b> a password or passphrase and/or recipients' post-quantum public keys, with an optional recovery key.</li></ul>
 <p>Exported files are kept in the database; download them from Exports, keys and decrypt.</p>`,
  steps:[{p:"reports",s:"#tplpanel",t:"Load a saved template, or save the current selections for this project or for every project."},{p:"reports",s:"#main .steps",t:"The six steps."},{p:"reports",s:"#rwpanel",t:"Make your choices for each step; Preview shows the report before it is generated."}]},
 {id:"ssp",title:"System security plans",page:"ssp",html:`<p>One plan per SuC built from requirements in any framework: SP 800-53 Rev. 5 moderate with the SP 800-82 Rev. 3 OT overlay, SP 800-171 Rev. 3, 62443-2-1, 62443-3-2, 62443-3-3, CSF 2.0, TR84, the best practices, CMMI and every regulatory overlay. For each requirement record status, origin, responsible role, implementation, justification and a POA&amp;M action.</p>`,
  steps:[{p:"ssp",s:"#main .steps",t:"System information and frameworks, then requirements."},{p:"ssp",s:"#sspfw",r:()=>{TAB.ssp="info";},t:"Tick the frameworks in this plan."},{p:"ssp",s:"#si-system_name",r:()=>{TAB.ssp="info";},t:"System information for the plan's first sections."}]},
 {id:"exports",title:"Exports, keys and decrypt",page:"exports",html:`<p>Files made by the wizard, kept in the database until you download them. Protected files end in .otrgenc.</p>
 <ul><li><b>Recipients:</b> public keys (ML-KEM-768 + X25519 hybrid) of the people who may open protected exports. OTRiskGRC never keeps a private key.</li><li><b>Make a key pair:</b> the private key downloads once as a password-protected .otrgkey file with its own recovery key.</li>
 <li><b>Decrypt tool:</b> opens a .otrgenc file with its password, recovery key or a private key file. Nothing is sent anywhere.</li></ul>`,
  steps:[{p:"exports",s:"#expanel",t:"Exported files: download or delete."},{p:"exports",s:"#recpanel",t:"Recipients and their public keys; import a key or make a key pair."},{p:"exports",s:"#decpanel",t:"Decrypt a protected file."}]},
 {id:"library",title:"Library",page:"library",html:`<p>The hazards, consequences, impacts, mitigations and cyber injects that the wizard offers. Built-in entries cite their public sources; add, edit and delete your own, each scored 1 to 5. The built-in impacts are the 12 MITRE ATT&amp;CK for ICS v20.1 Impact techniques.</p>`,
  steps:[{p:"library",s:"#main .panel",t:"Hazards: your own and the built-in ones. Each list has an Add button."}]},
 {id:"settings",title:"Settings",page:"settings",html:`<p>The project name, currency, classification label scheme and the label shown on screens and exports; your own classification labels; and the audit log of changes. The database file name is shown here.</p>`,
  steps:[{p:"settings",s:"#projset",t:"Project name, currency and classification label."},{p:"settings",s:"#customlabels",t:"Add your own classification labels and order them."},{p:"settings",s:"#auditlog",t:"Every change, with time and what changed."}]},
 {id:"protect",title:"Data protection",page:"settings",html:`<ul><li><b>Database protection:</b> close the project, then on the project list use <i>Database protection</i> to protect the whole OTRiskGRC database with one password or passphrase (AES-256-GCM). This needs Python 3.11 or later. A recovery key is shown once; keep it safe. The database is then OTRiskGRC.db.enc, opened in memory only, and must be unlocked at start.</li>
 <li><b>Classification labels</b> show at the top of every screen and at the top and bottom of exported pages.</li><li><b>Protected exports</b> use AES-256-GCM with a password and/or recipients' ML-KEM-768 + X25519 post-quantum public keys.</li>
 <li>OTRiskGRC listens only on 127.0.0.1 with a per-session token, and sends nothing anywhere.</li></ul>`,
  steps:[{p:"settings",s:"#projset",t:"Choose the classification label for this project."},{p:"exports",s:"#recpanel",t:"Recipients' post-quantum public keys for protected exports."},{p:"exports",s:"#decpanel",t:"The decrypt tool opens protected files."}]},
 {id:"autosave",title:"Autosave",page:"hierarchy",html:`<p>Autosave is always on. Every change on every page and in every window is saved to the OTRiskGRC database by itself, a moment after you stop typing or make a choice. You do not need to press Save.</p>
 <ul><li>The status chip at the bottom right shows <i>Unsaved changes</i>, <i>Saving</i> and <i>All changes saved</i> with the time.</li>
 <li>Anything still waiting is saved before you move to another page, close a window, close the project, delete something or leave the browser page.</li>
 <li>A new item (a hierarchy item, hazard, cyber cause, library entry, remediation task or questionnaire) is created as soon as it has what it needs, such as a name, and updated as you go. Pressing its Save or Add button afterward never makes a second copy.</li>
 <li>If the database refuses a change, for example a requirement marked not applicable without a justification, the chip says why and offers Retry and Discard. A window will not close and the page will not change until you fix it or choose to leave without saving.</li>
 <li>A quick-add field (for example a new function name in the wizard) is added with its Add button. If you typed in one but did not add it, OTRiskGRC asks before you leave.</li>
 <li>The Save buttons are still there: they save at once and close or refresh the form. Close in a window keeps what you entered.</li></ul>`,
  steps:[{p:"hierarchy",s:"#nodeform",t:"Change anything here, such as the description. It saves by itself a moment after you stop typing."},
   {p:"hierarchy",s:"#helpbtn",t:"While it saves, a status chip appears next to this button: Unsaved changes, Saving, then All changes saved."}]},
 {id:"costs",title:"Costs and value (optional)",page:"hierarchy",html:`<p>Optionally assign values and costs, in the project currency or another currency, to the organization, regions, sites, systems, functions, hazards, consequences, impacts, safeguards, mitigations and POA&amp;M tasks. Look up exchange rates yourself: amounts in different currencies are shown side by side and never converted.</p>`,
  steps:[{p:"hierarchy",s:"#valpanel",t:"Values and costs for the selected item."},{p:"dashboard",s:"#finpanel",t:"The dashboard compares values with risk costs, per currency."}]}];
const HELPMAP={start:"start"};HELP.forEach(h=>{if(!HELPMAP[h.page])HELPMAP[h.page]=h.id;});
R.help=async()=>`<h2>Help</h2><p class="muted">OTRiskGRC never connects to, scans or reads from any system. Choose a topic; <b>Show me</b> walks through the page and highlights each part. The full PDF user guide ships with OTRiskGRC.</p>
 <div class="panel" id="helptoc"><h3>Topics</h3><div class="helptoc">${HELP.map(h=>`<a onclick='document.getElementById("h-${h.id}").scrollIntoView({behavior:"smooth"})'>${E(h.title)}</a>`).join("")}</div></div>
 ${HELP.map(h=>`<div class="panel" id="h-${h.id}"><h3>${E(h.title)}</h3>${h.html}<div class="row"><button onclick='tour("${h.id}")'>Show me</button>${h.page!="help"?`<button class="sec" onclick='go("${h.page}")'>Open ${E(h.title.split(" (")[0])}</button>`:""}</div></div>`).join("")}`;
function helpFor(p){const h=HELP.find(x=>x.id==(HELPMAP[p]||"start"))||HELP[0],open=ST&&ST.project;const pr=HELP.find(x=>x.id=="protect");
 modal(`<h3>${E(h.title)}</h3>${h.html}${open?"":`<h3>${E(pr.title)}</h3>${pr.html}<p class="muted">Open or create a project to use Show me walkthroughs and every help topic.</p>`}<div class="row">${open?`<button onclick='modal("");tour("${h.id}")'>Show me</button><button class="sec" onclick='modal("");go("help")'>All help topics</button>`:""}<button class="sec" onclick="modal('')">Close</button></div>`);}
// ---------- walkthrough engine
let TOUR=null;
async function tour(id){const h=HELP.find(x=>x.id==id);if(!h||!ST.project)return;TOUR={h,i:0};await tourShow();}
function tourEnd(){TOUR=null;const t=document.getElementById("tour");if(t)t.remove();}
async function tourMove(d){if(!TOUR)return;TOUR.i+=d;if(TOUR.i<0)TOUR.i=0;if(TOUR.i>=TOUR.h.steps.length){tourEnd();return;}await tourShow();}
async function tourShow(){const s=TOUR.h.steps[TOUR.i],n=TOUR.h.steps.length;let t=document.getElementById("tour");if(!t){t=document.createElement("div");t.id="tour";document.body.appendChild(t);}
 t.innerHTML="";if(s.r)s.r();if(page!=s.p||s.r){page=s.p;nav();await render();}
 const el=s.s?document.querySelector(s.s):null;if(el)el.scrollIntoView({block:el.getBoundingClientRect().height>window.innerHeight*0.7?"start":"center"});await new Promise(r=>setTimeout(r,120));
 let box=null;if(el){const r0=el.getBoundingClientRect(),top=Math.max(r0.top,56),bottom=Math.min(r0.bottom,window.innerHeight-8);box={left:r0.left,top,bottom,width:r0.width,height:Math.max(20,bottom-top)};}
 t.innerHTML=`${box?`<div class="tourhl" style="left:${box.left-6}px;top:${box.top-6}px;width:${box.width+12}px;height:${box.height+12}px"></div>`:`<div class="tourhl" style="left:50%;top:40%;width:0;height:0"></div>`}
 <div class="tourbub" role="dialog" aria-label="Walkthrough"><div class="muted" style="font-size:12px">${E(TOUR.h.title)}: step ${TOUR.i+1} of ${n}</div><p>${E(s.t)}</p>${el?"":`<p class="muted" style="font-size:12px">This part appears once the project has data for it.</p>`}
 <div class="row"><button class="sec" onclick="tourMove(-1)" ${TOUR.i?"":"disabled"}>Back</button><button onclick="tourMove(1)">${TOUR.i+1<n?"Next":"Done"}</button><button class="sec" onclick="tourEnd()">Close</button></div></div>`;
 const b=t.querySelector(".tourbub"),bw=360,bh=b.offsetHeight;let x,y;
 if(box){x=Math.min(Math.max(box.left,220),window.innerWidth-bw-16);y=box.bottom+14;if(y+bh>window.innerHeight-10)y=Math.max(10,box.top-bh-14);if(y<10||(y<box.bottom&&y+bh>box.top))y=Math.max(10,window.innerHeight-bh-16);}
 else{x=(window.innerWidth-bw)/2;y=window.innerHeight/3;}
 b.style.left=x+"px";b.style.top=y+"px";}
document.addEventListener("keydown",e=>{if(!TOUR)return;if(e.key=="Escape")tourEnd();else if(e.key=="ArrowRight")tourMove(1);else if(e.key=="ArrowLeft")tourMove(-1);});
window.addEventListener("resize",()=>{if(TOUR)tourShow();});
(()=>{const b=document.createElement("button");b.id="helpbtn";b.title="Help for this page";b.setAttribute("aria-label","Help for this page");b.textContent="?";b.onclick=()=>helpFor(ST&&ST.project?page:"start");document.body.appendChild(b);})();
"""

HELP_UI_CSS = """#tour{position:fixed;inset:0;z-index:30;pointer-events:none}.tourhl{position:fixed;border:3px solid var(--accent);border-radius:10px;box-shadow:0 0 0 9999px rgba(0,0,0,.38);transition:all .15s}
.tourbub{position:fixed;width:360px;background:var(--panel);color:var(--fg);border:1px solid var(--line);border-radius:12px;padding:12px 14px;box-shadow:0 8px 30px rgba(0,0,0,.25);pointer-events:auto}.tourbub p{margin:6px 0 10px}
#helpbtn{position:fixed;right:18px;bottom:18px;width:42px;height:42px;border-radius:21px;font-size:20px;font-weight:700;z-index:12;box-shadow:0 2px 10px rgba(0,0,0,.2)}
.helptoc{display:flex;flex-wrap:wrap;gap:6px 14px}.helptoc a{cursor:pointer;color:var(--accent);text-decoration:underline}"""

WEB_UI_HTML = WEB_UI_HTML.replace("__HELP_UI__", HELP_UI_JS).replace("</style></head>", HELP_UI_CSS + "</style></head>")

# ===============================================================================
# SECTION 5h: WEB UI - AUTOSAVE (on by default)
#   Every form saves to the OTRiskGRC database by itself shortly after the user stops typing or changes a value.
#   Pending changes are saved before moving to another page, closing a window, closing the project, deleting
#   something, or leaving the browser page. A save that the database refuses (for example a missing required
#   field) is shown in the status chip and blocks leaving until it is fixed or the user chooses to leave without it.
#   The Save buttons stay: they save at once and close or refresh the form.
# ===============================================================================

AUTOSAVE_UI_JS = r"""
// ---------- autosave engine
const AS={q:new Map(),t:null,chain:Promise.resolve(true),err:"",made:{},kp:new WeakMap(),hz:new WeakMap(),sc:new WeakMap(),inl:new Map(),delay:900};
function asTime(){return new Date().toLocaleTimeString([],{hour:"2-digit",minute:"2-digit",second:"2-digit"});}
function asChip(state,msg){let c=document.getElementById("aschip");if(!c){c=document.createElement("div");c.id="aschip";c.setAttribute("role","status");c.setAttribute("aria-live","polite");document.body.appendChild(c);}
 c.className=state;c.style.display=state=="idle"?"none":"flex";
 c.innerHTML=state=="err"?`<span>Not saved: ${E(msg)}</span><button class="sec" onclick="asFlush()">Retry</button><button class="sec" onclick="asDiscard()">Discard</button>`:`<span>${E(msg)}</span>`;
 clearTimeout(c._t);if(state=="ok")c._t=setTimeout(()=>{if(c.className=="ok")c.classList.add("dim");},2500);}
function asQueue(key,run){AS.q.delete(key);AS.q.set(key,run);asChip("pend","Unsaved changes…");clearTimeout(AS.t);AS.t=setTimeout(()=>asFlush(),AS.delay);}
function asPending(){return AS.q.size>0||!!AS.err;}
function asFlush(){clearTimeout(AS.t);AS.t=null;
 AS.chain=AS.chain.then(async()=>{if(!AS.q.size){if(!AS.err)return true;}
  const items=[...AS.q.entries()];AS.q.clear();if(!items.length)return !AS.err;asChip("busy","Saving…");
  let err="";for(const [k,run] of items){try{await run();}catch(e){if(!AS.q.has(k))AS.q.set(k,run);err=err||e.message||String(e);}}
  AS.err=err;if(err){asChip("err",err);return false;}asChip("ok","All changes saved "+asTime());return true;});
 return AS.chain;}
function asDiscard(){AS.q.clear();AS.err="";clearTimeout(AS.t);asChip("idle","");}
async function asRec(kind,scope,key,data){const r=await api("/api/record",{kind,scope,key,data});(RC[kind+"@"+scope]=RC[kind+"@"+scope]||{})[r.key]=r.data;return r;}
// fields are read inside the form that raised the event, so a form that was just replaced can never write into another one
const asEl=id=>{const r=AS.cur||document;return r.querySelector?r.querySelector('[id="'+id+'"]'):null;};
const asVal=id=>{const e=asEl(id);return e?e.value:"";};
const asAll=sel=>[...((AS.cur||document).querySelectorAll(sel))];
const asAttrs=t=>{const a={};(FIELDS[t]||[]).forEach(([k,l,kind])=>{const el=asEl("fa-"+k);if(el)a[k]=kind=="cur"?el.value.trim().toUpperCase():el.value;});return a;};
const asFail=msg=>async()=>{throw new Error(msg);};
// handlers: read the form now (so the values survive the form being redrawn) and return the save to run later
const AS_H={
 node:(id)=>{const n=findNode(id);if(!n)return null;const name=asVal("fa-name"),attrs=asAttrs(n.type);
  return async()=>{const cur=(await api("/api/node?id="+encodeURIComponent(id))).node;await api("/api/node",{id,name,attrs:{...cur.attrs,...attrs},parent:cur.parent});};},
 nodeNew:(type,parent,fk)=>{const name=asVal("fa-name"),attrs=asAttrs(type);
  return async()=>{const id=AS.made[fk];if(id){await api("/api/node",{id,parent,name,attrs});return;}const r=await api("/api/node",{type,parent,name,attrs});AS.made[fk]=r.id;};},
 values:()=>{if(!NV.id)return null;const id=NV.id,vals=clone(NV.values).filter(v=>v.amount!==""&&v.amount!=null);
  return async()=>{const cur=(await api("/api/node?id="+encodeURIComponent(id))).node;await api("/api/node",{id:cur.id,parent:cur.parent,name:cur.name,attrs:{...cur.attrs,values:vals}});};},
 settings:(ev)=>{const b={project_name:asVal("ps-name"),label_scheme:asVal("ps-scheme"),currency:asVal("ps-cur")};const l=asEl("ps-label");if(l&&b.label_scheme==ST.project.label_scheme)b.label=l.value;
  const redraw=ev&&ev.target&&ev.target.id=="ps-scheme";return async()=>{const r=await api("/api/project/settings",b);ST=r.state;header();if(redraw)setTimeout(()=>render(),0);};},
 wiz:(ev)=>{const t=ev&&ev.target;if(!t)return null;
  if(t.closest&&t.closest(".noas"))return null;
  if(W.step==1){if(["w-stage","w-pha","w-scope"].includes(t.id)){const n=W.X.suc,a={assessment_stage:asVal("w-stage"),pha_study:asVal("w-pha"),scope:asVal("w-scope")};
     return ["suc",async()=>{const cur=(await api("/api/node?id="+encodeURIComponent(n.id))).node;await api("/api/node",{id:n.id,parent:cur.parent,name:cur.name,attrs:{...cur.attrs,...a}});}];}
   if(t.id=="w-tol"||t.classList.contains("crit")){const sev={},lik=[];asAll("textarea.crit").forEach(x=>{const k=x.dataset.cat,i=+x.dataset.i;if(k=="_lik")lik[i]=x.value;else (sev[k]=sev[k]||[])[i]=x.value;});
     const tol=+asVal("w-tol");return ["criteria",async()=>{await api("/api/risk/criteria",{tolerable_band:tol,severity:sev,likelihood:lik});}];}
   return null;}
  if(W.step==3||W.step==4){const h=W.h;if(!h||(ev.type=="click"&&!(h.id||AS.hz.get(h))))return null;const data=clone(h),suc=W.suc;
   return ["hazard",async()=>{const id=h.id||AS.hz.get(h);const r=await api("/api/risk/hazard",{id:id||undefined,suc,data});if(!id){AS.hz.set(h,r.id);h.id=r.id;if(W.h===h&&W.hz=="__new")W.hz=r.id;}}];}
  if(W.step>=5&&W.step<=9){const s=W.s;if(!s||(ev.type=="click"&&!(s.id||AS.sc.get(s))))return null;const data=clone(s),hobj=W.h,hz0=W.hz;
   return ["scenario",async()=>{const hz=hz0&&hz0!="__new"?hz0:(hobj&&(hobj.id||AS.hz.get(hobj)));if(!hz)throw new Error("save the hazard first");
    const id=s.id||AS.sc.get(s);const r=await api("/api/risk/scenario",{id:id||undefined,hazard:hz,data});if(!id){AS.sc.set(s,r.id);s.id=r.id;if(W.s===s&&W.sc=="__new")W.sc=r.id;}}];}
  return null;},
 gov:()=>{if(!G)return null;const g=clone(G),sc=SCOPE.governance;return async()=>{await asRec("gov",sc,"main",g);};},
 zone:()=>{if(!ZR)return null;const rec=clone(ZR.rec),z=ZR.id;return async()=>{await asRec("zone",z,"sl",rec);};},
 kpi:()=>{if(!KP)return null;const k=KP;if(!(k.period||"").trim())return asFail("enter the period (for example 2027-Q1) to save this KPI period");
  const d=clone(k);delete d._new;const org=nodesOf(["organization"])[0].id,prev=AS.kp.get(k);
  return async()=>{await asRec("kpi",org,"",d);if(k._new&&prev&&prev!=d.period)await api("/api/record/delete",{kind:"kpi",scope:org,key:"P:"+prev});AS.kp.set(k,d.period);};},
 sspinfo:()=>{const d={};["system_name","system_id","owner","authorizing_official","security_contact","operational_status","system_type","prepared_by","version","date","confidentiality","integrity","availability","description","environment","boundary","users","interconnections","data_types","cui_categories","laws"].forEach(k=>d[k]=asVal("si-"+k));
  d.frameworks=asAll("#sspfw input:checked").map(x=>x.value);if(!d.frameworks.length)return asFail("choose at least one framework");const sc=SCOPE.ssp;return async()=>{await asRec("sspinfo",sc,"main",d);};},
 csms:(id)=>{const sc=SCOPE.maturity,d={status:asVal("cs-st"),ml:+asVal("cs-ml"),evidence:asVal("cs-ev"),justification:asVal("cs-ju"),notes:asVal("cs-no"),action:clone(actOut())};return async()=>{await asRec("csms",sc,id,d);};},
 cmmi:(id)=>{if(!CMI)return null;const d=clone(CMI);delete d._cur;d.action=clone(actOut());const sc=SCOPE.maturity;return async()=>{await asRec("cmmi",sc,id,d);};},
 bp:(id)=>{const sc=SCOPE.maturity,cur=clone(recGet("bp",sc,id)),d=Object.assign(cur,{notes:asVal("bp-no"),action:clone(actOut())});return async()=>{await asRec("bp",sc,id,d);};},
 csf:(id)=>{const sc=SCOPE.csf,cur=clone(recGet("csf",sc,id)),d=Object.assign(cur,{notes:asVal("csf-no"),action:clone(actOut())});return async()=>{await asRec("csf",sc,id,d);};},
 sr:(id)=>{const z=ZS.zone,cur=clone(recGet("sr",z,id)),d=Object.assign(cur,{evidence:asVal("sr-ev"),notes:asVal("sr-no"),action:clone(actOut())});return async()=>{const r=await asRec("sr",z,id,d);if(ZR&&ZR.id==z)ZR.srs[id]=r.data;};},
 q:(key)=>{const sc=SCOPE.questionnaires,cur=clone(recGet("qresp",sc,key)),p={};["expected","captured","assessor","poc","evidence","notes","due"].forEach(k=>p[k]=asVal("qe-"+k));p.action=clone(actOut());const d=Object.assign(cur,p);return async()=>{await asRec("qresp",sc,key,d);};},
 qset:(id,fk)=>{const secs=[];let cur=null;asVal("qs-body").split("\n").forEach(l=>{l=l.trim();if(!l)return;if(l.startsWith("##")){cur={name:l.replace(/^#+\s*/,""),questions:[]};secs.push(cur);}else{if(!cur){cur={name:"Questions",questions:[]};secs.push(cur);}cur.questions.push({text:l});}});
  const key0=id||AS.made[fk]||"",q=key0?QL.find(x=>x.id==key0):null;if(q)secs.forEach(s=>s.questions.forEach(x=>{const old=(q.sections.find(o=>o.name==s.name)||{questions:[]}).questions.find(o=>o.text==x.text);if(old)x.id=old.id;}));
  const data={name:asVal("qs-name"),kind:asVal("qs-kind"),sections:secs};return async()=>{const r=await api("/api/record",{kind:"qset",scope:"project",key:id||AS.made[fk]||"",data});if(!id)AS.made[fk]=r.key;};},
 ssp:(id)=>{const sc=SCOPE.ssp,key=SSPF.fw+"|"+id,cur=clone(recGet("sspreq",sc,key)),d=Object.assign(cur,{status:asVal("sp-st"),origin:asVal("sp-or"),role:asVal("sp-ro"),description:asVal("sp-de"),justification:asVal("sp-ju"),maps:asVal("sp-ma"),action:clone(actOut())});
  return async()=>{await asRec("sspreq",sc,key,d);};},
 gap:(kind,scope,key)=>{const a=clone(actOut()),cur=clone(recGet(kind,scope,key)),d=Object.assign(cur,{action:a});return async()=>{await asRec(kind,scope,key,d);if(kind=="zone"&&ZR&&ZR.rec)ZR.rec.action=a;};},
 ovi:(key,id)=>{const sc=SCOPE.overlays,k=key+"|"+id,cur=clone(recGet("ovitem",sc,k)),d=Object.assign(cur,{status:asVal("ovi-st"),evidence:asVal("ovi-ev"),justification:asVal("ovi-ju"),notes:asVal("ovi-no"),action:clone(actOut())});
  return async()=>{await asRec("ovitem",sc,k,d);};},
 poam:(i)=>{const r=W.poam&&W.poam[i];if(!r)return null;const g=asVal,data={status:g("pm-status"),effectiveness:asEl("pm-eff")?+g("pm-eff"):0,owner:g("pm-owner"),due:g("pm-due"),priority:+g("pm-pri"),completed:g("pm-done"),weakness:g("pm-weak"),milestones:g("pm-ms"),resources:g("pm-res"),comments:g("pm-com"),cost:PMC.cost,actual_cost:PMC.actual_cost,refs:REFS.filter(x=>x!=r.own_ref)};
  return async()=>{await api("/api/poam/item",{scenario:r.scenario,list:r.list,id:r.id,data});};},
 lib:(kind,id,fk)=>{const data={name:asVal("lb-name"),category:asVal("lb-cat"),deviation:asVal("lb-dev"),severity:+asVal("lb-sev"),mitigation_kind:asVal("lb-mk"),description:asVal("lb-desc"),source:asVal("lb-src")};
  return async()=>{const x=id||AS.made[fk];const r=await api("/api/library/item",{kind,id:x||undefined,data});if(!x&&r&&r.id)AS.made[fk]=r.id;};},
 poamAdd:(fk)=>{const g=asVal,scope=g("pt-scope"),data={source:g("pt-src"),action:{text:g("pt-text"),weakness:g("pt-weak"),status:g("pt-st"),owner:g("pt-owner"),due:g("pt-due"),priority:+g("pt-pri"),milestones:g("pt-ms"),cost:PTC.cost,refs:REFS.slice()}};
  if(!data.action.text.trim())return asFail("describe the remediation task to save it");
  return async()=>{const m=AS.made[fk];if(m&&m.scope!=scope){await api("/api/record/delete",{kind:"poamitem",scope:m.scope,key:m.key});}
   const r=await api("/api/record",{kind:"poamitem",scope,key:m?m.key:"new",data});AS.made[fk]={key:r.key,scope};};}};
// one listener for the whole page: typing, choosing and ticking queue a save; buttons that change a draft (add, remove) do too
function asEvent(ev,c,b){const t=ev.target;if(!t||!t.getAttribute||t.closest("[data-noas]"))return;if(t.type=="password"||t.type=="file")return;
 if(!c){if(ev.type=="input"){const oc=t.getAttribute("onchange")||"";if(/Save\(|recSave/.test(oc)){asQueue(t,async()=>{t.dispatchEvent(new Event("change"));await new Promise(r=>setTimeout(r,250));});}
   else if(!t.getAttribute("oninput")&&!oc&&["INPUT","TEXTAREA"].includes(t.tagName))t.dataset.asdirty=t.value?"1":"";}return;}
 if(ev.type=="click"&&(!b||b.classList.contains("danger")||/^(Save|Close|Cancel|Delete|Download|Back|Next|New)/.test(b.textContent.trim())))return;
 const h=AS_H[c.dataset.as];if(!h)return;let args=[];try{args=JSON.parse(c.dataset.asArgs||"[]");}catch(e){}
 let res;AS.cur=c;try{res=h(...args,ev);}catch(e){res=null;}finally{AS.cur=null;}
 if(!res){if(ev.type=="input"&&!t.getAttribute("oninput")&&!t.getAttribute("onchange")&&["INPUT","TEXTAREA"].includes(t.tagName))t.dataset.asdirty=t.value?"1":"";return;}
 const key=Array.isArray(res)?c.dataset.as+":"+res[0]+":"+(c.dataset.asArgs||""):c.dataset.as+":"+(c.dataset.asArgs||"");asQueue(key,Array.isArray(res)?res[1]:res);}
// the form is found before the element's own handler can redraw it; the save is read just after that handler has run
["input","change","click"].forEach(n=>document.addEventListener(n,ev=>{const t=ev.target;if(!t||!t.closest)return;const c=t.closest("[data-as]"),b=n=="click"?t.closest("button"):null;
 if(n=="click"&&!(c&&b))return;setTimeout(()=>asEvent(ev,c,b),0);},true));
// typed into a quick-add field (for example a new function name) but not added yet
function asDirtyAdd(){return [...document.querySelectorAll("[data-asdirty='1']")].filter(e=>e.isConnected&&e.value);}
function asStop(msg,leave){asChip("err",msg);const c=document.getElementById("aschip");if(!AS.err)c.innerHTML=`<span>${E(msg)}</span>`;const x=document.createElement("button");x.className="sec";x.textContent="Leave without saving";
 x.onclick=async()=>{asDiscard();document.querySelectorAll("[data-asdirty='1']").forEach(e=>e.dataset.asdirty="");await leave();};c.appendChild(x);}
async function asBeforeLeave(leave){if(!(await asFlush())){asStop(AS.err,leave);return false;}
 const d=asDirtyAdd();if(d.length){const lab=((d[0].closest("label")||{}).textContent||d[0].placeholder||"a field").trim().slice(0,50);asStop(`You typed in "${lab}" but did not add it yet.`,leave);return false;}
 return true;}
// save before moving on: page changes, redraws, closing windows, the project, confirmations and the browser page
(()=>{const _go=go;go=async(p,f)=>{const leave=()=>_go(p,f);if(!(await asBeforeLeave(leave)))return;return leave();};
 const _render=render;render=async()=>{if(AS.q.size)await asFlush();return _render();};
 const _close=closeProject;closeProject=async()=>{const leave=()=>_close();if(!(await asBeforeLeave(leave)))return;return leave();};
 const _modal=modal;modal=function(h,as){
  if(as)h=h.replace(/>Cancel<\/button>/g,">Close</button>");
  if(!h&&document.getElementById("modalbody").dataset.as){const close=()=>_modal("");
   asFlush().then(ok=>{if(ok)return close();const b=document.getElementById("modalbody");let f=b.querySelector(".asfail");if(!f){f=document.createElement("div");f.className="asfail";b.prepend(f);}
    f.innerHTML=`<b>Not saved:</b> ${E(AS.err)}. Fix it and it saves by itself, or <button class="sec" id="asclose">Close without saving</button>`;document.getElementById("asclose").onclick=()=>{asDiscard();close();};});return;}
  return _modal(h,as);};
 const _confirm=confirmBox;confirmBox=function(msg,yes){return _confirm(msg,async()=>{await asFlush();return yes();});};})();
// the Save buttons save at once: anything still queued is saved first, and an item that autosave already created is updated, not added again
(()=>{["saveEdit","saveSettings","saveSuc","saveCriteria","saveHazard","saveScenario","saveValues","poamSave","saveGov","csmsSave","cmmiSave","bpSave","csfSave","zoneSave","srSave","kpiSave","qSave","sspInfoSave","sspSave","gapActionSave","ovItemSave"].forEach(n=>{
  const f=window[n];if(typeof f!="function")return;window[n]=async(...a)=>{if(!(await asFlush())){toast("Not saved: "+AS.err);return;}return f(...a);};});
 async function asNow(c,k,args,after){AS.cur=c;let r;try{r=AS_H[k](...args,{type:"save",target:c});}finally{AS.cur=null;}if(r)AS.q.set(k+":"+JSON.stringify(args),Array.isArray(r)?r[1]:r);
  const ok=await asFlush();if(!ok){toast("Not saved: "+AS.err);return;}await after();}
 saveNew=async(type,parent)=>{const f=document.getElementById("nodeform"),args=JSON.parse(f.dataset.asArgs);await asNow(f,"nodeNew",args,async()=>{const id=AS.made[args[2]];sel=["function","resource"].includes(type)?parent:id;toast("Saved",1);await render();});};
 const mb=()=>document.getElementById("modalbody");
 libSave=async()=>{const m=mb(),args=JSON.parse(m.dataset.asArgs);await asNow(m,"lib",args,async()=>{m.dataset.as="";modal("");toast("Saved",1);await render();});};
 poamAddSave=async()=>{const m=mb(),args=JSON.parse(m.dataset.asArgs);await asNow(m,"poamAdd",args,async()=>{m.dataset.as="";modal("");toast("Added",1);await render();});};
 qsetSave=async()=>{const m=mb(),args=JSON.parse(m.dataset.asArgs);await asNow(m,"qset",args,async()=>{const k=args[0]||AS.made[args[1]];if(k)QS.set=k;m.dataset.as="";modal("");toast("Saved",1);await render();});};})();
window.addEventListener("pagehide",()=>{try{if(document.activeElement&&document.activeElement.blur)document.activeElement.blur();}catch(e){}window.AS_KEEP=true;asFlush();});
document.addEventListener("visibilitychange",()=>{if(document.visibilityState=="hidden"&&AS.q.size){window.AS_KEEP=true;asFlush().then(()=>{window.AS_KEEP=false;});}});
window.addEventListener("beforeunload",e=>{if(asPending()||asDirtyAdd().length){if(AS.q.size){window.AS_KEEP=true;asFlush();}e.preventDefault();e.returnValue="";}});
"""

AUTOSAVE_UI_CSS = """#aschip{position:fixed;right:72px;bottom:22px;z-index:16;display:none;align-items:center;gap:8px;max-width:min(640px,70vw);padding:7px 12px;border-radius:18px;font-size:13px;
background:var(--panel);color:var(--fg);border:1px solid var(--line);box-shadow:0 2px 10px rgba(0,0,0,.15)}#aschip.ok{border-color:#2e7d32;color:#1b5e20}#aschip.dim{opacity:.55}
#aschip.err{border-color:var(--crit);color:var(--crit)}#aschip.err span{flex:1}#aschip button{padding:3px 10px;font-size:12px}#aschip.pend,#aschip.busy{color:var(--muted)}
.asfail{background:#fde4e4;color:#8e1b1b;border-radius:8px;padding:8px 10px;margin-bottom:10px}.asfail button{margin-left:6px}"""

WEB_UI_HTML = WEB_UI_HTML.replace("__AUTOSAVE_UI__", AUTOSAVE_UI_JS).replace("</style></head>", AUTOSAVE_UI_CSS + "</style></head>")

# ===============================================================================
# SECTION 7: REPORTS AND DIAGRAM PACKS - document model, sections, report types, templates
#   A document is a list of blocks built from live project data:
#     ("h", level, text) ("p", text, style) ("kv", [(k, v)]) ("table", cols, rows, opts)
#     ("chart", spec) ("heat", grid, title) ("diagram", {"title", "canvas", "svg"}) ("list", items)
#     ("note", title, text) ("pagebreak",)
#   Every writer (HTML, PDF, Word, Excel, Visio, draw.io) renders the same blocks.
# ===============================================================================

REPORT_SECTIONS = OrderedDict([
    ("exec_summary", "Executive summary"), ("scope", "Scope, assumptions and method"), ("criteria", "Risk criteria and risk matrix"),
    ("hierarchy", "Organization, regions, sites and systems"), ("functions", "Mission and business functions and dependencies"),
    ("risk_overview", "Risk overview (heat maps and distributions)"), ("risk_by_level", "Risk by function, region and site"),
    ("hce", "High-consequence events and bowties"), ("hazards_detail", "Hazards, consequences, causes and safeguards"),
    ("mindmap", "Risk mind map"), ("treatment", "Risk treatment and approvals"), ("risk_register", "Risk register"),
    ("observations", "Observations and recommendations"), ("roadmap", "Security roadmap"), ("poam", "Plan of action and milestones (POA&M)"),
    ("zones", "Zones, conduits and security levels"), ("csms", "Security program (62443-2-1)"), ("cmmi", "CMMI maturity"),
    ("bp", "10 universal best practices"), ("csf", "NIST CSF 2.0 profile"), ("lifecycle", "ISA-TR84.00.09-2024 lifecycle"), ("kpis", "Key performance indicators (Annex L)"),
    ("governance", "Governance"), ("charter", "Governance charter"), ("costs", "Costs and value"), ("questionnaires", "Questionnaire answers"),
    ("snapshots", "Risk over time"), ("ssp", "System security plan"), ("sources", "Sources and references"),
])
REPORT_TYPES = OrderedDict([
    ("risk_assessment", {"name": "Risk assessment report", "sections": ["exec_summary", "scope", "criteria", "functions", "risk_overview", "risk_by_level", "hce",
                                                                     "hazards_detail", "mindmap", "treatment", "zones", "risk_register", "poam", "sources"]}),
    ("scope", {"name": "Risk assessment scope", "sections": ["scope", "hierarchy", "functions", "zones", "criteria"]}),
    ("observations", {"name": "Observations and recommendations", "sections": ["exec_summary", "observations", "risk_overview", "poam"]}),
    ("roadmap", {"name": "Security roadmap and POA&M", "sections": ["exec_summary", "roadmap", "poam", "costs"]}),
    ("charter", {"name": "Governance committee and council charter", "sections": ["charter", "governance"]}),
    ("program", {"name": "Security program and maturity", "sections": ["exec_summary", "csms", "cmmi", "bp", "csf", "lifecycle", "kpis"]}),
    ("ssp", {"name": "System security plan", "sections": ["ssp"]}),
    ("custom", {"name": "Custom report", "sections": ["exec_summary", "risk_overview", "risk_register"]}),
])
DIAGRAM_TYPES = OrderedDict([("mindmap", "Risk mind map"), ("dependency", "Dependency diagram"), ("bowtie", "Bowtie for each HCE"),
                             ("spread", "Hazard spread for each hazard"), ("treatment", "Risk treatment flow")])
EXPORT_FORMATS = OrderedDict([("html", "HTML"), ("pdf", "PDF"), ("docx", "Word (.docx)"), ("xlsx", "Excel (.xlsx)"), ("vsdx", "Visio (.vsdx)"), ("drawio", "draw.io (.drawio)")])


def clean_template(d):
    kind = _choice(d.get("kind"), ["report", "diagrams"], "report")
    name = clean_text(d.get("name"), 120)
    if not name:
        raise ValueError("name the template")
    return {"name": name, "kind": kind, "report_type": _choice(d.get("report_type"), list(REPORT_TYPES), "risk_assessment"),
            "title": clean_text(d.get("title"), 200), "subtitle": clean_text(d.get("subtitle"), 300), "author": clean_text(d.get("author"), 200),
            "sections": [x for x in (d.get("sections") or []) if x in REPORT_SECTIONS][:60],
            "diagrams": [x for x in (d.get("diagrams") or []) if x in DIAGRAM_TYPES],
            "formats": [x for x in (d.get("formats") or []) if x in EXPORT_FORMATS] or ["html"],
            "scope": clean_text(d.get("scope"), 60), "suc": clean_text(d.get("suc"), 60),
            "page_size": _choice(d.get("page_size"), ["Letter", "A4"], "Letter"), "orientation": _choice(d.get("orientation"), ["portrait", "landscape"], "portrait"),
            "mode": _choice(d.get("mode"), ["residual", "unmitigated"], "residual"), "label": bool(d.get("label", True)),
            "intro": clean_text(d.get("intro"), 8000), "frameworks": [f for f in (d.get("frameworks") or []) if f in ssp_frameworks()]}


def shared_templates(database):
    """Templates every project can use (templates table of the OTRiskGRC database)."""
    out = []
    for r in database.db.execute("SELECT data FROM templates ORDER BY name").fetchall():
        try:
            out.append(clean_template(json.loads(r["data"])))
        except ValueError:
            continue
    return out


def save_shared_template(database, t, replace_name=None):
    t = clean_template(t)
    t["scope"] = t["suc"] = ""          # selections only: nothing from a project is kept in a shared template
    with database.lock:
        if replace_name and replace_name != t["name"]:
            database.db.execute("DELETE FROM templates WHERE name=?", (replace_name,))
        database.db.execute("INSERT OR REPLACE INTO templates VALUES (?,?,?)", (t["name"], json.dumps(t), now_iso()))
        database.save()
    return t


def delete_shared_template(database, name):
    with database.lock:
        database.db.execute("DELETE FROM templates WHERE name=?", (str(name or ""),))
        database.save()


# -- context shared by section builders
class ReportCtx:
    def __init__(self, store, cfg):
        self.store, self.cfg = store, cfg
        self.index = {x["id"]: x for x in store.nodes()}
        self.org = next((n for n in self.index.values() if n["type"] == "organization"), None)
        self.scope = cfg.get("scope") if cfg.get("scope") in self.index else (self.org["id"] if self.org else "")
        self.scored_all = scored_scenarios(store)
        self.scored = scoped_scenarios(store, self.scope, self.scored_all) if self.scope else self.scored_all
        self.sub = _subtree(store, self.scope, self.index) if self.scope else set(self.index)
        self.crit = criteria(store)
        self.hz = {h["id"]: h for h in hazards(store)}
        self.impacts = all_impacts(store)
        self.mode = cfg.get("mode", "residual")

    def path(self, nid):
        return path_name(self.store, nid, self.index) if nid else ""

    def sucs(self):
        return [n for n in self.index.values() if n["type"] == "suc" and n["id"] in self.sub]


def _bn(r):
    return BANDS[r] if r else "-"


def _score(v, b):
    return f"{v} {BANDS[b]}" if v else "-"


def _heat_block(grid, title):
    return ("heat", grid, title)


def _chart(title, labels, series, kind="bar", colors=None):
    return ("chart", {"type": kind, "title": title, "labels": [str(x) for x in labels], "series": series, "colors": colors})


def _diag(title, res):
    return ("diagram", {"title": title, "svg": res.get("svg"), "canvas": res.get("canvas")})


def _with_canvas(fn, *a, **k):
    """Run a diagram builder and keep its canvas (for native shapes in Word, Visio and draw.io)."""
    res = dict(fn(*a, **k))
    res["canvas"] = res.pop("_canvas", None)
    return res


# -- sections
def sec_exec_summary(R):
    s = risk_summary(R.store, R.scored)
    top = s["top"][:5]
    pm = [r for r in poam(R.store) if not R.scope or r.get("suc") in R.sub or r.get("scope") in R.sub]
    worst = max([x["score"]["residual"] or x["score"]["unmitigated"] for x in R.scored] or [0])
    worst_b = max([x["score"]["band_r"] or x["score"]["band_u"] for x in R.scored] or [0])
    txt = (f"This report covers {R.path(R.scope) or 'the organization'}. {s['count']} risk scenario(s) were assessed; {s['scored_r']} have residual risk scored, "
           f"and {s['not_tolerable']} remain above the tolerable risk level ({BANDS[int(R.crit.get('tolerable_band', 2))]} or lower is tolerable). "
           f"The highest risk is {worst or '-'} ({_bn(worst_b)}). {s['hce_analyzed']} of {s['hce_total']} high-consequence events (HCE) have been analyzed. "
           f"{sum(1 for r in pm if r['open'])} POA&M item(s) are open, {sum(1 for r in pm if r['overdue'])} of them overdue.")
    b = [("h", 1, REPORT_SECTIONS["exec_summary"])]
    if R.cfg.get("intro"):
        b.append(("p", R.cfg["intro"], ""))
    b += [("p", txt, ""), ("kv", [("Scenarios assessed", s["count"]), ("Residual risk scored", s["scored_r"]), ("Not tolerable", s["not_tolerable"]),
                                  ("Awaiting approval", s["awaiting_approval"]), ("HCEs analyzed", f"{s['hce_analyzed']} of {s['hce_total']}"),
                                  ("Open POA&M items", sum(1 for r in pm if r["open"])), ("Overdue POA&M items", sum(1 for r in pm if r["overdue"]))])]
    if top:
        b += [("h", 2, "Highest risks"), ("table", ["Hazard", "Cyber cause", "Unmitigated", "Residual", "Status"],
                                           [[t["hazard"], t["cause"], _score(t["unmitigated"], t["band_u"]), _score(t["residual"], t["band_r"]), t["status"]] for t in top], {"band_cols": [2, 3]})]
    return b


def sec_scope(R):
    b = [("h", 1, REPORT_SECTIONS["scope"])]
    org = R.org
    if org:
        b.append(("kv", [("Organization", org["name"]), ("Scope of this report", R.path(R.scope)), ("Sector", org["attrs"].get("sector", "")),
                         ("Date", datetime.date.today().isoformat())]))
    sucs = R.sucs()
    b += [("h", 2, "Systems under consideration (SuC)"),
          ("table", ["SuC", "Where", "Description", "Scope and assumptions", "Assessment stage", "PHA or HAZOP study"],
           [[n["name"], R.path(n["parent"]), n["attrs"].get("description", ""), n["attrs"].get("scope", ""), ASSESSMENT_STAGES.get(n["attrs"].get("assessment_stage") or "detailed", ""),
             n["attrs"].get("pha_study", "")] for n in sucs], {})]
    b += [("h", 2, "Method"),
          ("p", "The assessment follows the ISA-TR84.00.09-2024 initial and detailed cybersecurity risk assessments and its cyber PHA procedure, with ISA/IEC 62443-3-2 "
                "zones and conduits. Major hazards come from the site's PHA; for each, consequences and impacts on mission and business functions are scored 1 to 5, "
                "cyber causes and safeguards are identified (hackable or not hackable), and risk is scored as worst severity x likelihood (1 to 25), first unmitigated "
                "and then residual with the security measures in place. Residual risk is compared with the organization's tolerable risk and approved by the risk owner, "
                "or recommendations are made and the scenario is evaluated again. OTRiskGRC does not connect to or scan any system: everything here comes from "
                "information recorded by the assessors.", "")]
    return b


def sec_criteria(R):
    c = R.crit
    rows = []
    for i in range(5):
        rows.append([f"{i + 1} {SEVERITY_NAMES[i + 1]}"] + [c["severity"][k][i] for k in CONSEQUENCE_CATEGORIES] + [c["likelihood"][i]])
    grid = {l: {s: 0 for s in range(1, 6)} for l in range(1, 6)}
    return [("h", 1, REPORT_SECTIONS["criteria"]),
            ("p", f"Severity and likelihood are scored 1 to 5. Risk = worst severity x likelihood (1 to 25), banded by the matrix below. Residual risk at or below "
                  f"{BANDS[int(c.get('tolerable_band', 2))]} is tolerable.", ""),
            ("table", ["Score"] + list(CONSEQUENCE_CATEGORIES.values()) + ["Likelihood"], rows, {}),
            ("heat", grid, "Risk matrix (bands)")]


def sec_hierarchy(R):
    rows = []
    for n in sorted(R.index.values(), key=lambda x: R.path(x["id"])):
        if n["id"] in R.sub and n["type"] in STRUCTURE_TYPES:
            rows.append([R.path(n["id"]), NODE_TYPES[n["type"]]["label"], n["attrs"].get("description", "")])
    return [("h", 1, REPORT_SECTIONS["hierarchy"]), ("table", ["Item", "Type", "Description"], rows, {})]


def sec_functions(R):
    rows = []
    for n in R.index.values():
        if n["type"] == "function" and n["parent"] in R.sub:
            rows.append([n["name"], FUNCTION_KINDS.get(n["attrs"].get("kind", ""), ""), R.path(n["parent"]), n["attrs"].get("description", "")])
    deps = []
    for l in R.store.links(kind="depends_on"):
        if l["src"] in R.sub or l["dst"] in R.sub:
            deps.append([R.path(l["src"]), "depends on", R.path(l["dst"]), (l.get("attrs") or {}).get("direction", ""), (l.get("attrs") or {}).get("note", "")])
    b = [("h", 1, REPORT_SECTIONS["functions"]), ("table", ["Function", "Kind", "Where", "Description"], sorted(rows), {}),
         ("h", 2, "Dependencies"), ("table", ["Item", "", "Depends on", "Direction", "Note"], deps, {})]
    if R.scope:
        b.append(_diag("Dependency diagram", _with_canvas(dependency_diagram, R.store, R.scope, True)))
    return b


def sec_risk_overview(R):
    s = risk_summary(R.store, R.scored)
    d = dashboard_data(R.store, R.scope)
    dist = d["distribution"]
    return [("h", 1, REPORT_SECTIONS["risk_overview"]),
            ("p", f"{s['count']} scenario(s); {s['not_tolerable']} not tolerable; {s['awaiting_approval']} awaiting approval.", ""),
            _heat_block(s["heat_u"], "Unmitigated risk"), _heat_block(s["heat_r"], "Residual risk"), _heat_block(s["heat_t"], "Target residual risk (after POA&M)"),
            _chart("Scenarios by risk band", [BANDS[i] for i in range(1, 5)], [{"name": "Unmitigated", "values": dist["band_u"][1:]},
                                                                               {"name": "Residual", "values": dist["band_r"][1:]}, {"name": "Target", "values": dist["band_t"][1:]}]),
            _chart("Worst severity", [f"{i} {SEVERITY_NAMES[i]}" for i in range(1, 6)], [{"name": "Scenarios", "values": dist["severity_u"][1:]}]),
            _chart("Risk by consequence category", [CONSEQUENCE_CATEGORIES.get(k, k) for k in s["by_category"]], [{"name": "Scenarios", "values": list(s["by_category"].values())}], "hbar") if s["by_category"] else None,
            _chart("Risk by impact type", [(k + " " if k in IMPACT_TYPES else "") + R.impacts.get(k, {}).get("name", k) for k in s["by_impact"]],
                   [{"name": "Scenarios", "values": list(s["by_impact"].values())}], "hbar") if s["by_impact"] else None,
            _chart("Risk reduction (top scenarios)", [(r["cause"] or r["hazard"])[:30] for r in d["reduction"][:10]],
                   [{"name": "Unmitigated", "values": [r["unmitigated"] for r in d["reduction"][:10]]}, {"name": "Residual", "values": [r["residual"] or 0 for r in d["reduction"][:10]]},
                    {"name": "Target", "values": [r["target"] or 0 for r in d["reduction"][:10]]}]) if d["reduction"] else None]


def sec_risk_by_level(R):
    d = dashboard_data(R.store, R.scope)
    b = [("h", 1, REPORT_SECTIONS["risk_by_level"])]
    for key, title in (("by_function", "By mission and business function"), ("by_region", "By region"), ("by_site", "By site"), ("by_suc", "By system under consideration")):
        rows = d[key]
        if rows:
            b += [("h", 2, title), ("table", ["Item", "Highest residual", "Highest unmitigated", "Scored items"],
                                    [[r["path"], _score(r["residual"], r["band_r"]), _score(r["unmitigated"], r["band_u"]), r["count"]] for r in rows], {"band_cols": [1, 2]})]
    return b


def sec_hce(R):
    b = [("h", 1, REPORT_SECTIONS["hce"])]
    lst = hce_list(R.store, R.scope)
    if not lst:
        return b + [("p", "No consequences are marked as high-consequence events.", "muted")]
    for h in lst:
        b += [("h", 2, h["label"]), ("p", h["suc"], "muted"), _diag("Bowtie: " + h["label"], _with_canvas(bowtie, R.store, h["hazard"], h["consequence"]))]
    return b


def sec_hazards_detail(R):
    b = [("h", 1, REPORT_SECTIONS["hazards_detail"])]
    for suc in R.sucs():
        hs = [h for h in R.hz.values() if h["suc"] == suc["id"]]
        if not hs:
            continue
        b.append(("h", 2, R.path(suc["id"])))
        for h in hs:
            d = h["data"]
            b += [("h", 3, d.get("name", "")), ("kv", [("Process deviation", d.get("deviation", "")), ("PHA or HAZOP reference", d.get("pha_ref", "")),
                                                     ("Hazardous event", d.get("event", "")), ("Hazard severity", d.get("severity") or "-")])]
            b.append(("table", ["Consequence", "Category", "Who is affected", "Severity", "Impact types", "HCE"],
                      [[c.get("text", ""), CONSEQUENCE_CATEGORIES.get(c.get("category"), ""), CONSEQUENCE_SCOPES.get(c.get("scope"), ""), c.get("severity") or "-",
                        ", ".join(f"{(t + ' ') if t in IMPACT_TYPES else ''}{R.impacts.get(t, {}).get('name', t)} ({c.get('impact_scores', {}).get(t, '-')})" for t in c.get("impact_types", [])),
                        "Yes" if c.get("hce") else ""] for c in d.get("consequences", [])], {}))
            rows = []
            for sc in [x for x in R.scored_all if x["hazard"] == h["id"]]:
                dd, s = sc["data"], sc["score"]
                mits = "; ".join(f"{m.get('text')} (e{m.get('effectiveness') or '-'}, {m.get('status', 'In place')})" for l in ("safeguards", "measures") for m in dd.get(l, []))
                rows.append([dd.get("cause", ""), R.path(dd.get("zone")) if dd.get("zone") else "", "Yes" if dd.get("cause_hackable", True) else "No", mits,
                             _score(s["unmitigated"], s["band_u"]), _score(s["residual"], s["band_r"]), _score(s["target"], s["band_t"]), dd.get("resolution", {}).get("status", "")])
            b.append(("table", ["Cyber cause", "Location", "Hackable", "Safeguards and security measures", "Unmitigated", "Residual", "Target", "Resolution"], rows, {"band_cols": [4, 5, 6]}))
    return b


def sec_mindmap(R):
    return [("h", 1, REPORT_SECTIONS["mindmap"]), _diag("Risk mind map", _with_canvas(mindmap, R.store, R.scope, R.mode))]


def sec_treatment(R):
    rows = [[sc["hazard_name"], sc["data"].get("cause", ""), _score(sc["score"]["residual"], sc["score"]["band_r"]), "Yes" if sc["score"]["tolerable"] else "No",
             sc["data"].get("resolution", {}).get("status", ""), sc["data"].get("resolution", {}).get("approver", ""), sc["data"].get("resolution", {}).get("date", ""),
             sc["data"].get("resolution", {}).get("recommendations", "")] for sc in R.scored if sc["score"]["residual"]]
    return [("h", 1, REPORT_SECTIONS["treatment"]), _diag("Risk treatment flow", _with_canvas(treatment_flow, R.store, R.scope)),
            ("table", ["Hazard", "Cyber cause", "Residual", "Tolerable", "Resolution", "Approved by", "Date", "Recommendations"], rows, {"band_cols": [2]})]


def sec_risk_register(R):
    rows = []
    for sc in sorted(R.scored, key=lambda x: (-(x["score"]["band_r"] or x["score"]["band_u"]), -(x["score"]["residual"] or x["score"]["unmitigated"]))):
        s, d = sc["score"], sc["data"]
        rows.append([R.path(sc["suc"]), sc["hazard_name"], R.path(d.get("zone")).split(" / ")[-1] if d.get("zone") else "", d.get("cause", ""), s["severity_u"] or "-",
                     s["likelihood_u"] or "-", _score(s["unmitigated"], s["band_u"]), s["likelihood_r"] or "-", _score(s["residual"], s["band_r"]),
                     _score(s["target"], s["band_t"]), "Yes" if s["hce"] else "", d.get("resolution", {}).get("status", "")])
    return [("h", 1, REPORT_SECTIONS["risk_register"]),
            ("table", ["SuC", "Hazard", "Where", "Cyber cause", "Severity", "Likelihood", "Unmitigated", "Residual likelihood", "Residual", "Target", "HCE", "Status"], rows,
             {"band_cols": [6, 8, 9], "sheet": "Risk register"})]


def _observations(R):
    obs = []
    for sc in R.scored:
        s, d = sc["score"], sc["data"]
        if s["residual"] and not s["tolerable"]:
            obs.append(["Risk", f"{sc['hazard_name']}: {d.get('cause', '')}", f"Residual risk {s['residual']} ({BANDS[s['band_r']]}) is above tolerable risk.",
                        d.get("resolution", {}).get("recommendations") or "; ".join(m.get("text", "") for m in d.get("measures", []) if m.get("status") in POAM_OPEN) or "Add security measures or design changes.",
                        BANDS[s["band_r"]]])
    for a in record_actions(R.store):
        if a["scope"] in R.sub or a.get("suc") in R.sub:
            obs.append([a["type"].replace(" gap", ""), a["weakness"], "Gap recorded during the assessment.", a["mitigation"], f"Priority {a['priority']}" if a["priority"] else ""])
    for (scope, key), r in records(R.store, "csms").items():
        if scope in R.sub and r["data"].get("status") in ("Not met", "Partially met") and not r["data"].get("action"):
            title = next((x[1] for x in CSMS_REQS if x[0] == key), "")
            obs.append(["62443-2-1", f"{key} {title}", r["data"]["status"] + (": " + r["data"].get("notes", "") if r["data"].get("notes") else ""), "Define a remediation action.", ""])
    return obs


def sec_observations(R):
    obs = _observations(R)
    return [("h", 1, REPORT_SECTIONS["observations"]),
            ("p", "Observations come from residual risks above tolerable risk and from gaps recorded against 62443-2-1, CMMI, the best practices, CSF 2.0, 62443-3-3, the system security plans and the questionnaires.", "muted"),
            ("table", ["Source", "Observation", "Finding", "Recommendation", "Risk or priority"], obs, {"sheet": "Observations"})]


def _poam_rows(R):
    return [r for r in poam(R.store) if not R.scope or r.get("suc") in R.sub or r.get("scope") in R.sub or r.get("suc") == ""]


def sec_poam(R):
    rows = _poam_rows(R)
    cnt = collections.Counter(r["status"] for r in rows)
    money_ = lambda m, c: f"{c} {m['amount']:,.0f}" if m and m.get("amount") is not None else ""
    return [("h", 1, REPORT_SECTIONS["poam"]),
            ("kv", [("Open", sum(1 for r in rows if r["open"])), ("Overdue", sum(1 for r in rows if r["overdue"])), ("Closed", sum(1 for r in rows if not r["open"]))]),
            _chart("POA&M items by status", list(cnt), [{"name": "Items", "values": list(cnt.values())}]) if cnt else None,
            ("table", ["Weakness", "Remediation", "Source", "Requirements", "SuC or item", "Owner", "Opened", "Due", "Status", "Priority", "Milestones", "Budget", "Actual", "Completed"],
             [[r["weakness"], r["mitigation"], r["type"], ", ".join(r.get("requirements") or []), r["suc_path"], r["owner"], r.get("opened", ""), r["due"] + (" (overdue)" if r["overdue"] else ""), r["status"],
               r["priority"] or "", r["milestones"], money_(r.get("cost"), r["currency"]), money_(r.get("actual_cost"), r["currency"]), r["completed"]] for r in rows], {"sheet": "POA&M"})]


def sec_roadmap(R):
    rows = [r for r in _poam_rows(R) if r["open"]]
    q = OrderedDict()
    for r in sorted(rows, key=lambda x: x["due"] or "9999"):
        if r["due"]:
            y, m = int(r["due"][:4]), int(r["due"][5:7])
            key = f"{y} Q{(m - 1) // 3 + 1}"
        else:
            key = "No due date"
        q.setdefault(key, []).append(r)
    b = [("h", 1, REPORT_SECTIONS["roadmap"]), ("p", "Open remediation work by the quarter it is due, with the residual risk it addresses now and the target residual risk once it is in place.", "muted"),
         _chart("Open POA&M items by quarter", list(q), [{"name": "Items", "values": [len(v) for v in q.values()]}]) if q else None]
    for key, items in q.items():
        b += [("h", 2, key), ("table", ["Remediation", "Weakness", "Owner", "Due", "Priority", "Residual now", "Target"],
                              [[r["mitigation"], r["weakness"], r["owner"], r["due"], r["priority"] or "", _score(r["residual"], r["band_r"]) if r["residual"] else "-",
                                _score(r["target"], r["band_t"]) if r["target"] else "-"] for r in items], {"band_cols": [5, 6]})]
    return b


def sec_zones(R):
    zs = [zone_summary(R.store, z["id"], R.index, R.scored_all) for z in R.index.values() if z["type"] in ("zone", "conduit") and z["id"] in R.sub]
    rows = [[z["path"], NODE_TYPES[z["type"]]["label"], z["sl_t"] or "-", " ".join(f"{f}:{v['sl_t'] or '-'}" for f, v in z["fr"].items()), z["sl_a"] if z["sl_a"] is not None else "-",
             z["fr_gaps"], z["ml"] or "-", z["spr_t"] or "-", z["spr"] if z["sl_a"] is not None else "-", "; ".join(z["warnings"])] for z in zs]
    b = [("h", 1, REPORT_SECTIONS["zones"]), ("table", ["Zone or conduit", "Type", "SL-T", "SL-T by FR", "SL-A", "FR gaps", "ML", "SPR-T", "SPR", "Notes"], rows, {"sheet": "Zones"})]
    gaps = []
    for z in zs:
        for sid, d in z["srs"].items():
            fr = SR_IDS[sid][1]
            if not d.get("na") and d.get("sl_a") is not None and z["fr"][fr]["sl_t"] and d["sl_a"] < z["fr"][fr]["sl_t"]:
                gaps.append([z["path"], sid, SR_IDS[sid][2], z["fr"][fr]["sl_t"], d["sl_a"], (d.get("action") or {}).get("text", "")])
    if gaps:
        b += [("h", 2, "62443-3-3 requirements below SL-T"), ("table", ["Zone or conduit", "SR", "Requirement", "SL-T", "SL-A", "Remediation"], gaps, {"sheet": "SR gaps"})]
    return b


def _scope_for_program(R):
    return R.scope if R.index.get(R.scope, {}).get("type") in ("organization", "region", "site") else (R.org["id"] if R.org else "")


def sec_csms(R):
    sc = _scope_for_program(R)
    sm = csms_summary(R.store, sc)
    recs = records(R.store, "csms", sc)
    rows = [[r[0], r[1], (recs.get(r[0]) or {}).get("data", {}).get("status", "Not assessed"), ML_NAMES.get((recs.get(r[0]) or {}).get("data", {}).get("ml") or 0, ""),
             (recs.get(r[0]) or {}).get("data", {}).get("evidence", ""), (recs.get(r[0]) or {}).get("data", {}).get("justification", "")] for r in CSMS_REQS]
    return [("h", 1, REPORT_SECTIONS["csms"]),
            ("kv", [("Assessed", f"{sm['assessed']} of 87"), ("Average ML", sm["avg_ml"] or "-"), ("Lowest ML", sm["min_ml"] or "-")]),
            _chart("Average maturity level by program element", [f"{x['spe']} {x['title']}" for x in sm["by_spe"]], [{"name": "Average ML", "values": [x["avg_ml"] or 0 for x in sm["by_spe"]]}], "hbar"),
            ("table", ["Requirement", "Title", "Status", "Maturity level", "Evidence", "Justification"], rows, {"sheet": "62443-2-1"})]


def sec_cmmi(R):
    sc = _scope_for_program(R)
    sm = cmmi_summary(R.store, sc)
    recs = records(R.store, "cmmi", sc)
    return [("h", 1, REPORT_SECTIONS["cmmi"]), ("kv", [("Total CMMI score", sm["total"] if sm["total"] is not None else "-"), ("Domains scored", f"{sm['scored']} of 15")]),
            _chart("CMMI score by domain (0 to 5)", [d["name"] for d in sm["domains"]], [{"name": "Score", "values": [d["score"] or 0 for d in sm["domains"]]}], "hbar"),
            ("table", ["Domain", "Score", "Comments", "Recommendations"],
             [[d["name"], "N/A" if d["na"] else (d["score"] if d["score"] is not None else "-"), (recs.get(d["id"]) or {}).get("data", {}).get("comments", ""),
               (recs.get(d["id"]) or {}).get("data", {}).get("recommendations", "")] for d in sm["domains"]], {"sheet": "CMMI"})]


def sec_bp(R):
    sc = _scope_for_program(R)
    recs = records(R.store, "bp", sc)
    return [("h", 1, REPORT_SECTIONS["bp"]),
            ("table", ["Practice", "Maturity level", "Coverage", "Notes"],
             [[p[1], ("ML %s" % (recs.get(p[0]) or {}).get("data", {}).get("ml")) if (recs.get(p[0]) or {}).get("data", {}).get("ml") is not None else "-",
               (recs.get(p[0]) or {}).get("data", {}).get("coverage", ""), (recs.get(p[0]) or {}).get("data", {}).get("notes", "")] for p in BP_PRACTICES], {"sheet": "Best practices"})]


def sec_csf(R):
    sc = _scope_for_program(R)
    sm = csf_summary(R.store, sc)
    recs = records(R.store, "csf", sc)
    rows = []
    for f in CSF2:
        for c in f[2]:
            for s in c[3]:
                d = (recs.get(s[0]) or {}).get("data", {})
                if d.get("current") or d.get("target") or d.get("na"):
                    rows.append([s[0], s[1], "N/A" if d.get("na") else (d.get("current") or "-"), d.get("target") or "-",
                                 (d.get("target") or 0) - (d.get("current") or 0) if d.get("target") and d.get("current") else "", d.get("notes", "")])
    t = sm["tier"]
    return [("h", 1, REPORT_SECTIONS["csf"]), ("kv", [("Current tier", CSF_TIERS.get(t.get("current"), "-")), ("Target tier", CSF_TIERS.get(t.get("target"), "-")),
                                                    ("Subcategories scored", f"{sm['assessed']} of 106")]),
            _chart("Current and target profile by function (1 to 5)", [f["title"] for f in sm["functions"]],
                   [{"name": "Current", "values": [f["current"] or 0 for f in sm["functions"]]}, {"name": "Target", "values": [f["target"] or 0 for f in sm["functions"]]}]),
            ("table", ["Subcategory", "Outcome", "Current", "Target", "Gap", "Notes"], rows, {"sheet": "CSF 2.0"})]


def sec_lifecycle(R):
    b = [("h", 1, REPORT_SECTIONS["lifecycle"])]
    for suc in R.sucs():
        lc = lifecycle(R.store, suc["id"])
        b += [("h", 2, R.path(suc["id"])), ("table", ["Clause", "Stage", "Status", "Date", "Owner", "In OTRiskGRC", "Notes"],
                                             [[x["clause"], x["title"], x["data"].get("status", ""), x["data"].get("date", ""), x["data"].get("owner", ""), x["auto"], x["data"].get("notes", "")] for x in lc], {})]
    return b


def sec_kpis(R):
    if not R.org:
        return []
    h = kpi_history(R.store, R.org["id"])
    if not h:
        return [("h", 1, REPORT_SECTIONS["kpis"]), ("p", "No KPI periods have been saved yet.", "muted")]
    last = h[-1]
    rows = []
    for k in KPIS:
        v = last["values"][k["id"]]
        raw = last["raw"]["values"].get(k["id"], {})
        rows.append([k["id"], k["name"], raw.get("num") if raw.get("num") is not None else "", raw.get("den") if raw.get("den") is not None else "",
                     f"{v['value']} {k['unit']}" if v["value"] is not None else "-", f"{'>=' if k['dir'] == 'gte' else '<='} {last['raw'].get('targets', {}).get(k['id'], k['target'])} {k['unit']}",
                     v["status"], "Manual" if raw.get("manual") else ""])
    cnt = collections.Counter(v["status"] for v in last["values"].values() if v["status"])
    return [("h", 1, REPORT_SECTIONS["kpis"]), ("p", f"Period {last['period']} ({last['date']}).", "muted"),
            _chart("KPI status", list(cnt), [{"name": "KPIs", "values": list(cnt.values())}]) if cnt else None,
            ("table", ["KPI", "Name", "Numerator", "Denominator", "Value", "Target", "Status", "Entry"], rows, {"sheet": "KPIs"})]


def _gov(R):
    sc = R.scope if R.index.get(R.scope, {}).get("type") in ("organization", "region", "site") else (R.org["id"] if R.org else "")
    return (records(R.store, "gov", sc).get("main") or {}).get("data") or {}


def sec_governance(R):
    g = _gov(R)
    b = [("h", 1, REPORT_SECTIONS["governance"]), ("kv", [("Governance model", g.get("model", "")), ("How it works", g.get("model_notes", ""))])]
    for c in g.get("committees", []):
        b += [("h", 2, c.get("name") or "Committee"), ("kv", [("Type", c.get("type", "")), ("Chair", c.get("chair", "")), ("Cadence", c.get("cadence", "")),
                                                              ("Quorum", c.get("quorum", "")), ("Reports to", c.get("reports_to", "")), ("Purpose", c.get("purpose", "")),
                                                              ("Authority", c.get("authority", "")), ("Decision rights", c.get("decision_rights", ""))]),
              ("table", ["Name", "Title", "Organization", "Role", "Contact"], [[m.get("name", ""), m.get("title", ""), m.get("org", ""), m.get("role", ""), m.get("contact", "")] for m in c.get("members", [])], {})]
    b += [("h", 2, "Roles"), ("table", ["Role", "Person", "Organization or unit", "Responsibilities", "RACI"], [[r.get("role", ""), r.get("person", ""), r.get("org", ""), r.get("responsibilities", ""), r.get("raci", "")] for r in g.get("roles", [])], {}),
          ("h", 2, "Risk approval authority"), ("table", ["Residual risk band", "Approver", "Committee", "Notes"], [[BANDS[int(a.get("band") or 0)], a.get("approver", ""), a.get("committee", ""), a.get("notes", "")] for a in g.get("approvals", [])], {}),
          ("h", 2, "Policies"), ("table", ["Policy", "Owner", "Status", "Approved", "Next review", "Reference"], [[p.get("name", ""), p.get("owner", ""), p.get("status", ""), p.get("approved", ""), p.get("next_review", ""), p.get("reference", "")] for p in g.get("policies", [])], {}),
          ("h", 2, "Reporting duties"), ("table", ["Obligation", "Regulation or contract", "Who reports", "To whom", "Deadline", "Notes"], [[r.get("obligation", ""), r.get("regulation", ""), r.get("reporter", ""), r.get("recipient", ""), r.get("deadline", ""), r.get("notes", "")] for r in g.get("reporting", [])], {})]
    return b


def sec_charter(R):
    g = _gov(R)
    c = g.get("charter") or {}
    b = [("h", 1, c.get("title") or REPORT_SECTIONS["charter"]), ("kv", [("Effective date", c.get("effective", "")), ("Next review", c.get("review", "")), ("Approved by", c.get("approved_by", ""))])]
    for i, (k, t) in enumerate((("purpose", "Purpose"), ("mission", "Mission and objectives"), ("scope", "Scope"), ("authority", "Authority"), ("membership", "Membership"),
                                ("meetings", "Meetings and cadence"), ("decision_making", "Decision making and quorum"), ("reporting", "Reporting and escalation"), ("amendments", "Amendments")), 1):
        b += [("h", 2, f"{i}. {t}"), ("p", c.get(k) or "(to be completed)", "" if c.get(k) else "muted")]
    if g.get("committees"):
        b += [("h", 2, "Committees and members"), ("table", ["Committee", "Type", "Name", "Title", "Role"],
                                                  [[c_.get("name", ""), c_.get("type", ""), m.get("name", ""), m.get("title", ""), m.get("role", "")] for c_ in g["committees"] for m in (c_.get("members") or [{}])], {})]
    b += [("h", 2, "Approval"), ("table", ["Name", "Title", "Signature", "Date"], [["", "", "", ""], ["", "", "", ""]], {})]
    return b


def sec_costs(R):
    f = finance_summary(R.store)
    b = [("h", 1, REPORT_SECTIONS["costs"])]
    if not f["any"]:
        return b + [("p", "No costs or values are recorded.", "muted")]
    for c in f["currencies"]:
        cur, t = c["currency"], c["totals"]
        b += [("h", 2, f"{cur} {CURRENCIES.get(cur, '')}"),
              ("kv", [("Estimated loss exposure", f"{t['exposure']:,.0f}"), ("Mitigations in place", f"{t['mitigation_in_place']:,.0f}"), ("POA&M budget", f"{t['poam_budget']:,.0f}"),
                      ("POA&M actual", f"{t['poam_actual']:,.0f}"), ("Open POA&M budget", f"{t['poam_open_budget']:,.0f}")])]
        if c["by_site"]:
            b.append(_chart(f"Costs by site ({cur})", [x["name"] for x in c["by_site"]], [{"name": n, "values": [x[k] for x in c["by_site"]]} for k, n in
                                                                                       (("exposure", "Loss exposure"), ("mitigation_in_place", "Mitigations in place"), ("poam_budget", "POA&M budget"), ("poam_actual", "POA&M actual"))]))
        if c.get("compare"):
            b.append(("table", ["Item", "Recorded values", "Loss exposure", "Mitigations in place", "POA&M budget", "POA&M actual"],
                      [[x["path"], "; ".join(f"{VALUE_BASES[k]}: {v:,.0f}" for k, v in x["values"].items()), f"{x['exposure']:,.0f}", f"{x['mitigation_in_place']:,.0f}",
                        f"{x['poam_budget']:,.0f}", f"{x['poam_actual']:,.0f}"] for x in c["compare"]], {"sheet": f"Value vs risk {cur}"[:31]}))
    return b


def sec_questionnaires(R):
    b = [("h", 1, REPORT_SECTIONS["questionnaires"])]
    qs = questionnaires(R.store)
    resp = records(R.store, "qresp")
    for q in qs:
        rows = []
        for (scope, key), r in resp.items():
            if scope in R.sub and key.startswith(q["id"] + ":"):
                qq = next((x for x in q["questions"] if q["id"] + ":" + x["id"] == key), None)
                if qq:
                    d = r["data"]
                    rows.append([R.path(scope), qq["section"], qq["text"], d.get("status", ""), d.get("answer") or d.get("notes", ""), d.get("evidence", "")])
        if rows:
            b += [("h", 2, q["name"]), ("table", ["Item", "Section", "Question", "Status", "Answer", "Evidence"], rows, {"sheet": q["name"][:31]})]
    return b


def sec_snapshots(R):
    sn = snapshots(R.store)
    if not sn:
        return [("h", 1, REPORT_SECTIONS["snapshots"]), ("p", "No snapshots have been saved.", "muted")]
    return [("h", 1, REPORT_SECTIONS["snapshots"]),
            _chart("Residual risk by band over time", [s["label"] for s in sn], [{"name": BANDS[i], "values": [s["bands"]["r"][i] for s in sn]} for i in range(1, 5)], "stacked",
                   None),
            ("table", ["Snapshot", "Taken", "Scenarios", "Not tolerable", "Highest residual", "Open POA&M"],
             [[s["label"], s["taken"][:16].replace("T", " "), s["count"], s["not_tolerable"], s["highest_residual"], s["open_poam"]] for s in sn], {})]


def sec_ssp(R):
    suc = R.cfg.get("suc") if R.index.get(R.cfg.get("suc") or "", {}).get("type") == "suc" else next((n["id"] for n in R.sucs()), None)
    title = REPORT_SECTIONS["ssp"]
    if not suc:
        return [("h", 1, title), ("p", "Choose a system under consideration (SuC) for the system security plan.", "muted")]
    info = (records(R.store, "sspinfo", suc).get("main") or {}).get("data") or {}
    fws = R.cfg.get("frameworks") or info.get("frameworks") or ["sp800_53_ot"]
    FW = ssp_frameworks()
    recs = records(R.store, "sspreq", suc)
    n = R.index[suc]
    zones = [z for z in R.index.values() if z["type"] == "zone" and z["parent"] == suc]
    conds = [c for c in R.index.values() if c["type"] == "conduit" and (c["parent"] == suc or any(l["src"] == c["id"] and l["dst"] in {z["id"] for z in zones} | {suc} for l in R.store.links(kind="connects")))]
    b = [("h", 1, title + ": " + (info.get("system_name") or n["name"])),
         ("p", "Frameworks in this plan: " + "; ".join(FW[f]["name"] for f in fws) + ".", ""),
         ("h", 2, "1. System identification"),
         ("kv", [("System name", info.get("system_name") or n["name"]), ("System identifier", info.get("system_id", "")), ("Location", R.path(n["parent"])),
                 ("System owner", info.get("owner") or n["attrs"].get("owner", "")), ("Authorizing official", info.get("authorizing_official", "")),
                 ("Security contact", info.get("security_contact", "")), ("Operational status", info.get("operational_status", "")), ("System type", info.get("system_type", "")),
                 ("Prepared by", info.get("prepared_by", "")), ("Version and date", f"{info.get('version', '')} {info.get('date', '')}".strip())]),
         ("h", 2, "2. Security categorization"),
         ("kv", [("Confidentiality", info.get("confidentiality", "")), ("Integrity", info.get("integrity", "")), ("Availability", info.get("availability", "")),
                 ("Information types", info.get("data_types", ""))] + ([("CUI categories", info.get("cui_categories", ""))] if "sp800_171" in fws or info.get("cui_categories") else [])),
         ("h", 2, "3. System description and environment"), ("p", info.get("description") or n["attrs"].get("description", "") or "(to be completed)", ""),
         ("kv", [("Authorization boundary", info.get("boundary") or n["attrs"].get("scope", "")), ("Environment", info.get("environment", "")), ("Users", info.get("users", "")),
                 ("Applicable laws and regulations", info.get("laws", ""))]),
         ("h", 2, "4. Zones and interconnections"),
         ("table", ["Zone or conduit", "Type", "Description"], [[x["name"], NODE_TYPES[x["type"]]["label"], x["attrs"].get("description", "")] for x in zones + conds], {}),
         ("p", info.get("interconnections", ""), ""),
         ("h", 2, "5. Implementation summary")]
    if len(fws) > 1:
        sums = {f: ssp_summary(R.store, suc, f) for f in fws}
        b.append(("table", ["Framework", "Total"] + SSP_STATUSES, [[FW[f]["name"], sums[f]["total"]] + [sums[f]["counts"].get(s_, 0) for s_ in SSP_STATUSES] for f in fws], {"sheet": "Frameworks"}))
    for k, f in enumerate(fws, 6):
        fw, sm = FW[f], ssp_summary(R.store, suc, f)
        b.append(("h", 3, fw["name"]))
        b.append(_chart(f"Implementation status: {fw['short']}", list(sm["counts"]), [{"name": (fw["label"][:-1] + "ies") if fw["label"].endswith("y") else fw["label"] + "s", "values": list(sm["counts"].values())}]))
        if len(sm["families"]) > 1:
            b.append(("table", ["Group", "Total"] + SSP_STATUSES, [[f"{g['family']} {g['title']}", g["total"]] + [g["counts"].get(s_, 0) for s_ in SSP_STATUSES] for g in sm["families"]],
                      {"sheet": fw["short"] + " summary"}))
    for k, f in enumerate(fws, 6):
        fw = FW[f]
        tagged = any(i["tag"] for i in fw["items"])
        rows = []
        for i in fw["items"]:
            d = (recs.get(f + "|" + i["id"]) or {}).get("data", {})
            rows.append([i["id"], i["title"], d.get("status", "Not assessed"), d.get("origin", ""), d.get("role", ""), d.get("description", "") or d.get("justification", ""),
                         (d.get("action") or {}).get("text", "")] + ([i["tag"]] if tagged else []))
        b.append(("h", 2, f"{k}. {fw['label']} implementation: {fw['name']}"))
        b.append(("table", [fw["label"], "Title", "Status", "Origin", "Responsible role", "Implementation", "POA&M"] + (["Note"] if tagged else []), rows, {"sheet": fw["short"]}))
        if fw["note"]:
            b.append(("p", fw["note"], "muted"))
    return b


def sec_sources(R):
    return [("h", 1, REPORT_SECTIONS["sources"]),
            ("table", ["Source", "Link"], [[v["title"], v["url"]] for v in LIB_SOURCES.values()] + [
                ["NIST Cybersecurity Framework (CSF) 2.0", "https://doi.org/10.6028/NIST.CSWP.29"],
                ["ISA/IEC 62443-2-1:2024, 62443-3-2:2020, 62443-3-3 (requirement IDs and titles cited)", ""]], {})]


SECTION_BUILDERS = {k: globals()["sec_" + k] for k in REPORT_SECTIONS}


def build_report(store, cfg):
    cfg = clean_template(dict(cfg, name=cfg.get("name") or "report"))
    R = ReportCtx(store, cfg)
    blocks = []
    sections = cfg["sections"] or REPORT_TYPES[cfg["report_type"]]["sections"]
    for key in sections:
        for b in SECTION_BUILDERS[key](R):
            if b:
                blocks.append(b)
    meta = {"title": cfg["title"] or REPORT_TYPES[cfg["report_type"]]["name"], "subtitle": cfg["subtitle"] or R.path(R.scope),
            "author": cfg["author"], "organization": R.org["name"] if R.org else "", "project": store.meta("project_name", ""),
            "label": store.meta("project_label", "") if cfg["label"] else "", "generated": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
            "page_size": cfg["page_size"], "orientation": cfg["orientation"], "tool": f"{APP} {VERSION}"}
    return meta, blocks


def build_diagram_pack(store, cfg):
    cfg = clean_template(dict(cfg, name=cfg.get("name") or "diagrams", kind="diagrams"))
    R = ReportCtx(store, cfg)
    blocks = []
    for t in cfg["diagrams"] or list(DIAGRAM_TYPES):
        if t == "mindmap":
            blocks.append(_diag("Risk mind map", _with_canvas(mindmap, store, R.scope, R.mode)))
        elif t == "dependency":
            blocks.append(_diag("Dependency diagram", _with_canvas(dependency_diagram, store, R.scope, True)))
        elif t == "bowtie":
            for h in hce_list(store, R.scope):
                blocks.append(_diag("Bowtie: " + h["label"], _with_canvas(bowtie, store, h["hazard"], h["consequence"])))
        elif t == "spread":
            for h in hazard_list(store, R.scope):
                blocks.append(_diag("Hazard spread: " + h["name"], _with_canvas(spread_chart, store, h["id"])))
        elif t == "treatment":
            blocks.append(_diag("Risk treatment flow", _with_canvas(treatment_flow, store, R.scope)))
    meta = {"title": cfg["title"] or "Diagrams", "subtitle": cfg["subtitle"] or R.path(R.scope), "author": cfg["author"], "organization": R.org["name"] if R.org else "",
            "project": store.meta("project_name", ""), "label": store.meta("project_label", "") if cfg["label"] else "",
            "generated": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "page_size": cfg["page_size"], "orientation": cfg["orientation"], "tool": f"{APP} {VERSION}"}
    return meta, blocks

# ===============================================================================
# SECTION 6b: REPORT SECTION AND REPORT TYPE FOR REGULATORY OVERLAYS
# ===============================================================================

REPORT_SECTIONS["overlays"] = "Regulatory compliance (overlays)"
REPORT_SECTIONS.move_to_end("sources")
REPORT_TYPES["regulatory"] = {"name": "Regulatory compliance", "sections": ["exec_summary", "overlays", "poam", "sources"]}
REPORT_TYPES.move_to_end("custom")
OV_COLORS = ["#2e7d32", "#f9a825", "#c62828", "#9e9e9e", "#cfd8dc"]


def sec_overlays(R):
    within = R.sub | set(ancestors(R.store, R.scope, R.index)) if R.scope else None
    rows = overlays_enabled_list(R.store, within)
    b = [("h", 1, REPORT_SECTIONS["overlays"])]
    if not rows:
        return b + [("p", "No regulatory overlay is turned on for this part of the hierarchy. Overlays are optional and are turned on per organization, region, site or system type.", "muted")]
    b += [("p", "Each overlay lists the obligations of one regulation, standard or guideline. Where an obligation has the same intent as a core requirement "
                "(62443-2-1, 62443-3-2, 62443-3-3, NIST CSF 2.0, ISA-TR84.00.09-2024, CMMI or the 10 universal best practices), its status comes from the answer "
                "already recorded for that core requirement; obligations with no core equivalent are answered on the overlay. Requirement summaries are OTRiskGRC's own words; "
                "confirm every obligation against the official text at the version shown.", ""),
          ("table", ["Overlay", "Turned on for", "Version (as of)"] + list(OV_LABEL.values())[:4] + ["Not assessed"],
           [[x["name"], x["path"], f"{OVERLAY_INDEX[x['key']]['version']} ({OVERLAY_INDEX[x['key']]['as_of']})"] +
            [x["counts"][k] for k in ["Met", "Partially met", "Not met", "Not applicable", "Not assessed"]] for x in rows], {"sheet": "Overlays"}),
          _chart("Overlay status", [f"{x['short']} ({x['path'].split(' / ')[-1]})" for x in rows],
                 [{"name": k, "values": [x["counts"][k] for x in rows], "color": c} for k, c in zip(["Met", "Partially met", "Not met", "Not applicable", "Not assessed"], OV_COLORS)], "stacked")]
    for x in rows:
        ov, st = OVERLAY_INDEX[x["key"]], x["status"]
        en = st["enable"]
        attrs = [(a["name"], (en.get("attrs") or {}).get(a["key"], "")) for a in ov["attributes"] if a["level"] == "scope"]
        b += [("h", 2, f"{ov['short']}: {x['path']}"),
              ("kv", [("Regulation", ov["name"]), ("Jurisdiction", ov["country"]), ("Sector", ov["sector"]), ("Type", ov["binding"]), ("Version", ov["version"]), ("As of", ov["as_of"]),
                      ("Official source", ov["url"]), ("Basis", ov["basis"])] + attrs + ([("Notes", en.get("notes"))] if en.get("notes") else []))]
        sa = [a for a in ov["attributes"] if a["level"] == "suc"]
        if sa and st["sucs"]:
            b.append(("table", ["System under consideration"] + [a["name"] for a in sa], [[s_["path"]] + [s_["attrs"].get(a["key"], "") for a in sa] for s_ in st["sucs"]],
                      {"sheet": ov["short"][:20] + " systems"}))
        b.append(_chart(f"{ov['short']} obligations", list(st["counts"]), [{"name": "Obligations", "values": list(st["counts"].values())}], "bar", OV_COLORS))
        b.append(("table", ["ID", "Obligation", "Status", "Answered by", "Evidence and notes"],
                  [[i["id"], i["title"], i["status"] + (" (set on the overlay)" if i["override"] else "" if not i["unique"] else " (overlay-specific)"),
                    "; ".join(f"{r['label']}: {OV_LABEL[r['status']]}" for r in i["refs"]) or "Overlay-specific obligation",
                    " ".join(v for v in (i["evidence"], i["justification"], i["notes"]) if v)] for i in st["items"]], {"sheet": ov["short"][:24]}))
        if ov["reporting"]:
            b.append(("h", 3, "Reporting duties (governance)"))
            b.append(("table", ["Obligation", "Recipient", "Deadline"], [[d["obligation"], d["recipient"], d["deadline"]] for d in ov["reporting"]], {"sheet": ov["short"][:20] + " reporting"}))
    return b


SECTION_BUILDERS["overlays"] = sec_overlays

# ===============================================================================
# SECTION 7b: WRITERS - HTML, PDF, Word (.docx), Excel (.xlsx), Visio (.vsdx), draw.io (.drawio)
#   Standard library only. PDF, Word, Visio and draw.io get diagrams as vector shapes
#   (Word, Visio and draw.io as editable shapes with text); charts are native in Word and Excel.
# ===============================================================================

PAGE_SIZES = {"Letter": (612, 792), "A4": (595, 842)}
CHART_COLORS = ["#1f5fae", "#d1600f", "#2e7d32", "#b58100", "#8e44ad", "#b3261e", "#00838f", "#5d6472"]
BAND_NAMES_HEX = {"Low": "#2e7d32", "Medium": "#b58100", "High": "#d1600f", "Critical": "#b3261e"}
_HELV_W = {c: 0.278 for c in " .,:;'!|il"}
_HELV_W.update({c: 0.333 for c in "()-[]rtf/\\\"`"})
_HELV_W.update({c: 0.722 for c in "MWmw@%"})
_HELV_W.update({c: 0.667 for c in "ABCDEGHKNOQRSUVXYZ&"})


def _tw(s, size, font="F1"):
    return sum(_HELV_W.get(c, 0.556) for c in str(s)) * size * (1.05 if font == "F2" else 1.0)


def _wrap(text, width, size, font="F1"):
    out = []
    for para in str(text).split("\n"):
        line = ""
        for word in re.split(r"(\s+)", para):
            if not word:
                continue
            cand = line + word
            if _tw(cand, size, font) <= width:
                line = cand
                continue
            if line.strip():
                out.append(line.rstrip())
            line = word.lstrip() if word.isspace() else word
            while _tw(line, size, font) > width and len(line) > 1:
                cut = max(1, int(len(line) * width / max(1, _tw(line, size, font))))
                while cut > 1 and _tw(line[:cut], size, font) > width:
                    cut -= 1
                out.append(line[:cut])
                line = line[cut:]
        out.append(line.rstrip())
    return out or [""]


def _rgb(h):
    h = (h or "#000000").lstrip("#")
    return tuple(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))


def _band_color(v):
    for name, hx in BAND_NAMES_HEX.items():
        if str(v).endswith(" " + name) or str(v) == name:
            return hx
    return None


def _clean(t):
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", "" if t is None else str(t))


def _heat_rows(grid):
    return [[f"{l} {LIKELIHOOD_NAMES[l]}"] + [str((grid.get(l) or grid.get(str(l)) or {}).get(s) or (grid.get(l) or grid.get(str(l)) or {}).get(str(s)) or "") for s in range(1, 6)] for l in range(5, 0, -1)]


def _heat_fill(l, s):
    return BAND_HEX[RISK_MATRIX[l][s]]


# ── HTML ──────────────────────────────────────────────────────────────────────

def _svg_chart(spec, width=720):
    labels, series = spec["labels"], spec["series"]
    if not labels:
        return ""
    kind = spec["type"]
    stacked = kind == "stacked"
    horiz = kind == "hbar"
    vals = [sum(s["values"][i] for s in series) if stacked else max(s["values"][i] for s in series) for i in range(len(labels))]
    vmax = max(vals + [1])
    e = html.escape
    if horiz:
        bh, gap, lw = 16, 6, 260
        h = len(labels) * (bh + gap) + 30
        out = [f'<svg viewBox="0 0 {width} {h}" width="{width}" class="rchart"><text x="0" y="14" font-weight="bold" font-size="13">{e(spec["title"])}</text>']
        for i, lab in enumerate(labels):
            y = 24 + i * (bh + gap)
            out.append(f'<text x="{lw - 6}" y="{y + 12}" text-anchor="end" font-size="11">{e(lab[:42])}</text>')
            w = (width - lw - 50) * series[0]["values"][i] / vmax
            out.append(f'<rect x="{lw}" y="{y}" width="{w:.1f}" height="{bh}" fill="{CHART_COLORS[0]}"/><text x="{lw + w + 4:.1f}" y="{y + 12}" font-size="11">{series[0]["values"][i]}</text>')
        return "".join(out) + "</svg>"
    h, top = 240, 24
    ph = 170
    slot = (width - 60) / len(labels)
    bw = max(4, min(30, slot * 0.8 / (1 if stacked else len(series))))
    out = [f'<svg viewBox="0 0 {width} {h + 40}" width="{width}" class="rchart"><text x="0" y="14" font-weight="bold" font-size="13">{e(spec["title"])}</text>']
    for k in range(5):
        y = top + ph - ph * k / 4
        out.append(f'<line x1="40" x2="{width}" y1="{y:.1f}" y2="{y:.1f}" stroke="#dde1e8"/><text x="36" y="{y + 4:.1f}" text-anchor="end" font-size="10">{round(vmax * k / 4, 1)}</text>')
    for i, lab in enumerate(labels):
        x0 = 44 + i * slot + (slot - bw * (1 if stacked else len(series))) / 2
        yb = top + ph
        for j, s in enumerate(series):
            v = s["values"][i]
            bh = ph * v / vmax
            col = (spec.get("colors") or [None] * 99)[i] if spec.get("colors") and len(series) == 1 else (s.get("color") or CHART_COLORS[j % len(CHART_COLORS)])
            if stacked:
                yb -= bh
                out.append(f'<rect x="{x0:.1f}" y="{yb:.1f}" width="{bw:.1f}" height="{bh:.1f}" fill="{col}"><title>{e(s["name"])}: {v}</title></rect>')
            else:
                out.append(f'<rect x="{x0 + j * bw:.1f}" y="{top + ph - bh:.1f}" width="{bw - 1:.1f}" height="{bh:.1f}" fill="{col}"><title>{e(s["name"])}: {v}</title></rect>')
        out.append(f'<text x="{44 + i * slot + slot / 2:.1f}" y="{top + ph + 14}" text-anchor="middle" font-size="10">{e(lab[:18])}</text>')
    if len(series) > 1:
        x = 44
        for j, s in enumerate(series):
            out.append(f'<rect x="{x}" y="{h + 22}" width="10" height="10" fill="{s.get("color") or CHART_COLORS[j % len(CHART_COLORS)]}"/><text x="{x + 14}" y="{h + 31}" font-size="11">{e(s["name"])}</text>')
            x += 30 + len(s["name"]) * 6.5
    return "".join(out) + "</svg>"


def render_html(meta, blocks):
    e = html.escape
    toc = [(i, b[2]) for i, b in enumerate(blocks) if b[0] == "h" and b[1] == 1]
    out = [f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{e(meta['title'])}</title><style>
body{{font:14px/1.5 "Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#17191d;max-width:1100px;margin:0 auto;padding:24px}}h1{{color:#1f5fae;border-bottom:2px solid #1f5fae;padding-bottom:4px;margin-top:36px}}
h2{{margin-top:26px}}table{{border-collapse:collapse;width:100%;margin:8px 0 16px;font-size:12.5px}}th,td{{border:1px solid #b8bfca;padding:5px 7px;text-align:left;vertical-align:top}}th{{background:#e8ecf2}}
.kv th{{width:28%}}.muted{{color:#5d6472}}.label{{text-align:center;font-weight:bold;color:#1f5fae;border:1px solid #1f5fae;padding:3px;margin:6px 0}}.heat td{{width:46px;height:30px;text-align:center;color:#fff;font-weight:bold}}
.heat th{{font-size:11px}}.dgwrap{{overflow:auto;border:1px solid #dde1e8;margin:8px 0 18px}}.note{{background:#eef3fb;border-left:4px solid #1f5fae;padding:8px 12px}}svg.rchart{{max-width:100%;height:auto;margin:6px 0 16px}}
@media print{{.dgwrap{{overflow:visible}}h1{{page-break-before:always}}}}</style></head><body>"""]
    if meta.get("label"):
        out.append(f'<div class="label">{e(meta["label"])}</div>')
    out.append(f'<h1 style="border:0;margin-top:10px;font-size:30px">{e(meta["title"])}</h1><p><b>{e(meta.get("subtitle", ""))}</b></p>'
               f'<p class="muted">{" · ".join(e(x) for x in (meta.get("organization", ""), meta.get("author", "")) if x)} · generated {e(meta["generated"])} by {e(meta["tool"])}</p>')
    if len(toc) > 1:
        out.append("<h2>Contents</h2><ol>" + "".join(f'<li><a href="#s{i}">{e(t)}</a></li>' for i, t in toc) + "</ol>")
    for i, b in enumerate(blocks):
        k = b[0]
        if k == "h":
            out.append(f'<h{min(4, b[1])} id="s{i}">{e(b[2])}</h{min(4, b[1])}>')
        elif k == "p":
            out.append(f'<p class="{e(b[2])}">{e(b[1]).replace(chr(10), "<br>")}</p>')
        elif k == "kv":
            out.append('<table class="kv">' + "".join(f"<tr><th>{e(str(a))}</th><td>{e(str(v)).replace(chr(10), '<br>')}</td></tr>" for a, v in b[1]) + "</table>")
        elif k == "table":
            cols, rows, opts = b[1], b[2], b[3]
            if not rows:
                out.append('<p class="muted">(none)</p>')
                continue
            bc = set(opts.get("band_cols") or [])

            def td(ci, v):
                col = _band_color(v) if ci in bc else None
                st = f' style="color:{col};font-weight:bold"' if col else ""
                return f"<td{st}>{e(str(v)).replace(chr(10), '<br>')}</td>"
            out.append("<table><tr>" + "".join(f"<th>{e(str(c))}</th>" for c in cols) + "</tr>" + "".join("<tr>" + "".join(td(ci, v) for ci, v in enumerate(r)) + "</tr>" for r in rows) + "</table>")
        elif k == "chart":
            out.append(_svg_chart(b[1]))
        elif k == "heat":
            rows = _heat_rows(b[1])
            out.append(f'<p><b>{e(b[2])}</b></p><table class="heat" style="width:auto"><tr><th>Likelihood \\ Severity</th>' + "".join(f"<th>{s}</th>" for s in range(1, 6)) + "</tr>" +
                       "".join("<tr><th>" + e(r[0]) + "</th>" + "".join(f'<td style="background:{_heat_fill(int(r[0][0]), s)}">{e(r[s])}</td>' for s in range(1, 6)) + "</tr>" for r in rows) + "</table>")
        elif k == "diagram":
            out.append(f'<p><b>{e(b[1]["title"])}</b></p><div class="dgwrap">{b[1]["svg"]}</div>')
        elif k == "list":
            out.append("<ul>" + "".join(f"<li>{e(str(x))}</li>" for x in b[1]) + "</ul>")
        elif k == "note":
            out.append(f'<div class="note"><b>{e(b[1])}</b><br>{e(b[2])}</div>')
    if meta.get("label"):
        out.append(f'<div class="label">{e(meta["label"])}</div>')
    out.append("</body></html>")
    return "".join(out).encode("utf-8")


# ── PDF ───────────────────────────────────────────────────────────────────────

class Pdf:
    """Pages of drawing operations (each page can have its own size), written as PDF 1.4 with the standard fonts."""

    def __init__(self, page="Letter", orientation="portrait", label="", footer=""):
        w, h = PAGE_SIZES.get(page, PAGE_SIZES["Letter"])
        self.W, self.H = (h, w) if orientation == "landscape" else (w, h)
        self.M = 46
        self.label, self.footer = label, footer
        self.pages = []
        self.new_page()

    def new_page(self, W=None, H=None):
        self.ops = []
        self.pages.append([self.ops, W or self.W, H or self.H])
        self.pw, self.ph = W or self.W, H or self.H
        self.y = self.ph - self.M - (12 if self.label else 0)

    def need(self, h):
        if self.y - h < self.M + 16:
            self.new_page()

    def text(self, x, y, s, size=9.5, font="F1", color="#17191d"):
        self.ops.append(f"{_rgb(color)[0]:.3f} {_rgb(color)[1]:.3f} {_rgb(color)[2]:.3f} rg BT /{font} {size:.2f} Tf {x:.2f} {y:.2f} Td ({_pdf_text(s)}) Tj ET")

    def rect(self, x, y, w, h, fill=None, stroke=None, lw=0.6, dash=None, r=0):
        d = f"[{dash}] 0 d " if dash else "[] 0 d "
        if r > 0.5:
            k = 0.5523 * r
            p = (f"{x + r:.2f} {y:.2f} m {x + w - r:.2f} {y:.2f} l {x + w - r + k:.2f} {y:.2f} {x + w:.2f} {y + r - k:.2f} {x + w:.2f} {y + r:.2f} c "
                 f"{x + w:.2f} {y + h - r:.2f} l {x + w:.2f} {y + h - r + k:.2f} {x + w - r + k:.2f} {y + h:.2f} {x + w - r:.2f} {y + h:.2f} c "
                 f"{x + r:.2f} {y + h:.2f} l {x + r - k:.2f} {y + h:.2f} {x:.2f} {y + h - r + k:.2f} {x:.2f} {y + h - r:.2f} c "
                 f"{x:.2f} {y + r:.2f} l {x:.2f} {y + r - k:.2f} {x + r - k:.2f} {y:.2f} {x + r:.2f} {y:.2f} c h ")
        else:
            p = f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re "
        if fill and stroke:
            self.ops.append(d + "%.3f %.3f %.3f rg %.3f %.3f %.3f RG %.2f w " % (*_rgb(fill), *_rgb(stroke), lw) + p + "B")
        elif fill:
            self.ops.append("%.3f %.3f %.3f rg " % _rgb(fill) + p + "f")
        elif stroke:
            self.ops.append(d + "%.3f %.3f %.3f RG %.2f w " % (*_rgb(stroke), lw) + p + "S")

    def line(self, x1, y1, x2, y2, color="#b8bfca", lw=0.5):
        self.ops.append("[] 0 d %.3f %.3f %.3f RG %.2f w %.2f %.2f m %.2f %.2f l S" % (*_rgb(color), lw, x1, y1, x2, y2))

    def para(self, t, size=9.5, font="F1", color="#17191d", gap=4, fill=None, indent=0):
        width = self.pw - 2 * self.M - indent - (8 if fill else 0)
        for ln in _wrap(t, width, size, font):
            self.need(size + 3)
            if fill:
                self.rect(self.M + indent, self.y - 3, self.pw - 2 * self.M - indent, size + 3, fill=fill)
            self.text(self.M + indent + (4 if fill else 0), self.y - size + 1, ln, size, font, color)
            self.y -= size + 3
        self.y -= gap

    def table(self, cols, rows, opts=None, size=7.5, fills=None):
        opts = opts or {}
        bc = set(opts.get("band_cols") or [])
        avail = self.pw - 2 * self.M
        n = len(cols)
        nat = [max([_tw(str(c), size, "F2")] + [min(_tw(str(r[i]) if i < len(r) else "", size), 360) for r in rows[:200]]) + 8 for i, c in enumerate(cols)]
        tok = [max([_tw(max(str(cols[i]).split() or [""], key=len), size, "F2")] +
                   [min(110, _tw(max(str(r[i]).split() or [""], key=len), size)) for r in rows[:200] if i < len(r)]) + 8 for i in range(n)]
        minw = [min(nat[i], max(34, tok[i])) for i in range(n)]
        if opts.get("widths"):
            widths = [avail * f for f in opts["widths"]]
        elif sum(nat) <= avail:
            widths = [w * avail / sum(nat) for w in nat]
        else:
            extra = avail - sum(minw)
            grow = [max(0, nat[i] - minw[i]) for i in range(n)]
            widths = [minw[i] + (extra * grow[i] / sum(grow) if sum(grow) and extra > 0 else 0) for i in range(n)] if extra >= 0 else [avail / n] * n
        lead = size + 2

        def draw_row(cells, header=False, ri=None):
            wrapped = [_wrap(str(v), widths[i] - 6, size, "F2" if header else "F1") for i, v in enumerate(cells)]
            while wrapped:
                fit = int((self.y - self.M - 16 - 4) // lead)
                lines = max(len(w) for w in wrapped)
                if not header and (fit < 1 or (lines > fit and fit < 3)):
                    self.new_page()
                    hdr()
                    continue
                take = min(lines, max(1, fit))
                h = take * lead + 4
                x = self.M
                if header:
                    self.rect(self.M, self.y - h, avail, h, fill="#e8ecf2")
                for i, wl in enumerate(wrapped):
                    if fills and ri is not None and fills[ri][i]:
                        self.rect(x, self.y - h, widths[i], h, fill=fills[ri][i])
                    col = "#17191d"
                    if not header and i in bc:
                        col = _band_color(cells[i]) or col
                    if fills and ri is not None and fills[ri][i]:
                        col = "#ffffff"
                    for li, t in enumerate(wl[:take]):
                        self.text(x + 3, self.y - 2 - (li + 1) * lead + 2, t, size, "F2" if header or col != "#17191d" else "F1", col)
                    self.line(x, self.y, x, self.y - h)
                    x += widths[i]
                self.line(x, self.y, x, self.y - h)
                self.line(self.M, self.y, self.M + avail, self.y)
                self.line(self.M, self.y - h, self.M + avail, self.y - h)
                self.y -= h
                wrapped = [w[take:] for w in wrapped]
                if not any(wrapped):
                    break
                self.new_page()
                hdr()

        def hdr():
            self.need(3 * lead + 12)
            draw_row(cols, True)
        if not rows:
            self.para("(none)", 9, "F1", "#5d6472")
            return
        hdr()
        for ri, r in enumerate(rows):
            draw_row(list(r) + [""] * (n - len(r)), False, ri)
        self.y -= 8

    def chart(self, spec):
        labels, series = spec["labels"], spec["series"]
        if not labels:
            return
        kind = spec["type"]
        stacked = kind == "stacked"
        avail = self.pw - 2 * self.M
        vals = [sum(s["values"][i] for s in series) if stacked else max(s["values"][i] for s in series) for i in range(len(labels))]
        vmax = max(vals + [1])
        if kind == "hbar":
            bh, gap = 10, 5
            h = 22 + len(labels) * (bh + gap)
            self.need(h + 10)
            top = self.y
            self.text(self.M, top - 10, spec["title"], 9.5, "F2")
            lw = min(220, max(60, max(_tw(str(l)[:48], 7) for l in labels) + 8))
            for i, lab in enumerate(labels):
                y = top - 22 - i * (bh + gap)
                t = str(lab)[:48]
                self.text(self.M + lw - 4 - _tw(t, 7), y - bh + 2, t, 7)
                w = (avail - lw - 40) * series[0]["values"][i] / vmax
                if w > 0:
                    self.rect(self.M + lw, y - bh, w, bh, fill=CHART_COLORS[0])
                self.text(self.M + lw + w + 3, y - bh + 2, str(series[0]["values"][i]), 7)
            self.y = top - h - 8
            return
        h = 175 + (14 if len(series) > 1 else 0)
        self.need(h + 10)
        top = self.y
        self.text(self.M, top - 10, spec["title"], 9.5, "F2")
        left, ph = self.M + 24, 120
        base = top - 24 - ph
        slot = (avail - 30) / len(labels)
        nser = 1 if stacked else len(series)
        bw = max(3, min(26, slot * 0.8 / nser))
        self.line(left, base, left + avail - 30, base, "#5d6472", 0.7)
        for k in range(1, 5):
            yy = base + ph * k / 4
            self.line(left, yy, left + avail - 30, yy, "#e2e5ea", 0.4)
            t = str(round(vmax * k / 4, 1))
            self.text(left - 4 - _tw(t, 6.5), yy - 2, t, 6.5, color="#5d6472")
        for i, lab in enumerate(labels):
            x = left + i * slot + (slot - bw * nser) / 2
            yb = base
            for j, s in enumerate(series):
                v = s["values"][i]
                hh = ph * v / vmax
                col = spec["colors"][i] if spec.get("colors") and len(series) == 1 and i < len(spec["colors"]) else (s.get("color") or CHART_COLORS[j % len(CHART_COLORS)])
                if hh > 0:
                    if stacked:
                        self.rect(x, yb, bw, hh, fill=col)
                        yb += hh
                    else:
                        self.rect(x + j * bw, base, bw - 0.6, hh, fill=col)
            for li, tt in enumerate(_wrap(str(lab), slot - 2, 6.5)[:2]):
                self.text(x + bw * nser / 2 - _tw(tt, 6.5) / 2, base - 9 - li * 8, tt, 6.5)
        if len(series) > 1:
            x = self.M
            for j, s in enumerate(series):
                self.rect(x, top - h + 4, 8, 8, fill=s.get("color") or CHART_COLORS[j % len(CHART_COLORS)])
                self.text(x + 11, top - h + 5, s["name"], 7)
                x += 24 + _tw(s["name"], 7)
        self.y = top - h - 8

    def heat(self, grid, title):
        rows = _heat_rows(grid)
        fills = [[None] + [_heat_fill(int(r[0][0]), s) for s in range(1, 6)] for r in rows]
        self.need(130)
        self.para(title, 9.5, "F2", gap=2)
        keep = self.pw
        self.pw = self.M * 2 + 320
        self.table(["Likelihood \\ Severity", "1", "2", "3", "4", "5"], rows, {}, 7.5, fills)
        self.pw = keep

    def diagram(self, title, canvas):
        """A diagram on its own page, sized to the drawing (vector)."""
        if canvas is None:
            return
        cw, ch = max(canvas.w + 16, 200), max(canvas.h + 16, 100)
        scale = min(1.0, 1500 / cw, 1100 / ch) * 0.75
        W = max(self.W, cw * scale + 2 * self.M)
        H = max(300, ch * scale + 2 * self.M + 40)
        self.new_page(W, H)
        self.text(self.M, H - self.M - 12, title, 13, "F2", "#1f5fae")
        ox, oy = self.M, H - self.M - 30

        def P(x, y):
            return ox + x * scale, oy - y * scale
        for it in canvas.expanded():
            if it[0] == "rect":
                _, x, y, w, h, fill, stroke, sw, rx, dash, nid, title_ = it
                if w >= canvas.w - 1 and h >= canvas.h - 1 and fill == PAPER:
                    continue
                X, Y = P(x, y + h)
                self.rect(X, Y, w * scale, h * scale, fill if fill and fill != "none" else None, stroke if stroke and stroke != "none" else None,
                          sw * scale, " ".join(str(round(float(v) * scale, 1)) for v in dash.split()) if dash else None, rx * scale)
            elif it[0] == "path":
                _, d, stroke, sw, fill, dash, arrow = it
                segs = path_segments(d)
                ops, last, prev = [], None, None
                for sg in segs:
                    if sg[0] == "M":
                        X, Y = P(sg[1], sg[2])
                        ops.append(f"{X:.2f} {Y:.2f} m")
                        prev, last = last, (X, Y)
                    elif sg[0] == "L":
                        X, Y = P(sg[1], sg[2])
                        ops.append(f"{X:.2f} {Y:.2f} l")
                        prev, last = last, (X, Y)
                    elif sg[0] == "C":
                        a, b_, c_ = P(sg[1], sg[2]), P(sg[3], sg[4]), P(sg[5], sg[6])
                        ops.append(f"{a[0]:.2f} {a[1]:.2f} {b_[0]:.2f} {b_[1]:.2f} {c_[0]:.2f} {c_[1]:.2f} c")
                        prev, last = b_, c_
                    elif sg[0] == "Z":
                        ops.append("h")
                dsh = f"[{' '.join(str(round(float(v) * scale, 1)) for v in dash.split())}] 0 d " if dash else "[] 0 d "
                paint = ("%.3f %.3f %.3f rg " % _rgb(fill) + " ".join(ops) + " B") if fill and fill != "none" else (" ".join(ops) + " S")
                self.ops.append(dsh + "%.3f %.3f %.3f RG %.2f w " % (*_rgb(stroke), sw * scale) + paint)
                if arrow and last and prev:
                    dx, dy = last[0] - prev[0], last[1] - prev[1]
                    ln = math.hypot(dx, dy) or 1
                    ux, uy = dx / ln, dy / ln
                    s_ = 7 * scale
                    bx, by = last[0] - ux * s_, last[1] - uy * s_
                    self.ops.append("[] 0 d %.3f %.3f %.3f rg %.2f %.2f m %.2f %.2f l %.2f %.2f l h f" % (*_rgb("#5d6472"), last[0], last[1], bx - uy * s_ * 0.5, by + ux * s_ * 0.5,
                                                                                                    bx + uy * s_ * 0.5, by - ux * s_ * 0.5))
            elif it[0] == "circle":
                _, cx, cy, r, fill, stroke = it
                X, Y = P(cx, cy)
                R_ = r * scale
                self.rect(X - R_, Y - R_, 2 * R_, 2 * R_, fill=fill, r=R_)
            elif it[0] == "text":
                _, x, y, s, size, weight, anchor, fill = it
                X, Y = P(x, y)
                f = "F2" if weight == "bold" else "F1"
                sz = size * scale * 0.95
                if anchor == "middle":
                    X -= _tw(s, sz, f) / 2
                elif anchor == "end":
                    X -= _tw(s, sz, f)
                self.text(X, Y, s, sz, f, fill)
        self.new_page()

    def finish(self):
        self.pages = [p for i, p in enumerate(self.pages) if p[0] or i == 0]
        n = len(self.pages)
        for i, (ops, W, H) in enumerate(self.pages, 1):
            if self.label:
                for yy in (H - 26, 12):
                    ops.append(f"0.122 0.373 0.682 rg BT /F2 8.5 Tf {W / 2 - _tw(self.label, 8.5, 'F2') / 2:.2f} {yy:.2f} Td ({_pdf_text(self.label)}) Tj ET")
            ops.append(f"0.365 0.392 0.447 rg BT /F1 7 Tf {self.M:.2f} {24 if self.label else 14:.2f} Td ({_pdf_text(self.footer[:100])}) Tj ET")
            pg = f"Page {i} of {n}"
            ops.append(f"0.365 0.392 0.447 rg BT /F1 7 Tf {W - self.M - _tw(pg, 7):.2f} {24 if self.label else 14:.2f} Td ({_pdf_text(pg)}) Tj ET")

    def bytes(self):
        self.finish()
        objs = ["<< /Type /Catalog /Pages 2 0 R >>", None,
                "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
                "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
                "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"]
        kids = []
        for ops, W, H in self.pages:
            stream = "\n".join(ops).encode("latin-1", "replace")
            objs.append(f"<< /Length {len(stream)} >>\nstream\n".encode("latin-1") + stream + b"\nendstream")
            objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {W:.0f} {H:.0f}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {len(objs)} 0 R >>")
            kids.append(len(objs))
        objs[1] = f"<< /Type /Pages /Kids [{' '.join(f'{k} 0 R' for k in kids)}] /Count {len(kids)} >>"
        out, offsets = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
        for i, o in enumerate(objs, 1):
            offsets.append(len(out))
            out += f"{i} 0 obj\n".encode() + (o if isinstance(o, bytes) else o.encode("latin-1")) + b"\nendobj\n"
        xref = len(out)
        out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode() + "".join(f"{o:010d} 00000 n \n" for o in offsets).encode()
        out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
        return bytes(out)


def _pdf_text(s):
    s = str(s).replace("\u2192", "->").replace("\u2190", "<-").replace("\u2264", "<=").replace("\u2265", ">=").replace("\u2026", "...")
    s = s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return s.encode("cp1252", "replace").decode("latin-1")


def render_pdf(meta, blocks):
    L = Pdf(meta.get("page_size", "Letter"), meta.get("orientation", "portrait"), meta.get("label", ""), f"{meta['title']} | {meta.get('organization', '')} | {meta['tool']}")
    L.y -= 60
    L.para(meta["title"], 24, "F2", "#1f5fae", gap=6)
    if meta.get("subtitle"):
        L.para(meta["subtitle"], 13, "F2", gap=6)
    L.para(f"{meta.get('organization', '')}", 11, gap=2)
    if meta.get("author"):
        L.para(f"Prepared by {meta['author']}", 10, gap=2)
    L.para(f"Generated {meta['generated']} by {meta['tool']}", 8.5, color="#5d6472", gap=14)
    toc = [b[2] for b in blocks if b[0] == "h" and b[1] == 1]
    if len(toc) > 1:
        L.para("Contents", 12, "F2")
        for i, t in enumerate(toc, 1):
            L.para(f"{i}. {t}", 9.5, gap=0)
    for bi, b in enumerate(blocks):
        k = b[0]
        if k == "h":
            size = {1: 16, 2: 12.5, 3: 10.5}.get(b[1], 10)
            if b[1] == 1:
                if L.ops:
                    L.new_page()
            else:                          # keep a heading with the start of what follows it
                nxt = blocks[bi + 1][0] if bi + 1 < len(blocks) else ""
                L.need(size + {"chart": 200, "heat": 150, "table": 70, "kv": 60}.get(nxt, 40))
            L.y -= 4
            L.para(b[2], size, "F2", "#1f5fae" if b[1] == 1 else "#17191d")
        elif k == "p":
            L.para(b[1], 9.5, "F1", "#5d6472" if b[2] == "muted" else "#17191d")
        elif k == "kv":
            L.table(["Item", "Value"], [[a, v] for a, v in b[1]], {"widths": [0.32, 0.68]}, 8)
        elif k == "table":
            L.table(b[1], b[2], b[3])
        elif k == "chart":
            L.chart(b[1])
        elif k == "heat":
            L.heat(b[1], b[2])
        elif k == "diagram":
            L.diagram(b[1]["title"], b[1].get("canvas"))
        elif k == "list":
            for x in b[1]:
                L.para("- " + str(x), 9, gap=0)
        elif k == "note":
            L.para(b[1], 9.5, "F2", "#1f5fae", gap=0)
            L.para(b[2], 9.5, fill="#eef3fb")
    return L.bytes()


# ── Office shared: charts (DrawingML) ─────────────────────────────────────────

def chart_xml(spec, refs=None):
    x = lambda t: html.escape(str(t), quote=False)
    kind = spec["type"]
    labels = spec["labels"]
    sers = []
    for j, s in enumerate(spec["series"]):
        col = (s.get("color") or CHART_COLORS[j % len(CHART_COLORS)]).lstrip("#")
        if refs:
            cat = (f'<c:cat><c:strRef><c:f>{x(refs["sheet"])}!{refs["cat"]}</c:f><c:strCache><c:ptCount val="{len(labels)}"/>' +
                   "".join(f'<c:pt idx="{i}"><c:v>{x(l)}</c:v></c:pt>' for i, l in enumerate(labels)) + "</c:strCache></c:strRef></c:cat>")
            val = (f'<c:val><c:numRef><c:f>{x(refs["sheet"])}!{refs["vals"][j]}</c:f><c:numCache><c:formatCode>General</c:formatCode><c:ptCount val="{len(labels)}"/>' +
                   "".join(f'<c:pt idx="{i}"><c:v>{v}</c:v></c:pt>' for i, v in enumerate(s["values"])) + "</c:numCache></c:numRef></c:val>")
        else:
            cat = (f'<c:cat><c:strLit><c:ptCount val="{len(labels)}"/>' + "".join(f'<c:pt idx="{i}"><c:v>{x(l)}</c:v></c:pt>' for i, l in enumerate(labels)) + "</c:strLit></c:cat>")
            val = (f'<c:val><c:numLit><c:formatCode>General</c:formatCode><c:ptCount val="{len(labels)}"/>' +
                   "".join(f'<c:pt idx="{i}"><c:v>{v}</c:v></c:pt>' for i, v in enumerate(s["values"])) + "</c:numLit></c:val>")
        sers.append(f'<c:ser><c:idx val="{j}"/><c:order val="{j}"/><c:tx><c:v>{x(s["name"])}</c:v></c:tx><c:spPr><a:solidFill><a:srgbClr val="{col}"/></a:solidFill></c:spPr>'
                    '<c:invertIfNegative val="0"/>' + cat + val + "</c:ser>")
    grouping = "stacked" if kind == "stacked" else "clustered"
    plot = (f'<c:barChart><c:barDir val="{"bar" if kind == "hbar" else "col"}"/><c:grouping val="{grouping}"/><c:varyColors val="0"/>{"".join(sers)}'
            f'<c:gapWidth val="60"/>{"<c:overlap val=" + chr(34) + "100" + chr(34) + "/>" if grouping == "stacked" else ""}<c:axId val="111"/><c:axId val="222"/></c:barChart>')
    cat_pos, val_pos = ("l", "b") if kind == "hbar" else ("b", "l")
    legend = '<c:legend><c:legendPos val="b"/><c:overlay val="0"/></c:legend>' if len(spec["series"]) > 1 else ""
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<c:roundedCorners val="0"/><c:chart><c:title><c:tx><c:rich><a:bodyPr/><a:p><a:pPr><a:defRPr sz="1200" b="1"/></a:pPr><a:r><a:rPr lang="en-US" sz="1200" b="1"/>'
            f'<a:t>{x(spec["title"])}</a:t></a:r></a:p></c:rich></c:tx><c:overlay val="0"/></c:title><c:autoTitleDeleted val="0"/><c:plotArea><c:layout/>{plot}'
            f'<c:catAx><c:axId val="111"/><c:scaling><c:orientation val="{"maxMin" if kind == "hbar" else "minMax"}"/></c:scaling><c:delete val="0"/><c:axPos val="{cat_pos}"/>'
            '<c:numFmt formatCode="General" sourceLinked="0"/><c:tickLblPos val="nextTo"/><c:crossAx val="222"/><c:crosses val="autoZero"/><c:auto val="1"/><c:lblAlgn val="ctr"/>'
            '<c:lblOffset val="100"/><c:noMultiLvlLbl val="0"/></c:catAx>'
            f'<c:valAx><c:axId val="222"/><c:scaling><c:orientation val="minMax"/></c:scaling><c:delete val="0"/><c:axPos val="{val_pos}"/><c:majorGridlines/>'
            '<c:numFmt formatCode="General" sourceLinked="0"/><c:tickLblPos val="nextTo"/><c:crossAx val="111"/><c:crosses val="autoZero"/><c:crossBetween val="between"/></c:valAx>'
            f'</c:plotArea>{legend}<c:plotVisOnly val="1"/><c:dispBlanksAs val="gap"/></c:chart></c:chartSpace>')


# ── Word ──────────────────────────────────────────────────────────────────────

EMU_PX = 9525


def _docx_diagram(canvas, max_cx, did):
    """A diagram as an editable Word drawing group: boxes are shapes with their text, links are shapes with arrowheads."""
    x = lambda t: html.escape(str(t), quote=False)
    cw, ch = canvas.w + 16, canvas.h + 16
    sc = min(1.0, max_cx / (cw * EMU_PX))
    E_ = lambda v: int(v * EMU_PX * sc)
    shapes = []
    sid = [did * 1000]

    def nid():
        sid[0] += 1
        return sid[0]

    def ln(stroke, sw, dash, arrow=False):
        if not stroke or stroke == "none":
            return "<a:ln><a:noFill/></a:ln>"
        return (f'<a:ln w="{max(3175, int(sw * 9525 * sc))}"><a:solidFill><a:srgbClr val="{stroke.lstrip("#")}"/></a:solidFill>' +
                ('<a:prstDash val="dash"/>' if dash else "") + ('<a:tailEnd type="triangle" w="med" len="med"/>' if arrow else "") + "</a:ln>")

    def para(t, sz_px, bold=False, color="17191d"):
        sz = max(8, int(round(sz_px * 0.75 * sc * 2)))
        return (f'<w:p><w:pPr><w:spacing w:before="0" w:after="0" w:line="240" w:lineRule="auto"/></w:pPr><w:r><w:rPr>{"<w:b/>" if bold else ""}'
                f'<w:color w:val="{color.lstrip("#")}"/><w:sz w:val="{sz}"/></w:rPr><w:t xml:space="preserve">{x(t)}</w:t></w:r></w:p>')
    for it in canvas.items:
        if it[0] == "box":
            _, bx, by, w, h, fill, stroke, sw, dash, _nid, title, lines, sub, size, weight, color, full = it
            body = "".join(para(t, size, weight == "bold", color) for t in lines) + (para(sub, size - 2, False, MUTED) if sub else "")
            shapes.append(f'<wps:wsp><wps:cNvPr id="{nid()}" name="Box"/><wps:cNvSpPr/><wps:spPr><a:xfrm><a:off x="{E_(bx)}" y="{E_(by)}"/><a:ext cx="{E_(w)}" cy="{E_(h)}"/></a:xfrm>'
                          f'<a:prstGeom prst="roundRect"><a:avLst><a:gd name="adj" fmla="val 10000"/></a:avLst></a:prstGeom><a:solidFill><a:srgbClr val="{(fill or "#ffffff").lstrip("#")}"/></a:solidFill>'
                          f'{ln(stroke, sw, dash)}</wps:spPr><wps:txbx><w:txbxContent>{body}</w:txbxContent></wps:txbx>'
                          f'<wps:bodyPr rot="0" vert="horz" wrap="square" lIns="{E_(6)}" tIns="{E_(2)}" rIns="{E_(4)}" bIns="{E_(2)}" anchor="ctr" anchorCtr="0"><a:noAutofit/></wps:bodyPr></wps:wsp>')
        elif it[0] == "path":
            _, d, stroke, sw, fill, dash, arrow = it
            pts = path_points(d)
            if len(pts) < 2:
                continue
            xs, ys = [p[0] for p in pts], [p[1] for p in pts]
            x0, y0 = min(xs), min(ys)
            w, h = max(1, max(xs) - x0), max(1, max(ys) - y0)
            segs = path_segments(d)
            cmds = []
            for sg in segs:
                if sg[0] == "M":
                    cmds.append(f'<a:moveTo><a:pt x="{E_(sg[1] - x0)}" y="{E_(sg[2] - y0)}"/></a:moveTo>')
                elif sg[0] == "L":
                    cmds.append(f'<a:lnTo><a:pt x="{E_(sg[1] - x0)}" y="{E_(sg[2] - y0)}"/></a:lnTo>')
                elif sg[0] == "C":
                    cmds.append("<a:cubicBezTo>" + "".join(f'<a:pt x="{E_(sg[i] - x0)}" y="{E_(sg[i + 1] - y0)}"/>' for i in (1, 3, 5)) + "</a:cubicBezTo>")
                elif sg[0] == "Z":
                    cmds.append("<a:close/>")
            fl = f'<a:solidFill><a:srgbClr val="{fill.lstrip("#")}"/></a:solidFill>' if fill and fill != "none" else "<a:noFill/>"
            shapes.append(f'<wps:wsp><wps:cNvPr id="{nid()}" name="Link"/><wps:cNvSpPr/><wps:spPr><a:xfrm><a:off x="{E_(x0)}" y="{E_(y0)}"/><a:ext cx="{E_(w)}" cy="{E_(h)}"/></a:xfrm>'
                          f'<a:custGeom><a:avLst/><a:gdLst/><a:ahLst/><a:cxnLst/><a:rect l="0" t="0" r="r" b="b"/><a:pathLst><a:path w="{E_(w)}" h="{E_(h)}">{"".join(cmds)}</a:path></a:pathLst></a:custGeom>'
                          f'{fl}{ln(stroke, sw, dash, arrow)}</wps:spPr><wps:bodyPr/></wps:wsp>')
        elif it[0] == "rect":
            _, rx_, ry, w, h, fill, stroke, sw, rr, dash, _nid, title = it
            if w >= canvas.w - 1 and h >= canvas.h - 1:
                continue
            shapes.append(f'<wps:wsp><wps:cNvPr id="{nid()}" name="Rect"/><wps:cNvSpPr/><wps:spPr><a:xfrm><a:off x="{E_(rx_)}" y="{E_(ry)}"/><a:ext cx="{E_(w)}" cy="{E_(h)}"/></a:xfrm>'
                          f'<a:prstGeom prst="rect"><a:avLst/></a:prstGeom><a:solidFill><a:srgbClr val="{(fill or "#ffffff").lstrip("#")}"/></a:solidFill>{ln(stroke, sw, dash)}</wps:spPr><wps:bodyPr/></wps:wsp>')
        elif it[0] == "circle":
            _, cx, cy, r, fill, stroke = it
            shapes.append(f'<wps:wsp><wps:cNvPr id="{nid()}" name="Dot"/><wps:cNvSpPr/><wps:spPr><a:xfrm><a:off x="{E_(cx - r)}" y="{E_(cy - r)}"/><a:ext cx="{E_(2 * r)}" cy="{E_(2 * r)}"/></a:xfrm>'
                          f'<a:prstGeom prst="ellipse"><a:avLst/></a:prstGeom><a:solidFill><a:srgbClr val="{fill.lstrip("#")}"/></a:solidFill><a:ln><a:noFill/></a:ln></wps:spPr><wps:bodyPr/></wps:wsp>')
        elif it[0] == "text":
            _, tx, ty, s, size, weight, anchor, fill = it
            tw = max(20, len(s) * size * 0.6)
            ox = tx - (tw / 2 if anchor == "middle" else tw if anchor == "end" else 0)
            shapes.append(f'<wps:wsp><wps:cNvPr id="{nid()}" name="Text"/><wps:cNvSpPr txBox="1"/><wps:spPr><a:xfrm><a:off x="{E_(ox)}" y="{E_(ty - size)}"/><a:ext cx="{E_(tw)}" cy="{E_(size * 1.5)}"/></a:xfrm>'
                          f'<a:prstGeom prst="rect"><a:avLst/></a:prstGeom><a:noFill/><a:ln><a:noFill/></a:ln></wps:spPr><wps:txbx><w:txbxContent>'
                          f'{para(s, size, weight == "bold", fill).replace("<w:pPr>", "<w:pPr><w:jc w:val=" + chr(34) + ("center" if anchor == "middle" else "right" if anchor == "end" else "left") + chr(34) + "/>", 1)}'
                          f'</w:txbxContent></wps:txbx><wps:bodyPr wrap="none" lIns="0" tIns="0" rIns="0" bIns="0"><a:noAutofit/></wps:bodyPr></wps:wsp>')
    CX, CY = E_(cw), E_(ch)
    return ('<w:p><w:r><mc:AlternateContent><mc:Choice Requires="wpg"><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0">'
            f'<wp:extent cx="{CX}" cy="{CY}"/><wp:docPr id="{did}" name="Diagram {did}"/><wp:cNvGraphicFramePr/>'
            '<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.microsoft.com/office/word/2010/wordprocessingGroup">'
            f'<wpg:wgp><wpg:cNvGrpSpPr/><wpg:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{CX}" cy="{CY}"/><a:chOff x="0" y="0"/><a:chExt cx="{CX}" cy="{CY}"/></a:xfrm></wpg:grpSpPr>'
            + "".join(shapes) + '</wpg:wgp></a:graphicData></a:graphic></wp:inline></w:drawing></mc:Choice></mc:AlternateContent></w:r></w:p>')


def render_docx(meta, blocks):
    def esc(t):
        return html.escape(_clean(t), quote=False)

    def runs(t, bold=False, color=None, size=None):
        rpr = ("<w:b/>" if bold else "") + (f'<w:color w:val="{color.lstrip("#")}"/>' if color else "") + (f'<w:sz w:val="{size}"/>' if size else "")
        parts = str(t).split("\n")
        return "".join(f'<w:r>{"<w:rPr>" + rpr + "</w:rPr>" if rpr else ""}<w:t xml:space="preserve">{esc(line)}</w:t></w:r>' + ("<w:r><w:br/></w:r>" if i < len(parts) - 1 else "")
                       for i, line in enumerate(parts))

    def p(t, style=None, bold=False, color=None, shade=None, size=None, jc=None):
        ppr = (f'<w:pStyle w:val="{style}"/>' if style else "") + (f'<w:shd w:val="clear" w:color="auto" w:fill="{shade}"/>' if shade else "") + (f'<w:jc w:val="{jc}"/>' if jc else "")
        return f'<w:p>{"<w:pPr>" + ppr + "</w:pPr>" if ppr else ""}{runs(t, bold, color, size)}</w:p>'

    def table(cols, rows, opts, fills=None, width_pct=5000):
        bc = set(opts.get("band_cols") or [])

        def cell(v, hdr, ci, ri):
            color = _band_color(v) if (not hdr and ci in bc) else None
            fill = fills[ri][ci] if fills and ri is not None and fills[ri][ci] else None
            shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{(fill or "#E8ECF2").lstrip("#")}"/>' if hdr or fill else ""
            return f'<w:tc><w:tcPr><w:tcW w:w="0" w:type="auto"/>{shd}</w:tcPr>{p(v, bold=hdr or bool(color) or bool(fill), color="#FFFFFF" if fill else color, size=17, jc="center" if fill else None)}</w:tc>'
        hdr = '<w:tr><w:trPr><w:tblHeader/></w:trPr>' + "".join(cell(c, True, i, None) for i, c in enumerate(cols)) + "</w:tr>"
        return ('<w:tbl><w:tblPr><w:tblStyle w:val="TableGrid"/>' + f'<w:tblW w:w="{width_pct}" w:type="pct"/><w:tblBorders>' +
                "".join(f'<w:{b} w:val="single" w:sz="4" w:space="0" w:color="B8BFCA"/>' for b in ("top", "left", "bottom", "right", "insideH", "insideV")) +
                '</w:tblBorders><w:tblCellMar><w:left w:w="60" w:type="dxa"/><w:right w:w="60" w:type="dxa"/></w:tblCellMar></w:tblPr>' + hdr +
                "".join("<w:tr><w:trPr><w:cantSplit/></w:trPr>" + "".join(cell(v, False, i, ri) for i, v in enumerate(list(r) + [""] * (len(cols) - len(r)))) + "</w:tr>" for ri, r in enumerate(rows)) + "</w:tbl>" + p(""))
    charts = []
    W, H = PAGE_SIZES.get(meta.get("page_size", "Letter"), PAGE_SIZES["Letter"])
    land = meta.get("orientation") == "landscape"
    pw, ph = (H, W) if land else (W, H)
    cx = int((pw - 108) / 72 * 914400)

    def chart_para(spec):
        charts.append(spec)
        n = len(charts)
        cy = max(int(cx * 0.45), (len(spec["labels"]) * 250000 + 900000) if spec["type"] == "hbar" else 0)
        return ('<w:p><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="%d" cy="%d"/><wp:docPr id="%d" name="Chart %d"/>'
                '<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/chart">'
                '<c:chart xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" r:id="rIdC%d"/></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>') % (cx, cy, n, n, n)
    lab = meta.get("label") or ""
    body = [p(""), p(""), p(meta["title"], "Title")]
    if meta.get("subtitle"):
        body.append(p(meta["subtitle"], "Subtitle"))
    body.append(p(meta.get("organization", ""), size=24))
    if meta.get("author"):
        body.append(p("Prepared by " + meta["author"]))
    body.append(p(f"Generated {meta['generated']} by {meta['tool']}", color="#5D6472"))
    toc = [b[2] for b in blocks if b[0] == "h" and b[1] == 1]
    if len(toc) > 1:
        body.append(p("Contents", "Heading1"))
        body += [p(f"{i}. {t}") for i, t in enumerate(toc, 1)]
    did = 100
    for b in blocks:
        k = b[0]
        if k == "h":
            body.append(('<w:p><w:r><w:br w:type="page"/></w:r></w:p>' if b[1] == 1 else "") + p(b[2], f"Heading{min(3, b[1])}"))
        elif k == "p":
            body.append(p(b[1], color="#5D6472" if b[2] == "muted" else None))
        elif k == "kv":
            body.append(table(["Item", "Value"], [[a, v] for a, v in b[1]], {}))
        elif k == "table":
            body.append(table(b[1], b[2], b[3]) if b[2] else p("(none)", color="#5D6472"))
        elif k == "chart":
            if b[1]["labels"]:
                body.append(chart_para(b[1]))
        elif k == "heat":
            rows = _heat_rows(b[1])
            fills = [[None] + [_heat_fill(int(r[0][0]), s) for s in range(1, 6)] for r in rows]
            body.append(p(b[2], bold=True))
            body.append(table(["Likelihood \\ Severity", "1", "2", "3", "4", "5"], rows, {}, fills, 2600))
        elif k == "diagram":
            if b[1].get("canvas") is not None:
                did += 1
                body.append(p(b[1]["title"], bold=True))
                body.append(_docx_diagram(b[1]["canvas"], cx, did))
        elif k == "list":
            body += [p("- " + str(v)) for v in b[1]]
        elif k == "note":
            body.append(p(b[1], bold=True, color="#1F5FAE", shade="EEF3FB"))
            body.append(p(b[2], shade="EEF3FB"))
    hdrftr = lambda tag: (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:{tag} xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                          + (f'<w:p><w:pPr><w:jc w:val="center"/></w:pPr>{runs(lab, True, "#1F5FAE")}</w:p>' if lab else "")
                          + ('<w:p><w:pPr><w:jc w:val="right"/></w:pPr>' + runs(meta["title"] + "   Page ", size=16) +
                             '<w:r><w:rPr><w:sz w:val="16"/></w:rPr><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:rPr><w:sz w:val="16"/></w:rPr><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r>'
                             '<w:r><w:rPr><w:sz w:val="16"/></w:rPr><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:rPr><w:sz w:val="16"/></w:rPr><w:t>1</w:t></w:r>'
                             '<w:r><w:rPr><w:sz w:val="16"/></w:rPr><w:fldChar w:fldCharType="end"/></w:r></w:p>' if tag == "ftr" else "") + f"</w:{tag}>")
    styles = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
              '<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/><w:sz w:val="21"/></w:rPr></w:rPrDefault>'
              '<w:pPrDefault><w:pPr><w:spacing w:after="80"/></w:pPr></w:pPrDefault></w:docDefaults>'
              '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>'
              '<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:rPr><w:b/><w:color w:val="1F5FAE"/><w:sz w:val="48"/></w:rPr></w:style>'
              '<w:style w:type="paragraph" w:styleId="Subtitle"><w:name w:val="Subtitle"/><w:rPr><w:b/><w:sz w:val="28"/></w:rPr></w:style>'
              '<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:pPr><w:keepNext/><w:spacing w:before="240" w:after="120"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:color w:val="1F5FAE"/><w:sz w:val="32"/></w:rPr></w:style>'
              '<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:pPr><w:keepNext/><w:spacing w:before="200" w:after="80"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:sz w:val="26"/></w:rPr></w:style>'
              '<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:pPr><w:keepNext/><w:spacing w:before="160" w:after="60"/><w:outlineLvl w:val="2"/></w:pPr><w:rPr><w:b/><w:sz w:val="22"/></w:rPr></w:style>'
              '<w:style w:type="table" w:styleId="TableGrid"><w:name w:val="Table Grid"/></w:style></w:styles>')
    sect = (f'<w:sectPr><w:headerReference w:type="default" r:id="rIdH"/><w:footerReference w:type="default" r:id="rIdF"/>'
            f'<w:pgSz w:w="{int(pw * 20)}" w:h="{int(ph * 20)}"{" w:orient=" + chr(34) + "landscape" + chr(34) if land else ""}/>'
            '<w:pgMar w:top="1080" w:right="1080" w:bottom="1080" w:left="1080" w:header="500" w:footer="500"/></w:sectPr>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
                   '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
                   '<Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>'
                   '<Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>'
                   '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>' +
                   "".join(f'<Override PartName="/word/charts/chart{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.drawingml.chart+xml"/>' for i in range(1, len(charts) + 1)) + "</Types>")
        z.writestr("_rels/.rels", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
                   '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>')
        z.writestr("docProps/core.xml", _core_props(meta))
        z.writestr("word/_rels/document.xml.rels", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
                   '<Relationship Id="rIdH" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header1.xml"/>'
                   '<Relationship Id="rIdF" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>' +
                   "".join(f'<Relationship Id="rIdC{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart" Target="charts/chart{i}.xml"/>' for i in range(1, len(charts) + 1)) + "</Relationships>")
        z.writestr("word/styles.xml", styles)
        z.writestr("word/header1.xml", hdrftr("hdr"))
        z.writestr("word/footer1.xml", hdrftr("ftr"))
        for i, spec in enumerate(charts, 1):
            z.writestr(f"word/charts/chart{i}.xml", chart_xml(spec))
        z.writestr("word/document.xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
                   'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
                   'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" '
                   'xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape" xmlns:wpg="http://schemas.microsoft.com/office/word/2010/wordprocessingGroup" '
                   'xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml" mc:Ignorable="w14">'
                   "<w:body>" + "".join(body) + sect + "</w:body></w:document>")
    return buf.getvalue()


def _core_props(meta):
    e = lambda t: html.escape(_clean(t), quote=False)
    now = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f'<dc:title>{e(meta["title"])}</dc:title><dc:creator>{e(meta.get("author") or APP)}</dc:creator><cp:keywords>{e(meta.get("label", ""))}</cp:keywords>'
            f'<dcterms:created xsi:type="dcterms:W3CDTF">{now}</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">{now}</dcterms:modified></cp:coreProperties>')


# ── Excel ─────────────────────────────────────────────────────────────────────

def _xl_col(n):
    s = ""
    while n:
        n, r = divmod(n - 1, 26)
        s = chr(65 + r) + s
    return s


def render_xlsx(meta, blocks):
    """Each table becomes a sheet (with a filter and frozen header); charts go on a Charts sheet as native Excel charts."""
    sheets = OrderedDict()
    sheets["Summary"] = (["Item", "Value"], [["Report", meta["title"]], ["Scope", meta.get("subtitle", "")], ["Organization", meta.get("organization", "")],
                                             ["Classification", meta.get("label", "")], ["Generated", meta["generated"]], ["Tool", meta["tool"]]])
    heading = "Table"
    used = set(sheets)

    def uniq(nm):
        base = re.sub(r"[\[\]\*\?/\\:]", " ", nm)[:28].strip() or "Table"
        nm, i = base, 2
        while nm in used:
            nm = f"{base[:25]} {i}"
            i += 1
        used.add(nm)
        return nm
    charts = []
    for b in blocks:
        if b[0] == "h":
            heading = b[2]
        elif b[0] == "table" and b[2]:
            sheets[uniq(b[3].get("sheet") or heading)] = (b[1], b[2])
        elif b[0] == "kv":
            sheets[uniq(heading)] = (["Item", "Value"], [[a, v] for a, v in b[1]])
        elif b[0] == "heat":
            sheets[uniq(b[2])] = (["Likelihood \\ Severity", "1", "2", "3", "4", "5"], _heat_rows(b[1]))
        elif b[0] == "chart" and b[1]["labels"]:
            charts.append(b[1])
    if charts:
        sheets["Charts"] = None
    names = list(sheets)

    def cell(ref, v, style=0):
        st = f' s="{style}"' if style else ""
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return f'<c r="{ref}"{st}><v>{v}</v></c>'
        t = _clean(v)
        if re.match(r"^-?\d+(\.\d+)?$", t) and len(t) < 15:
            return f'<c r="{ref}"{st}><v>{t}</v></c>'
        return f'<c r="{ref}" t="inlineStr"{st}><is><t xml:space="preserve">{html.escape(t[:32000], quote=False)}</t></is></c>'
    buf = io.BytesIO()
    chart_blocks = []
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                   '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
                   '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>' +
                   "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' for i in range(1, len(names) + 1)) +
                   ('<Override PartName="/xl/drawings/drawing1.xml" ContentType="application/vnd.openxmlformats-officedocument.drawing+xml"/>' if charts else "") +
                   "".join(f'<Override PartName="/xl/charts/chart{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.drawingml.chart+xml"/>' for i in range(1, len(charts) + 1)) + "</Types>")
        z.writestr("_rels/.rels", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
                   '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>')
        z.writestr("docProps/core.xml", _core_props(meta))
        z.writestr("xl/workbook.xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                   'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>' +
                   "".join(f'<sheet name="{html.escape(n)}" sheetId="{i}" r:id="rId{i}"/>' for i, n in enumerate(names, 1)) + "</sheets><definedNames>" +
                   "".join(f'<definedName name="_xlnm._FilterDatabase" localSheetId="{i - 1}" hidden="1">\'{html.escape(n)}\'!$A$1:${_xl_col(len(sheets[n][0]))}${max(1, len(sheets[n][1]) + 1)}</definedName>'
                           for i, n in enumerate(names, 1) if sheets[n]) + "</definedNames></workbook>")
        z.writestr("xl/_rels/workbook.xml.rels", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
                   "".join(f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>' for i in range(1, len(names) + 1)) +
                   f'<Relationship Id="rId{len(names) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>')
        z.writestr("xl/styles.xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                   '<fonts count="2"><font><sz val="10"/><name val="Calibri"/></font><font><b/><sz val="10"/><name val="Calibri"/></font></fonts>'
                   '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
                   '<fill><patternFill patternType="solid"><fgColor rgb="FFE8ECF2"/><bgColor indexed="64"/></patternFill></fill></fills>'
                   '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
                   '<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"><alignment vertical="top" wrapText="1"/></xf>'
                   '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"><alignment vertical="top" wrapText="1"/></xf>'
                   '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>'
                   '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>')
        for si, n in enumerate(names, 1):
            hdr = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                   'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">')
            if sheets[n] is None:
                xml = [hdr, '<sheetViews><sheetView workbookViewId="0"/></sheetViews><cols><col min="1" max="1" width="40" customWidth="1"/><col min="2" max="6" width="14" customWidth="1"/></cols><sheetData>']
                r = 1
                for c in charts:
                    start = r
                    xml.append(f'<row r="{r}">' + cell(f"A{r}", c["title"], 1) + "".join(cell(f"{_xl_col(j + 2)}{r}", s["name"], 1) for j, s in enumerate(c["series"])) + "</row>")
                    r += 1
                    for i, lab in enumerate(c["labels"]):
                        xml.append(f'<row r="{r}">' + cell(f"A{r}", str(lab)) + "".join(cell(f"{_xl_col(j + 2)}{r}", s["values"][i]) for j, s in enumerate(c["series"])) + "</row>")
                        r += 1
                    chart_blocks.append({"spec": c, "row": start, "refs": {"sheet": "'Charts'", "cat": f"$A${start + 1}:$A${r - 1}",
                                                                           "vals": [f"${_xl_col(j + 2)}${start + 1}:${_xl_col(j + 2)}${r - 1}" for j in range(len(c["series"]))]}})
                    r = max(r + 1, start + 22)
                xml.append('</sheetData><drawing r:id="rId1"/></worksheet>')
                z.writestr(f"xl/worksheets/sheet{si}.xml", "".join(xml))
                continue
            cols, rows = sheets[n]
            widths = [min(60, max(10, len(str(c)) + 2, *[min(60, max((len(x) for x in str(rw[i]).split("\n")), default=0) + 2) for rw in rows[:300] if i < len(rw)])) for i, c in enumerate(cols)]
            xml = [hdr, '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>' +
                   "".join(f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>' for i, w in enumerate(widths, 1)) + "</cols><sheetData>"]
            for ri, row in enumerate([cols] + [list(r) for r in rows], 1):
                xml.append(f'<row r="{ri}">' + "".join(cell(f"{_xl_col(ci)}{ri}", v, 1 if ri == 1 else 0) for ci, v in enumerate(row, 1)) + "</row>")
            xml.append(f'</sheetData><autoFilter ref="A1:{_xl_col(len(cols))}{max(1, len(rows) + 1)}"/></worksheet>')
            z.writestr(f"xl/worksheets/sheet{si}.xml", "".join(xml))
        if charts:
            mi = names.index("Charts") + 1
            z.writestr(f"xl/worksheets/_rels/sheet{mi}.xml.rels", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                       '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/drawing" Target="../drawings/drawing1.xml"/></Relationships>')
            anchors = []
            for i, cb in enumerate(chart_blocks, 1):
                r0 = cb["row"] - 1
                anchors.append(f'<xdr:twoCellAnchor><xdr:from><xdr:col>{len(cb["spec"]["series"]) + 2}</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>{r0}</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:from>'
                               f'<xdr:to><xdr:col>{len(cb["spec"]["series"]) + 11}</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>{r0 + 20}</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:to>'
                               f'<xdr:graphicFrame macro=""><xdr:nvGraphicFramePr><xdr:cNvPr id="{i + 1}" name="Chart {i}"/><xdr:cNvGraphicFramePr/></xdr:nvGraphicFramePr>'
                               '<xdr:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/></xdr:xfrm><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/chart">'
                               f'<c:chart xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" r:id="rId{i}"/></a:graphicData></a:graphic></xdr:graphicFrame><xdr:clientData/></xdr:twoCellAnchor>')
                z.writestr(f"xl/charts/chart{i}.xml", chart_xml(cb["spec"], cb["refs"]))
            z.writestr("xl/drawings/drawing1.xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" '
                       'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' + "".join(anchors) + "</xdr:wsDr>")
            z.writestr("xl/drawings/_rels/drawing1.xml.rels", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
                       "".join(f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart" Target="../charts/chart{i}.xml"/>' for i in range(1, len(chart_blocks) + 1)) + "</Relationships>")
    return buf.getvalue()


# ── draw.io ───────────────────────────────────────────────────────────────────

def _attach(canvas):
    """Map a path's end points to the boxes they touch (so draw.io edges connect to their shapes)."""
    boxes = [(i, it) for i, it in enumerate(canvas.items) if it[0] == "box"]

    def hit(pt):
        for i, it in boxes:
            x, y, w, h = it[1], it[2], it[3], it[4]
            if x - 4 <= pt[0] <= x + w + 4 and y - 4 <= pt[1] <= y + h + 4:
                return i
        return None
    return hit


def render_drawio(meta, blocks):
    e = lambda t: html.escape(_clean(t), quote=True)
    pages = []
    for b in blocks:
        if b[0] != "diagram" or b[1].get("canvas") is None:
            continue
        c = b[1]["canvas"]
        hit = _attach(c)
        cells = ['<mxCell id="0"/><mxCell id="1" parent="0"/>']
        for i, it in enumerate(c.items):
            if it[0] == "box":
                _, x, y, w, h, fill, stroke, sw, dash, nid, title, lines, sub, size, weight, color, full = it
                val = ("<b>" + e(full) + "</b>" if weight == "bold" else e(full)) + (f'<br><font style="font-size:{max(8, size - 3)}px" color="#5d6472">{e(sub)}</font>' if sub else "")
                style = (f"rounded=1;arcSize=10;whiteSpace=wrap;html=1;align=left;spacingLeft=6;fillColor={fill};strokeColor={stroke};strokeWidth={sw};fontSize={size - 1};"
                         f"fontColor={color};" + ("dashed=1;" if dash else ""))
                cells.append(f'<mxCell id="b{i}" value="{e(val)}" style="{style}" vertex="1" parent="1"><mxGeometry x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" as="geometry"/></mxCell>')
            elif it[0] == "path":
                _, d, stroke, sw, fill, dash, arrow = it
                pts = path_points(d, 6)
                if len(pts) < 2:
                    continue
                if fill and fill != "none":
                    xs, ys = [p[0] for p in pts], [p[1] for p in pts]
                    x0, y0, w, h = min(xs), min(ys), max(xs) - min(xs), max(ys) - min(ys)
                    if len(pts) == 5:
                        cells.append(f'<mxCell id="p{i}" value="" style="rhombus;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};" vertex="1" parent="1">'
                                     f'<mxGeometry x="{x0:.1f}" y="{y0:.1f}" width="{w:.1f}" height="{h:.1f}" as="geometry"/></mxCell>')
                    continue
                s_, t_ = hit(pts[0]), hit(pts[-1])
                style = (f"edgeStyle=none;curved=1;html=1;strokeColor={stroke};strokeWidth={sw};" + ("dashed=1;" if dash else "") +
                         ("endArrow=classic;" if arrow else "endArrow=none;") + "startArrow=none;")
                src = f' source="b{s_}"' if s_ is not None else ""
                tgt = f' target="b{t_}"' if t_ is not None and t_ != s_ else ""
                way = "".join(f'<mxPoint x="{p[0]:.1f}" y="{p[1]:.1f}"/>' for p in pts[1:-1])
                cells.append(f'<mxCell id="e{i}" value="" style="{style}" edge="1" parent="1"{src}{tgt}><mxGeometry relative="1" as="geometry">'
                             f'<mxPoint x="{pts[0][0]:.1f}" y="{pts[0][1]:.1f}" as="sourcePoint"/><mxPoint x="{pts[-1][0]:.1f}" y="{pts[-1][1]:.1f}" as="targetPoint"/>'
                             + (f'<Array as="points">{way}</Array>' if way else "") + "</mxGeometry></mxCell>")
            elif it[0] == "text":
                _, x, y, s, size, weight, anchor, fill = it
                w = max(30, len(s) * size * 0.6)
                ox = x - (w / 2 if anchor == "middle" else w if anchor == "end" else 0)
                cells.append(f'<mxCell id="t{i}" value="{e(s)}" style="text;html=1;align={"center" if anchor == "middle" else "right" if anchor == "end" else "left"};verticalAlign=middle;'
                             f'fontSize={size};fontColor={fill};{"fontStyle=1;" if weight == "bold" else ""}" vertex="1" parent="1"><mxGeometry x="{ox:.1f}" y="{y - size:.1f}" width="{w:.1f}" height="{size * 1.4:.1f}" as="geometry"/></mxCell>')
            elif it[0] == "rect":
                _, x, y, w, h, fill, stroke, sw, rx, dash, nid, title = it
                if w >= c.w - 1 and h >= c.h - 1:
                    continue
                cells.append(f'<mxCell id="r{i}" value="" style="rounded=1;fillColor={fill};strokeColor={stroke};{"dashed=1;" if dash else ""}" vertex="1" parent="1">'
                             f'<mxGeometry x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" as="geometry"/></mxCell>')
            elif it[0] == "circle":
                _, cx, cy, r, fill, stroke = it
                cells.append(f'<mxCell id="c{i}" value="" style="ellipse;fillColor={fill};strokeColor=none;" vertex="1" parent="1"><mxGeometry x="{cx - r:.1f}" y="{cy - r:.1f}" width="{2 * r}" height="{2 * r}" as="geometry"/></mxCell>')
        nm = b[1]["title"][:60]
        pages.append(f'<diagram id="d{len(pages) + 1}" name="{e(nm)}"><mxGraphModel dx="1200" dy="800" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" '
                     f'pageScale="1" pageWidth="{int(c.w + 40)}" pageHeight="{int(c.h + 40)}" math="0" shadow="0"><root>{"".join(cells)}</root></mxGraphModel></diagram>')
    return (f'<mxfile host="{e(APP)}" agent="{e(APP)} {VERSION}" version="24.0.0" type="device">' + "".join(pages) + "</mxfile>").encode("utf-8")


# ── Visio ─────────────────────────────────────────────────────────────────────

def render_vsdx(meta, blocks):
    """Each diagram becomes a Visio page: boxes are rectangle shapes with their text; links are line shapes with arrowheads."""
    e = lambda t: html.escape(_clean(t), quote=False)
    PX = 96.0
    diagrams = [b[1] for b in blocks if b[0] == "diagram" and b[1].get("canvas") is not None]
    page_xml = []
    for dg in diagrams:
        c = dg["canvas"]
        W, H = (c.w + 20) / PX, (c.h + 20) / PX
        shapes = []
        sid = [0]

        def nid():
            sid[0] += 1
            return sid[0]

        def cells(d):
            return "".join(f'<Cell N="{k}" V="{v}"/>' if not isinstance(v, tuple) else f'<Cell N="{k}" V="{v[0]}" U="{v[1]}"/>' for k, v in d.items())
        for it in c.items:
            if it[0] == "box":
                _, x, y, w, h, fill, stroke, sw, dash, _n, title, lines, sub, size, weight, color, full = it
                pw, ph_ = w / PX, h / PX
                cx, cy = (x + w / 2) / PX, H - (y + h / 2) / PX
                txt = e(full) + ("\n" + e(sub) if sub else "")
                shapes.append(f'<Shape ID="{nid()}" Type="Shape" LineStyle="0" FillStyle="0" TextStyle="0">' +
                              cells({"PinX": f"{cx:.4f}", "PinY": f"{cy:.4f}", "Width": f"{pw:.4f}", "Height": f"{ph_:.4f}", "LocPinX": f"{pw / 2:.4f}", "LocPinY": f"{ph_ / 2:.4f}",
                                     "LineWeight": (f"{sw / 96:.4f}", "PT"), "LineColor": stroke, "LinePattern": "2" if dash else "1", "FillForegnd": fill or "#FFFFFF",
                                     "FillPattern": "1", "Rounding": "0.06", "VerticalAlign": "1", "LeftMargin": ("0.06", "PT"), "RightMargin": ("0.04", "PT")}) +
                              f'<Section N="Character"><Row IX="0"><Cell N="Size" V="{size * 0.75 / 72:.4f}" U="PT"/><Cell N="Color" V="{color}"/><Cell N="Style" V="{1 if weight == "bold" else 0}"/></Row></Section>'
                              '<Section N="Paragraph"><Row IX="0"><Cell N="HorzAlign" V="0"/></Row></Section>'
                              '<Section N="Geometry" IX="0"><Cell N="NoFill" V="0"/><Cell N="NoLine" V="0"/>'
                              f'<Row T="MoveTo" IX="1"><Cell N="X" V="0" F="Width*0"/><Cell N="Y" V="0" F="Height*0"/></Row>'
                              f'<Row T="LineTo" IX="2"><Cell N="X" V="{pw:.4f}" F="Width*1"/><Cell N="Y" V="0" F="Height*0"/></Row>'
                              f'<Row T="LineTo" IX="3"><Cell N="X" V="{pw:.4f}" F="Width*1"/><Cell N="Y" V="{ph_:.4f}" F="Height*1"/></Row>'
                              f'<Row T="LineTo" IX="4"><Cell N="X" V="0" F="Width*0"/><Cell N="Y" V="{ph_:.4f}" F="Height*1"/></Row>'
                              f'<Row T="LineTo" IX="5"><Cell N="X" V="0" F="Geometry1.X1"/><Cell N="Y" V="0" F="Geometry1.Y1"/></Row></Section>'
                              f'<Text>{txt}</Text></Shape>')
            elif it[0] == "path":
                _, d, stroke, sw, fill, dash, arrow = it
                pts = path_points(d, 10)
                if len(pts) < 2:
                    continue
                xs, ys = [p[0] for p in pts], [p[1] for p in pts]
                x0, y0, x1, y1 = min(xs), min(ys), max(xs), max(ys)
                pw, ph_ = max(0.01, (x1 - x0) / PX), max(0.01, (y1 - y0) / PX)
                rows = "".join(f'<Row T="{"MoveTo" if k == 0 else "LineTo"}" IX="{k + 1}"><Cell N="X" V="{(p[0] - x0) / PX:.4f}"/><Cell N="Y" V="{(y1 - p[1]) / PX:.4f}"/></Row>' for k, p in enumerate(pts))
                filled = fill and fill != "none"
                shapes.append(f'<Shape ID="{nid()}" Type="Shape" LineStyle="0" FillStyle="0" TextStyle="0">' +
                              cells({"PinX": f"{(x0 + x1) / 2 / PX:.4f}", "PinY": f"{H - (y0 + y1) / 2 / PX:.4f}", "Width": f"{pw:.4f}", "Height": f"{ph_:.4f}",
                                     "LocPinX": f"{pw / 2:.4f}", "LocPinY": f"{ph_ / 2:.4f}", "LineWeight": (f"{sw / 96:.4f}", "PT"), "LineColor": stroke,
                                     "LinePattern": "2" if dash else "1", "EndArrow": "13" if arrow else "0", "FillForegnd": fill if filled else "#FFFFFF", "FillPattern": "1" if filled else "0"}) +
                              f'<Section N="Geometry" IX="0"><Cell N="NoFill" V="{0 if filled else 1}"/><Cell N="NoLine" V="0"/>{rows}</Section></Shape>')
            elif it[0] in ("rect", "circle"):
                if it[0] == "rect":
                    _, x, y, w, h, fill, stroke, sw, rx, dash, _n, title = it
                    if w >= c.w - 1 and h >= c.h - 1:
                        continue
                else:
                    _, cx_, cy_, r_, fill, stroke = it
                    x, y, w, h, sw, dash = cx_ - r_, cy_ - r_, 2 * r_, 2 * r_, 1, None
                pw, ph_ = w / PX, h / PX
                shapes.append(f'<Shape ID="{nid()}" Type="Shape" LineStyle="0" FillStyle="0" TextStyle="0">' +
                              cells({"PinX": f"{(x + w / 2) / PX:.4f}", "PinY": f"{H - (y + h / 2) / PX:.4f}", "Width": f"{pw:.4f}", "Height": f"{ph_:.4f}", "LocPinX": f"{pw / 2:.4f}",
                                     "LocPinY": f"{ph_ / 2:.4f}", "LineWeight": (f"{sw / 96:.4f}", "PT"), "LineColor": stroke if stroke and stroke != "none" else "#FFFFFF",
                                     "LinePattern": "0" if not stroke or stroke == "none" else ("2" if dash else "1"), "FillForegnd": fill or "#FFFFFF", "FillPattern": "1"}) +
                              '<Section N="Geometry" IX="0"><Cell N="NoFill" V="0"/><Cell N="NoLine" V="0"/>'
                              f'<Row T="MoveTo" IX="1"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row><Row T="LineTo" IX="2"><Cell N="X" V="{pw:.4f}"/><Cell N="Y" V="0"/></Row>'
                              f'<Row T="LineTo" IX="3"><Cell N="X" V="{pw:.4f}"/><Cell N="Y" V="{ph_:.4f}"/></Row><Row T="LineTo" IX="4"><Cell N="X" V="0"/><Cell N="Y" V="{ph_:.4f}"/></Row>'
                              '<Row T="LineTo" IX="5"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row></Section></Shape>')
            elif it[0] == "text":
                _, x, y, s, size, weight, anchor, fill = it
                w = max(0.3, len(s) * size * 0.58 / PX)
                cx = x / PX + (0 if anchor == "middle" else -w / 2 if anchor == "end" else w / 2)
                shapes.append(f'<Shape ID="{nid()}" Type="Shape" LineStyle="0" FillStyle="0" TextStyle="0">' +
                              cells({"PinX": f"{cx:.4f}", "PinY": f"{H - (y - size * 0.35) / PX:.4f}", "Width": f"{w:.4f}", "Height": f"{size * 1.4 / PX:.4f}", "LocPinX": f"{w / 2:.4f}",
                                     "LocPinY": f"{size * 0.7 / PX:.4f}", "LinePattern": "0", "FillPattern": "0"}) +
                              f'<Section N="Character"><Row IX="0"><Cell N="Size" V="{size * 0.75 / 72:.4f}" U="PT"/><Cell N="Color" V="{fill}"/><Cell N="Style" V="{1 if weight == "bold" else 0}"/></Row></Section>'
                              f'<Section N="Paragraph"><Row IX="0"><Cell N="HorzAlign" V="{1 if anchor == "middle" else 2 if anchor == "end" else 0}"/></Row></Section><Text>{e(s)}</Text></Shape>')
        page_xml.append((dg["title"][:60], W, H, '<?xml version="1.0" encoding="utf-8"?><PageContents xmlns="http://schemas.microsoft.com/office/visio/2012/main" '
                         'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xml:space="preserve"><Shapes>' + "".join(shapes) + "</Shapes></PageContents>"))
    if not page_xml:
        page_xml.append(("Page-1", 8.5, 11, '<?xml version="1.0" encoding="utf-8"?><PageContents xmlns="http://schemas.microsoft.com/office/visio/2012/main" xml:space="preserve"/>'))
    V = "http://schemas.microsoft.com/office/visio/2012/main"
    R_ = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="utf-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/visio/document.xml" ContentType="application/vnd.ms-visio.drawing.main+xml"/>'
                   '<Override PartName="/visio/pages/pages.xml" ContentType="application/vnd.ms-visio.pages+xml"/>' +
                   "".join(f'<Override PartName="/visio/pages/page{i}.xml" ContentType="application/vnd.ms-visio.page+xml"/>' for i in range(1, len(page_xml) + 1)) +
                   '<Override PartName="/visio/windows.xml" ContentType="application/vnd.ms-visio.windows+xml"/>'
                   '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
                   '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/></Types>')
        z.writestr("_rels/.rels", '<?xml version="1.0" encoding="utf-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/document" Target="visio/document.xml"/>'
                   '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
                   '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/></Relationships>')
        z.writestr("docProps/core.xml", _core_props(meta))
        z.writestr("docProps/app.xml", '<?xml version="1.0" encoding="utf-8"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
                   f'<Application>{e(APP)}</Application><Template/></Properties>')
        z.writestr("visio/_rels/document.xml.rels", '<?xml version="1.0" encoding="utf-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/pages" Target="pages/pages.xml"/>'
                   '<Relationship Id="rId2" Type="http://schemas.microsoft.com/visio/2010/relationships/windows" Target="windows.xml"/></Relationships>')
        z.writestr("visio/document.xml", f'<?xml version="1.0" encoding="utf-8"?><VisioDocument xmlns="{V}" xmlns:r="{R_}" xml:space="preserve">'
                   '<DocumentSettings TopPage="0" DefaultTextStyle="0" DefaultLineStyle="0" DefaultFillStyle="0" DefaultGuideStyle="0"/>'
                   '<Colors><ColorEntry IX="0" RGB="#000000"/><ColorEntry IX="1" RGB="#FFFFFF"/></Colors>'
                   '<FaceNames><FaceName NameU="Calibri" UnicodeRanges="-536859905 -1073732485 9 0" CharSets="536871423 0" Panose="2 15 5 2 2 2 4 3 2 4" Flags="325"/></FaceNames>'
                   '<StyleSheets><StyleSheet ID="0" NameU="No Style" Name="No Style">'
                   '<Cell N="EnableLineProps" V="1"/><Cell N="EnableFillProps" V="1"/><Cell N="EnableTextProps" V="1"/><Cell N="HideForApply" V="0"/>'
                   '<Cell N="LineWeight" V="0.01041666666666667" U="PT"/><Cell N="LineColor" V="0"/><Cell N="LinePattern" V="1"/><Cell N="Rounding" V="0"/><Cell N="EndArrowSize" V="2"/>'
                   '<Cell N="BeginArrow" V="0"/><Cell N="EndArrow" V="0"/><Cell N="LineCap" V="0"/><Cell N="BeginArrowSize" V="2"/><Cell N="LineColorTrans" V="0"/>'
                   '<Cell N="FillForegnd" V="1"/><Cell N="FillBkgnd" V="0"/><Cell N="FillPattern" V="1"/><Cell N="ShdwForegnd" V="0"/><Cell N="ShdwPattern" V="0"/>'
                   '<Cell N="FillForegndTrans" V="0"/><Cell N="FillBkgndTrans" V="0"/><Cell N="ShdwForegndTrans" V="0"/><Cell N="ShapeShdwType" V="0"/>'
                   '<Cell N="LeftMargin" V="0.05555555555555555" U="PT"/><Cell N="RightMargin" V="0.05555555555555555" U="PT"/><Cell N="TopMargin" V="0.05555555555555555" U="PT"/>'
                   '<Cell N="BottomMargin" V="0.05555555555555555" U="PT"/><Cell N="VerticalAlign" V="1"/><Cell N="TextBkgnd" V="0"/>'
                   '<Section N="Character"><Row IX="0"><Cell N="Font" V="Calibri"/><Cell N="Color" V="0"/><Cell N="Style" V="0"/><Cell N="Size" V="0.1111111111111111" U="PT"/></Row></Section>'
                   '<Section N="Paragraph"><Row IX="0"><Cell N="HorzAlign" V="1"/></Row></Section></StyleSheet></StyleSheets></VisioDocument>')
        z.writestr("visio/windows.xml", f'<?xml version="1.0" encoding="utf-8"?><Windows xmlns="{V}" xmlns:r="{R_}" ClientWidth="1600" ClientHeight="900">'
                   '<Window ID="0" WindowType="Drawing" WindowState="1073741824" WindowLeft="0" WindowTop="0" WindowWidth="1600" WindowHeight="900" ContainerType="Page" Page="0" ViewScale="-1" ViewCenterX="0" ViewCenterY="0">'
                   '<ShowRulers>1</ShowRulers><ShowGrid>1</ShowGrid><ShowPageBreaks>0</ShowPageBreaks><ShowGuides>1</ShowGuides><ShowConnectionPoints>1</ShowConnectionPoints><GlueSettings>9</GlueSettings>'
                   '<SnapSettings>65847</SnapSettings><SnapExtensions>34</SnapExtensions><SnapAngles/><DynamicGridEnabled>1</DynamicGridEnabled><TabSplitterPos>0.5</TabSplitterPos></Window></Windows>')
        z.writestr("visio/pages/pages.xml", f'<?xml version="1.0" encoding="utf-8"?><Pages xmlns="{V}" xmlns:r="{R_}" xml:space="preserve">' +
                   "".join(f'<Page ID="{i - 1}" NameU="{e(t)}" Name="{e(t)}" ViewScale="-1" ViewCenterX="{W / 2:.3f}" ViewCenterY="{H / 2:.3f}"><PageSheet LineStyle="0" FillStyle="0" TextStyle="0">'
                           f'<Cell N="PageWidth" V="{W:.4f}"/><Cell N="PageHeight" V="{H:.4f}"/><Cell N="ShdwOffsetX" V="0.125"/><Cell N="ShdwOffsetY" V="-0.125"/>'
                           '<Cell N="PageScale" V="1" U="IN_F"/><Cell N="DrawingScale" V="1" U="IN_F"/><Cell N="DrawingSizeType" V="0"/><Cell N="DrawingScaleType" V="0"/>'
                           f'<Cell N="InhibitSnap" V="0"/><Cell N="PageLockReplace" V="0" U="BOOL"/><Cell N="PrintPageOrientation" V="{2 if W > H else 1}"/></PageSheet><Rel r:id="rId{i}"/></Page>'
                           for i, (t, W, H, _x) in enumerate(page_xml, 1)) + "</Pages>")
        z.writestr("visio/pages/_rels/pages.xml.rels", '<?xml version="1.0" encoding="utf-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
                   "".join(f'<Relationship Id="rId{i}" Type="http://schemas.microsoft.com/visio/2010/relationships/page" Target="page{i}.xml"/>' for i in range(1, len(page_xml) + 1)) + "</Relationships>")
        for i, (_t, _w, _h, x) in enumerate(page_xml, 1):
            z.writestr(f"visio/pages/page{i}.xml", x)
    return buf.getvalue()


WRITERS = {"html": (render_html, "text/html"), "pdf": (render_pdf, "application/pdf"),
           "docx": (render_docx, "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
           "xlsx": (render_xlsx, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
           "vsdx": (render_vsdx, "application/vnd.ms-visio.drawing"), "drawio": (render_drawio, "application/xml")}

# ===============================================================================
# SECTION 7c: EXPORTS - generate files, protect them, recipients, decrypt
#   Everything is in the one OTRiskGRC database: generated files (exports table, per project) leave it only when
#   downloaded; report templates shared by every project and recipients' public keys are in it too.
#   Protection: AES-256-GCM with a password or passphrase and/or recipient public keys
#   (ML-KEM-768 + X25519 hybrid), plus an optional recovery key. Same file format as the protected database.
# ===============================================================================

EXPORTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS exports (project TEXT NOT NULL, id TEXT PRIMARY KEY, name TEXT NOT NULL, format TEXT, size INTEGER, protected INTEGER, label TEXT,
    created TEXT, data BLOB);
CREATE TABLE IF NOT EXISTS templates (name TEXT PRIMARY KEY, data TEXT NOT NULL, updated TEXT);
CREATE TABLE IF NOT EXISTS recipients (kid TEXT PRIMARY KEY, name TEXT NOT NULL, organization TEXT, public TEXT NOT NULL, added TEXT);
"""
SCHEMA += EXPORTS_SCHEMA
PROJECT_TABLES.append("exports")
PROTECTED_EXT = ".otrgenc"
KEY_EXT, PUB_EXT = ".otrgkey", ".otrgpub"


# -- exports: generated files are kept in the project database and leave it only when downloaded

def list_exports(store):
    with store.lock:
        rows = store.db.execute("SELECT id, name, format, size, protected, created FROM exports WHERE project=? ORDER BY created DESC, name", (store.pid,)).fetchall()
    return [{"id": r["id"], "name": r["name"], "format": r["format"], "size": r["size"], "protected": bool(r["protected"]),
             "modified": (r["created"] or "").replace("T", " ")[:16]} for r in rows]


def export_data(store, eid):
    with store.lock:
        r = store.db.execute("SELECT name, data FROM exports WHERE project=? AND id=?", (store.pid, str(eid or ""))).fetchone()
    if not r:
        raise ValueError("that export is not in this project")
    return r["name"], bytes(r["data"])


def delete_export(store, eid):
    with store.lock:
        r = store.db.execute("SELECT name FROM exports WHERE project=? AND id=?", (store.pid, str(eid or ""))).fetchone()
        if not r:
            raise ValueError("that export is not in this project")
        store.db.execute("DELETE FROM exports WHERE project=? AND id=?", (store.pid, eid))
        store.audit("export", "deleted " + r["name"])
        store.save()


# -- recipients (public keys only; a private key never stays in the application folder)

def recipients(database):
    rows = database.db.execute("SELECT * FROM recipients ORDER BY name").fetchall()
    out = []
    for r in rows:
        try:
            pub = json.loads(r["public"])
        except ValueError:
            continue
        if _valid_pub(pub):
            out.append({"name": r["name"], "organization": r["organization"] or "", "kid": r["kid"], "public": pub, "added": r["added"] or ""})
    return out


def _valid_pub(pub):
    try:
        if not isinstance(pub, dict) or pub.get("alg") != "ML-KEM-768+X25519":
            return False
        return len(base64.b64decode(pub["mlkem"])) == 1184 and len(base64.b64decode(pub["x25519"])) == 32 and \
            pub.get("kid") == hashlib.sha256((pub["mlkem"] + pub["x25519"]).encode()).hexdigest()[:16]
    except (KeyError, ValueError, TypeError):
        return False


def add_recipient(database, name, org, pub):
    if isinstance(pub, str):
        try:
            pub = json.loads(pub)
        except ValueError:
            raise ValueError("that is not an OTRiskGRC public key file")
    if isinstance(pub, dict) and "public" in pub and "alg" not in pub:
        name, org, pub = name or pub.get("name", ""), org or pub.get("organization", ""), pub["public"]
    pub = {k: pub.get(k) for k in ("alg", "mlkem", "x25519", "kid")} if isinstance(pub, dict) else None
    if not _valid_pub(pub):
        raise ValueError("that is not a valid ML-KEM-768 + X25519 public key")
    name = clean_text(name, 80)
    if not name:
        raise ValueError("name the recipient")
    rec = {"name": name, "organization": clean_text(org, 120), "kid": pub["kid"], "public": pub, "added": now_iso()}
    with database.lock:
        database.db.execute("INSERT OR REPLACE INTO recipients VALUES (?,?,?,?,?)", (rec["kid"], rec["name"], rec["organization"], json.dumps(pub), rec["added"]))
        database.audit_app("recipient", "added " + rec["kid"])
    return rec


def remove_recipient(database, kid):
    with database.lock:
        database.db.execute("DELETE FROM recipients WHERE kid=?", (str(kid or ""),))
        database.audit_app("recipient", "removed " + str(kid or ""))


def public_key_file(rec):
    return json.dumps({"app": APP, "type": "public key", "name": rec["name"], "organization": rec.get("organization", ""), "public": rec["public"]}, indent=1).encode()


def generate_key_pair(name, org, secret, kind="password"):
    """A new key pair. The private key comes back once, as a file protected with the owner's password (and a recovery key)."""
    name = clean_text(name, 80)
    if not name:
        raise ValueError("name the key owner")
    check_secret_strength(kind, secret)
    pub, priv = hybrid_keypair()
    body = json.dumps({"app": APP, "type": "private key", "name": name, "organization": clean_text(org, 120), "private": priv}).encode()
    blob, rec_key = protect_bytes(body, {kind: secret}, None, True, "", name + KEY_EXT)
    return {"public": pub, "private_file": blob, "recovery_key": rec_key, "name": name, "organization": clean_text(org, 120)}


def load_private_key(blob, secret=None, kind=None, recovery_key=None):
    d = json.loads(unprotect_bytes(blob, secret=secret, kind=kind, recovery_key=recovery_key))
    if d.get("type") != "private key" or "private" not in d:
        raise ValueError("that is not an OTRiskGRC private key file")
    return d["private"]


# -- generate

FILE_EXT = {"html": "html", "pdf": "pdf", "docx": "docx", "xlsx": "xlsx", "vsdx": "vsdx", "drawio": "drawio"}


def generate_exports(store, cfg, protect=None):
    """Build the report (or diagram pack) once and write it in each chosen format. Returns the files written."""
    cfg = dict(cfg)
    kind = "diagrams" if cfg.get("kind") == "diagrams" else "report"
    meta, blocks = (build_diagram_pack if kind == "diagrams" else build_report)(store, cfg)
    t = clean_template(dict(cfg, name=cfg.get("name") or "export", kind=kind))
    formats = t["formats"]
    if kind == "diagrams":
        formats = [f for f in formats if f in ("html", "pdf", "docx", "vsdx", "drawio")] or ["pdf"]
    elif not any(b[0] == "diagram" for b in blocks):
        formats = [f for f in formats if f not in ("vsdx", "drawio")] or ["html"]
    protect = protect or {}
    pw = protect.get("secret") or ""
    pkind = protect.get("kind") or "password"
    kids = set(protect.get("recipients") or [])
    recs = [r["public"] for r in recipients(store.database) if r["kid"] in kids] if kids else []
    if kids and len(recs) != len(kids):
        raise ValueError("a chosen recipient is no longer in the recipients list")
    protected = bool(pw or recs)
    file_key = slots = rec_text = None
    if protected:
        file_key = os.urandom(32)
        slots, rec_text = make_slots(file_key, {pkind: pw} if pw else {}, recs, bool(protect.get("recovery", True)))
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M")
    base = safe_filename(meta["title"])[:80] + "_" + safe_filename(meta["subtitle"].split(" / ")[-1] if meta["subtitle"] else "")[:40] + "_" + stamp
    base = re.sub(r"_+", "_", base).strip("_")
    out = []
    for f in formats:
        data = WRITERS[f][0](meta, blocks)
        name = f"{base}.{FILE_EXT[f]}"
        if protected:
            data = seal(file_key, slots, data, meta.get("label", ""), name)
            name += PROTECTED_EXT
        eid = new_id("exp")
        with store.lock:
            store.db.execute("INSERT INTO exports VALUES (?,?,?,?,?,?,?,?,?)", (store.pid, eid, name, f, len(data), int(protected), meta.get("label", ""), now_iso(), sqlite3.Binary(data)))
        out.append({"id": eid, "name": name, "format": f, "size": len(data), "protected": protected})
    store.save()
    store.audit("export", json.dumps({"title": meta["title"], "formats": formats, "protected": protected, "recipients": sorted(kids)}))
    return {"files": out, "recovery_key": rec_text, "title": meta["title"], "skipped": [f for f in t["formats"] if f not in formats]}


def preview_html(store, cfg):
    kind = "diagrams" if cfg.get("kind") == "diagrams" else "report"
    meta, blocks = (build_diagram_pack if kind == "diagrams" else build_report)(store, cfg)
    return render_html(meta, blocks).decode("utf-8")


def decrypt_upload(blob, secret=None, kind=None, recovery_key=None, key_blob=None, key_secret=None, key_recovery=None):
    hdr = protected_header(blob)
    if hdr is None:
        raise ValueError("that is not an OTRiskGRC protected file")
    priv = load_private_key(key_blob, key_secret or None, None, key_recovery or None) if key_blob else None
    data = unprotect_bytes(blob, secret=secret or None, kind=kind or None, recovery_key=recovery_key or None, private_key=priv)
    return {"name": hdr.get("name") or "decrypted", "label": hdr.get("label", ""), "data": data}

# ===============================================================================
# SECTION 9: START-UP
# ===============================================================================

def main(argv=None):
    ap = argparse.ArgumentParser(prog="OTRiskGRC.py", description=f"{APP} {VERSION}: ICS/OT/IoT cyber-physical GRC risk assessment. "
                                 "Never connects to or scans any system; the interface is a local web page on 127.0.0.1.")
    ap.add_argument("--port", type=int, default=8780, help="first local port to try (default 8780)")
    ap.add_argument("--no-browser", action="store_true", help="do not open the browser; print the link instead")
    ap.add_argument("--folder", default=APP_DIR, help="folder holding the OTRiskGRC database (default: the application folder)")
    ap.add_argument("--version", action="version", version=f"{APP} {VERSION}")
    a = ap.parse_args(argv)
    if sys.version_info < (3, 8):
        print("OTRiskGRC needs Python 3.8 or later. Install the latest Python from python.org.")
        return 1
    app = App(os.path.abspath(a.folder), a.port)
    Handler.app = app
    srv = start_server(app, a.port)
    url = f"http://127.0.0.1:{app.port}/?token={app.token}"
    print(f"\n  {APP} {VERSION} is running. Open this link if your browser did not open:\n  {url}\n")
    print("  Keep this window open while you use OTRiskGRC. Press Ctrl+C or close the window to stop.\n")
    if not a.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    def _stop(*_):
        raise KeyboardInterrupt
    for name in ("SIGTERM", "SIGHUP", "SIGBREAK"):    # closing the launcher window or a shutdown still saves the database
        if hasattr(signal, name):
            try:
                signal.signal(getattr(signal, name), _stop)
            except (ValueError, OSError):
                pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if app.database:
            app.database.close()
        srv.server_close()
    print(f"  {APP} has stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

