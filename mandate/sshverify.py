"""In-process SSHSIG verification: the signature decides, not a subprocess exit code.

`ssh-keygen -Y verify` returns 0 for an authorized signer, and `sign.verify` used to trust that exit code.
A binary earlier in `PATH` that exits 0 turns every signature into a valid one, and during signing the same
binary can read the private key it is handed (reproduced 2026-12-01 with a fake `ssh-keygen`).

The data does not need the binary: an SSHSIG blob carries the key, the namespace and the Ed25519 signature, and
the signed bytes are derived from the payload. This module verifies that in process with `hashlib` only
(RFC 8032 §6 reference arithmetic, public data, so no secret-dependent branches). The subprocess is still used
for policy checks (validity windows, revocation lists) in `sign`, but a forged signature cannot pass this step.
"""
from __future__ import annotations

import base64
import hashlib
import struct

_P = 2 ** 255 - 19
_D = -121665 * pow(121666, _P - 2, _P) % _P
_Q = 2 ** 252 + 27742317777372353535851937790883648493
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _add(P, Q):
    a = (P[1] - P[0]) * (Q[1] - Q[0]) % _P
    b = (P[1] + P[0]) * (Q[1] + Q[0]) % _P
    c = 2 * P[3] * Q[3] * _D % _P
    d = 2 * P[2] * Q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f, g * h, f * g, e * h)


def _mul(s: int, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _eq(P, Q) -> bool:
    return (P[0] * Q[2] - Q[0] * P[2]) % _P == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _P == 0


def _recover_x(y: int, sign: int):
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1)
    if x2 == 0:
        return 0 if not sign else None
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_GY = 4 * _inv(5) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _decompress(s: bytes):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """True only for a valid signature over `msg` by `pub`."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    A = _decompress(pub)
    R = _decompress(sig[:32])
    if not A or not R:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _Q:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _Q
    return _eq(_mul(s, _G), _add(R, _mul(h, A)))


class _Reader:
    def __init__(self, blob: bytes):
        self.blob, self.i = blob, 0

    def u32(self) -> int:
        n = struct.unpack(">I", self.blob[self.i:self.i + 4])[0]
        self.i += 4
        return n

    def string(self) -> bytes:
        n = self.u32()
        out = self.blob[self.i:self.i + n]
        self.i += n
        return out


def _armor_bytes(armored: str) -> bytes:
    body = armored.split("-----BEGIN SSH SIGNATURE-----")[1]
    body = body.split("-----END SSH SIGNATURE-----")[0]
    return base64.b64decode("".join(body.split()))


def public_key_bytes(public_key_line: str) -> bytes | None:
    """The 32-byte Ed25519 key from an `ssh-ed25519 AAAA... comment` line."""
    parts = str(public_key_line).split()
    if len(parts) < 2 or parts[0] not in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        return None
    try:
        blob = base64.b64decode(parts[1])
    except (ValueError, TypeError):
        return None
    reader = _Reader(blob)
    try:
        if reader.string() not in (b"ssh-ed25519", b"sk-ssh-ed25519@openssh.com"):
            return None
        key = reader.string()
    except (struct.error, IndexError):
        return None
    return key if len(key) == 32 else None


def verify(payload: str | bytes, armored: str, namespace: str, public_key: bytes) -> bool:
    """Verify an SSHSIG blob against a 32-byte Ed25519 key, in process."""
    data = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    try:
        blob = _armor_bytes(armored)
    except (IndexError, ValueError):
        return False
    if len(blob) < 10 or blob[:6] != b"SSHSIG":
        return False                      # MAGIC_PREAMBLE is byte[6], not a length-prefixed string
    reader = _Reader(blob)
    reader.i = 6
    try:
        if reader.u32() != 1:             # version
            return False
        key_blob = reader.string()
        used_namespace = reader.string()
        reserved = reader.string()
        hash_alg = reader.string()
        signature_blob = reader.string()
    except (struct.error, IndexError):
        return False
    if used_namespace.decode("utf-8", "replace") != namespace:
        return False
    key_reader = _Reader(key_blob)
    try:
        if key_reader.string() != b"ssh-ed25519":
            return False
        embedded = key_reader.string()
    except (struct.error, IndexError):
        return False
    if embedded != public_key:
        return False
    sig_reader = _Reader(signature_blob)
    try:
        if sig_reader.string() != b"ssh-ed25519":
            return False
        signature = sig_reader.string()
    except (struct.error, IndexError):
        return False
    algo = {"sha256": hashlib.sha256, "sha512": hashlib.sha512}.get(hash_alg.decode("utf-8", "replace"))
    if algo is None:
        return False
    digest = algo(data).digest()
    signed = (b"SSHSIG" + struct.pack(">I", len(used_namespace)) + used_namespace
              + struct.pack(">I", len(reserved)) + reserved
              + struct.pack(">I", len(hash_alg)) + hash_alg
              + struct.pack(">I", len(digest)) + digest)
    return ed25519_verify(embedded, signed, signature)
