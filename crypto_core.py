"""
Shared crypto and wire helpers for the OPAQUE client and server.

Both sides need the same Diffie-Hellman group, the same key derivation and the
same envelope format, so those pieces live here in one place. Keeping a single
copy avoids the two ends drifting apart, which is exactly the kind of mismatch
that breaks a protocol in subtle ways.
"""

import hashlib
import hmac
import json
import os
import socket

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# Diffie-Hellman parameters, RFC 3526 2048-bit MODP Group 14.
DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
    16,
)
DH_G = 2
DH_Q = DH_P - 1
BYTE_LEN = (DH_P.bit_length() + 7) // 8


def hkdf(ikm: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA256 key derivation (RFC 5869)."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=None,
        info=info,
    ).derive(ikm)


def int_to_bytes(n: int) -> bytes:
    """Convert an integer to a fixed length big-endian byte string."""
    return n.to_bytes(BYTE_LEN, "big")


def valid_pub(x: int) -> bool:
    """
    Check that a received Diffie-Hellman value is in the safe range.

    The values 0, 1 and p-1 live in tiny subgroups and would collapse the shared
    secret to something an attacker can predict, so anything that is not strictly
    between 1 and p-1 is rejected. Every public element that arrives over the
    wire, alpha, A and B, should pass through here before it is used.
    """
    return 1 < x < DH_P - 1


def encrypt_etm(key: bytes, plaintext: bytes) -> bytes:
    """
    Encrypt-then-MAC envelope using AES-256-CBC and HMAC-SHA-256.

    Derives independent encryption and MAC keys from key with HKDF, encrypts the
    padded plaintext with AES-CBC, then authenticates the IV and ciphertext.

    Returns:
        IV || ciphertext || tag.
    """
    enc_key = hkdf(key, b"env-enc")
    mac_key = hkdf(key, b"env-mac")

    iv = os.urandom(16)

    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ct = cipher.update(padded) + cipher.finalize()

    tag = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    return iv + ct + tag


def decrypt_etm(key: bytes, blob: bytes) -> bytes:
    """
    Verify and decrypt an Encrypt-then-MAC envelope.

    Args:
        key: base key for deriving the encryption and MAC keys.
        blob: IV || ciphertext || tag.

    Returns:
        The decrypted, unpadded plaintext.

    Raises:
        ValueError: if the envelope is malformed or the MAC check fails.
    """
    if len(blob) < 16 + 32:
        raise ValueError("Envelope too short")

    enc_key = hkdf(key, b"env-enc")
    mac_key = hkdf(key, b"env-mac")

    iv, rest = blob[:16], blob[16:]
    ct, tag = rest[:-32], rest[-32:]

    exp_tag = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, exp_tag):
        raise ValueError("Bad envelope MAC")

    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    padded = cipher.update(ct) + cipher.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def send_json(sock: socket.socket, obj: dict):
    """Send a JSON encoded dictionary over the socket, newline terminated."""
    sock.sendall(json.dumps(obj).encode() + b"\n")


# Leftover bytes read past a newline are held here per socket until the next
# call, so nothing is lost between messages.
_recv_buffers: dict = {}


def recv_json(sock: socket.socket) -> dict:
    """
    Read one newline delimited JSON object from a socket.

    Bytes are pulled in blocks rather than one at a time, which avoids a syscall
    per byte. Anything read past the newline is stashed for the next call.

    Raises:
        ConnectionError: if the socket closes before the message ends.
    """
    buf = _recv_buffers.get(sock, b"")
    while b"\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            _recv_buffers.pop(sock, None)
            raise ConnectionError("socket closed")
        buf += chunk

    line, _, rest = buf.partition(b"\n")
    if rest:
        _recv_buffers[sock] = rest
    else:
        _recv_buffers.pop(sock, None)
    return json.loads(line.decode())
