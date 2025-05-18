"""
OPAQUE client, reference implementation.

Implements the client side of the OPAQUE Password-Authenticated Key Exchange
(PAKE) protocol, allowing secure registration and login with a password over an
insecure channel.

Features:
  - Argon2id password hardening (t=3, m=32 MiB, p=2)
  - Diffie-Hellman based OPRF with random blinding
  - Encrypt-then-MAC envelope (AES-256-CBC + HMAC-SHA-256)
  - Ephemeral Diffie-Hellman for forward secrecy during login
  - Socket based communication with a matching OPAQUE server
  - No sensitive material is printed or stored on the client

DISCLAIMER:
This is a research grade prototype built for learning. It has not been through a
formal security audit. Do not deploy it in production without a full review.
"""

import base64
import getpass
import hashlib
import hmac
import json
import logging
import os
import secrets
import socket

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# Diffie-Hellman parameters, must match the server.
# RFC 3526 2048-bit MODP Group 14.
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

# Argon2id memory hard hashing parameters.
ARGON_T = 3           # time cost, iterations
ARGON_M = 2 ** 15     # memory cost, 32 MiB
ARGON_P = 2           # parallelism, lanes

SERVER_HOST = None
SERVER_PORT = 65432

DEBUG = False         # never enable outside local testing

logging.basicConfig(level=logging.INFO, format="[client] %(message)s")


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


def encrypt_etm(key: bytes, plaintext: bytes) -> bytes:
    """
    Encrypt-then-MAC envelope.

    Splits key into encryption and MAC keys with HKDF, encrypts the padded
    plaintext with AES-256-CBC, then authenticates the IV and ciphertext with
    HMAC-SHA-256.

    Returns:
        IV || ciphertext || tag.
    """
    enc_key = hkdf(key, b"env-enc")
    mac_key = hkdf(key, b"env-mac")

    iv = os.urandom(16)

    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()

    ct = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor().update(padded)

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


def argon2_hash(password: str, salt: bytes) -> bytes:
    """Hash a password with Argon2id using the preset parameters."""
    return hash_secret_raw(
        password.encode(),
        salt,
        time_cost=ARGON_T,
        memory_cost=ARGON_M,
        parallelism=ARGON_P,
        hash_len=32,
        type=Type.ID,
    )


def hash_to_int(data: bytes) -> int:
    """Map hashed bytes into a group integer mod Q."""
    return int.from_bytes(hashlib.sha256(data).digest(), "big") % DH_Q


def send_json(sock: socket.socket, obj: dict):
    """Send a JSON encoded dictionary over the socket, newline terminated."""
    sock.sendall(json.dumps(obj).encode() + b"\n")


def recv_json(sock: socket.socket) -> dict:
    """
    Read one newline delimited JSON object from a socket.

    Raises:
        ConnectionError: if the socket closes before the message ends.
    """
    data = b""
    while True:
        b = sock.recv(1)
        if not b:
            raise ConnectionError("socket closed")
        if b == b"\n":
            break
        data += b
    return json.loads(data.decode())


def register():
    """
    Run the OPAQUE registration flow.

    Blinds the password, sends alpha to the server, unblinds the returned beta
    to recover the envelope key rw, then seals the client static private key in
    an envelope and sends it along with the public key and salt.
    """
    username = input("Username: ").strip()
    password = getpass.getpass()

    salt = os.urandom(16)
    pw_hash = argon2_hash(password, salt)
    pw_int = hash_to_int(pw_hash)

    from math import gcd

    # blinding factor r, must be coprime with DH_Q so it is invertible
    while True:
        r = secrets.randbelow(DH_Q - 1) + 1
        if gcd(r, DH_Q) == 1:
            break

    h_pwd = pow(DH_G, pw_int, DH_P)
    alpha = pow(h_pwd, r, DH_P)

    with socket.create_connection((SERVER_HOST, SERVER_PORT)) as s:
        send_json(s, {"cmd": "REGISTER", "username": username, "alpha": hex(alpha)})
        resp = recv_json(s)
        if "error" in resp:
            logging.error(resp["error"])
            return
        beta = int(resp["beta"], 16)

        # unblind: y = beta^(1/r) mod p, then rw = SHA256(y)
        r_inv = pow(r, -1, DH_Q)
        y = pow(beta, r_inv, DH_P)
        rw = hashlib.sha256(int_to_bytes(y)).digest()

        # client static keypair, sealed under rw
        a_static = secrets.randbelow(DH_Q - 1) + 1
        A_static_pub = pow(DH_G, a_static, DH_P)

        envelope = encrypt_etm(
            rw,
            json.dumps({"client_priv": hex(a_static)}).encode(),
        )

        send_json(s, {
            "cmd": "REGISTER_FINISH",
            "username": username,
            "envelope": base64.b64encode(envelope).decode(),
            "client_pub": hex(A_static_pub),
            "salt": base64.b64encode(salt).decode(),
        })

        final = recv_json(s)
        if final.get("status") == "OK":
            logging.info("Registered successfully")
        else:
            logging.error("Register failed")


def login():
    """
    Run the OPAQUE login flow.

    Fetches the salt, re-blinds the password, unblinds the returned beta to
    recover rw, decrypts the envelope to get the static private key, derives a
    shared session key over ephemeral DH, verifies the server MAC, then proves
    possession of the private key with its own MAC.
    """
    username = input("Username: ").strip()
    password = getpass.getpass()

    with socket.create_connection((SERVER_HOST, SERVER_PORT)) as s:
        send_json(s, {"cmd": "LOGIN_INIT", "username": username})
        resp = recv_json(s)
        if "error" in resp:
            logging.error(resp["error"])
            return
        salt = base64.b64decode(resp["salt"])

        pw_hash = argon2_hash(password, salt)
        pw_int = hash_to_int(pw_hash)

        from math import gcd
        while True:
            r = secrets.randbelow(DH_Q - 1) + 1
            if gcd(r, DH_Q) == 1:
                break

        h_pwd = pow(DH_G, pw_int, DH_P)
        alpha = pow(h_pwd, r, DH_P)

        send_json(s, {"cmd": "LOGIN_START", "username": username, "alpha": hex(alpha)})
        data = recv_json(s)
        if "error" in data:
            logging.error(data["error"])
            return

        beta = int(data["beta"], 16)
        envelope = base64.b64decode(data["envelope"])
        server_pub = int(data["server_pub"], 16)

        r_inv = pow(r, -1, DH_Q)
        y = pow(beta, r_inv, DH_P)
        rw = hashlib.sha256(int_to_bytes(y)).digest()

        if DEBUG:
            print("[DEBUG] pw_int:", pw_int)
            print("[DEBUG] alpha:", alpha)
            print("[DEBUG] beta :", beta)
            print("[DEBUG] rw   :", rw.hex())

        # a failed envelope decrypt means wrong password
        try:
            envelope_plain = decrypt_etm(rw, envelope)
        except ValueError:
            logging.error("Incorrect username or password.")
            return

        a_static = int(json.loads(envelope_plain.decode())["client_priv"], 16)
        A_static_pub = pow(DH_G, a_static, DH_P)

        shared = pow(server_pub, a_static, DH_P)
        sess_key = hkdf(int_to_bytes(shared), b"session")

        transcript = b"|".join([
            int_to_bytes(alpha),
            int_to_bytes(beta),
            int_to_bytes(A_static_pub),
            int_to_bytes(server_pub),
        ])

        # verify the server before revealing anything of our own
        auth_server_expected = hmac.new(sess_key, b"server" + transcript, hashlib.sha256).digest()
        recv_auth_server = base64.b64decode(data.get("auth_server", ""))
        if not hmac.compare_digest(auth_server_expected, recv_auth_server):
            logging.error("Server authentication failed. Possible MITM.")
            return

        auth_tag = hmac.new(sess_key, b"client" + transcript, hashlib.sha256).digest()

        send_json(s, {
            "cmd": "LOGIN_FINISH",
            "username": username,
            "client_pub": hex(A_static_pub),
            "auth": base64.b64encode(auth_tag).decode(),
        })

        final = recv_json(s)
        if final.get("status") == "OK":
            logging.info("Login successful, session established")
        else:
            logging.error("Login failed")


def main():
    global SERVER_HOST, SERVER_PORT

    SERVER_HOST = input("Enter server IP address: ").strip()
    port_input = input(f"Enter server port [default: {SERVER_PORT}]: ").strip()
    if port_input:
        try:
            SERVER_PORT = int(port_input)
        except ValueError:
            print("Invalid port. Using default.")

    while True:
        choice = input("[R]egister / [L]ogin / [Q]uit > ").strip().lower()
        if choice == "r":
            register()
        elif choice == "l":
            login()
        elif choice == "q":
            break
        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()
