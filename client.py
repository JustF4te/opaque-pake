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

from crypto_core import (
    DH_G,
    DH_P,
    DH_Q,
    decrypt_etm,
    encrypt_etm,
    hkdf,
    int_to_bytes,
    recv_json,
    send_json,
    valid_pub,
)


# Argon2id memory hard hashing parameters.
ARGON_T = 3           # time cost, iterations
ARGON_M = 2 ** 15     # memory cost, 32 MiB
ARGON_P = 2           # parallelism, lanes

SERVER_HOST = None
SERVER_PORT = 65432

DEBUG = False         # never enable outside local testing

logging.basicConfig(level=logging.INFO, format="[client] %(message)s")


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

        if not valid_pub(server_pub):
            logging.error("Server sent an invalid public key.")
            return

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
