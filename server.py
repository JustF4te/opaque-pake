"""
OPAQUE server, reference implementation.

Implements the server side of the OPAQUE Password-Authenticated Key Exchange
(PAKE) protocol, enabling secure password based registration and login over an
untrusted channel.

What the server does and does not learn:
  - It runs a blinded OPRF evaluation, so it never sees the password or any
    hash of it that could be brute forced offline later.
  - It stores only a sealed envelope, the client public key, a salt and an
    OPRF key. None of these reveal the password.
  - Ephemeral Diffie-Hellman gives forward secrecy on every login.
  - HMAC comparisons run in constant time to avoid timing side channels.
  - Repeated OPRF evaluations are rate limited to block online guessing.

DISCLAIMER:
This is a research grade prototype built for learning. It has not been through a
formal security audit. Do not deploy it in production without a full review.
"""

import base64
import hashlib
import hmac
import json
import logging
import secrets
import socket
import threading
from pathlib import Path
from typing import Dict

from crypto_core import (
    DH_G,
    DH_P,
    DH_Q,
    hkdf,
    int_to_bytes,
    recv_json,
    send_json,
    valid_pub,
)


LISTEN_HOST = "0.0.0.0"                   # bind on all interfaces
LISTEN_PORT = 65432                       # must match the client

DB_PATH = Path("opaque_server_db.json")   # persistent credential store

logging.basicConfig(
    level=logging.INFO,
    format="[server] %(asctime)s %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)


def save_db(db: Dict):
    """Write the user database to disk as JSON."""
    DB_PATH.write_text(json.dumps(db))


def load_db() -> Dict:
    """Load the user database from disk, or return an empty dict if none exists."""
    if DB_PATH.exists():
        logging.info("Loaded database from disk.")
        try:
            return json.loads(DB_PATH.read_text())
        except Exception as e:
            logging.error(f"Failed to parse DB: {e}")
            return {}
    logging.info("No database file found.")
    return {}


# Server logic

db_lock = threading.Lock()   # guards shared access to the user database
db = load_db()

# Record layout per username:
# {
#     "k_s": "<hex>",            server side OPRF key
#     "beta": "<hex>",           last OPRF evaluation, cached for reference
#     "envelope": "<base64>",    encrypted client private key
#     "client_pub": "<hex>",     client static DH public key
#     "salt": "<base64>",        Argon2id salt
#     "failed": <int>,           failed login counter
#     "oprfcalls_left": <int>,   remaining OPRF attempts for the session
# }


def handle_client(conn: socket.socket, addr):
    """
    Handle one client connection on its own thread.

    Reads JSON commands in a loop and dispatches each to the matching handler.
    """
    logging.info(f"Connection from {addr[0]}:{addr[1]}")
    try:
        while True:
            try:
                req = recv_json(conn)
            except ConnectionError:
                break

            cmd = req.get("cmd")
            if cmd == "REGISTER":
                handle_register_step1(conn, req)
            elif cmd == "REGISTER_FINISH":
                handle_register_step2(conn, req)
            elif cmd == "LOGIN_INIT":
                handle_login_init(conn, req)
            elif cmd == "LOGIN_START":
                handle_login_start(conn, req)
            elif cmd == "LOGIN_FINISH":
                handle_login_finish(conn, req)
            else:
                send_json(conn, {"error": "Unknown command"})
    finally:
        conn.close()
        logging.info(f"Closed {addr[0]}:{addr[1]}")


# Registration

def handle_register_step1(conn, req):
    """
    First registration step.

    Receives the blinded password alpha and returns beta = alpha^k_s mod p,
    where k_s is a fresh per user OPRF secret. Stores k_s and beta temporarily
    until the second step completes.
    """
    username = req["username"]
    alpha = int(req["alpha"], 16)

    if not valid_pub(alpha):
        send_json(conn, {"error": "invalid alpha"})
        return

    with db_lock:
        if username in db:
            send_json(conn, {"error": "user already exists"})
            return

        k_s = secrets.randbelow(DH_Q - 1) + 1
        beta = pow(alpha, k_s, DH_P)

        db[username] = {
            "_temp_k_s": hex(k_s),
            "_temp_beta": hex(beta),
        }

    send_json(conn, {"beta": hex(beta)})


def handle_register_step2(conn, req):
    """
    Finalise registration.

    Stores the client public key, salt and sealed envelope alongside the OPRF
    key. Requires that step one ran first.
    """
    username = req["username"]
    record = db.get(username)

    if not record or "_temp_k_s" not in record:
        send_json(conn, {"error": "register-step1 required"})
        return

    envelope_b64 = req["envelope"]
    client_pub = req["client_pub"]
    salt_b64 = req["salt"]

    record.update(
        {
            "k_s": record.pop("_temp_k_s"),
            "beta": record.pop("_temp_beta"),
            "envelope": envelope_b64,
            "client_pub": client_pub,
            "salt": salt_b64,
            "failed": 0,
            "oprfcalls_left": 10,
        }
    )
    save_db(db)
    send_json(conn, {"status": "OK"})
    logging.info(f"Registered user: {username}")


# Login

# Tracks in progress login sessions keyed by connection. Each entry holds the
# ephemeral server DH key and the values needed to verify the client later.
_login_states: Dict[str, Dict] = {}


def handle_login_init(conn, req):
    """
    First login step. Returns the stored Argon2 salt for the username so the
    client can recompute the hardened password hash deterministically.
    """
    username = req["username"]
    record = db.get(username)

    if not record:
        send_json(conn, {"error": "no such user"})
        return

    send_json(conn, {"salt": record["salt"]})
    logging.info(f"Sent Argon2 salt to user: {username}")


def handle_login_start(conn, req):
    """
    Second login step.

    Evaluates beta = alpha^k_s mod p, creates an ephemeral DH keypair (b, B),
    binds the whole transcript into auth_server = HMAC(sess_key, "server" ||
    alpha || beta || A || B) and returns everything to the client.
    """
    username = req["username"]
    alpha = int(req["alpha"], 16)
    record = db.get(username)

    if not record:
        send_json(conn, {"error": "no such user"})
        return
    if not valid_pub(alpha):
        send_json(conn, {"error": "invalid alpha"})
        return
    if record["oprfcalls_left"] <= 0:
        send_json(conn, {"error": "too many attempts, try later"})
        return

    k_s = int(record["k_s"], 16)
    beta = pow(alpha, k_s, DH_P)

    b = secrets.randbelow(DH_Q - 1) + 1
    B_pub = pow(DH_G, b, DH_P)
    A_pub = int(record["client_pub"], 16)

    shared = pow(A_pub, b, DH_P)
    sess_key = hkdf(int_to_bytes(shared), b"session")

    transcript = b"|".join([
        int_to_bytes(alpha),
        int_to_bytes(beta),
        int_to_bytes(A_pub),
        int_to_bytes(B_pub),
    ])
    auth_server = hmac.new(
        sess_key, b"server" + transcript, hashlib.sha256
    ).digest()

    _login_states[conn] = {
        "username": username,
        "b": b,
        "B_pub": B_pub,
        "alpha": alpha,
        "beta": beta,
        "client_pub": A_pub,
    }
    record["oprfcalls_left"] -= 1

    send_json(conn, {
        "beta": hex(beta),
        "envelope": record["envelope"],
        "server_pub": hex(B_pub),
        "salt": record["salt"],
        "auth_server": base64.b64encode(auth_server).decode(),
    })


def handle_login_finish(conn, req):
    """
    Third login step.

    Verifies the client MAC over the full transcript ("client" || alpha || beta
    || A || B), confirming both sides agree on every critical value and that the
    client holds the static private key.
    """
    state = _login_states.pop(conn, None)
    if not state:
        send_json(conn, {"error": "login-start required"})
        return

    username = state["username"]
    record = db.get(username)
    if not record:
        send_json(conn, {"error": "no such user"})
        return

    client_pub = int(req["client_pub"], 16)
    if not valid_pub(client_pub) or client_pub != state["client_pub"]:
        record["failed"] += 1
        send_json(conn, {"status": "FAIL"})
        return

    shared = pow(client_pub, state["b"], DH_P)
    sess_key = hkdf(int_to_bytes(shared), b"session")

    transcript = b"|".join([
        int_to_bytes(state["alpha"]),
        int_to_bytes(state["beta"]),
        int_to_bytes(client_pub),
        int_to_bytes(state["B_pub"]),
    ])
    expected_tag = hmac.new(
        sess_key, b"client" + transcript, hashlib.sha256
    ).digest()

    if hmac.compare_digest(base64.b64decode(req["auth"]), expected_tag):
        send_json(conn, {"status": "OK"})
        record["oprfcalls_left"] = 10  # reset the rate limit on success
    else:
        record["failed"] += 1
        send_json(conn, {"status": "FAIL"})

    save_db(db)


def main():
    """
    Run the accept loop.

    Binds to LISTEN_HOST:LISTEN_PORT, accepts TCP connections and hands each one
    to a daemon thread running handle_client, so many clients can be served at
    once.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((LISTEN_HOST, LISTEN_PORT))
        s.listen()
        logging.info(f"OPAQUE server listening on {LISTEN_HOST}:{LISTEN_PORT}")

        while True:
            conn, addr = s.accept()
            threading.Thread(
                target=handle_client,
                args=(conn, addr),
                daemon=True,
            ).start()


if __name__ == "__main__":
    main()
