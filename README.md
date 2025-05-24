# opaque-pake

A from-scratch Python implementation of the **OPAQUE** protocol, an asymmetric
Password-Authenticated Key Exchange (aPAKE). A client and a server agree on a
shared session key using nothing but a password, over a plain TCP channel with
no TLS, and the server never learns the password or anything derived from it
that could be brute forced later.

OPAQUE is not a toy design. It was standardised as **RFC 9807** and is deployed
in **WhatsApp and Facebook Messenger** to protect end-to-end encrypted chat
backups. This project implements the same protocol family from first
principles, using only standard Python and well known cryptographic primitives,
to understand exactly how it works.

> Research grade prototype for learning. Not audited. Do not deploy as is.

For the deeper writeups see:
- [docs/how-it-works.md](docs/how-it-works.md) the full protocol walkthrough, the paper it follows and what each step achieves
- [docs/why-it-matters.md](docs/why-it-matters.md) why aPAKE matters in security and where OPAQUE sits in the real world

---

## What it does

- Registration and login over an insecure channel
- The server stores no password and no password derived hash it could attack
- Resists offline dictionary attacks even if the whole server database leaks
- Fresh forward secrecy on every login through ephemeral Diffie-Hellman
- Mutual authentication, so the client also verifies the server
- Rate limiting to slow online guessing

## How it is built

| Piece | Choice |
|---|---|
| Key exchange | Finite-field Diffie-Hellman, RFC 3526 2048-bit MODP Group 14 |
| Password blinding | Diffie-Hellman OPRF, the server evaluates the password blind |
| Password hardening | Argon2id, t=3, 32 MiB, p=2 |
| Envelope | Encrypt-then-MAC, AES-256-CBC with HMAC-SHA-256 |
| Key derivation | HKDF-SHA256 with domain separation |
| Authentication | Transcript bound HMAC tags on both sides |
| Transport | Raw TCP sockets, newline delimited JSON |

## Layout

```
crypto_core.py   shared DH group, HKDF, envelope and socket helpers
server.py        the OPAQUE server, one thread per client
client.py        the OPAQUE client, a small register and login CLI
```

Both ends import the shared pieces from `crypto_core` so the two sides can never
drift out of step on the group, the key derivation or the wire format.

---

## Requirements

- Python 3.10 or newer
- Two packages:

```bash
pip install -r requirements.txt
```

## Running it

**1. Start the server** in one terminal:

```bash
python3 server.py
```

It listens on port `65432`. Change `LISTEN_PORT` in `server.py` if you need to.

**2. Start the client** in another terminal:

```bash
python3 client.py
```

- Enter the server IP, use `127.0.0.1` for the same machine
- Pick `R` to register a new account
- Pick `L` to log in and establish a session
- Pick `Q` to quit

Register once, then log in with the same username and password.

---

## The protocol at a glance

### Registration

```
CLIENT                                        SERVER

pick salt, hash password with Argon2id
map hash to a group integer h
pick random blinding r, coprime with q
alpha = (g^h)^r mod p
        REGISTER, username, alpha  ------>
                                              check alpha is in range
                                              pick per user OPRF key k_s
                                              beta = alpha^k_s mod p
                          beta       <------
y = beta^(1/r) mod p
rw = SHA256(y)                                (the envelope key)
make static keypair a, A = g^a
envelope = EtM(rw, a)
    REGISTER_FINISH, envelope, A, salt --->
                                              store k_s, envelope, A, salt
                          status OK  <------
```

The server ends up holding a sealed envelope, the client public key, the salt
and its OPRF key. None of that reveals the password.

### Login

```
CLIENT                                        SERVER

        LOGIN_INIT, username       ------>
                          salt      <------
hash password with Argon2id, that salt
re-blind: alpha = (g^h)^r mod p
        LOGIN_START, username, alpha ----->
                                              beta = alpha^k_s mod p
                                              ephemeral b, B = g^b
                                              shared = A^b
                                              sess_key = HKDF(shared)
                                              auth_server = HMAC over transcript
          beta, B, envelope, salt,
          auth_server              <------
y = beta^(1/r), rw = SHA256(y)
decrypt envelope with rw to get a
shared = B^a, sess_key = HKDF(shared)
verify auth_server, else stop (possible MITM)
auth_client = HMAC over transcript
    LOGIN_FINISH, A, auth_client   ------>
                                              recompute shared and transcript
                                              verify auth_client in constant time
                          status    <------
```

The transcript that both MACs cover is `alpha | beta | A | B`. Because both
sides bind the same four values, a tampered or replayed message fails the check.

---

## Security properties

- **Offline dictionary resistance.** The server only ever sees the blinded
  `alpha`, never the password. A full database leak gives an attacker sealed
  envelopes and an OPRF key, neither of which unlocks a password without going
  back through the live, rate limited server.
- **Forward secrecy.** Each login uses a fresh ephemeral DH key, so a session
  key that leaks later does not expose past or future sessions.
- **Mutual authentication.** The client checks the server MAC before it reveals
  its own tag, which blocks impersonation and man in the middle.
- **Constant-time checks.** All MAC comparisons use `hmac.compare_digest`.

Known limits are listed in [docs/how-it-works.md](docs/how-it-works.md). This is
a teaching build, not a hardened library.

## Reference

Jarecki, Krawczyk and Xu, *OPAQUE: An Asymmetric PAKE Protocol Secure Against
Pre-computation Attacks*, EUROCRYPT 2018.
Later standardised as IETF RFC 9807.
