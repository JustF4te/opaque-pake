# How it works

This document explains what the project does, the paper it follows, how the code
builds on that paper, and where the design stops. Read the [README](../README.md)
first for setup and a quick overview.

## The goal

Passwords are the worst part of most authentication systems. The usual pattern
is that a server stores a salted hash of every password. When that database
leaks, and databases leak constantly, attackers run the stolen hashes through
GPU cracking rigs offline and recover a large fraction of the real passwords.
Salting slows this down but does not stop it.

The goal of this project is to build a login system where that whole attack
class disappears. The server should be able to check a password without ever
seeing it, and a full theft of the server database should give an attacker
nothing they can crack offline. That is exactly what an asymmetric
Password-Authenticated Key Exchange, an aPAKE, provides, and OPAQUE is the
strongest and now the standardised design in that family.

## What a PAKE is

A Password-Authenticated Key Exchange lets two parties who share a password turn
that password into a strong shared cryptographic key, over a channel an attacker
can watch, without leaking the password to an eavesdropper or to a man in the
middle.

An **asymmetric** PAKE goes one step further. It is meant for the client and
server setting, where the two sides are not equal. The client knows the
password. The server should hold only a verifier that lets it confirm a login
but is useless for recovering the password if it is stolen. OPAQUE is an aPAKE
that is also secure against pre-computation attacks, meaning an attacker cannot
do useful work ahead of a server breach to speed up cracking afterwards.

## The paper this follows

The design comes from:

> S. Jarecki, H. Krawczyk and J. Xu. *OPAQUE: An Asymmetric PAKE Protocol Secure
> Against Pre-computation Attacks.* EUROCRYPT 2018.

OPAQUE was later chosen by the IETF Crypto Forum Research Group as its selected
aPAKE and published as **RFC 9807**. The core idea in the paper has two moving
parts working together:

1. An **Oblivious Pseudorandom Function**, or OPRF, that lets the server apply a
   secret key to the client password without either side learning the other's
   input. The server never sees the password. The client never sees the server
   key.
2. An **envelope** that the client encrypts under a key derived from the OPRF
   output. The envelope holds the client long term key material. Only the right
   password can reproduce the OPRF output, so only the right password can open
   the envelope.

This project implements that structure directly on finite-field Diffie-Hellman,
rather than pulling in a black box PAKE library, so every step is visible in the
code.

## How the code builds on it

### The OPRF, built from Diffie-Hellman

The OPRF here is the classic DH construction. The client maps its password to a
group element and raises it to a secret random blinding exponent `r`. It sends
that blinded value `alpha` to the server. The server raises `alpha` to its per
user secret key `k_s` and returns `beta`. The client removes its blinding by
raising `beta` to `1/r mod q`. The result depends only on the password and the
server key, and neither side saw the other's secret.

```
client:  alpha = (g^h)^r mod p       h is the hashed password
server:  beta  = alpha^k_s mod p     k_s is the server per user key
client:  y     = beta^(1/r) mod p    the blinding cancels out
         rw    = SHA256(y)           the envelope key
```

Because `r` is fresh and random on every run, the value on the wire looks
different each time and reveals nothing about the password.

### Password hardening with Argon2id

Before the password ever enters the OPRF it is stretched with Argon2id, the
memory hard hash that won the Password Hashing Competition. The parameters are
`t=3` iterations, `32 MiB` of memory and `2` lanes. This makes each password
guess expensive in both time and memory, which is what defeats large scale GPU
and ASIC cracking.

### Sealing the client key in an envelope

At registration the client creates a long term Diffie-Hellman keypair `(a, A)`.
It seals the private key `a` inside an Encrypt-then-MAC envelope, using
AES-256-CBC for confidentiality and HMAC-SHA-256 for integrity, with both keys
derived from the OPRF output `rw` through HKDF. The server stores this sealed
blob but cannot open it. At login the client re-derives `rw` from the password,
opens the envelope, and recovers `a`. A wrong password produces a wrong `rw`,
the MAC check fails, and login stops.

### Turning the shared secret into a session and authenticating

Login also runs a fresh ephemeral Diffie-Hellman. The server picks an ephemeral
`b` with public `B`, the client already has its static `a` and `A`, and both
sides compute the same shared secret and run it through HKDF to get a session
key. Both then compute HMAC tags over the full transcript `alpha | beta | A | B`.
The server tags its message with `"server"` and the client with `"client"`. The
client checks the server tag before it sends anything of its own, which is what
gives mutual authentication and blocks a man in the middle. Because both tags
cover the same four transcript values, a tampered or replayed message does not
verify.

## Registration and login, step by step

The [README](../README.md) has the full message diagrams. The short version:

**Registration** runs the OPRF once so the client can derive `rw`, then the
client sends up the sealed envelope, its public key and the salt. The server
files these under the username along with its OPRF key.

**Login** returns the salt, runs the OPRF again with a fresh blind, sends back
the envelope and an ephemeral public key with a server MAC, and finishes when
the client proves it opened the envelope by returning a matching client MAC.

## Where the code is organised

- `crypto_core.py` holds everything both sides must agree on: the DH group, HKDF,
  the envelope routines, the public value check and the JSON socket helpers.
  Keeping one copy is deliberate, since a client and server that disagree on any
  of these silently break the protocol.
- `server.py` is stateless per request apart from a small in memory login state
  and the on disk credential store. Each connection runs on its own thread.
- `client.py` is a small command line front end over the registration and login
  flows.

## Known limits

This is a learning build. It is faithful to the OPAQUE structure but it is not a
hardened library, and it is honest about the gaps:

- **No transport encryption is assumed, and that is the point,** but it also
  means connection metadata such as IP and timing is visible, as it is with any
  protocol.
- **The finite-field DH group is used directly.** Real deployments increasingly
  use elliptic curve groups, which are faster and have cleaner subgroup
  structure. The `valid_pub` check rejects the obviously unsafe values but does
  not do a full subgroup membership proof.
- **No formal verification, fuzzing or side-channel audit** has been done beyond
  using constant-time MAC comparison.
- **Session keys are derived but not yet used to encrypt an application channel.**
  The protocol establishes the key and proves mutual authentication, which is
  where the scope of this build ends.

None of these change the core result the project set out to show, which is that
a server can authenticate a password it never sees, and that a stolen database
yields nothing an attacker can crack offline.

## Reference

Jarecki, Krawczyk, Xu. *OPAQUE: An Asymmetric PAKE Protocol Secure Against
Pre-computation Attacks.* EUROCRYPT 2018. Standardised as IETF RFC 9807.
