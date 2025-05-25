# Why it matters

This document explains why the problem this project tackles is a real one, and
why OPAQUE specifically is worth implementing rather than any other login scheme.

## The password storage problem has never really been solved

Almost every service you use stores your password as a salted hash. The security
of that approach rests entirely on one hope: that the hash database is never
stolen. That hope fails all the time. Large credential breaches are a routine
event, and when one happens the attacker walks away with the full hash table and
cracks it offline at their leisure, using hardware built specifically to guess
billions of passwords per second.

Salting stops attackers from cracking every account at once with a single
precomputed table. Slow hashes like bcrypt and Argon2 raise the cost per guess.
But none of this changes the fundamental shape of the problem. Once the server
database leaks, the attacker has everything they need and the only thing
standing between them and your password is how weak your password is. For most
users, that is not much.

The deeper issue is that the server has to store *something derived directly
from the password* in order to check logins, and anything derived directly from
the password can be attacked offline once stolen.

## What an aPAKE changes

An asymmetric Password-Authenticated Key Exchange breaks that assumption. The
server stores a verifier that lets it confirm a correct login through a live
protocol run, but that verifier is not a hash of the password and cannot be
turned into one. An attacker who steals the entire server database cannot sit
offline and guess passwords against it. To test even a single guess they have to
come back and talk to the live server, which can rate limit, lock accounts and
raise alarms.

At the same time the server never sees the password at all, not during login and
not even during registration. The password never leaves the client in any form
that the server or a network observer could use.

This is a genuinely different security posture. It moves password guessing from
a cheap, silent, offline activity into an expensive, noisy, online one.

## Why OPAQUE in particular

There have been PAKE designs for decades. OPAQUE matters because it is the one
that got everything right at the same time and then won broad agreement:

- **It is secure against pre-computation attacks.** Earlier aPAKE designs let an
  attacker do useful work *before* a breach so that cracking *after* the breach
  was fast. OPAQUE closes that, which is why the paper title calls it out
  specifically.
- **It hides the password even during registration.** The server learns the
  password at no point in the lifecycle.
- **It needs no PKI.** Its security does not depend on TLS certificates or a
  certificate authority. It stands on its own.
- **It gives forward secrecy and mutual authentication** as part of the same
  exchange that authenticates the password.

Because of that combination, the IETF Crypto Forum Research Group selected
OPAQUE as its aPAKE and published it as **RFC 9807**. It is now a standard, not a
research curiosity.

## It is already running at scale

OPAQUE is not theoretical. It is deployed in **WhatsApp and Facebook Messenger**,
where it protects end-to-end encrypted chat backups. When a user secures a backup
with a password or PIN, OPAQUE is what lets the service verify that secret and
release the backup key without the service ever learning the secret itself. That
is a billion user deployment of exactly the property this project demonstrates.

Public implementations exist from **Cloudflare**, who wrote one of the clearest
explainers of the protocol, and from **Facebook**, who maintain an open source
Rust library. The protocol also shows up in research on password authenticated
TLS. In other words, this is a live and growing corner of applied cryptography.

## Why building it from first principles is worth doing

It is easy to call a PAKE library and never understand what it does. This project
implements the OPRF, the envelope, the Diffie-Hellman key agreement and the
transcript authentication by hand, on standard primitives, so that every
security property can be traced to a specific piece of code:

- The offline dictionary resistance is visible in the fact that the server only
  ever handles the blinded `alpha` and a sealed envelope it cannot open.
- The forward secrecy is visible in the fresh ephemeral key generated on every
  login.
- The man in the middle resistance is visible in the client checking the server
  MAC before it reveals its own.

Understanding a protocol at that level is the difference between using
cryptography and reasoning about it. That is the real value of the exercise.

## In one sentence

This project implements, from scratch, the same aPAKE protocol that became IETF
RFC 9807 and that WhatsApp uses to protect encrypted backups, in order to show
how a server can authenticate a password it is never allowed to see.

## Sources

- Jarecki, Krawczyk, Xu. *OPAQUE: An Asymmetric PAKE Protocol Secure Against Pre-computation Attacks.* EUROCRYPT 2018.
- IETF RFC 9807, *The OPAQUE Augmented Password-Authenticated Key Exchange (aPAKE) Protocol.*
- Cloudflare, *OPAQUE: The Best Passwords Never Leave Your Device.*
- Facebook, `opaque-ke`, an open source Rust implementation of OPAQUE.
