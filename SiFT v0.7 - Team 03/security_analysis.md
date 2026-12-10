# Security analysis of Team 03's SiFT v0.7 Init Protocol

This analysis covers the Init Protocol of Team 03's SiFT v0.7 specification
(`_specification/SiFT v.07 specification by Team 03.md`), as we implemented it (see `NOTES.md`
for how we read the ambiguous parts). The Login, Commands, Upload and Download Protocols are
unchanged from v0.6 and are not analyzed here. We focus on the topics of the course: hash
functions, MACs, AEAD and replay detection, key derivation, public-key and hybrid encryption,
digital signatures, and the TLS handshake as the reference design.

## 1. The protocol in short

The server has a long-term P-256 key pair (S_PK, S_SK). For every connection, the client
generates an ephemeral P-256 key pair (C_PK, C_SK) and a random 8-byte C_ID; the server
generates a random 8-byte S_ID. Until the handshake ends, MTP uses AES-GCM with the all-zero key.

```
req_0  C -> S : DER(C_PK) | C_ID
res_0  S -> C : HPKE_to_C_PK[ C_ID | DER(S_PK) | ECDSA_S_SK(SHA256(C_ID | S_PK)) | S_ID ]
        (client verifies the signature, the user accepts SHA256(S_PK) with y/n)
req_1  C -> S : HPKE_to_S_PK[ SHA256(req_0 | K) ]
res_1  S -> C : HPKE_to_C_PK[ SHA256(res_0 | K) ]

K = HKDF-SHA256( ECDH(C_SK, S_PK), salt = SHA256(C_ID | S_ID), ctx = "sift session key", 32 B )
```

K then replaces the all-zero MTP key.

## 2. Attacker model

The usual network attacker from the course: it can read, drop, modify, replay and inject
messages, can open its own connections to the server, and can try to impersonate the server.
In section 5 we also consider an attacker who later obtains S_SK. The attacker cannot break
P-256, SHA-256, HKDF or AES-GCM.

## 3. What the protocol achieves

### 3.1 Secrecy of the session key (passive attacker)

K is derived from the ECDH value `Z = C_SK·S_PK`. A passive attacker sees C_PK (req_0 is only
"encrypted" with the public all-zero key, so it is effectively cleartext) and S_PK, but computing
Z from them is the elliptic-curve Diffie-Hellman problem. **K stays secret.** ✅

### 3.2 Server authentication and man-in-the-middle

There are three mechanisms, and it is worth separating what each one really gives:

1. **ECDSA signature on `C_ID | S_PK`.** The client verifies it with the S_PK that arrives *in the
   same message*. On its own this proves only that the sender holds the private key of whatever
   key it sent; any attacker can send its own key pair and a valid signature. It adds freshness
   (the signature is bound to this session's C_ID, so an old res_0 cannot be replayed), but not
   authentication.
2. **User fingerprint check of `SHA256(S_PK)`.** This is the only step that ties S_PK to the real
   server. As with SSH, it works only if the user compares the fingerprint with a value obtained
   over a trusted channel. There is no certificate or pinned key (compare the TLS certificate
   lecture). If the user just types `y`, a MITM that runs the protocol separately with the client
   (its own key) and the server receives K on both sides and reads the password in the login
   request. The spec acknowledges this implicitly; our own design has the same limitation.
3. **res_1 key confirmation.** K depends on `ECDH(C_SK, S_PK) = ECDH(S_SK, C_PK)`, so only someone
   who holds S_SK (or C_SK) can compute K. A correct `SHA256(res_0 | K)` therefore proves to the
   client that the other side holds S_SK. This is **implicit authentication through static DH**,
   similar to RSA key transport in TLS ≤ 1.2, where only the owner of the certified key can
   decrypt the pre-master secret.

Once the user has accepted the correct fingerprint, the MITM attacks we tried all fail:

| Attack | Result |
|---|---|
| Replace C_PK in req_0 with the attacker's key C'_PK | The server encrypts res_0 to C'_PK, so the attacker learns S_PK, the signature and S_ID and can re-encrypt them to the real C_PK (HPKE base mode has no sender authentication). However, the client's K uses `ECDH(C_SK, S_PK)`, which the attacker cannot compute, so it cannot produce a valid res_1. **The client aborts.** |
| Change S_ID while re-wrapping res_0 (S_ID is not signed) | The client and the server use different salts, so they derive different keys, and the req_1 check fails. **The server aborts.** |
| Replace S_PK with the attacker's key | The signature check still passes (it is checked with the new key), but **the fingerprint changes**, so the user should reject it. |
| Tamper with req_0 or res_0 in transit | The MTP tag under the all-zero key gives no protection, but req_1 covers req_0 and res_1 covers res_0, so tampering is detected (see 3.4). |

### 3.3 Freshness and replay

- **Replay of an old res_0 to the client:** the signature covers C_ID, which is fresh per session,
  and the client also checks that the echoed C_ID equals its own. **Rejected.** ✅
- **Replay of an old req_0 + req_1 to the server:** the server picks a new random S_ID, so it
  derives a different K, and the replayed req_1 no longer matches. **Rejected.** ✅
- **Fresh key per session:** the client's ephemeral key and both IDs are new each time, and S_ID
  enters K through the HKDF salt, so the server also contributes randomness. Even a client that
  accidentally reused its key pair would get a new K. ✅
- **Replay inside the session:** MTP sequence numbers are part of the GCM nonce and authenticated
  header. The specification requires each received number to be greater than the last, while our
  client enforces the stricter rule that it must be exactly the next number. Our implementation
  keeps numbering continuous across the key switch (init uses 1–2 and login starts at 3), matching
  the provided SiFT v0.7 reference server. The spec's wording about restarting at the key switch
  remains ambiguous (NOTES.md, question 1); neither reading repeats a (key, nonce) pair because the
  key changes at that point.

### 3.4 Integrity of the handshake (key confirmation)

Because the all-zero MTP key is public, the AES-GCM tag on init messages offers **no integrity at
all**. Anyone can forge a valid-looking init message. Integrity comes only from the two
confirmation messages:

- req_1 = `SHA256(req_0 | K)` lets the server check that it received the client's req_0 unmodified
  and derived the same K;
- res_1 = `SHA256(res_0 | K)` lets the client check the same for res_0.

Together they cover the whole transcript, which is the role of the **Finished messages** in TLS
(`PRF(master_secret, label, hash(handshake_messages))`). This is a good design decision. Our own
design relies on implicit confirmation via the first login MAC instead. The differences from TLS
Finished are discussed in 4.1.

### 3.5 Key derivation

HKDF (extract-then-expand, lecture 10) is the right tool to turn the ECDH value, which is not
uniformly random, into an AES key. The salt from both IDs and the context string
`"sift session key"` are used as intended. Two minor points:

- The "16-byte salt consisting of the SHA256 hash" cannot be implemented literally (SHA-256 is
  32 bytes). Either reading is secure; it only matters for interoperability.
- The context does not include the transcript or the two public keys, as TLS 1.3 does. Here that
  is compensated by the explicit confirmation hashes.

## 4. Weaknesses

### 4.1 Hash-based "MAC" instead of HMAC (lecture 08)

The confirmations use `SHA256(message | K)`, a *secret-suffix* MAC. The lecture shows that naive
hash-based MACs should be avoided. The secret-prefix variant `H(K | m)` is broken by length
extension, and the secret-suffix variant is weaker than HMAC because a collision of the hash
also collides the MAC under every key (the same problem as `E_K(H(m))` in the lecture). In this
protocol it is **not exploitable**: the messages are fixed-format, chosen by the honest party,
and finding SHA-256 collisions is infeasible. It is still the textbook construction not to use;
`HMAC(K_confirm, transcript_hash)` (as in TLS Finished) would be the standard choice.

### 4.2 No key separation (lecture 10)

- **The session key K** is used directly as the AES-GCM key for both directions *and* as the
  secret in the confirmation hashes. The KDF lecture recommends deriving separate keys for separate
  purposes and directions: one HKDF call can output `K_confirm | K_c2s | K_s2c`. With one key for
  both directions, GCM nonce uniqueness between the two directions (same sqn) depends only on the
  6-byte random field. The collision probability is tiny, but direction keys would remove the
  question entirely.
- **The server key pair S_SK** is used for three things: ECDSA signatures, the static ECDH that
  produces K, and HPKE decryption of req_1. Using one key pair for both signing and
  encryption/key agreement is discouraged; no attack on P-256 is known, but a separate signing key
  (or a signature-only key, as in our design) is the clean solution.

### 4.3 No forward secrecy (lectures 11 and 13b)

K depends on the server's **static** key, the same structure as RSA key exchange in TLS ≤ 1.2.
The TLS lecture explains why this was replaced by ephemeral DH (DHE/ECDHE). The spec admits that
forward secrecy is not guaranteed. Looking closer, a little more is going on:

- An attacker who later obtains S_SK and recorded a session knows C_PK and C_ID (from req_0),
  hence Z = `S_SK·C_PK`, and can decrypt req_1 to get `SHA256(req_0 | K)`.
- The only unknown left is the 8-byte S_ID. It is sent only inside res_0, which is HPKE-encrypted
  to the ephemeral C_PK, and S_SK does not help with that.
- So the attacker can **brute-force S_ID offline**: for each of 2^64 guesses, compute K with HKDF
  and compare `SHA256(req_0 | K)` with the decrypted req_1. When it matches, the attacker has K
  and can read the whole recorded session, including the password and files.

The protection of past sessions after a key compromise is therefore about **64 bits**: far below
the 128-bit minimum from the course (lecture 08, key sizes), but more than "none". It also shows
that the HPKE layer is what protects S_ID; without it the attack would be immediate. The fix is
the TLS one: let the server also use an **ephemeral** ECDH key, signed with S_SK.

### 4.4 HPKE adds complexity but little security (lecture 11)

HPKE is a standard hybrid encryption (KEM + AEAD) scheme. Here it is used in base mode, which
authenticates neither sender nor receiver. What is encrypted:

- res_0: C_ID (already public), S_PK (public), a signature (not secret), and **S_ID**, the only
  secret part. It matters only for the forward-secrecy argument above.
- req_1 and res_1: hash values whose secrecy is not needed, because they are only useful to
  someone who knows K.

So HPKE costs three extra ECDH operations per handshake and a lot of specification text, but
its only security gain is hiding S_ID. An ephemeral server ECDH key would give real forward
secrecy for less complexity.

### 4.5 Signature covers too little (lecture 12)

The server signs `C_ID | S_PK` only, not C_PK, S_ID or the rest of the transcript, and without a
domain-separation label. As shown in 3.2, the confirmation hashes still detect changes to these
fields. However, with a signature over the whole transcript (as in TLS 1.3's CertificateVerify,
or our own design), the client could stop at res_0 instead of after a further round trip.
ECDSA in `fips-186-3` mode also needs a fresh, secret random nonce k for every signature (a
repeated k reveals the private key). Deterministic nonces (RFC 6979) would remove this dependence
on the server's random number generator. Our implementation relies on pycryptodome's CSPRNG.

### 4.6 Public-key validation is not required by the spec

The server performs ECDH with its static key on any C_PK it receives. If an implementation did
not check that C_PK is a valid point on P-256, an attacker could send points of small order on
other curves (an *invalid-curve attack*) and learn S_SK bit by bit, through the static-DH
oracle. Our implementation rejects such keys (pycryptodome's `ECC.import_key` validates the point,
and we also check the curve), but the spec should say this is mandatory.

### 4.7 Denial of service and online password guessing (acknowledged in the spec)

An unauthenticated req_0 makes the server generate S_ID, compute an ECDSA signature and an HPKE
encryption. These operations are cheap, but the client spends almost nothing, so the work is
asymmetric. Separately, nothing limits how many connections, and therefore login attempts, a
client can make. The spec names this brute-force risk itself. Rate limiting per IP or account
would address both.

## 5. Summary

| Property | Result |
|---|---|
| Key secrecy against a passive attacker | ✅ |
| Server authentication | ⚠️ relies entirely on the user's fingerprint check (no PKI), then sound thanks to res_1 |
| Resistance to MITM / tampering after correct fingerprint | ✅ via confirmation hashes, like TLS Finished |
| Replay of handshake messages | ✅ C_ID in signature, fresh S_ID in KDF |
| Fresh key per session | ✅ |
| Forward secrecy | ❌ only ~64-bit protection (offline S_ID search) once S_SK leaks |
| Use of standard primitives | ⚠️ HKDF, HPKE, ECDSA used correctly; confirmation uses `H(m | K)` instead of HMAC; no key separation |

**Overall:** the protocol is secure against the network attacker of the course as long as the
user checks the fingerprint and S_SK is never compromised. We found no practical attack. Its main
weakness is the lack of forward secrecy, caused by the static ECDH with the server key. The
smaller issues are textbook points (hash-based MAC, key reuse, narrow signature) rather than
exploitable bugs.

Suggested changes, in order of importance:
1. Add a server ephemeral ECDH key signed with S_SK (forward secrecy; S_SK then only signs).
2. Derive separate keys with HKDF: a confirmation key and one key per direction.
3. Compute the confirmations as `HMAC(K_confirm, SHA256(transcript))`, and sign the full transcript.
4. Require public-key validation and specify deterministic ECDSA nonces.
5. Drop HPKE, or keep it only where secrecy is actually needed.
