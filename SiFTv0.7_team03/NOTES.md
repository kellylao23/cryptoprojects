# SiFT v0.7 (Team 03 spec): implementation notes

This folder implements the SiFT v0.7 specification written by **Team 03**
(`_specification/SiFT v.07 specification by Team 03.md`) so that our client and
server can interoperate with theirs. It is kept separate from our own v0.7 design
in `../SiFTv0.7/`.

## Origin of the code

| File | Origin | Status |
|------|--------|--------|
| `siftlogin.py`, `siftcmd.py`, `siftupl.py`, `siftdnl.py` | copied from `../SiFTv0.7` | unchanged: spec says these are identical to v0.6 |
| `siftmtp.py` | copied from `../SiFTv0.7`, adapted | all-zero key until init completes; init msgs AES-GCM protected; types `04 00/01/10/11` |
| `siftinit.py` | new | implemented: the assumptions below are used wherever the spec is ambiguous |
| `server/keygen.py` | adapted | P-256 instead of Ed25519 |
| `client.py`, `server.py` | copied, adapted | P-256 server key; y/Y-only acceptance of server fingerprint |

`requirements.txt` pins pycryptodome 3.23.0: `Crypto.Protocol.HPKE` needs >= 3.22.

## Our reading of the wire format

- **req_0** (`04 00`): `DER(C_PK) | C_ID` = 91 + 8 bytes.
- **res_0** (`04 10`): `HPKE_C_PK[ C_ID | DER(S_PK) | Sig | S_ID ]`, HPKE output = `enc (65) | ct`.
- **req_1** (`04 01`): `HPKE_S_PK[ SHA256(req_0 | key) ]`.
- **res_1** (`04 11`): `HPKE_C_PK[ SHA256(res_0_plaintext | key) ]`.
- Session key: `HKDF-SHA256(ECDH(C_SK, S_PK), 32, salt=SHA256(C_ID | S_ID), context=b"sift session key")`.
  This is ephemeral-static ECDH, so the session has no forward secrecy if S_SK leaks (the spec admits this).

## Assumptions currently implemented

Until Team 03 answers the questions below, `siftinit.py` assumes:

- sequence numbers continue across the key switch (init uses 1–2 per direction, login request = 3);
- the signature is DSS `fips-186-3`, `'binary'` encoding (64 bytes), over `SHA256(C_ID | DER(S_PK))`;
- the HKDF salt is the full 32-byte `SHA256(C_ID | S_ID)`;
- confirmation hashes are `SHA256(req_0_payload | key)` and `SHA256(res_0_plaintext | key)`;
- HPKE is base mode, empty `info`, no AAD, with a fresh context (and `enc`) per message;
- the client checks that the C_ID echoed in res_0 equals its own.

Each of these is a single constant or line in `siftinit.py`, so it's easy to change.

## Questions for Team 03 (they block interop)

1. **Sequence numbers across the key switch.** Do init messages use sqn 1, 2 and the login
   request continue with sqn 3? Or does sqn restart at 1 with the new key? The MTP section says
   login has `sqn = 00 01`, but the Init section says it "restarts at the beginning of the session".
   *We currently count continuously.*
2. **Signature encoding.** Is the ECDSA signature DSS `'binary'` (fixed 64 bytes, r|s) or `'der'`
   (variable length)? We can't parse res_0 without knowing its length.
3. **HKDF salt length.** The spec says "16-byte salt consisting of the SHA256 hash". SHA-256 gives
   32 bytes. Is the full digest used, or the first 16 bytes?
4. **"Hash updated with the session key".** Is this `SHA256(msg || key)`, i.e. one hash object
   fed the message and then the key? For req_1, is "req_0" just the payload `DER(C_PK) | C_ID`
   (not the MTP header)?
5. **HPKE parameters.** Base mode with empty `info` and no AAD? (These are pycryptodome's defaults.)
   And is one HPKE context per message (a fresh `enc` each time) correct?
6. **Key encoding.** Are C_PK and S_PK DER SubjectPublicKeyInfo (91 bytes, uncompressed point)?
7. **Version bytes.** The examples still show `00 06` headers. We assume `00 07` everywhere.
8. **Server identity check on the client.** Is the S_PK fingerprint shown to the user the only
   check, with no pinned or pre-distributed server key?
9. **ECDSA nonce mode.** Does the signature use `fips-186-3` (random k) for both signing and
   verification? We assume yes; it doesn't affect interop.

## Running

```bash
pip install -r requirements.txt
cd server && python3 keygen.py && python3 server.py
cd client && python3 client.py
```
