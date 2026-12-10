# PRJ03 presentation sketch

Two parts: **(A)** our own SiFT v0.7 design, shown with a live example, and **(B)** our
implementation of Team 03's SiFT v0.7 spec, with a live demo, a security analysis and an
evaluation of their spec. About 11 slides plus 2 live demos.

---

## Part A: our SiFT v0.7

### Slide 1: Title
- SiFT v0.7: Init Protocol and session key establishment
- Team members; outline: our design → demo → Team 03's design → demo → analysis

### Slide 2: What changed from v0.6
- v0.6: MTP used a **static key**, so anyone who learns it reads every session
- v0.7 adds the **Init Protocol**: a fresh AES-256 key per connection, established before Login
- Layering picture (from `docs/SiFT v0.7 protocol diagram.md`, "Sub-protocol layering"):
  Init / Login / Commands / Upload / Download on top of MTP on top of TCP 5150
- Login, Commands, Upload, Download are unchanged

### Slide 3: Goals and design choice
- Attacker: active network attacker, may steal the server key **later**
- Goals: key secrecy, server authentication, fresh keys, **forward secrecy**, handshake integrity
- Considered: RSA key transport (no forward secrecy), anonymous DH (MITM). Chose
  **ephemeral X25519 signed with a long-term Ed25519 key**, the same idea as TLS 1.3

### Slide 4: The Init Protocol in big steps
Two messages, cleartext (no key yet), then the key is installed:

1. **init_req** `04 00`: `client_random (32 B) | client ephemeral X25519 pub`
2. **init_res** `04 10`: `server_random | server ephemeral X25519 pub | PK_srv (DER) | Ed25519 sig`
   - sig covers `"SiFT v0.7 init_res" | whole init_req | init_res fields`, so it binds the server's DH share to this client's request
3. Client verifies the signature and shows `SHA-256(PK_srv)` to the user; the user answers y/n
4. Both sides: `Z = X25519(...)`, `mtp_key = HKDF-SHA256(Z, salt = c_rand | s_rand, info = "SiFT v0.7 MTP key" | SHA-256(transcript))`
5. Key confirmation is implicit: the login request/response only decrypt with the right key

Visual: the sequence diagram and the key-derivation flowchart from `docs/SiFT v0.7 protocol diagram.md`.

### Slide 5: Live demo of our implementation
Setup (two terminals, `pip install -r requirements.txt`, pycryptodome 3.23.0):
```bash
cd SiFTv0.7/server && python3 server.py      # asks for key passphrase, prints fingerprint
cd SiFTv0.7/client && python3 client.py
```
Script:
1. Point at the fingerprint the server printed at startup
2. Client shows the same fingerprint → type `y` (also show what `n` does: connection closes)
3. Show the debug output: `04 00` and `04 10` messages are cleartext (payload 129 / 347 B)
4. Login `alice` / `aaa`: from here every header is followed by EPD + MAC
5. `pwd`, `mkd demo`, `cd demo`, `upl test_1.txt`, `ls`, `dnl test_1.txt`, `bye`
6. Optional: `cmp client/test_1.txt server/users/alice/demo/test_1.txt` to show the file arrived intact

Talking point: a different `rnd` and a new key on every run, so the same `pwd` command
encrypts differently each connection.

---

## Part B: Team 03's SiFT v0.7

### Slide 6: Team 03's design in big steps
- Server has a **long-term P-256** key pair; the client makes an **ephemeral P-256** pair and an 8-byte C_ID
- Four messages; all MTP messages are AES-GCM, using an **all-zero key** until init finishes, and
  three of them are also **HPKE**-encrypted (AES-256-GCM):

| # | Type | Content |
|---|------|---------|
| req_0 | `04 00` | `DER(C_PK) \| C_ID` (only the zero key, effectively cleartext) |
| res_0 | `04 10` | `HPKE_to_C_PK[ C_ID \| DER(S_PK) \| ECDSA_sig(C_ID \| S_PK) \| S_ID ]` |
| req_1 | `04 01` | `HPKE_to_S_PK[ SHA-256(req_0 \| K) ]` |
| res_1 | `04 11` | `HPKE_to_C_PK[ SHA-256(res_0 \| K) ]` |

- `K = HKDF-SHA256(ECDH(C_SK, S_PK), salt = SHA-256(C_ID | S_ID), "sift session key")`
- User checks `SHA-256(S_PK)` fingerprint, as in ours
- Explicit key confirmation with req_1 / res_1, then K goes to MTP

### Slide 7: Ours compared with theirs

| | Ours | Team 03 |
|---|---|---|
| Messages | 2 | 4 |
| Key agreement | ephemeral–ephemeral X25519 | **ephemeral–static** ECDH P-256 |
| Server randomness in K | server_random + server ephemeral key | only S_ID (in the salt) |
| Forward secrecy | yes | **no** (spec admits it) |
| Signature covers | whole transcript | `C_ID \| S_PK` only |
| Handshake confidentiality | none (not needed) | HPKE |
| Key confirmation | implicit (login MAC) | explicit hashes |

### Slide 8: How we implemented it
- Separate folder `SiFT v0.7 - Team 03/`; Login/Cmd/Upl/Dnl copied unchanged
- `siftinit.py` new; `siftmtp.py` adapted (zero key until init, new `04 xx` types); keygen → P-256
- HPKE from pycryptodome ≥ 3.22 (`Crypto.Protocol.HPKE`)
- The spec was ambiguous in several places; we documented our assumptions (`NOTES.md`):
  sqn continues across the key switch, 64-byte raw ECDSA signature, full 32-byte salt,
  `SHA256(msg || K)`, HPKE base mode with empty info, `00 07` version bytes

### Slide 9: Live demo of Team 03's protocol
```bash
cd "SiFT v0.7 - Team 03"/server && python3 keygen.py && python3 server.py
cd "SiFT v0.7 - Team 03"/client && python3 client.py
```
Script:
1. Accept the fingerprint with `y`
2. Point at the four init messages in the server log: `04 00` (127 B), `04 10` (280 B),
   `04 01` (141 B), `04 11` (141 B), and "Init completed, session key installed"
3. Show the server log line "Outgoing init res_0 (before HPKE)" next to the encrypted EPD
4. Login `alice` / `aaa`, then the same commands as in demo A (`pwd`, `mkd`, `cd`, `upl`, `ls`, `dnl`)
5. If Team 03's code is available: run **their client against our server** (and the other way round) to show interop

### Slide 10: Security analysis of Team 03's Init Protocol
Full text: `SiFT v0.7 - Team 03/security_analysis.md`. Key points:
- **No real forward secrecy.** K depends on `ECDH(C_SK, S_PK)` (static server key, like RSA key
  exchange in TLS ≤ 1.2). With a stolen S_SK the attacker knows Z and can decrypt req_1; only the
  8-byte S_ID (HPKE-encrypted to the ephemeral C_PK) is missing, so 2^64 offline guesses recover K.
- **Server authentication rests only on the user's fingerprint check.** The signature is
  verified with the S_PK carried in the same message, so on its own it proves nothing;
  a MITM with its own key pair passes unless the user compares the fingerprint.
- **MITM that swaps C_PK is caught.** The attacker cannot compute the client's K, so it cannot
  produce res_1. The confirmation hashes act like TLS Finished messages.
- **Narrow signature.** It covers `C_ID | S_PK`, not S_ID or C_PK; integrity of those relies on
  the later key confirmation instead of the signature.
- **Ad hoc MAC.** `SHA256(msg || K)` is used as a MAC instead of HMAC, and K itself is used
  both for confirmation and as the MTP key (no key separation). Not obviously exploitable,
  but not best practice.
- **DoS cost.** An unauthenticated req_0 makes the server do an ECDSA signature and an HPKE
  encryption; and, as the spec says, nothing limits password guessing across connections.
- **HPKE adds little.** Base-mode HPKE is unauthenticated, and the content of res_0 is not
  secret (S_PK is public). It hides S_ID but does not add authentication.

### Slide 11: Evaluation of Team 03's specification
Full text: `SiFT v0.7 - Team 03/spec_evaluation.md`.
- Verdict: met the criteria; the only gaps are the ambiguities recorded in `NOTES.md`
- Positives: concrete algorithm choices (P-256, HPKE AES-256-GCM, `fips-186-3`, HKDF context
  string); honest security-considerations section; step-by-step narrative
- Ambiguities where we had to choose a reading (questions 1–9 in `NOTES.md`):
  - sequence numbers: "login sqn = 00 01" vs "restarts at the beginning of the session"
  - signature encoding (raw 64 B or DER?) not given, so res_0 cannot be parsed without guessing
  - "16-byte salt consisting of the SHA256 hash" while SHA-256 is 32 bytes
  - "hash updated with the session key": order and exact input not defined
  - HPKE mode / info / AAD, key encoding not stated
  - y/n vs y/Y/n/N inconsistency; examples still show `00 06`; MTP text still says "static all-zero key" for login
  - no byte-level format diagrams and no test vectors for the init messages
- Interactions with Team 03: summarize the memo(s) here (what we asked, what they answered)

### Slide 12: Summary / questions
- Both protocols work end to end; ours adds forward secrecy, theirs adds explicit key confirmation
- Main lesson: a spec needs byte-level formats and test vectors to be implementable without guessing
