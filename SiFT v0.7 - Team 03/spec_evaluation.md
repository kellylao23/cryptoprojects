# Evaluation of Team 03's SiFT v0.7 specification

The assignment asks whether the specification contains all the information needed for the
implementation, and whether it is easy to interpret, both for people and for AI coding agents.
This evaluation is based on our experience of implementing it (`client/`, `server/`).

## Verdict

**The specification met these criteria, apart from the ambiguities listed in `NOTES.md`.**
We could implement the full protocol from the text alone, and it runs end to end
(handshake, login, all seven commands, upload and download). Every item in `NOTES.md` is there
because the spec could be read in more than one way at that point. Everything else was clear
enough to implement without guessing.

## What worked well

- **Concrete cryptographic choices.** The spec names exact primitives and parameters rather than
  families: P-256 for all keys, ECDSA with SHA-256 in `fips-186-3` mode, HPKE with AES-256-GCM,
  HKDF-SHA256 with a 32-byte output and the context string `"sift session key"`, a 65-byte HPKE
  encapsulated key, 8-byte IDs. Most of `siftinit.py` maps one-to-one onto these sentences.
- **Clear message flow.** The four messages, their order, their MTP types (`04 00`, `04 10`,
  `04 01`, `04 11`) and the composition of each payload (`C_PK | C_ID`,
  `C_ID | S_PK | Sig | S_ID`, ...) are given explicitly.
- **Failure handling is specified.** For every check (signature, user rejection, confirmation
  hashes) the spec says that the connection must be dropped.
- **Fits the existing protocol.** The MTP changes (all-zero key until init finishes, then the
  derived key) are small and clearly stated; the other sub-protocols are unchanged, so most of
  the v0.6 code could be reused as is.
- **Honest security section.** It states the limitations itself: no client authentication, no
  forward secrecy if S_SK leaks, online password guessing.
- **Step-by-step narrative.** The long walk-through after the summary explains the *why* of each
  step, which helped us understand the intent where the wording was unclear.

## Where we had to make assumptions

These are the points we recorded as questions for Team 03 in `NOTES.md`. In each case the text
allowed more than one reading, so we chose one and kept it as a single constant or line in
`siftinit.py`:

1. Sequence numbers across the key switch: "login sqn = `00 01`" against "restarts at the
   beginning of the session". Our client keeps numbering continuous (init uses 1–2, then login
   uses 3) and now requires exactly the next sequence number on receive, matching the provided
   SiFT v0.7 reference server. The specification itself only requires received sequence numbers
   to increase, so implementations following the text literally could accept gaps.
2. Signature encoding (fixed 64-byte raw `r | s` or variable-length DER), which determines how
   res_0 is parsed.
3. HKDF salt: "16-byte salt consisting of the SHA256 hash", while SHA-256 gives 32 bytes.
4. "Hash updated with the session key": the exact input and order (`SHA256(msg | K)`?), and
   whether req_0 means the payload or the whole MTP message.
5. HPKE parameters: mode, `info`, AAD, one context per message.
6. Key encoding: DER SubjectPublicKeyInfo for C_PK and S_PK.
7. Version bytes: the examples still show `00 06`.
8. Whether the fingerprint check is the only server-identity check.
9. ECDSA nonce mode for signing and verifying.

Smaller editorial inconsistencies we noticed: the client prompt accepts "y or n" in one paragraph
and "y, Y, n and N" in another, and the MTP processing section still describes the login
messages as protected "with the static all-zero key".

## How the spec could be easier to implement

None of these change the protocol; they would remove the need for the assumptions above:

- a byte-level layout table for each init message (field, size, encoding), like the one for the
  MTP header;
- one worked example (test vector) of a full handshake with keys, IDs and intermediate values;
- the HKDF and confirmation-hash inputs written as formulas, e.g.
  `K = HKDF(IKM = Z, salt = SHA256(C_ID | S_ID), L = 32, ctx = "sift session key")`;
- updated examples (`00 07`) and one consistent wording for the y/n prompt and the sequence
  numbers.

For AI coding agents in particular, the formulas and test vectors would matter most. An agent
can follow the narrative well, but where it is ambiguous it chooses a reading silently, and only
a test vector would show that the choice was wrong.
