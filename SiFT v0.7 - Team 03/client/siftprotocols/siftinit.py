#python3

# SiFT v0.7 Init Protocol as specified by Team 03
# (see _specification/SiFT v.07 specification by Team 03.md).
#
# Handshake (all four messages are carried by MTP under the all-zero key):
#
#   req_0  (04 00)  C -> S : DER(C_PK) | C_ID                         (91 + 8 bytes)
#   res_0  (04 10)  S -> C : HPKE_C_PK[ C_ID | DER(S_PK) | Sig | S_ID ]
#                            Sig = ECDSA-P256 (DSS fips-186-3) over SHA256(C_ID | DER(S_PK))
#   req_1  (04 01)  C -> S : HPKE_S_PK[ SHA256(req_0 | session_key) ]
#   res_1  (04 11)  S -> C : HPKE_C_PK[ SHA256(res_0 plaintext | session_key) ]
#
#   HPKE      : base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM;
#               sent as enc (65 bytes) | ciphertext
#   session_key = HKDF-SHA256(ECDH(C_SK, S_PK), 32,
#                             salt = SHA256(C_ID | S_ID), context = b'sift session key')
#
# Open questions about the spec are tracked in NOTES.md (team03 folder root).

import hmac
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.Protocol import HPKE
from Crypto.Protocol.DH import key_agreement
from Crypto.Protocol.KDF import HKDF
from Crypto.Random import get_random_bytes
from Crypto.Signature import DSS
from siftprotocols.siftmtp import SiFT_MTP_Error


class SiFT_INIT_Error(Exception):

    def __init__(self, err_msg):
        self.err_msg = err_msg
        super().__init__(err_msg)


class SiFT_INIT:
    def __init__(self, mtp):

        self.DEBUG = True
        # --------- CONSTANTS ------------
        self.curve = 'P-256'
        self.size_id = 8               # C_ID and S_ID
        self.size_pubkey_der = 91      # P-256 SubjectPublicKeyInfo (DER)
        self.size_hpke_enc = 65        # HPKE encapsulated key (uncompressed P-256 point)
        self.size_key = 32
        self.size_signature = 64       # DSS 'binary' encoding (r | s)
        self.size_hash = 32
        self.size_req_0 = self.size_pubkey_der + self.size_id
        self.size_res_0 = 2 * self.size_id + self.size_pubkey_der + self.size_signature
        self.hpke_aead = HPKE.AEAD.AES256_GCM
        self.kdf_context = b'sift session key'
        # --------- STATE ------------
        self.mtp = mtp
        self.server_key = None  # long-term P-256 private key (server only)


    # sets the server's long-term P-256 private key (to be used by the server)
    def set_server_key(self, key):
        if not key.has_private() or key.curve != 'NIST P-256':
            raise SiFT_INIT_Error('Server key must be a P-256 private key')
        self.server_key = key


    # SHA-256 fingerprint of a DER-encoded public key, as hex string
    @staticmethod
    def fingerprint(pubkey_der):
        return SHA256.new(pubkey_der).hexdigest()


    # ---------- crypto helpers ----------

    # imports a DER-encoded P-256 public key
    def import_pubkey(self, pubkey_der):
        try:
            key = ECC.import_key(pubkey_der)
        except (ValueError, IndexError, TypeError):
            raise SiFT_INIT_Error('Invalid public key received')
        if key.has_private() or key.curve != 'NIST P-256':
            raise SiFT_INIT_Error('Received key is not a P-256 public key')
        return key


    # HPKE-encrypts plaintext to the given public key, returns enc | ciphertext
    def hpke_seal(self, receiver_pubkey, plaintext):
        encryptor = HPKE.new(receiver_key=receiver_pubkey, aead_id=self.hpke_aead)
        ciphertext = encryptor.seal(plaintext)
        return encryptor.enc + ciphertext


    # HPKE-decrypts enc | ciphertext with the given private key
    def hpke_open(self, receiver_privkey, data):
        if len(data) <= self.size_hpke_enc:
            raise SiFT_INIT_Error('HPKE message too short')
        try:
            decryptor = HPKE.new(receiver_key=receiver_privkey, aead_id=self.hpke_aead,
                                 enc=data[:self.size_hpke_enc])
            return decryptor.unseal(data[self.size_hpke_enc:])
        except ValueError:
            raise SiFT_INIT_Error('HPKE decryption failed')


    # ECDH (P-256) + HKDF-SHA256 with salt SHA256(C_ID | S_ID) and context 'sift session key'
    def derive_session_key(self, own_privkey, peer_pubkey, c_id, s_id):
        salt = SHA256.new(c_id + s_id).digest()
        kdf = lambda z: HKDF(z, self.size_key, salt, SHA256, context=self.kdf_context)
        try:
            return key_agreement(static_priv=own_privkey, static_pub=peer_pubkey, kdf=kdf)
        except ValueError:
            raise SiFT_INIT_Error('ECDH key agreement failed')


    # SHA256(message | session key), used for the confirmations in req_1 and res_1
    def confirmation_hash(self, message, key):
        h = SHA256.new(message)
        h.update(key)
        return h.digest()


    # the message signed by the server: SHA256(C_ID | DER(S_PK))
    def signed_hash(self, c_id, server_pubkey_der):
        return SHA256.new(c_id + server_pubkey_der)


    # ---------- message builders / parsers ----------

    def parse_req_0(self, req_0):
        if len(req_0) != self.size_req_0:
            raise SiFT_INIT_Error('Init request 0 has invalid length')
        return req_0[:self.size_pubkey_der], req_0[self.size_pubkey_der:]


    def build_res_0(self, c_id, server_pubkey_der, signature, s_id):
        return c_id + server_pubkey_der + signature + s_id


    def parse_res_0(self, res_0):
        if len(res_0) != self.size_res_0:
            raise SiFT_INIT_Error('Init response 0 has invalid length')
        i = 0
        c_id = res_0[i:i + self.size_id]; i += self.size_id
        server_pubkey_der = res_0[i:i + self.size_pubkey_der]; i += self.size_pubkey_der
        signature = res_0[i:i + self.size_signature]; i += self.size_signature
        s_id = res_0[i:]
        return c_id, server_pubkey_der, signature, s_id


    def _debug(self, label, data):
        if self.DEBUG:
            print(label + ' (' + str(len(data)) + '): ' + data.hex())
            print('------------------------------------------')


    def _receive(self, expected_type, name):
        try:
            msg_type, payload = self.mtp.receive_msg()
        except SiFT_MTP_Error as e:
            raise SiFT_INIT_Error('Unable to receive ' + name + ' --> ' + e.err_msg)
        if msg_type != expected_type:
            raise SiFT_INIT_Error(name + ' expected, but received something else')
        return payload


    def _send(self, msg_type, payload, name):
        try:
            self.mtp.send_msg(msg_type, payload)
        except SiFT_MTP_Error as e:
            raise SiFT_INIT_Error('Unable to send ' + name + ' --> ' + e.err_msg)


    # ---------- protocol handlers ----------

    # handles the init exchange (to be used by the server)
    def handle_init_server(self):

        if self.server_key is None:
            raise SiFT_INIT_Error('Server key is required for handling init at server')

        # req_0: DER(C_PK) | C_ID
        req_0 = self._receive(self.mtp.type_init_req_0, 'init request 0')
        self._debug('Incoming init req_0', req_0)
        client_pubkey_der, c_id = self.parse_req_0(req_0)
        client_pubkey = self.import_pubkey(client_pubkey_der)

        # res_0: HPKE_C_PK[ C_ID | DER(S_PK) | Sig(SHA256(C_ID | DER(S_PK))) | S_ID ]
        s_id = get_random_bytes(self.size_id)
        server_pubkey_der = self.server_key.public_key().export_key(format='DER')
        signer = DSS.new(self.server_key, 'fips-186-3')
        signature = signer.sign(self.signed_hash(c_id, server_pubkey_der))
        res_0 = self.build_res_0(c_id, server_pubkey_der, signature, s_id)
        self._debug('Outgoing init res_0 (before HPKE)', res_0)
        self._send(self.mtp.type_init_res_0, self.hpke_seal(client_pubkey, res_0),
                   'init response 0')

        # req_1: HPKE_S_PK[ SHA256(req_0 | key) ]
        req_1 = self.hpke_open(self.server_key,
                               self._receive(self.mtp.type_init_req_1, 'init request 1'))
        self._debug('Incoming init req_1 (after HPKE)', req_1)
        key = self.derive_session_key(self.server_key, client_pubkey, c_id, s_id)
        if not hmac.compare_digest(req_1, self.confirmation_hash(req_0, key)):
            raise SiFT_INIT_Error('Client confirmation hash does not match')

        # res_1: HPKE_C_PK[ SHA256(res_0 | key) ]
        res_1 = self.confirmation_hash(res_0, key)
        self._debug('Outgoing init res_1 (before HPKE)', res_1)
        self._send(self.mtp.type_init_res_1, self.hpke_seal(client_pubkey, res_1),
                   'init response 1')

        self.mtp.set_key(key)
        if self.DEBUG:
            print('Init completed, session key installed')


    # handles the init exchange (to be used by the client)
    # accept_server_key is called with the hex SHA-256 fingerprint of DER(S_PK)
    # and must return True only if the user answered y/Y
    def handle_init_client(self, accept_server_key):

        # req_0: DER(C_PK) | C_ID  (fresh ephemeral key pair and ID for every session)
        client_key = ECC.generate(curve=self.curve)
        c_id = get_random_bytes(self.size_id)
        req_0 = client_key.public_key().export_key(format='DER') + c_id
        self._debug('Outgoing init req_0', req_0)
        self._send(self.mtp.type_init_req_0, req_0, 'init request 0')

        # res_0
        res_0 = self.hpke_open(client_key,
                               self._receive(self.mtp.type_init_res_0, 'init response 0'))
        self._debug('Incoming init res_0 (after HPKE)', res_0)
        res_c_id, server_pubkey_der, signature, s_id = self.parse_res_0(res_0)
        if not hmac.compare_digest(res_c_id, c_id):
            raise SiFT_INIT_Error('Client ID in init response 0 does not match')
        server_pubkey = self.import_pubkey(server_pubkey_der)
        verifier = DSS.new(server_pubkey, 'fips-186-3')
        try:
            verifier.verify(self.signed_hash(c_id, server_pubkey_der), signature)
        except ValueError:
            raise SiFT_INIT_Error('Verification of server signature failed')

        if not accept_server_key(self.fingerprint(server_pubkey_der)):
            raise SiFT_INIT_Error('Server public key rejected by user')

        # req_1: HPKE_S_PK[ SHA256(req_0 | key) ]
        key = self.derive_session_key(client_key, server_pubkey, c_id, s_id)
        req_1 = self.confirmation_hash(req_0, key)
        self._debug('Outgoing init req_1 (before HPKE)', req_1)
        self._send(self.mtp.type_init_req_1, self.hpke_seal(server_pubkey, req_1),
                   'init request 1')

        # res_1: HPKE_C_PK[ SHA256(res_0 | key) ]
        res_1 = self.hpke_open(client_key,
                               self._receive(self.mtp.type_init_res_1, 'init response 1'))
        self._debug('Incoming init res_1 (after HPKE)', res_1)
        if not hmac.compare_digest(res_1, self.confirmation_hash(res_0, key)):
            raise SiFT_INIT_Error('Server confirmation hash does not match')

        del client_key
        self.mtp.set_key(key)
        if self.DEBUG:
            print('Init completed, session key installed')
