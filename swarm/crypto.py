import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from . import protocol as P

MASTER_KEY = b"thesis-demo-swarm-master-key-32!"   
assert len(MASTER_KEY) == 32

class ReplayWindow:
    def __init__(self, width=P.REPLAY_W):
        self.width = width
        self.top = 0
        self.mask = 0
        self.started = False

    def check_and_update(self, seq):
        """Return (accepted: bool, reason: str)."""
        if not self.started:
            self.started = True
            self.top = seq
            self.mask = 1
            return True, ""
        if seq > self.top:
            shift = seq - self.top
            self.mask = ((self.mask << shift) | 1) & ((1 << self.width) - 1)
            self.top = seq
            return True, ""
        if seq == self.top:
            return False, "duplicate"
        offset = self.top - seq
        if offset >= self.width:
            return False, "too old"
        if (self.mask >> offset) & 1:
            return False, "duplicate"
        self.mask |= (1 << offset)
        return True, ""


class KeyAgreement:

    def __init__(self, key_mode="ecdh", ids=(1, 2, 3), psk=MASTER_KEY,
                 session_salt=None):
        self.key_mode = key_mode
        self.psk = psk
        self.session_salt = session_salt if session_salt is not None else os.urandom(16)
        self.ids = tuple(ids)
        # X25519 ephemeral keys (PFS) — regenerated every construction (= session)
        self._x_priv = {i: X25519PrivateKey.generate() for i in self.ids}
        self._x_pub = {i: self._x_priv[i].public_key() for i in self.ids}
        # Ed25519 identity keys for signed votes (bft.py)
        self._ed_priv = {i: Ed25519PrivateKey.generate() for i in self.ids}
        self._ed_pub = {i: self._ed_priv[i].public_key() for i in self.ids}

    def x_public_bytes(self, i):
        from cryptography.hazmat.primitives import serialization
        return self._x_pub[i].public_bytes_raw()

    def ed_public(self, i):
        return self._ed_pub[i]

    def ed_private(self, i):
        return self._ed_priv[i]

    def root_secret(self, a, b):
        if self.key_mode == "psk":
            return self.psk
        lo, hi = sorted((a, b))
        # order-independent: priv(lo) x pub(hi) == priv(hi) x pub(lo)
        return self._x_priv[lo].exchange(self._x_pub[hi])

    def session_keys(self, src, dst):
        root = self.root_secret(src, dst)
        info_base = src.to_bytes(2, "big") + dst.to_bytes(2, "big")
        mac = HKDF(algorithm=hashes.SHA256(), length=32, salt=self.session_salt,
                   info=info_base + b"mac").derive(root)
        aead = HKDF(algorithm=hashes.SHA256(), length=32, salt=self.session_salt,
                    info=info_base + b"aead").derive(root)
        return mac, aead


def default_keyagreement(key_mode="psk", ids=(1, 2, 3)):
    """Convenience for legacy callers (e.g. the startup self-test)."""
    return KeyAgreement(key_mode=key_mode, ids=ids)



class SecureChannel:
    def __init__(self, src_id, dst_id, keys=None):
        self.src_id = src_id
        self.dst_id = dst_id
        self.seq_out = 0
        self.replay = ReplayWindow()
        if keys is None:
            keys = default_keyagreement("psk", ids=(src_id, dst_id))
        self.keys = keys
        self.mac_key, self.aead_key = keys.session_keys(src_id, dst_id)
        self.aead = ChaCha20Poly1305(self.aead_key)

    def send(self, mode, msg_type, payload):
        seq = self.seq_out
        self.seq_out += 1
        header = P.pack_header(msg_type, self.src_id, self.dst_id, seq)
        if mode == "plain":
            return header + payload
        if mode == "auth":
            tag = hmac.new(self.mac_key, header + payload, hashlib.sha256).digest()
            return header + payload + tag
        if mode == "secure":
            nonce = (self.src_id.to_bytes(2, "big") + self.dst_id.to_bytes(2, "big")
                     + seq.to_bytes(8, "big"))
            ct = self.aead.encrypt(nonce, payload, header)
            return header + nonce + ct
        raise ValueError(f"unknown mode {mode}")

    def recv(self, mode, frame):
        """Return (payload, None) on success, (None, reason) on failure."""
        hdr = P.parse_header(frame)
        if hdr is None:
            return None, "short header"
        seq = hdr["seq_num"]
        if mode == "plain":
            return frame[P.HEADER_SIZE:], None
        if mode == "auth":
            if len(frame) < P.HEADER_SIZE + P.HMAC_SIZE:
                return None, "truncated"
            body, tag = frame[:-P.HMAC_SIZE], frame[-P.HMAC_SIZE:]
            expect = hmac.new(self.mac_key, body, hashlib.sha256).digest()
            if not hmac.compare_digest(tag, expect):
                return None, "bad HMAC"
            ok, reason = self.replay.check_and_update(seq)
            if not ok:
                return None, f"replay: {reason}"
            return body[P.HEADER_SIZE:], None
        if mode == "secure":
            if len(frame) < P.HEADER_SIZE + P.NONCE_SIZE + P.TAG_SIZE:
                return None, "truncated"
            header = frame[:P.HEADER_SIZE]
            nonce = frame[P.HEADER_SIZE:P.HEADER_SIZE + P.NONCE_SIZE]
            ct = frame[P.HEADER_SIZE + P.NONCE_SIZE:]
            try:
                payload = self.aead.decrypt(nonce, ct, header)
            except Exception:
                return None, "bad AEAD tag"
            ok, reason = self.replay.check_and_update(seq)
            if not ok:
                return None, f"replay: {reason}"
            return payload, None
        return None, f"unknown mode {mode}"
