import struct
import pytest

from swarm import protocol as P
from swarm.crypto import SecureChannel, KeyAgreement, ReplayWindow


def _pair(key_mode="psk"):
    keys = KeyAgreement(key_mode=key_mode, ids=(1, 2))
    return SecureChannel(1, 2, keys), SecureChannel(1, 2, keys)


PAYLOAD = struct.pack(">fff", 0.25, 0.1, 0.2)


def test_header_pack_unpack():
    h = P.pack_header(P.MSG_CMD_VEL, 1, 2, 42, P.FLAG_PRIORITY)
    assert len(h) == P.HEADER_SIZE == 15
    d = P.parse_header(h)
    assert d == dict(version=1, msg_type=P.MSG_CMD_VEL, src_id=1, dst_id=2,
                     seq_num=42, flags=P.FLAG_PRIORITY)


def test_parse_short_header_returns_none():
    assert P.parse_header(b"\x00\x01") is None


@pytest.mark.parametrize("key_mode", ["psk", "ecdh"])
@pytest.mark.parametrize("mode", ["plain", "auth", "secure"])
def test_roundtrip(mode, key_mode):
    tx, rx = _pair(key_mode)
    frame = tx.send(mode, P.MSG_CMD_VEL, PAYLOAD)
    out, reason = rx.recv(mode, frame)
    assert reason is None and out == PAYLOAD


def test_auth_tamper_detected():
    tx, rx = _pair()
    fr = bytearray(tx.send("auth", P.MSG_CMD_VEL, PAYLOAD))
    fr[16] ^= 0x80
    out, reason = rx.recv("auth", bytes(fr))
    assert out is None and reason == "bad HMAC"


def test_secure_tamper_detected():
    tx, rx = _pair()
    fr = bytearray(tx.send("secure", P.MSG_CMD_VEL, PAYLOAD))
    fr[27] ^= 0x01
    out, reason = rx.recv("secure", bytes(fr))
    assert out is None and reason == "bad AEAD tag"


def test_secure_header_aad_tamper_detected():
    tx, rx = _pair()
    fr = bytearray(tx.send("secure", P.MSG_CMD_VEL, PAYLOAD))
    fr[1] ^= 0x01         
    out, reason = rx.recv("secure", bytes(fr))
    assert out is None and reason == "bad AEAD tag"


def test_ecdh_both_endpoints_match():
    keys = KeyAgreement(key_mode="ecdh", ids=(1, 2, 3))
    # the shared secret is order-independent
    assert keys.root_secret(1, 2) == keys.root_secret(2, 1)
    # and the derived session keys match for tx/rx built from the same agreement
    a = keys.session_keys(1, 2)
    b = keys.session_keys(1, 2)
    assert a == b
    # different pairs derive different keys
    assert keys.session_keys(1, 2) != keys.session_keys(1, 3)


def test_ecdh_separate_sessions_differ_pfs():
    k1 = KeyAgreement(key_mode="ecdh", ids=(1, 2))
    k2 = KeyAgreement(key_mode="ecdh", ids=(1, 2))
    assert k1.root_secret(1, 2) != k2.root_secret(1, 2)


def test_replay_same_frame_rejected():
    tx, rx = _pair()
    f = tx.send("auth", P.MSG_CMD_VEL, PAYLOAD)
    assert rx.recv("auth", f)[0] == PAYLOAD
    out, reason = rx.recv("auth", f)
    assert out is None and "replay" in reason


def test_replay_window_edges():
    w = ReplayWindow(width=64)
    assert w.check_and_update(100) == (True, "")
    assert w.check_and_update(100) == (False, "duplicate")
    assert w.check_and_update(101)[0] is True
    assert w.check_and_update(99)[0] is True     # within window, unseen
    assert w.check_and_update(99) == (False, "duplicate")
    # too old: 101 - 64 = 37 boundary
    assert w.check_and_update(101 - 64) == (False, "too old")
    assert w.check_and_update(101 - 63)[0] is True   # just inside window
    # far-future jump shifts window cleanly
    assert w.check_and_update(100000)[0] is True
    assert w.check_and_update(101) == (False, "too old")


def test_plain_has_no_replay_protection():
    tx, rx = _pair()
    f = tx.send("plain", P.MSG_CMD_VEL, PAYLOAD)
    assert rx.recv("plain", f)[0] == PAYLOAD
    assert rx.recv("plain", f)[0] == PAYLOAD     # plain accepts replays 


def test_forged_secure_rejected():
    import os
    forged = (P.pack_header(P.MSG_CMD_VEL, 99, 2, 0)
              + os.urandom(P.NONCE_SIZE) + os.urandom(12 + P.TAG_SIZE))
    tx, rx = _pair()
    out, reason = rx.recv("secure", forged)
    assert out is None


def test_forged_auth_rejected():
    import os
    forged = P.pack_header(P.MSG_CMD_VEL, 99, 2, 0) + PAYLOAD + os.urandom(P.HMAC_SIZE)
    tx, rx = _pair()
    out, reason = rx.recv("auth", forged)
    assert out is None and reason == "bad HMAC"
