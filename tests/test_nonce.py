import struct
from swarm import protocol as P
from swarm.crypto import SecureChannel, KeyAgreement

PAYLOAD = struct.pack(">fff", 0.25, 0.1, 0.2)


def _first_secure_frame(keys):
    ch = SecureChannel(1, 2, keys)
    frame = ch.send("secure", P.MSG_CMD_VEL, PAYLOAD)
    nonce = frame[P.HEADER_SIZE:P.HEADER_SIZE + P.NONCE_SIZE]
    return ch, frame, nonce


def test_nonce_repeats_but_key_differs_psk_restart():
    # PSK root identical across restarts, but session_salt is fresh each time
    s1 = KeyAgreement(key_mode="psk", ids=(1, 2))
    s2 = KeyAgreement(key_mode="psk", ids=(1, 2))
    _, _, n1 = _first_secure_frame(s1)
    _, _, n2 = _first_secure_frame(s2)
    assert n1 == n2                                   # nonce DOES repeat (seq=0)
    assert s1.session_salt != s2.session_salt         # salt is fresh
    assert s1.session_keys(1, 2) != s2.session_keys(1, 2)   # => keys differ


def test_nonce_repeats_but_key_differs_ecdh_restart():
    s1 = KeyAgreement(key_mode="ecdh", ids=(1, 2))
    s2 = KeyAgreement(key_mode="ecdh", ids=(1, 2))
    _, _, n1 = _first_secure_frame(s1)
    _, _, n2 = _first_secure_frame(s2)
    assert n1 == n2
    assert s1.root_secret(1, 2) != s2.root_secret(1, 2)     # ephemeral PFS
    assert s1.session_keys(1, 2) != s2.session_keys(1, 2)


def test_cross_session_frame_not_decryptable():
    # a frame from session 1 must NOT decrypt under session 2's keys
    s1 = KeyAgreement(key_mode="ecdh", ids=(1, 2))
    s2 = KeyAgreement(key_mode="ecdh", ids=(1, 2))
    _, frame1, _ = _first_secure_frame(s1)
    rx2 = SecureChannel(1, 2, s2)
    out, reason = rx2.recv("secure", frame1)
    assert out is None and reason == "bad AEAD tag"


def test_nonces_unique_within_session():
    keys = KeyAgreement(key_mode="ecdh", ids=(1, 2))
    ch = SecureChannel(1, 2, keys)
    seen = set()
    for _ in range(1000):
        fr = ch.send("secure", P.MSG_CMD_VEL, PAYLOAD)
        nonce = fr[P.HEADER_SIZE:P.HEADER_SIZE + P.NONCE_SIZE]
        assert nonce not in seen
        seen.add(nonce)
