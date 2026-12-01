"""Transport tests: native->cli fallback + real localhost UDP MITM. No Gazebo."""
import struct
import pytest

from swarm import protocol as P
from swarm.crypto import SecureChannel, KeyAgreement
from swarm.attacker import Attacker
from swarm.transport import make_gz_io, UdpWire, parse_pose

PAYLOAD = struct.pack(">fff", 0.25, 0.10, 0.20)


def test_native_falls_back_to_cli_when_bindings_absent():
    io = make_gz_io("native")
    assert io.backend in ("native", "cli")
    # on this Windows host specifically there are no bindings:
    if io.backend == "cli":
        assert hasattr(io, "read_pose") and hasattr(io, "cmd_vel")


def test_cli_pose_parse():
    sample = """pose {
      position { x: 1.5 y: -2.25 z: 0.1 }
      orientation { x: 0 y: 0 z: 0.3826834 w: 0.9238795 }
    }"""
    x, y, yaw = parse_pose(sample)
    assert abs(x - 1.5) < 1e-6 and abs(y + 2.25) < 1e-6
    assert abs(yaw - 0.7853982) < 1e-3      # ~45 deg


def _chan():
    keys = KeyAgreement(key_mode="psk", ids=(1, 2))
    return SecureChannel(1, 2, keys), SecureChannel(1, 2, keys)


@pytest.mark.parametrize("mode", ["plain", "auth", "secure"])
def test_udp_clean_delivery_no_attacker(mode):
    tx, rx = _chan()
    wire = UdpWire("robot_1", mode, attacker=None, with_mitm=False)
    try:
        frame = tx.send(mode, P.MSG_CMD_VEL, PAYLOAD)
        delivered, latency = wire.transit(frame)
        assert len(delivered) == 1
        out, reason = rx.recv(mode, delivered[0])
        assert out == PAYLOAD and reason is None
        assert latency >= 0.0
    finally:
        wire.close()


def test_udp_plain_hijack_alters_delivered_command():
    tx, rx = _chan()
    atk = Attacker(); atk.active = True; atk.attack_mode = "path_hijack"
    wire = UdpWire("robot_1", "plain", attacker=atk, with_mitm=True)
    try:
        frame = tx.send("plain", P.MSG_CMD_VEL, PAYLOAD)
        delivered, _ = wire.transit(frame)
        assert len(delivered) == 1
        out, _ = rx.recv("plain", delivered[0])
        lin, ang, dur = struct.unpack(">fff", out[:12])
        assert abs(ang - 1.8) < 1e-5        # command was hijacked over the wire
    finally:
        wire.close()


def test_udp_secure_tamper_rejected_after_socket():
    tx, rx = _chan()
    atk = Attacker(); atk.active = True; atk.attack_mode = "path_hijack"
    wire = UdpWire("robot_1", "secure", attacker=atk, with_mitm=True)
    try:
        frame = tx.send("secure", P.MSG_CMD_VEL, PAYLOAD)
        delivered, _ = wire.transit(frame)
        assert len(delivered) == 1
        out, reason = rx.recv("secure", delivered[0])
        assert out is None and reason == "bad AEAD tag"
    finally:
        wire.close()


def test_udp_stop_plain_delivers_forged_stop():
    tx, rx = _chan()
    atk = Attacker(); atk.active = True; atk.attack_mode = "stop_command"
    wire = UdpWire("robot_1", "plain", attacker=atk, with_mitm=True)
    try:
        frame = tx.send("plain", P.MSG_CMD_VEL, PAYLOAD)
        delivered, _ = wire.transit(frame)
        assert len(delivered) == 1
        out, _ = rx.recv("plain", delivered[0])
        lin, ang, dur = struct.unpack(">fff", out[:12])
        assert lin == 0.0 and ang == 0.0     # robot is told to stop
    finally:
        wire.close()


def test_udp_replay_auth_rejected_over_wire():
    keys = KeyAgreement(key_mode="psk", ids=(1, 2))
    tx, rx = SecureChannel(1, 2, keys), SecureChannel(1, 2, keys)
    atk = Attacker(); atk.active = True; atk.attack_mode = "replay"
    wire = UdpWire("robot_1", "auth", attacker=atk, with_mitm=True)
    try:
        # cycle 1: forwarded normally, accepted
        f1 = tx.send("auth", P.MSG_CMD_VEL, PAYLOAD)
        d1, _ = wire.transit(f1)
        assert rx.recv("auth", d1[0])[0] == PAYLOAD
        # cycle 2: attacker replays the cached (already-accepted) frame
        f2 = tx.send("auth", P.MSG_CMD_VEL, PAYLOAD)
        d2, _ = wire.transit(f2)
        out, reason = rx.recv("auth", d2[0])
        assert out is None and "replay" in reason
    finally:
        wire.close()
