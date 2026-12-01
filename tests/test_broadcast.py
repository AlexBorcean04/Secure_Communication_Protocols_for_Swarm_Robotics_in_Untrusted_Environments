import struct
import pytest

from swarm import protocol as P
from swarm.crypto import KeyAgreement
from swarm.broadcast import ReliableBroadcaster, build_receivers, LossyMedium

INNER = struct.pack(">ff", 1.0, 2.0)   # a fake MSG_WAYPOINT payload


def _bcast(robot_ids, mode="secure", max_retries=2):
    keys = KeyAgreement(key_mode="ecdh", ids=[1] + list(robot_ids))
    recvs = build_receivers(1, robot_ids, keys, mode)
    bc = ReliableBroadcaster(1, recvs, keys, mode, max_retries=max_retries)
    return bc, recvs


# ---- full delivery --------------------------------------------------------
@pytest.mark.parametrize("mode", ["plain", "auth", "secure"])
def test_full_delivery_no_loss(mode):
    bc, recvs = _bcast([2, 3, 4], mode)
    res = bc.broadcast(INNER, LossyMedium())
    assert res.success and not res.failed
    assert res.delivered == {2, 3, 4}
    assert res.transmissions == 3          # one frame each, no retry
    assert all(r.executed == 1 for r in recvs.values())


# ---- partial delivery detected -------------------------------------------
def test_partial_delivery_detected():
    bc, recvs = _bcast([2, 3, 4])
    res = bc.broadcast(INNER, LossyMedium(always_drop={4}))
    assert not res.success
    assert res.failed == [4]
    assert res.delivered == {2, 3}
    assert recvs[4].executed == 0          # robot 4 never got it
    assert res.attempts[4] == bc.max_retries + 1   # tried every time


# ---- retry recovers a transient loss -------------------------------------
def test_retry_recovers_transient_loss():
    class DropFirstData:
        def __init__(self):
            self.seen = {}
        def __call__(self, frame, robot):
            h = P.parse_header(frame)
            if h["msg_type"] == P.MSG_CMD_VEL:
                self.seen[robot] = self.seen.get(robot, 0) + 1
                if self.seen[robot] == 1:
                    return None            # drop only the first data frame
            return frame

    bc, recvs = _bcast([2, 3], max_retries=2)
    res = bc.broadcast(INNER, DropFirstData())
    assert res.success                     # recovered on retry
    assert res.attempts[2] == 2 and res.attempts[3] == 2
    assert all(r.executed == 1 for r in recvs.values())


def test_ack_loss_dedups_and_redelivers():
    class DropAckOnce:
        def __init__(self):
            self.dropped = set()
        def __call__(self, frame, robot):
            h = P.parse_header(frame)
            if h["msg_type"] == P.MSG_ACK and robot not in self.dropped:
                self.dropped.add(robot)
                return None                # lose each robot's first ACK
            return frame

    bc, recvs = _bcast([2, 3])
    res = bc.broadcast(INNER, DropAckOnce())
    assert res.success
    # robot received twice (data + retried data) but executed exactly once
    assert all(r.executed == 1 for r in recvs.values())
    assert res.attempts[2] == 2          


def test_quorum_success_with_minority_failures():
    bc, recvs = _bcast([2, 3, 4, 5, 6, 7, 8])     # N=7
    res = bc.broadcast(INNER, LossyMedium(always_drop={7, 8}))
    assert not res.success                 # 2 robots failed
    assert set(res.failed) == {7, 8}
    assert res.quorum_ok                   # 5/7 > 2/3 -> mission still succeeds


def test_no_quorum_when_majority_fails():
    bc, recvs = _bcast([2, 3, 4, 5])              # N=4
    res = bc.broadcast(INNER, LossyMedium(always_drop={4, 5}))
    assert not res.quorum_ok               # only 2/4 delivered


def test_tampered_ack_rejected_secure():
    class TamperAck:
        def __call__(self, frame, robot):
            h = P.parse_header(frame)
            if h["msg_type"] == P.MSG_ACK:
                b = bytearray(frame); b[-1] ^= 0x01   # corrupt the AEAD tag
                return bytes(b)
            return frame

    bc, recvs = _bcast([2], mode="secure", max_retries=1)
    res = bc.broadcast(INNER, TamperAck())
    # the robot executed (data got through) but the corrupted ACK never verifies,
    # so the sender reports the robot as failed (delivery not confirmed)
    assert res.failed == [2]
    assert any("ack_bad" in ev[3] for ev in res.log)
