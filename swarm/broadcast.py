import struct

from . import protocol as P
from .crypto import SecureChannel


class Receiver:
    """One robot's receive side: verifies frames, de-dups by msg_id, emits ACKs."""

    def __init__(self, robot_id, src_id, keys, mode):
        self.robot_id = robot_id
        self.mode = mode
        self.recv_ch = SecureChannel(src_id, robot_id, keys)   # sender -> me
        self.ack_ch = SecureChannel(robot_id, src_id, keys)    # me -> sender
        self.delivered = set()      # msg_ids executed (accept-once)
        self.executed = 0

    def on_frame(self, frame):
        """Return (ack_frame|None, status). status: new|dup|rejected:<reason>."""
        payload, reason = self.recv_ch.recv(self.mode, frame)
        if payload is None:
            return None, f"rejected:{reason}"
        msg_id = struct.unpack(">I", payload[:4])[0]
        fresh = msg_id not in self.delivered
        if fresh:
            self.delivered.add(msg_id)
            self.executed += 1
        ack = self.ack_ch.send(self.mode, P.MSG_ACK, struct.pack(">I", msg_id))
        return ack, ("new" if fresh else "dup")


class BroadcastResult:
    def __init__(self, msg_id, delivered, failed, attempts, transmissions, quorum_ok, log):
        self.msg_id = msg_id
        self.delivered = delivered          # set of robot ids that ACKed
        self.failed = failed                # list of robot ids that never ACKed
        self.attempts = attempts            # robot -> number of (re)transmissions
        self.transmissions = transmissions  # total frames put on the wire
        self.quorum_ok = quorum_ok
        self.success = (len(failed) == 0)
        self.log = log                      # list of (msg_id, robot, attempt, event)

    def __repr__(self):
        return (f"<Broadcast msg={self.msg_id} delivered={sorted(self.delivered)} "
                f"failed={self.failed} tx={self.transmissions} quorum_ok={self.quorum_ok}>")


class ReliableBroadcaster:
    def __init__(self, src_id, receivers, keys, mode, max_retries=2,
                 quorum_frac=2.0 / 3.0):
        """receivers: dict {robot_id: Receiver}. quorum_frac: delivery to strictly
        more than this fraction counts as a mission success even if not 100%."""
        self.src_id = src_id
        self.receivers = receivers
        self.mode = mode
        self.max_retries = max_retries
        self.quorum_frac = quorum_frac
        self.send_ch = {r: SecureChannel(src_id, r, keys) for r in receivers}
        self.ack_verify = {r: SecureChannel(r, src_id, keys) for r in receivers}
        self._msg_id = 0

    def broadcast(self, inner_payload, medium):
        """medium(frame, robot) -> frame|None. Returns a BroadcastResult."""
        self._msg_id += 1
        mid = self._msg_id
        full = struct.pack(">I", mid) + inner_payload
        acked = set()
        attempts = {r: 0 for r in self.receivers}
        transmissions = 0
        log = []

        for attempt in range(self.max_retries + 1):
            pending = [r for r in self.receivers if r not in acked]
            if not pending:
                break
            for r in pending:
                attempts[r] += 1
                transmissions += 1
                frame = self.send_ch[r].send(self.mode, P.MSG_CMD_VEL, full)
                delivered = medium(frame, r)
                if delivered is None:
                    log.append((mid, r, attempt, "dropped"))
                    continue
                ack, status = self.receivers[r].on_frame(delivered)
                if ack is None:
                    log.append((mid, r, attempt, status))      
                    continue
                ack_back = medium(ack, r)                       # ACK can be lost too
                if ack_back is None:
                    log.append((mid, r, attempt, "ack_lost"))
                    continue
                ap, areason = self.ack_verify[r].recv(self.mode, ack_back)
                if ap is None:
                    log.append((mid, r, attempt, f"ack_bad:{areason}"))
                    continue
                acked.add(r)
                log.append((mid, r, attempt, f"acked:{status}"))

        failed = [r for r in self.receivers if r not in acked]
        n = len(self.receivers)
        quorum_ok = len(acked) > self.quorum_frac * n
        return BroadcastResult(mid, acked, failed, attempts, transmissions,
                               quorum_ok, log)


def build_receivers(src_id, robot_ids, keys, mode):
    return {r: Receiver(r, src_id, keys, mode) for r in robot_ids}


class LossyMedium:
    """Drops frames for robots in `always_drop`, and otherwise drops with
    probability `drop_prob` (seeded RNG for reproducible experiments)."""

    def __init__(self, always_drop=(), drop_prob=0.0, seed=0):
        import random
        self.always_drop = set(always_drop)
        self.drop_prob = drop_prob
        self.rng = random.Random(seed)

    def __call__(self, frame, robot):
        if robot in self.always_drop:
            return None
        if self.drop_prob and self.rng.random() < self.drop_prob:
            return None
        return frame
