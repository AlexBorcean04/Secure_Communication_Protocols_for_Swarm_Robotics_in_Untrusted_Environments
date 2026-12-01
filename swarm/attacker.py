import os
import struct
import threading

from . import protocol as P


class AttackResult:
    __slots__ = ("out", "attack_type", "blocked", "detail", "inject")

    def __init__(self, out, attack_type="", blocked=None, detail="", inject=None):
        self.out = out              # frame to hand to receiver, or None = dropped
        self.attack_type = attack_type
        self.blocked = blocked      # True/False/None(no attack this cycle)
        self.detail = detail
        self.inject = inject        # (lin_x, ang_z) forced directly, else None


class Attacker:
    def __init__(self):
        self.active = False
        self.attack_mode = "path_hijack"   # path_hijack|stop_command|replay|insider|combined
        self.target = "all"
        self._cache = {}
        self._replay_now = {}
        self.lock = threading.Lock()
        self.attempts = 0
        self.blocked = 0
        self.succeeded = 0

    def _targets(self, robot_name):
        return self.target == "all" or self.target == robot_name

    def _tally(self, blocked):
        self.attempts += 1
        if blocked:
            self.blocked += 1
        else:
            self.succeeded += 1

    def intercept(self, frame, robot_name, mode, channel):
        if not self.active or not self._targets(robot_name):
            return AttackResult(frame)
        which = self.attack_mode
        if which == "combined":
            which = {"plain": "path_hijack", "auth": "stop_command",
                     "secure": "replay"}.get(mode, "path_hijack")
        if which == "path_hijack":
            return self._path_hijack(frame, robot_name, mode)
        if which == "stop_command":
            return self._stop_command(frame, robot_name, mode, channel)
        if which == "replay":
            return self._replay(frame, robot_name, mode)
        # insider is not a wire attack — pass through (handled by BFT layer)
        return AttackResult(frame)

    def _path_hijack(self, frame, robot_name, mode):
        if mode == "plain":
            _, ang, dur = struct.unpack(">fff", frame[P.HEADER_SIZE:P.HEADER_SIZE + 12])
            mod = struct.pack(">fff", 0.25, 1.8, dur)
            self._tally(False)
            return AttackResult(frame[:P.HEADER_SIZE] + mod, "PATH_HIJACK", False,
                                f"ang_z {ang:.2f} -> 1.80")
        idx = 16 if mode == "auth" else 27
        t = bytearray(frame)
        t[idx] ^= (0x80 if mode == "auth" else 0x01)
        self._tally(True)
        label = "flipped payload byte 16" if mode == "auth" else "flipped ct byte 27"
        return AttackResult(bytes(t), "PATH_HIJACK", True, label)

    def _stop_command(self, frame, robot_name, mode, channel):
        if mode == "plain":
            self._tally(False)
            # drop the legit frame and force a direct stop injection
            return AttackResult(None, "STOP_CMD", False, "injected stop (0,0)",
                                inject=(0.0, 0.0))
        if mode == "auth":
            forged = (P.pack_header(P.MSG_CMD_VEL, 99, channel.dst_id,
                                    channel.seq_out + 5)
                      + struct.pack(">fff", 0.0, 0.0, 3.0) + os.urandom(P.HMAC_SIZE))
            payload, reason = channel.recv("auth", forged)
            self._tally(payload is None)
            return AttackResult(frame, "STOP_CMD", payload is None,
                                f"forged HMAC -> {reason}")
        # secure
        forged = (P.pack_header(P.MSG_CMD_VEL, 99, channel.dst_id, channel.seq_out + 5)
                  + os.urandom(P.NONCE_SIZE) + os.urandom(12 + P.TAG_SIZE))
        payload, reason = channel.recv("secure", forged)
        self._tally(payload is None)
        return AttackResult(frame, "STOP_CMD", payload is None,
                            f"forged ciphertext -> {reason}")

    def _replay(self, frame, robot_name, mode):
        # forward-then-replay alternation so the replayed frame was actually
        # accepted by the receiver (its seq is in the replay window).
        with self.lock:
            replay_now = self._replay_now.get(robot_name, False)
            cached = self._cache.get(robot_name)
            if not replay_now or cached is None:
                self._cache[robot_name] = frame
                self._replay_now[robot_name] = True
                return AttackResult(frame)          # forward, no attack this cycle
            self._replay_now[robot_name] = False
        seq = P.parse_header(cached)["seq_num"]
        if mode == "plain":
            self._tally(False)
            return AttackResult(cached, "REPLAY", False, f"resent seq={seq}")
        self._tally(True)
        return AttackResult(cached, "REPLAY", True, f"resent seq={seq}")

    def mitm_transform(self, frame, robot_name, mode):
        """Pure-bytes transform for a network MITM with NO keys and NO channel
        object. Returns (deliver: list[bytes], event_dict|None) where `deliver`
        is the set of frames that actually reach the receiver (possibly empty =
        dropped, possibly the legit frame plus a forged one)."""
        if not self.active or not self._targets(robot_name):
            return [frame], None
        which = self.attack_mode
        if which == "combined":
            which = {"plain": "path_hijack", "auth": "stop_command",
                     "secure": "replay"}.get(mode, "path_hijack")
        hdr = P.parse_header(frame)
        dst = hdr["dst_id"] if hdr else P.BROADCAST

        if which == "path_hijack":
            if mode == "plain":
                _, ang, dur = struct.unpack(">fff", frame[P.HEADER_SIZE:P.HEADER_SIZE + 12])
                mod = struct.pack(">fff", 0.25, 1.8, dur)
                self._tally(False)
                return [frame[:P.HEADER_SIZE] + mod], dict(
                    attack_type="PATH_HIJACK", blocked=False, detail=f"ang_z {ang:.2f}->1.80")
            idx = 16 if mode == "auth" else 27
            t = bytearray(frame)
            t[idx] ^= (0x80 if mode == "auth" else 0x01)
            self._tally(True)
            return [bytes(t)], dict(attack_type="PATH_HIJACK", blocked=True,
                                    detail="byte flip (receiver rejects)")

        if which == "stop_command":
            if mode == "plain":
                forged = (P.pack_header(P.MSG_CMD_VEL, 99, dst, hdr["seq_num"] + 5)
                          + struct.pack(">fff", 0.0, 0.0, 3.0))
                self._tally(False)
                return [forged], dict(attack_type="STOP_CMD", blocked=False,
                                      detail="forged plain stop delivered")
            # auth/secure: forged frame is delivered but the receiver rejects it;
            # the legit frame also still arrives.
            forged = (P.pack_header(P.MSG_CMD_VEL, 99, dst, hdr["seq_num"] + 5)
                      + os.urandom(12)
                      + (os.urandom(P.HMAC_SIZE) if mode == "auth"
                         else os.urandom(P.NONCE_SIZE + P.TAG_SIZE - 12 + 12)))
            self._tally(True)
            return [frame, forged], dict(attack_type="STOP_CMD", blocked=True,
                                         detail="forged frame (receiver rejects)")

        if which == "replay":
            with self.lock:
                replay_now = self._replay_now.get(robot_name, False)
                cached = self._cache.get(robot_name)
                if not replay_now or cached is None:
                    self._cache[robot_name] = frame
                    self._replay_now[robot_name] = True
                    return [frame], None
                self._replay_now[robot_name] = False
            seq = P.parse_header(cached)["seq_num"]
            self._tally(mode != "plain")
            return [cached], dict(attack_type="REPLAY", blocked=(mode != "plain"),
                                  detail=f"resent seq={seq}")
        return [frame], None

    def summary(self):
        pct = (100.0 * self.blocked / self.attempts) if self.attempts else 0.0
        return dict(attempts=self.attempts, blocked=self.blocked,
                    succeeded=self.succeeded, block_pct=pct)
