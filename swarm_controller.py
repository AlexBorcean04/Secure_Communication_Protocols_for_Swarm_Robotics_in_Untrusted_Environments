#!/usr/bin/env python3
import math
import struct
import sys
import threading
import time

from swarm import config as cfgmod
from swarm import protocol as P
from swarm.crypto import SecureChannel, KeyAgreement
from swarm.attacker import Attacker
from swarm.control import make_controller, unicycle_step, heading_error, clamp
from swarm.transport import make_gz_io, UdpWire
from swarm.metrics import MetricsLogger
from swarm.bft import build_quorum, run_round   # used by the startup self-test
from swarm.subswarm import SubSwarm
from swarm import worldgen



# ATTACK-SCENARIO 
HIJACK_DURATION_S      = 8.0    # how long the plain robot is driven at the others
HIJACK_SPEED           = 0.8   
HIJACK_OMEGA_GAIN      = 1.5    # P-gain steering the plain heading at the target robot
HIJACK_COLLIDE_DIST    = 0.45   # centre distance counted as a collision
STOP_DELAY_S           = 4.0    # plain robot moves normally this long, THEN halts
REPLAY_DURATION_S      = 26.0   # whole replay scenario length
REPLAY_WARMUP_S        = 2.5    # robot_1 patrols normally this long first
REPLAY_PERIOD_S        = 3.0    # a replayed-command burst hits robot_1 every PERIOD
REPLAY_BURST_S         = 1.6
REPLAY_LAG_S           = 2.5    # how far in the PAST the replayed command is taken from


def plain_attack_velocity(scenario, v, omega, pose, elapsed):
    if scenario == "stop_command":
        return (0.0, 0.0) if elapsed >= STOP_DELAY_S else (v, omega)
    return v, omega


def hijack_velocity(pose, target_xy):
    x, y, yaw = pose
    tx, ty = target_xy if target_xy is not None else (0.0, 0.0)
    err = heading_error(math.atan2(ty - y, tx - x), yaw)
    return HIJACK_SPEED, clamp(HIJACK_OMEGA_GAIN * err, -1.5, 1.5)


def replay_stutter_active(elapsed):
    if elapsed < REPLAY_WARMUP_S:
        return False
    return ((elapsed - REPLAY_WARMUP_S) % REPLAY_PERIOD_S) < REPLAY_BURST_S


class Logger:
    _lock = threading.Lock()

    @staticmethod
    def _p(s, end="\n"):
        with Logger._lock:
            try:
                print(s, end=end, flush=True)
            except UnicodeEncodeError:
                enc = sys.stdout.encoding or "ascii"
                print(s.encode(enc, "replace").decode(enc), end=end, flush=True)

    @staticmethod
    def header(text):
        Logger._p(f"\n\033[1;96m{'=' * 72}\n  {text}\n{'=' * 72}\033[0m\n")

    @staticmethod
    def send(src, dst, mtype, mode, size, extra=""):
        c = {"plain": "\033[2m", "auth": "\033[94m", "secure": "\033[95m"}.get(mode, "")
        Logger._p(f"  {c}[SEND] {src:8s} -> {dst:8s}  {mtype:10s}  {mode:6s}  {size:3d}B\033[0m  {extra}")

    @staticmethod
    def recv(robot, src, mtype, mode, size, ok, reason=""):
        if ok:
            Logger._p(f"  \033[92m[RECV] {robot:8s} <- {src:8s}  {mtype:10s}  {mode:6s}  {size:3d}B  OK EXECUTED\033[0m")
        else:
            Logger._p(f"  \033[91m[DROP] {robot:8s} <- {src:8s}  {mtype:10s}  {mode:6s}  {size:3d}B  X REJECTED ({reason})\033[0m")

    @staticmethod
    def attack(atype, robot, mode, detail, blocked):
        status = "\033[92m BLOCKED\033[0m" if blocked else "\033[91m AFFECTED\033[0m"
        Logger._p(f"  \033[1;93m[ATTACKER] {atype:12s} -> {robot:8s}  {mode:6s}\033[0m  {detail}{status}")

    @staticmethod
    def info(text):
        Logger._p(f"  \033[2m{text}\033[0m")

    @staticmethod
    def warn(text):
        Logger._p(f"  \033[93m{text}\033[0m")



#  EAVESDROPPER
class Eavesdropper:
    """Models a PASSIVE wire listener: what can it actually recover from a frame?

    plain/auth carry the cmd_vel payload in CLEARTEXT (right after the 15-byte
    header), so the listener reads the command straight off the wire; secure is
    ChaCha20-Poly1305 ciphertext and yields nothing. This is robot_2's honest
    distinction from robot_3 — CONFIDENTIALITY, not motion: auth and secure give the
    identical integrity guarantee, so both robots move the same. Throttled per robot
    (~2 s) so the 5 Hz control loop doesn't flood the console."""
    _last = {}
    _lock = threading.Lock()
    INTERVAL = 2.0

    @staticmethod
    def observe(robot, mode, v, omega, frame):
        now = time.time()
        with Eavesdropper._lock:
            if now - Eavesdropper._last.get(robot, 0.0) < Eavesdropper.INTERVAL:
                return
            Eavesdropper._last[robot] = now
        if mode == "secure":
            tail = frame[-16:].hex()
            Logger._p(f"  \033[95m[EAVESDROP] {robot:8s} secure  ciphertext ...{tail}"
                      f"  <unreadable>\033[0m")
            return
        # plain/auth: the cmd_vel payload is cleartext on the wire — recover (v, w)
        # from the REAL frame bytes (offset 15..27) to prove it is readable.
        try:
            rv, rang, _ = struct.unpack(">fff", frame[P.HEADER_SIZE:P.HEADER_SIZE + 12])
        except Exception:
            rv, rang = v, omega          
        if mode == "plain":
            col, label = "\033[91m", "NO integrity - forgeable"
        else:  # auth
            col, label = "\033[93m", "tamper-proof, but READABLE"
        Logger._p(f"  {col}[EAVESDROP] {robot:8s} {mode:6s} command exposed: "
                  f"v={rv:.2f} ω={rang:.2f}  ({label})\033[0m")


#  TRACK FOLLOWER 
class TrackFollower(threading.Thread):
    def __init__(self, robot_name, track, mode, attacker, status, gz, keys, cfg,
                 metrics, attacker_transport, shared_poses=None):
        super().__init__(daemon=True)
        self.robot_name = robot_name
        self.mode = mode
        self.attacker = attacker
        self.status = status

        self.shared_poses = shared_poses if shared_poses is not None else {}
        self.gz = gz
        self.metrics = metrics
        self.attacker_transport = attacker_transport
        self.stop_event = threading.Event()
        self.dst_id = int(robot_name.split("_")[1])
        self.src_id = 1
        self.keys = keys
        self.channel = SecureChannel(self.src_id, self.dst_id, keys)
        self.controller = make_controller(cfg.get("controller", "pure_pursuit"),
                                          track, cfg)
        self.rate = cfg.get("rate_hz", 5.0)
        self._pose = (track[0][0], track[0][1], math.pi / 2)  # kinematic fallback
        self.wire = None
        if attacker_transport == "udp":
            self.wire = UdpWire(robot_name, mode, attacker, with_mitm=True)
        self.is_plain = (mode == "plain")
        self.scenario = None           
        self.attack_t0 = None
        self._hijack_logged = False
        self._stop_logged = False
        self._hijack_target = None      
        self._collision_logged = False
        self._cmd_log = []              
        self._replay_window = -1       

    def set_scenario(self, scenario):
        self.scenario = scenario
        self._cmd_log = []
        self._replay_window = -1
        self._hijack_target = None
        self._collision_logged = False

    def _get_pose(self):
        if self.gz and self.gz.available:
            p = self.gz.read_pose(self.robot_name)
            if p is not None:
                return p
        return self._pose

    def _execute(self, v, omega):
        if self.gz and self.gz.available:
            self.gz.cmd_vel(self.robot_name, v, omega)
        self._pose = unicycle_step(self._get_pose(), v, omega, 1.0 / self.rate)

    def run(self):
        period = 1.0 / self.rate
        if self.gz and self.gz.available:
            self.gz.start_pose_cache(self.robot_name)
        self.attack_t0 = time.time()
        while not self.stop_event.is_set():
            t0 = time.time()
            self._tick(period)
            dt = period - (time.time() - t0)
            if dt > 0:
                self.stop_event.wait(dt)

    def _tick(self, period):
        """One control cycle. Returns the EXECUTED (v, omega) and runs the per-cycle
        security-demo logging. Every attack scenario runs for a fixed duration; the
        plain robot's disruption is the executed-velocity override (no parking)."""
        pose = self._get_pose()
        self.shared_poses[self.robot_name] = pose    
        v, omega, info = self.controller.step(pose)

        if not self.attacker.active:
            exec_v, exec_w = v, omega                    
            self.status[self.robot_name] = "on_track"
            self._demo(v, omega, info, wire_attack=False)
        elif self.is_plain:
            exec_v, exec_w = self._plain_attack(v, omega, pose, info)
        else:
            exec_v, exec_w = v, omega
            self.status[self.robot_name] = "on_track"
            self._demo(v, omega, info, wire_attack=True)

        self._execute(exec_v, exec_w)
        return (exec_v, exec_w)
    
    def _plain_attack(self, v, omega, pose, info):
        elapsed = (time.time() - self.attack_t0) if self.attack_t0 else 0.0
        if self.scenario == "replay":
            exec_v, exec_w = self._replay_motion(v, omega, elapsed)
        elif self.scenario == "path_hijack":
            exec_v, exec_w = self._hijack_motion(v, omega, pose, elapsed)
        else:
            exec_v, exec_w = plain_attack_velocity(self.scenario, v, omega, pose, elapsed)
            if self.scenario == "stop_command" and elapsed >= STOP_DELAY_S:
                if not self._stop_logged:
                    self._stop_logged = True
                    Logger._p(f"  \033[91m[ATTACK] plain robot halted after {STOP_DELAY_S:.0f}s\033[0m")
                self.status[self.robot_name] = "diverted"
                self.attacker._tally(False)
            else:
                self.status[self.robot_name] = "on_track"
        # plain frames are forgeable: the legit frame is shown (eavesdropper) and
        # accepted on the wire; the visible disruption is the executed override above.
        self._demo(v, omega, info, wire_attack=False)
        return exec_v, exec_w

    def _hijack_motion(self, v, omega, pose, elapsed):
        """The attacker forges commands homing robot_1 (plain) at the nearest other
        robot so it leaves its track and collides with it. After HIJACK_DURATION_S
        it releases and robot_1's controller recovers to its own track. PROTECTED
        robots never change their COMMANDED motion — any bump is physics (a rogue
        plain robot is a real hazard), not their control reacting to the attack."""
        if elapsed >= HIJACK_DURATION_S:
            self.status[self.robot_name] = "on_track"
            return v, omega                               
        if self._hijack_target is None:                 
            self._hijack_target = self._nearest_other_name(pose)
        target_xy = self._other_xy(self._hijack_target)
        if self._hijack_target is not None and not self._hijack_logged:
            self._hijack_logged = True                    
            Logger._p(f"  \033[91m[ATTACK] plain robot hijacked -> driven to ram "
                      f"{self._hijack_target}\033[0m")
        if (target_xy is not None and not self._collision_logged and
                math.hypot(target_xy[0] - pose[0], target_xy[1] - pose[1]) < HIJACK_COLLIDE_DIST):
            self._collision_logged = True
            Logger._p(f"  \033[1;91m[ATTACK] plain robot COLLIDED with "
                      f"{self._hijack_target}\033[0m")
        self.status[self.robot_name] = "diverted"
        self.attacker._tally(False)
        return hijack_velocity(pose, target_xy)

    def _nearest_other_name(self, pose):
        x, y = pose[0], pose[1]
        best, best_d = None, float("inf")
        for name, p in self.shared_poses.items():
            if name == self.robot_name or not p:
                continue
            d = math.hypot(p[0] - x, p[1] - y)
            if d < best_d:
                best, best_d = name, d
        return best

    def _other_xy(self, name):
        p = self.shared_poses.get(name) if name else None
        return (p[0], p[1]) if p else None

    def _replay_motion(self, v, omega, elapsed):
        """The attacker captures robot_1's command stream and re-injects an OLD
        command. robot_1 (plain) has no replay window, so it
        executes the stale command -> it lurches back over motion it already did and
        falls behind. Between bursts it follows its own fresh controller output."""
        now = time.time()
        self._cmd_log.append((now, v, omega))
        horizon = REPLAY_LAG_S + REPLAY_PERIOD_S + 1.0
        self._cmd_log = [c for c in self._cmd_log if now - c[0] <= horizon]
        stale = self._stale_command(now)
        if replay_stutter_active(elapsed) and stale is not None:
            window = int((elapsed - REPLAY_WARMUP_S) / REPLAY_PERIOD_S)
            if window != self._replay_window:
                self._replay_window = window
                self.attacker._tally(False)
                Logger._p(f"  \033[91m[ATTACK] plain robot re-executing a replayed command "
                          f"from t-{REPLAY_LAG_S:.1f}s (stutters, falls behind)\033[0m")
            self.status[self.robot_name] = "diverted"
            return stale
        self.status[self.robot_name] = "on_track"
        return v, omega

    def _stale_command(self, now):
        """The buffered command closest to REPLAY_LAG_S in the past, or None until
        the buffer holds at least that much history."""
        if not self._cmd_log or (now - self._cmd_log[0][0]) < REPLAY_LAG_S * 0.9:
            return None
        target = now - REPLAY_LAG_S
        _, v, w = min(self._cmd_log, key=lambda c: abs(c[0] - target))
        return v, w

    def _demo(self, v, omega, info, wire_attack):
        payload = P.pack_cmd_vel(v, omega)
        frame = self.channel.send(self.mode, P.MSG_CMD_VEL, payload)
        Logger.send("ctrl", self.robot_name, "CMD_VEL", self.mode, len(frame))
        if self.attacker.active:
            Eavesdropper.observe(self.robot_name, self.mode, v, omega, frame)
        if not wire_attack:
            p2, reason = self.channel.recv(self.mode, frame)
            ok = p2 is not None
            Logger.recv(self.robot_name, "ctrl", "CMD_VEL", self.mode, len(frame),
                        ok=ok, reason=reason or "")
            self._log(frame, "RECV" if ok else "DROP",
                      "executed" if ok else (reason or ""), info)
            return
        if self.wire is not None:                        
            delivered, latency = self.wire.transit(frame)
            ev = self.wire.last_event
            if ev:
                Logger.attack(ev["attack_type"], self.robot_name, self.mode,
                              ev["detail"] + "  ", ev["blocked"])
            if not delivered:
                self._log(frame, "DROP", "dropped", info, ev)
            for d in delivered:
                p2, reason = self.channel.recv(self.mode, d)
                ok = p2 is not None
                Logger.recv(self.robot_name, "ctrl", "CMD_VEL", self.mode, len(d),
                            ok=ok, reason=reason or "")
                self._log(frame, "RECV" if ok else "DROP",
                          "executed" if ok else (reason or ""), info, ev, latency)
        else:                                             
            res = self.attacker.intercept(frame, self.robot_name, self.mode, self.channel)
            if res.blocked is not None:
                Logger.attack(res.attack_type, self.robot_name, self.mode,
                              res.detail + "  ", res.blocked)
            if res.out is None:
                self._log(frame, "DROP", "dropped", info, res)
                return
            p2, reason = self.channel.recv(self.mode, res.out)
            ok = p2 is not None
            Logger.recv(self.robot_name, "ctrl", "CMD_VEL", self.mode, len(res.out),
                        ok=ok, reason=reason or "")
            self._log(frame, "RECV" if ok else "DROP",
                      "executed" if ok else (reason or ""), info, res)

    def _log(self, frame, action, reason, info, ev=None, latency=""):
        if not self.metrics:
            return
        self.metrics.log(robot=self.robot_name, mode=self.mode, msg_type="CMD_VEL",
                         wire_size=len(frame), action=action, drop_reason=reason,
                         latency_ms=(round(latency, 3) if isinstance(latency, float) else ""),
                         attack_type=(ev.get("attack_type") if isinstance(ev, dict)
                                      else getattr(ev, "attack_type", "")),
                         attack_outcome=("blocked" if (isinstance(ev, dict) and ev.get("blocked"))
                                         or getattr(ev, "blocked", False) else ""),
                         cte=round(info.get("cte", 0.0), 4))

    def stop(self):
        self.stop_event.set()
        if self.wire:
            self.wire.close()


class Demo:
    def __init__(self, cfg):
        self.cfg = cfg
        self.gz = make_gz_io(cfg.get("transport", "native"))
        self.attacker_transport = cfg.get("attacker_transport", "udp")
        self.key_mode = cfg.get("key_mode", "ecdh")
        self.tracks = worldgen.generate_tracks(3)
        self.attacker = Attacker()
        self.status = {}
        sub = cfg.get("subswarm", {"enabled": True, "group_size": 6})
        self.subswarm = SubSwarm(3, sub.get("group_size", 6),
                                 sub.get("enabled", True), self.key_mode)

    def _robot_specs(self):
        names = ["robot_1", "robot_2", "robot_3"]
        return list(zip(names, self.tracks))

    def _run(self, mode_map, duration, attack_mode=None, title=""):
        Logger.header(title)
        if not (self.gz and self.gz.available):
            Logger.warn("Gazebo not reachable — protocol-only (kinematic fallback, no motion).")
            Logger.warn("The crypto/attack logic below is fully live and correct.\n")
        else:
            Logger.info(f"gz backend: {self.gz.backend} | transport keys: {self.key_mode} | "
                        f"attacker wire: {self.attacker_transport}\n")

        keys = KeyAgreement(key_mode=self.key_mode, ids=[1, 2, 3])
        self.attacker = Attacker()
        if attack_mode:
            self.attacker.active = True
            self.attacker.attack_mode = attack_mode
            self.attacker.target = self.cfg.get_path("attack.target", "all")

        metrics = MetricsLogger(self.cfg.get_path("log.dir", "logs"),
                                csv_on=self.cfg.get_path("log.csv", True),
                                jsonl_on=self.cfg.get_path("log.jsonl", False),
                                scenario=title[:24])
        self.status = {r: "on_track" for r in mode_map}
        shared_poses = {}                                
        followers = []
        for rname, track in self._robot_specs():
            if rname not in mode_map:
                continue
            f = TrackFollower(rname, track, mode_map[rname], self.attacker,
                              self.status, self.gz, keys, self.cfg, metrics,
                              self.attacker_transport, shared_poses=shared_poses)
            f.set_scenario(attack_mode)
            followers.append(f)
            f.start()

        try:
            t_end = time.time() + duration
            while time.time() < t_end:
                time.sleep(1.0)
        except KeyboardInterrupt:
            Logger.warn("\n  interrupted")
        for f in followers:
            f.stop()
        for f in followers:
            f.join(timeout=2)
        metrics.close()
        self.stop_all()
        self._summary(metrics)

    def _summary(self, metrics):
        a = self.attacker
        if a.attempts:
            pct = 100.0 * a.blocked / a.attempts
            Logger._p(f"\n  \033[1m{a.attempts} attacks attempted, {a.blocked} blocked "
                      f"({pct:.0f}%), {a.succeeded} not blocked\033[0m")
        if metrics.csv_path:
            Logger.info(f"packet log: {metrics.csv_path} ({metrics.rows} rows)")
        print()

    def baseline(self, mode):
        mm = {r: mode for r in ("robot_1", "robot_2", "robot_3")}
        self._run(mm, self.cfg.get("duration_single", 30), None,
                  title=f"BASELINE PATROL — {mode.upper()} (no attacker)")

    def _modes_map(self):
        return {"robot_1": "plain", "robot_2": "auth", "robot_3": "secure"}

    def path_hijack(self):
        Logger.info(f"plain robot_1 -> driven off its track to RAM the nearest robot for "
                    f"{HIJACK_DURATION_S:.0f}s (collides); auth/secure -> forged steer rejected, "
                    f"stay on their tracks.")
        self._run(self._modes_map(), self.cfg.get("duration_single", 30),
                  "path_hijack", title="ATTACK: PATH HIJACK (robot_1 plain rammed into the others)")

    def stop_command(self):
        Logger.info(f"plain robot_1 -> moves normally for {STOP_DELAY_S:.0f}s then HALTS; "
                    f"auth/secure -> forged stop rejected, keep moving.")
        self._run(self._modes_map(), self.cfg.get("duration_single", 30),
                  "stop_command", title="ATTACK: STOP COMMAND (robot_1 plain halted after delay)")

    def replay(self):
        Logger.info(f"plain robot_1 -> re-executes stale commands every {REPLAY_PERIOD_S:.0f}s "
                    f"(stutters, falls behind); auth/secure reject the duplicate seq and glide on.")
        self._run(self._modes_map(), REPLAY_DURATION_S, "replay",
                  title="ATTACK: REPLAY (robot_1 plain stutters on replayed commands)")

    def stop_all(self):
        if self.gz and self.gz.available:
            for r in ("robot_1", "robot_2", "robot_3"):
                self.gz.cmd_vel(r, 0.0, 0.0)

    def reset(self):
        if not (self.gz and self.gz.available):
            Logger.warn("Gazebo not reachable — cannot reset."); return
        import subprocess
        starts = {"robot_1": (2.5, 0, 0.7071, 0.7071),
                  "robot_2": (-2, -2, 0.9732, -0.2298),
                  "robot_3": (0, 0, 0.9239, 0.3827)}
        for name, (x, y, qw, qz) in starts.items():
            req = (f'name: "{name}", position: {{x: {x}, y: {y}, z: 0.1}}, '
                   f'orientation: {{w: {qw}, z: {qz}}}')
            try:
                subprocess.run(["gz", "service", "-s", "/world/swarm_world/set_pose",
                                "--reqtype", "gz.msgs.Pose", "--reptype", "gz.msgs.Boolean",
                                "--timeout", "2000", "--req", req],
                               capture_output=True, timeout=4, text=True)
            except Exception:
                pass
        Logger.info("Reset requested for all robots.")


def self_test():
    ok = True

    def check(name, cond):
        nonlocal ok
        mark = "\033[92mPASS\033[0m" if cond else "\033[91mFAIL\033[0m"
        print(f"    [{mark}] {name}")
        ok = ok and cond

    payload = struct.pack(">fff", 0.25, 0.1, 0.2)
    for key_mode in ("psk", "ecdh"):
        keys = KeyAgreement(key_mode=key_mode, ids=(1, 2))
        for mode in ("plain", "auth", "secure"):
            tx = SecureChannel(1, 2, keys)
            rx = SecureChannel(1, 2, keys)
            out, reason = rx.recv(mode, tx.send(mode, P.MSG_CMD_VEL, payload))
            check(f"roundtrip {mode:6s} [{key_mode}]", out == payload and reason is None)

    keys = KeyAgreement(key_mode="ecdh", ids=(1, 2))
    tx = SecureChannel(1, 2, keys); fr = bytearray(tx.send("auth", P.MSG_CMD_VEL, payload))
    fr[16] ^= 0x80
    check("auth tamper -> bad HMAC",
          SecureChannel(1, 2, keys).recv("auth", bytes(fr)) == (None, "bad HMAC"))

    tx = SecureChannel(1, 2, keys); fr = bytearray(tx.send("secure", P.MSG_CMD_VEL, payload))
    fr[27] ^= 0x01
    check("secure tamper -> bad AEAD tag",
          SecureChannel(1, 2, keys).recv("secure", bytes(fr)) == (None, "bad AEAD tag"))

    rx = SecureChannel(1, 2, keys); tx = SecureChannel(1, 2, keys)
    f1 = tx.send("secure", P.MSG_CMD_VEL, payload)
    rx.recv("secure", f1)
    out, reason = rx.recv("secure", f1)
    check("secure replay -> rejected", out is None and "replay" in (reason or ""))

    # ecdh PFS + nonce hardening
    s1 = KeyAgreement("ecdh", ids=(1, 2)); s2 = KeyAgreement("ecdh", ids=(1, 2))
    check("ecdh session keys differ across restart (PFS / nonce-safe)",
          s1.session_keys(1, 2) != s2.session_keys(1, 2))

    # BFT: insider valid sig but caught by quorum
    bk = KeyAgreement("ecdh", ids=[1, 2, 3, 4])
    q = build_quorum(bk, [1, 2, 3, 4], {"start": 1.0, "penalty": 0.34, "isolate_below": 0.34})
    res = run_round(0, bk, [1, 2, 3, 4], "GO", {4}, q)
    check("BFT honest quorum commits despite insider", res["committed"] == "GO")
    return ok


MENU = """
\033[1;96m=== Swarm Security Demo — Secure Communication Protocols for Swarm Robotics ===\033[0m

  Baseline patrol (no attacker):
    1)  plain  mode — robots follow tracks, no security
    2)  auth   mode — robots follow tracks, HMAC-SHA256 protected
    3)  secure mode — robots follow tracks, ChaCha20-Poly1305 protected

  Attack scenarios (only robot_1=plain is disrupted; robot_2=auth & robot_3=secure
                    reject every attack and stay on their tracks unchanged):
    4)  PATH HIJACK   — plain robot_1 driven off-track to ram the nearest robot
    5)  STOP COMMAND  — plain robot_1 moves, then is halted after a delay
    6)  REPLAY        — plain robot_1 stutters re-running stale (replayed) commands

  Utilities:
    7)  Stop all robots
    8)  Reset robots to track start positions
    Q)  Quit
"""


def main():
    cfg = cfgmod.load()
    print("\033[1;96m" + "=" * 72 + "\033[0m")
    print("  Swarm Robotics Secure Communication Demo — crypto self-test")
    print("\033[1;96m" + "=" * 72 + "\033[0m")
    if not self_test():
        Logger.warn("  Crypto self-test FAILED — aborting."); sys.exit(1)
    print()

    demo = Demo(cfg)
    req = cfg.get("transport")
    resolved = demo.gz.backend
    note = "" if req == resolved else f" (requested '{req}', bindings unavailable -> fell back)"
    Logger.info(f"config: controller={cfg.get('controller')} key_mode={cfg.get('key_mode')} "
                f"gz_backend={resolved}{note} attacker_wire={cfg.get('attacker_transport')}")
    sub = cfg.get("subswarm", {})
    Logger.info(f"sub-swarm: enabled={sub.get('enabled', True)} group_size={sub.get('group_size', 6)} "
                f"-> groups {demo.subswarm.groups} (N=3 demo -> single domain)")
    if not (demo.gz and demo.gz.available):
        Logger.warn("Gazebo (`gz`) not reachable. Scenarios run protocol-only.")
        Logger.warn("Launch first:  gz sim -v 4 swarm_world.sdf  (press Play)\n")

    actions = {"1": lambda: demo.baseline("plain"), "2": lambda: demo.baseline("auth"),
               "3": lambda: demo.baseline("secure"), "4": demo.path_hijack,
               "5": demo.stop_command, "6": demo.replay,
               "7": demo.stop_all, "8": demo.reset}
    while True:
        print(MENU)
        try:
            choice = input("  select> ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print(); break
        if choice in ("q", "quit", "exit"):
            break
        action = actions.get(choice)
        if action:
            try:
                action()
            except KeyboardInterrupt:
                demo.stop_all(); Logger.warn("\n  scenario interrupted")
        else:
            Logger.warn("  unknown option")
    demo.stop_all()
    print("  bye.")


if __name__ == "__main__":
    main()
