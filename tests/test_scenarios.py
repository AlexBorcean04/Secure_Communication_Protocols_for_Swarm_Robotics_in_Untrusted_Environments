import math
import time

import swarm_controller as sc
from swarm import config as cfgmod
from swarm.crypto import KeyAgreement
from swarm import worldgen

TRACK = {"robot_1": worldgen.TRACK_A, "robot_2": worldgen.TRACK_B,
         "robot_3": worldgen.TRACK_C}
MODE = {"robot_1": "plain", "robot_2": "auth", "robot_3": "secure"}


class _FakeGz:
    backend = "cli"
    available = True

    def __init__(self):
        self.cmds = []

    def cmd_vel(self, robot, v, w):
        self.cmds.append((robot, round(v, 5), round(w, 5)))

    def read_pose(self, robot):
        return None                 # force the kinematic fallback pose

    def start_pose_cache(self, robot):
        pass


def _follower(robot, scenario, attack_active):
    cfg = cfgmod.load()
    cfg["attacker_transport"] = "inproc"
    keys = KeyAgreement(key_mode="psk", ids=(1, 2, 3))
    atk = sc.Attacker()
    atk.active = attack_active
    if attack_active and scenario:
        atk.attack_mode = scenario
    f = sc.TrackFollower(robot, TRACK[robot], MODE[robot], atk, {}, _FakeGz(),
                         keys, cfg, None, "inproc")
    f.set_scenario(scenario if attack_active else None)
    f.attack_t0 = time.time()
    return f


def test_plain_stop_before_and_after_delay():
    pose = (1.0, 1.0, 0.0)
    assert sc.plain_attack_velocity("stop_command", 0.25, 0.1, pose,
                                    sc.STOP_DELAY_S - 0.1) == (0.25, 0.1)
    assert sc.plain_attack_velocity("stop_command", 0.25, 0.1, pose,
                                    sc.STOP_DELAY_S + 0.1) == (0.0, 0.0)


def test_hijack_velocity_homes_at_target_robot():
    # robot at (3,0) facing +x, target (the other robot) behind at origin -> turn hard
    v, w = sc.hijack_velocity((3.0, 0.0, 0.0), (0.0, 0.0))
    assert v == sc.HIJACK_SPEED and abs(w) > 0.5
    # robot at (0,3) facing +x, target straight down (-y) -> steer right (w<0)
    _, w2 = sc.hijack_velocity((0.0, 3.0, 0.0), (0.0, 0.0))
    assert w2 < 0
    # target dead ahead -> drive essentially straight at it
    v3, w3 = sc.hijack_velocity((0.0, 0.0, 0.0), (2.0, 0.0))
    assert v3 == sc.HIJACK_SPEED and abs(w3) < 0.2
    # unknown target -> falls back to homing on the origin (still drives)
    v4, w4 = sc.hijack_velocity((3.0, 0.0, 0.0), None)
    assert v4 == sc.HIJACK_SPEED and abs(w4) > 0.5


def test_replay_stutter_schedule_warms_up_then_pulses():
    # no disruption during the warm-up (robot_1 patrols + fills its command buffer)
    assert sc.replay_stutter_active(0.0) is False
    assert sc.replay_stutter_active(sc.REPLAY_WARMUP_S - 0.01) is False
    # first burst begins right after the warm-up and lasts REPLAY_BURST_S
    assert sc.replay_stutter_active(sc.REPLAY_WARMUP_S + 0.01) is True
    assert sc.replay_stutter_active(sc.REPLAY_WARMUP_S + sc.REPLAY_BURST_S - 0.01) is True
    # gap between bursts, then it pulses again one period later
    assert sc.replay_stutter_active(sc.REPLAY_WARMUP_S + sc.REPLAY_BURST_S + 0.01) is False
    assert sc.replay_stutter_active(sc.REPLAY_WARMUP_S + sc.REPLAY_PERIOD_S + 0.01) is True


def test_stale_command_picks_entry_from_lag_ago():
    f = _follower("robot_1", "replay", attack_active=True)
    now = time.time()
    # buffer holds a distinctive OLD command ~REPLAY_LAG_S back plus a fresh one
    f._cmd_log = [(now - sc.REPLAY_LAG_S, 0.11, -0.97), (now - 0.1, 0.5, 0.0)]
    assert f._stale_command(now) == (0.11, -0.97)
    # with too little history the attacker has nothing to replay yet
    f._cmd_log = [(now - 0.2, 0.5, 0.0)]
    assert f._stale_command(now) is None


def test_replay_motion_executes_stale_command_during_burst():
    f = _follower("robot_1", "replay", attack_active=True)
    now = time.time()
    f.attack_t0 = now - (sc.REPLAY_WARMUP_S + 0.1)          # just inside the first burst
    f._cmd_log = [(now - sc.REPLAY_LAG_S, 0.1, -0.8)]       # the command to be replayed
    v, w = f._replay_motion(0.5, 0.0, time.time() - f.attack_t0)
    assert (v, w) == (0.1, -0.8)                            # stale command, NOT the fresh one
    assert f.status["robot_1"] == "diverted"


def test_replay_motion_passes_through_during_warmup():
    f = _follower("robot_1", "replay", attack_active=True)
    f.attack_t0 = time.time()                               # elapsed ~ 0 < warm-up
    assert f._replay_motion(0.5, 0.1, 0.0) == (0.5, 0.1)    # robot_1 follows its own command
    assert f.status["robot_1"] == "on_track"



def test_protected_motion_identical_with_and_without_attack():
    for robot in ("robot_2", "robot_3"):           # auth, secure
        for scenario in ("path_hijack", "stop_command", "replay"):
            f_on = _follower(robot, scenario, attack_active=True)
            f_off = _follower(robot, scenario, attack_active=False)
            start = (TRACK[robot][0][0], TRACK[robot][0][1], math.pi / 2)
            f_on._pose = start
            f_off._pose = start
            on, off = [], []
            for _ in range(20):
                on.append(f_on._tick(0.2))
                off.append(f_off._tick(0.2))

            assert on == off, f"{robot} motion changed under {scenario}"

def test_plain_stop_fires_after_delay_via_tick():
    f = _follower("robot_1", "stop_command", attack_active=True)
    f._pose = (TRACK["robot_1"][0][0], TRACK["robot_1"][0][1], math.pi / 2)
    # before the delay: moving
    assert f._tick(0.2)[0] > 0.0
    # simulate the delay elapsing: halted and stays halted
    f.attack_t0 = time.time() - (sc.STOP_DELAY_S + 1.0)
    assert f._tick(0.2) == (0.0, 0.0)
    assert f._tick(0.2) == (0.0, 0.0)


def test_plain_hijack_homes_in_on_nearest_other_robot():
    f = _follower("robot_1", "path_hijack", attack_active=True)
    f._pose = (-3.0, 0.0, 0.0)
    # robot_2 is the nearer target; robot_3 is far away
    f.shared_poses = {"robot_2": (1.0, 0.0, 0.0), "robot_3": (0.0, 3.5, 0.0)}
    d0 = math.hypot(f._pose[0] - 1.0, f._pose[1] - 0.0)
    for _ in range(20):
        f._tick(0.2)
    d1 = math.hypot(f._pose[0] - 1.0, f._pose[1] - 0.0)
    assert d1 < d0, "hijacked robot should close on the nearest other robot"
    assert f._hijack_target == "robot_2"           # locked onto the nearest victim
    assert f.status["robot_1"] == "diverted"


def test_plain_hijack_releases_after_window():
    f = _follower("robot_1", "path_hijack", attack_active=True)
    f._pose = (-3.0, 0.0, 0.0)
    f.shared_poses = {"robot_2": (1.0, 0.0, 0.0)}
    f.attack_t0 = time.time() - (sc.HIJACK_DURATION_S + 1.0)   # past the hijack window
    f._tick(0.2)
    assert f.status["robot_1"] == "on_track"      


class _Clock:
    """Deterministic monotonic clock so the wall-clock-driven replay schedule can be
    stepped without real sleeps."""
    def __init__(self, t0=1000.0):
        self.t = t0

    def __call__(self):
        return self.t

    def tick(self, dt):
        self.t += dt


def test_replay_engages_and_releases_through_tick(monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(sc.time, "time", clock)     # drive the replay schedule deterministically
    f = _follower("robot_1", "replay", attack_active=True)
    f._pose = (TRACK["robot_1"][0][0], TRACK["robot_1"][0][1], -0.38)
    f.attack_t0 = clock()
    total = int(sc.REPLAY_DURATION_S / 0.2)
    diverted = 0
    for _ in range(total):
        clock.tick(0.2)
        f._tick(0.2)
        if f.status["robot_1"] == "diverted":
            diverted += 1
    assert diverted > 0
   
    assert diverted < total
