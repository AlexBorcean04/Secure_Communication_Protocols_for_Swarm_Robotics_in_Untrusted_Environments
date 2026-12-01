import math
import pytest

from swarm.control import (heading_error, normalize_angle, unicycle_step, Track,
                           WaypointController, PurePursuitController, StanleyController)

TRACK_A = [(-4, -3), (-4, 0), (-4, 3), (0, 5), (4, 3), (4, 0), (4, -3), (0, -5)]


def test_heading_error_wraps_short_way():
    err = heading_error(3.0, -3.0)
    assert abs(err - (6.0 - 2 * math.pi)) < 1e-9
    assert abs(err) < math.pi


def test_heading_error_boundary_cases():
    assert abs(heading_error(math.pi - 0.01, -math.pi + 0.01) - (-0.02)) < 1e-6
    assert abs(heading_error(0.0, 0.0)) < 1e-12
    # always within (-pi, pi]
    for t in [x * 0.3 for x in range(-30, 30)]:
        for p in [x * 0.3 for x in range(-30, 30)]:
            assert -math.pi - 1e-9 <= heading_error(t, p) <= math.pi + 1e-9


def test_naive_unwrapped_would_be_wrong():
    # demonstrates the bug the fix addresses: unwrapped error is large/wrong
    target, yaw = 3.0, -3.0
    naive = target - yaw                      # 6.0 -> would command a long turn
    fixed = heading_error(target, yaw)        # -0.283 -> short turn
    assert abs(naive) > math.pi and abs(fixed) < 0.3


def test_speed_gated_when_misaligned():
    c = PurePursuitController(TRACK_A, v_max=0.25, lookahead=0.8)
    # at (-4,0) the path heads +y, but the robot faces +x (yaw=0): ~90 deg off.
    v, omega, info = c.step((-4.0, 0.0, 0.0))
    assert v < 0.1                 # speed gated down by cos(err) (7b)
    assert abs(omega) > 0.1        # still has turning authority while slowed
    # when aligned, speed is full
    v2, _, _ = c.step((-4.0, 0.0, math.pi / 2))
    assert v2 > 0.2


def _simulate(controller, start, seconds=80.0, dt=0.05):
    pose = start
    max_cte_after_settle = 0.0
    steps = int(seconds / dt)
    settle = int(15.0 / dt)       # ignore initial transient
    for k in range(steps):
        v, omega, info = controller.step(pose)
        pose = unicycle_step(pose, v, omega, dt)
        if k > settle:
            max_cte_after_settle = max(max_cte_after_settle, abs(info["cte"]))
    return max_cte_after_settle, pose


@pytest.mark.parametrize("ctrl_cls", [PurePursuitController, WaypointController,
                                      StanleyController])
def test_cross_track_bounded_on_track(ctrl_cls):
    c = ctrl_cls(TRACK_A, v_max=0.25, lookahead=0.8)
    start = (-4.0, -3.0, math.pi / 2)     # on the track, heading toward next wp
    max_cte, end = _simulate(c, start)
    assert max_cte < 1.0, f"{ctrl_cls.name} CTE {max_cte:.3f} too large"


def test_robot_makes_progress_around_loop():
    c = PurePursuitController(TRACK_A, v_max=0.25, lookahead=0.8)
    pose = (-4.0, -3.0, math.pi / 2)
    visited_far = False
    for _ in range(int(120 / 0.05)):
        v, omega, info = c.step(pose)
        pose = unicycle_step(pose, v, omega, 0.05)
        if math.hypot(pose[0] - 0, pose[1] - 5) < 1.0:   # reached top of oval
            visited_far = True
            break
    assert visited_far


def test_track_lookahead_wraps_closed_loop():
    t = Track(TRACK_A)
    pt = t.lookahead_point(t.n - 1, 0.9, 5.0)
    assert isinstance(pt, tuple) and len(pt) == 2


def test_signed_cte_sign_flips():
    t = Track([(0, 0), (10, 0), (10, 10), (0, 10)])
    left = t.signed_cte((5, 1))     # above the bottom edge (dir +x) -> +
    right = t.signed_cte((5, -1))
    assert left > 0 and right < 0
