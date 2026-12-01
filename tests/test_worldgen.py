import xml.dom.minidom as minidom
import pytest

from swarm import worldgen as w


@pytest.mark.parametrize("N", [2, 3, 4, 8, 16, 32])
def test_world_is_valid_xml_with_n_robots(N):
    sdf = w.build_world(N)
    minidom.parseString(sdf)                       # raises on malformed XML
    assert sdf.count('<model name="robot_') == N
    assert "gz-sim-diff-drive-system" in sdf
    assert "gz-sim-pose-publisher-system" in sdf


def test_n3_matches_canonical_tracks():
    assert w.generate_tracks(3) == [list(w.TRACK_A), list(w.TRACK_B), list(w.TRACK_C)]


@pytest.mark.parametrize("N", [2, 5, 10])
def test_track_count_matches_N(N):
    assert len(w.generate_tracks(N)) == N


def test_init_pose_faces_next_waypoint():
    track = [(0, 0), (1, 0), (1, 1)]
    x, y, z, r, p, yaw = w.robot_init_pose(track)
    assert (x, y) == (0, 0) and abs(z - 0.1) < 1e-9
    assert abs(yaw - 0.0) < 1e-6                  

def test_write_world(tmp_path):
    path = w.write_world(4, str(tmp_path / "swarm_world_4.sdf"))
    with open(path) as f:
        assert '<model name="robot_4">' in f.read()


def test_chassis_coloured_by_mode():
    s = w.build_world(3)   # default map: robot_1=plain, robot_2=auth, robot_3=secure
    assert "<ambient>0.85 0.1 0.1 1</ambient>" in s    # robot_1 plain  -> red
    assert "<ambient>1.0 0.75 0.0 1</ambient>" in s    # robot_2 auth   -> amber
    assert "<ambient>0.1 0.7 0.2 1</ambient>" in s     # robot_3 secure -> green


def test_chassis_default_colour_beyond_three_modes():
    s = w.build_world(4)   
    assert "<ambient>0.1 0.35 0.95 1</ambient>" in s


def test_custom_mode_map_recolours():
    s = w.build_world(3, mode_map={"robot_1": "secure", "robot_2": "secure",
                                   "robot_3": "plain"})
    assert s.count("<ambient>0.1 0.7 0.2 1</ambient>") >= 2  