import glob
import pytest

import swarm_controller as sc
from swarm import config as cfgmod
from swarm import metrics


def test_controller_self_test_passes():
    assert sc.self_test() is True


def _short_cfg(tmp_path, attacker_transport):
    cfg = cfgmod.load()
    cfg["attacker_transport"] = attacker_transport
    cfg["duration_single"] = 1
    cfg["log"] = {"dir": str(tmp_path), "csv": True, "jsonl": False}
    return cfg


@pytest.mark.parametrize("transport", ["inproc", "udp"])
def test_short_path_hijack_runs_and_logs(tmp_path, transport):
    cfg = _short_cfg(tmp_path, transport)
    demo = sc.Demo(cfg)
    demo.path_hijack()                              
    csvs = glob.glob(str(tmp_path / "packets_*.csv"))
    assert csvs, "no packet log written"
    rows = metrics.read_csv(csvs[0])
    assert len(rows) > 0
    # plain robot_1's legit frame is accepted on the wire 
    assert any(r["robot"] == "robot_1" and r["action"] == "RECV" for r in rows)
    # protected robot_3 (secure) shows wire-level rejections under attack
    assert any(r["robot"] == "robot_3" and r["action"] == "DROP" for r in rows)


def test_short_stop_command_runs_and_logs(tmp_path):
    cfg = _short_cfg(tmp_path, "inproc")
    demo = sc.Demo(cfg)
    demo.stop_command()                             # ~1 s
    csvs = glob.glob(str(tmp_path / "packets_*.csv"))
    assert csvs and len(metrics.read_csv(csvs[0])) > 0
