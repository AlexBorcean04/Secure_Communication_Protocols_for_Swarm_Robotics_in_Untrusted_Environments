import swarm_controller as sc
from swarm import protocol as P
from swarm.crypto import SecureChannel, KeyAgreement


def _frame(mode, v=0.25, w=0.1):
    keys = KeyAgreement(key_mode="psk", ids=(1, 2))
    ch = SecureChannel(1, 2, keys)
    return ch.send(mode, P.MSG_CMD_VEL, P.pack_cmd_vel(v, w))


def _reset():
    sc.Eavesdropper._last.clear()


def test_secure_frame_is_unreadable(capsys):
    _reset()
    sc.Eavesdropper.observe("robot_3", "secure", 0.25, 0.1, _frame("secure"))
    out = capsys.readouterr().out
    assert "secure" in out and "<unreadable>" in out
    assert "command exposed" not in out


def test_auth_frame_exposes_command_but_labelled_readable(capsys):
    _reset()
    sc.Eavesdropper.observe("robot_2", "auth", 0.25, 0.1, _frame("auth"))
    out = capsys.readouterr().out
    assert "command exposed" in out and "READABLE" in out


def test_plain_frame_exposes_command_and_forgeable(capsys):
    _reset()
    sc.Eavesdropper.observe("robot_1", "plain", 0.25, 0.1, _frame("plain"))
    out = capsys.readouterr().out
    assert "command exposed" in out and "forgeable" in out


def test_auth_command_recovered_from_real_frame_bytes(capsys):

    _reset()
    fr = _frame("auth", v=0.25, w=0.10)
    sc.Eavesdropper.observe("robot_2", "auth", -9.0, -9.0, fr)
    out = capsys.readouterr().out
    assert "v=0.25" in out and "ω=0.10" in out and "-9" not in out


def test_throttle_suppresses_second_call_within_interval(capsys):
    _reset()
    fr = _frame("plain")
    sc.Eavesdropper.observe("robot_1", "plain", 0.25, 0.1, fr)
    first = capsys.readouterr().out
    sc.Eavesdropper.observe("robot_1", "plain", 0.25, 0.1, fr)   
    second = capsys.readouterr().out
    assert "command exposed" in first
    assert second == ""        
