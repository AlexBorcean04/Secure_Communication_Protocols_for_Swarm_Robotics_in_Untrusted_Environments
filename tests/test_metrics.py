from swarm.metrics import MetricsLogger, write_csv, read_csv


def test_packet_logger_writes_rows(tmp_path):
    log = MetricsLogger(str(tmp_path), csv_on=True, jsonl_on=True, run_id="t",
                        scenario="unit")
    for i in range(5):
        log.log(robot="robot_1", mode="secure", msg_type="CMD_VEL", wire_size=55,
                action="RECV", seq=i, cte=0.01 * i)
    log.close()
    rows = read_csv(log.csv_path)
    assert len(rows) == 5
    assert rows[0]["scenario"] == "unit" and rows[0]["mode"] == "secure"
    with open(log.jsonl_path) as f:
        assert sum(1 for _ in f) == 5


def test_write_read_csv_roundtrip(tmp_path):
    rows = [{"a": 1, "b": "x"}, {"a": 2, "b": "y"}]
    path = str(tmp_path / "t.csv")
    write_csv(path, rows)
    back = read_csv(path)
    assert back[0]["a"] == "1" and back[1]["b"] == "y"
