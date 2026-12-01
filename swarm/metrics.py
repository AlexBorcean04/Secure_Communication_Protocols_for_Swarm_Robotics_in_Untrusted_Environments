import csv
import json
import os
import threading
import time

PACKET_FIELDS = [
    "timestamp", "scenario", "robot", "mode", "msg_type", "wire_size",
    "action", "drop_reason", "latency_ms", "attack_type", "attack_outcome",
    "cte", "seq",
]


def ensure_dir(d):
    if d and not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)
    return d


def write_csv(path, rows, fieldnames=None):
    """Write a list of dict rows to CSV (used for aggregate tables)."""
    ensure_dir(os.path.dirname(path))
    if not rows:
        # still create an empty file with headers if we know them
        fieldnames = fieldnames or []
    fieldnames = fieldnames or list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow(r)
    return path


def read_csv(path):
    with open(path, "r", newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


class MetricsLogger:
    """Per-packet logger. One instance per run/scenario."""

    def __init__(self, log_dir="logs", csv_on=True, jsonl_on=False,
                 run_id=None, scenario=""):
        self.scenario = scenario
        self.lock = threading.Lock()
        self.rows = 0
        run_id = run_id or time.strftime("%Y%m%d_%H%M%S")
        self.csv_path = self.jsonl_path = None
        self._csv_f = self._csv_w = self._jsonl_f = None
        if csv_on:
            ensure_dir(log_dir)
            self.csv_path = os.path.join(log_dir, f"packets_{run_id}.csv")
            self._csv_f = open(self.csv_path, "w", newline="", encoding="utf-8")
            self._csv_w = csv.DictWriter(self._csv_f, fieldnames=PACKET_FIELDS)
            self._csv_w.writeheader()
        if jsonl_on:
            ensure_dir(log_dir)
            self.jsonl_path = os.path.join(log_dir, f"packets_{run_id}.jsonl")
            self._jsonl_f = open(self.jsonl_path, "w", encoding="utf-8")

    def log(self, robot="", mode="", msg_type="", wire_size=0, action="",
            drop_reason="", latency_ms="", attack_type="", attack_outcome="",
            cte="", seq=""):
        row = {
            "timestamp": f"{time.time():.6f}", "scenario": self.scenario,
            "robot": robot, "mode": mode, "msg_type": msg_type,
            "wire_size": wire_size, "action": action, "drop_reason": drop_reason,
            "latency_ms": latency_ms, "attack_type": attack_type,
            "attack_outcome": attack_outcome, "cte": cte, "seq": seq,
        }
        with self.lock:
            self.rows += 1
            if self._csv_w:
                self._csv_w.writerow(row)
            if self._jsonl_f:
                self._jsonl_f.write(json.dumps(row) + "\n")

    def close(self):
        with self.lock:
            for f in (self._csv_f, self._jsonl_f):
                if f:
                    f.flush()
                    f.close()
