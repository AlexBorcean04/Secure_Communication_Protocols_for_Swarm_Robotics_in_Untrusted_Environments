#!/usr/bin/env python3
"""

    python3 batch_runner.py        # first, to (re)generate the CSVs
    python3 regenerate_figures.py
"""
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from swarm import config as cfgmod
from swarm.metrics import read_csv

MODE_COLOR = {"plain": "#888888", "auth": "#1f77b4", "secure": "#9467bd"}


# ---- Cortex-M4 energy MODEL (assumptions, not measurements) ----------------
# Radio TX energy per byte, low-power 2.4 GHz radio (order-of-magnitude, ~CC2420):
E_TX_PER_BYTE_J = 0.60e-6
# Cortex-M4 @ 48 MHz: ~0.17 nJ per cycle (typical ~200 uA/MHz @ 3.0 V):
E_PER_CYCLE_J = 0.17e-9
# Symmetric-crypto cost in cycles/byte on Cortex-M4 (public micro-benchmarks):
CYCLES_PER_BYTE = {"plain": 0.0, "auth": 30.0, "secure": 16.0}  # HMAC-SHA256 / ChaCha20-Poly1305


def _f(row, key):
    return float(row[key])


def fig_wire_size(logs, figs):
    rows = read_csv(os.path.join(logs, "crypto_bench.csv"))
    fig, ax = plt.subplots(figsize=(6, 4))
    for mode in ("plain", "auth", "secure"):
        d = [(int(r["payload_bytes"]), int(r["wire_bytes"])) for r in rows if r["mode"] == mode]
        d.sort()
        ax.plot([p for p, _ in d], [w for _, w in d], "o-", color=MODE_COLOR[mode], label=mode)
    ax.set_xlabel("payload (bytes)"); ax.set_ylabel("wire frame (bytes)")
    ax.set_title("Wire size vs payload (measured)")
    ax.legend(); ax.grid(True, alpha=0.3)
    _save(fig, figs, "fig_wire_size.png")


def fig_throughput(logs, figs):
    rows = read_csv(os.path.join(logs, "crypto_bench.csv"))
    fig, ax = plt.subplots(figsize=(6, 4))
    for mode in ("plain", "auth", "secure"):
        d = [(int(r["payload_bytes"]), _f(r, "enc_mbps")) for r in rows if r["mode"] == mode]
        d.sort()
        ax.plot([p for p, _ in d], [t for _, t in d], "o-", color=MODE_COLOR[mode], label=mode)
    ax.set_xlabel("payload (bytes)"); ax.set_ylabel("encrypt throughput (MB/s)")
    ax.set_title("Send throughput vs payload (measured)")
    ax.legend(); ax.grid(True, alpha=0.3)
    _save(fig, figs, "fig_throughput.png")


def fig_broadcast(logs, figs):
    rows = read_csv(os.path.join(logs, "broadcast.csv"))
    fig, ax = plt.subplots(figsize=(6, 4))
    for mode in ("plain", "auth", "secure"):
        d = [(int(r["N"]), _f(r, "latency_ms")) for r in rows if r["mode"] == mode]
        d.sort()
        ax.plot([n for n, _ in d], [t for _, t in d], "o-", color=MODE_COLOR[mode], label=mode)
    ax.set_xlabel("swarm size N"); ax.set_ylabel("broadcast latency (ms)")
    ax.set_title("Broadcast send+verify latency vs N (measured)")
    ax.legend(); ax.grid(True, alpha=0.3)
    _save(fig, figs, "fig_broadcast_latency.png")


def fig_attacks(logs, figs):
    rows = read_csv(os.path.join(logs, "attacks.csv"))
    attacks = sorted(set(r["attack"] for r in rows))
    modes = ["plain", "auth", "secure"]
    fig, ax = plt.subplots(figsize=(7, 4))
    width = 0.25
    x = range(len(attacks))
    for i, mode in enumerate(modes):
        vals = []
        for a in attacks:
            m = [r for r in rows if r["attack"] == a and r["mode"] == mode]
            vals.append(_f(m[0], "block_pct") if m else 0.0)
        ax.bar([xi + (i - 1) * width for xi in x], vals, width,
               color=MODE_COLOR[mode], label=mode)
    ax.set_xticks(list(x)); ax.set_xticklabels(attacks)
    ax.set_ylabel("attacks blocked (%)"); ax.set_ylim(0, 105)
    ax.set_title("Attack mitigation rate by protocol mode (measured)")
    ax.legend(); ax.grid(True, axis="y", alpha=0.3)
    _save(fig, figs, "fig_attack_mitigation.png")


def fig_mission(logs, figs):
    rows = read_csv(os.path.join(logs, "mission.csv"))
    # mission.csv now carries both baseline and sub-swarmed rows; this Chapter-5
    # figure shows the baseline (gen_attack_resilience.py plots the comparison).
    rows = [r for r in rows if str(r.get("subswarm", "False")) == "False"]
    Ns = sorted(set(int(r["N"]) for r in rows))
    fig, ax = plt.subplots(figsize=(6, 4))
    for N in Ns:
        d = [(_f(r, "byzantine_fraction"), _f(r, "success_rate")) for r in rows if int(r["N"]) == N]
        d.sort()
        ax.plot([f for f, _ in d], [s for _, s in d], "o-", label=f"N={N}")
    ax.set_xlabel("Byzantine fraction"); ax.set_ylabel("mission success rate")
    ax.set_title("Mission success vs Byzantine fraction (INSIDER, measured)")
    ax.set_ylim(-0.05, 1.05); ax.legend(fontsize=8); ax.grid(True, alpha=0.3)
    _save(fig, figs, "fig_mission_success.png")


def fig_isolation(logs, figs):
    rows = read_csv(os.path.join(logs, "isolation.csv"))
    d = [(_f(r, "isolate_below"), int(r["rounds_to_isolation"])) for r in rows]
    d.sort()
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.plot([t for t, _ in d], [r for _, r in d], "s-", color="#d62728")
    ax.set_xlabel("reputation isolation threshold"); ax.set_ylabel("rounds to isolate insider")
    ax.set_title("Time-to-isolation vs reputation threshold (measured)")
    ax.grid(True, alpha=0.3)
    _save(fig, figs, "fig_isolation.png")


def fig_paths(logs, figs):
    rows = read_csv(os.path.join(logs, "paths.csv"))
    ctrls = [c for c in ("waypoint", "pure_pursuit", "stanley")]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5))
    ideal = [(_f(r, "x"), _f(r, "y")) for r in rows if r["controller"] == "ideal"]
    if ideal:
        ax1.plot([p[0] for p in ideal], [p[1] for p in ideal], "k--", lw=1.2, label="ideal track")
    for c in ctrls:
        pts = [(_f(r, "x"), _f(r, "y")) for r in rows if r["controller"] == c]
        if pts:
            ax1.plot([p[0] for p in pts], [p[1] for p in pts], lw=1.0, label=c)
        cte = [(_f(r, "t"), _f(r, "cte")) for r in rows if r["controller"] == c]
        if cte:
            ax2.plot([t for t, _ in cte], [e for _, e in cte], lw=1.0, label=c)
    ax1.set_aspect("equal"); ax1.set_title("Tracked path vs ideal"); ax1.legend(fontsize=8)
    ax1.set_xlabel("x (m)"); ax1.set_ylabel("y (m)"); ax1.grid(True, alpha=0.3)
    ax2.set_title("Cross-track error over time"); ax2.set_xlabel("t (s)")
    ax2.set_ylabel("cross-track error (m)"); ax2.legend(fontsize=8); ax2.grid(True, alpha=0.3)
    _save(fig, figs, "fig_path_tracking.png")


def fig_delivery(logs, figs):
    rows = read_csv(os.path.join(logs, "delivery.csv"))
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4))
    for retries in sorted(set(int(r["max_retries"]) for r in rows)):
        d = [(_f(r, "drop_prob"), _f(r, "full_delivery_rate")) for r in rows
             if int(r["max_retries"]) == retries]
        d.sort()
        ax1.plot([p for p, _ in d], [s for _, s in d], "o-",
                 label=f"max_retries={retries}")
        q = [(_f(r, "drop_prob"), _f(r, "avg_tx_per_robot")) for r in rows
             if int(r["max_retries"]) == retries]
        q.sort()
        ax2.plot([p for p, _ in q], [t for _, t in q], "s-",
                 label=f"max_retries={retries}")
    ax1.set_xlabel("per-link packet-loss probability"); ax1.set_ylabel("full-delivery rate")
    ax1.set_title("Reliable broadcast: full delivery vs loss (measured)")
    ax1.set_ylim(-0.05, 1.05); ax1.legend(); ax1.grid(True, alpha=0.3)
    ax2.set_xlabel("per-link packet-loss probability"); ax2.set_ylabel("transmissions / robot")
    ax2.set_title("Retry overhead vs loss (measured)")
    ax2.legend(); ax2.grid(True, alpha=0.3)
    _save(fig, figs, "fig_delivery.png")


def fig_energy(logs, figs):
    rows = read_csv(os.path.join(logs, "crypto_bench.csv"))
    fig, ax = plt.subplots(figsize=(6, 4))
    for mode in ("plain", "auth", "secure"):
        d = []
        for r in rows:
            if r["mode"] != mode:
                continue
            payload = int(r["payload_bytes"]); wire = int(r["wire_bytes"])
            e_tx = wire * E_TX_PER_BYTE_J
            e_cpu = payload * CYCLES_PER_BYTE[mode] * E_PER_CYCLE_J
            d.append((payload, (e_tx + e_cpu) * 1e6))   # micro-joules
        d.sort()
        ax.plot([p for p, _ in d], [e for _, e in d], "o-", color=MODE_COLOR[mode], label=mode)
    ax.set_xlabel("payload (bytes)"); ax.set_ylabel("energy per message (uJ, modelled)")
    ax.set_title("Cortex-M4 per-message energy estimate\n(model: real wire size x literature constants)")
    ax.legend(); ax.grid(True, alpha=0.3)
    _save(fig, figs, "fig_energy.png")


def _save(fig, figs, name):
    fig.tight_layout()
    path = os.path.join(figs, name)
    fig.savefig(path, dpi=130)
    plt.close(fig)
    print("  wrote", path)


def main():
    cfg = cfgmod.load()
    logs = cfg.get_path("log.dir", "logs")
    figs = cfg.get("figs_dir", "figs")
    os.makedirs(figs, exist_ok=True)
    if not os.path.isfile(os.path.join(logs, "crypto_bench.csv")):
        print(f"  no CSVs in {logs}/. Run:  python3 batch_runner.py"); sys.exit(1)

    builders = [fig_wire_size, fig_throughput, fig_broadcast, fig_attacks,
                fig_mission, fig_isolation, fig_paths, fig_energy, fig_delivery]
    for b in builders:
        try:
            b(logs, figs)
        except FileNotFoundError as e:
            print(f"  [skip] {b.__name__}: {e}")
    print(f"\n  {len(builders)} figures in {figs}/")


if __name__ == "__main__":
    main()
