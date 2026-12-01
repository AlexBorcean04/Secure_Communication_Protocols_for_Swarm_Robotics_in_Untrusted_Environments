#!/usr/bin/env python3
"""
gen_attack_resilience.py — attack-resilience figures, split baseline vs sub-swarmed.

Reads the empirical CSVs from batch_runner.py and produces figures that compare the
single-domain baseline against sub-swarming:

  fig_coordination_cost.png  coordination msgs/robot vs N  (O(N) -> ~flat)   [coordination.csv]
  fig_mission_resilience.png mission success vs Byzantine fraction           [mission.csv]
                             (baseline = catastrophic cliff; sub-swarmed = graceful)
  fig_blast_radius.png       blast radius vs N                               [exposure_security.csv]

Every figure splits on the `subswarm` column when present. Attack-mitigation and
delivery metrics are sub-swarm-invariant (per-message crypto is identical), so they
are not re-plotted here; see regenerate_figures.py for those.

NOTE: created fresh for the sub-swarming work (did not exist in the repo before).
"""
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from swarm import config as cfgmod
from swarm.metrics import read_csv

SUB_STYLE = {"False": ("o-", "baseline"), "True": ("s--", "sub-swarmed")}


def _load(logs, name):
    p = os.path.join(logs, name)
    return read_csv(p) if os.path.isfile(p) else None


def _subval(r):
    return str(r.get("subswarm", "False"))


def fig_coordination_cost(logs, figs):
    rows = _load(logs, "coordination.csv")
    if not rows:
        print("  [skip] coordination.csv missing"); return
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4))
    for sub in ("False", "True"):
        style, lbl = SUB_STYLE[sub]
        d = sorted((int(r["N"]), float(r["msgs_per_robot"]), int(r["msgs_total"]))
                   for r in rows if _subval(r) == sub)
        if not d:
            continue
        ax1.plot([n for n, _, _ in d], [m for _, m, _ in d], style, label=lbl)
        ax2.plot([n for n, _, _ in d], [t for _, _, t in d], style, label=lbl)
    ax1.set_xlabel("swarm size N"); ax1.set_ylabel("coordination msgs / robot")
    ax1.set_title("Coordination cost per robot (O(N) -> ~flat)")
    ax1.legend(); ax1.grid(True, alpha=0.3)
    ax2.set_xlabel("swarm size N"); ax2.set_ylabel("total coordination msgs / epoch")
    ax2.set_title("Total coordination messages (O(N^2) -> O(N·g))")
    ax2.legend(); ax2.grid(True, alpha=0.3)
    _save(fig, figs, "fig_coordination_cost.png")


def fig_mission_resilience(logs, figs):
    rows = _load(logs, "mission.csv")
    if not rows:
        print("  [skip] mission.csv missing"); return
    Ns = sorted({int(r["N"]) for r in rows})
    Nsel = Ns[-1]               # largest N shows the contrast most clearly
    fig, ax = plt.subplots(figsize=(6.5, 4.4))
    for sub in ("False", "True"):
        style, lbl = SUB_STYLE[sub]
        d = sorted((float(r["byzantine_fraction"]), float(r["success_rate"]))
                   for r in rows if _subval(r) == sub and int(r["N"]) == Nsel)
        if d:
            ax.plot([f for f, _ in d], [s for _, s in d], style, label=lbl)
    ax.set_xlabel("Byzantine fraction"); ax.set_ylabel("mission success rate")
    ax.set_title(f"Mission resilience vs Byzantine fraction (N={Nsel})\n"
                 f"baseline cliff vs sub-swarmed graceful degradation")
    ax.set_ylim(-0.05, 1.05); ax.legend(); ax.grid(True, alpha=0.3)
    _save(fig, figs, "fig_mission_resilience.png")


def fig_blast_radius(logs, figs):
    rows = _load(logs, "exposure_security.csv")
    if not rows:
        print("  [skip] exposure_security.csv missing"); return
    fig, ax = plt.subplots(figsize=(6.5, 4.2))
    for sub in ("False", "True"):
        style, lbl = SUB_STYLE[sub]
        d = sorted((int(r["N"]), int(r["compromise_blast_radius"]))
                   for r in rows if _subval(r) == sub)
        if d:
            ax.plot([n for n, _ in d], [b for _, b in d], style, label=lbl)
    ax.set_xlabel("swarm size N"); ax.set_ylabel("compromise blast radius [robots]")
    ax.set_title("Blast radius of a single key capture vs N")
    ax.legend(); ax.grid(True, alpha=0.3)
    _save(fig, figs, "fig_blast_radius.png")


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
    if not os.path.isfile(os.path.join(logs, "coordination.csv")):
        print("  no sub-swarm CSVs found. Run: python3 batch_runner.py"); sys.exit(1)
    fig_coordination_cost(logs, figs)
    fig_mission_resilience(logs, figs)
    fig_blast_radius(logs, figs)
    print("  done.")


if __name__ == "__main__":
    main()
