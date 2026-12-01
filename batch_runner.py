#!/usr/bin/env python3
"""


Runs every benchmark and scenario WITHOUT Gazebo and writes CSV logs to logs/.
regenerate_figures.py turns those CSVs into the Chapter-5 PNGs. Every number
written here is measured by code that actually ran — nothing is hand-entered.

    python3 batch_runner.py            # uses config.yaml
    python3 batch_runner.py --quick    # fewer iterations, fast smoke run
"""
import argparse
import math
import os
import struct
import sys
import time

from swarm import config as cfgmod
from swarm import protocol as P
from swarm.crypto import SecureChannel, KeyAgreement
from swarm.attacker import Attacker
from swarm.control import make_controller, unicycle_step, Track
from swarm.bft import build_quorum, run_round
from swarm.broadcast import ReliableBroadcaster, build_receivers, LossyMedium
from swarm.metrics import write_csv, MetricsLogger
from swarm.subswarm import partition, SubSwarm, measure_coordination
from swarm.swarmsim import simulate_swarm
from swarm import worldgen

import random as _random

MODES = ["plain", "auth", "secure"]


# ==========================================================================
#  1. CRYPTO BENCH — wire size + encrypt/decrypt throughput vs payload
# ==========================================================================
def bench_crypto(iters=20000):
    rows = []
    payloads = [12, 32, 64, 128, 256, 512, 1024]
    keys = KeyAgreement(key_mode="ecdh", ids=(1, 2))
    for plen in payloads:
        payload = os.urandom(plen)
        for mode in MODES:
            tx = SecureChannel(1, 2, keys)
            wire = len(tx.send(mode, P.MSG_TELEMETRY, payload))
            # encrypt throughput
            tx2 = SecureChannel(1, 2, keys)
            t0 = time.perf_counter()
            for _ in range(iters):
                tx2.send(mode, P.MSG_TELEMETRY, payload)
            enc_dt = time.perf_counter() - t0
            # decrypt/verify throughput (pre-build frames, then recv loop)
            tx3 = SecureChannel(1, 2, keys)
            frames = [tx3.send(mode, P.MSG_TELEMETRY, payload) for _ in range(2000)]
            rx = SecureChannel(1, 2, keys)
            t0 = time.perf_counter()
            for fr in frames:
                rx.recv(mode, fr)
            dec_dt = time.perf_counter() - t0
            enc_mbps = (iters * plen) / enc_dt / 1e6
            dec_mbps = (len(frames) * plen) / dec_dt / 1e6
            rows.append(dict(mode=mode, payload_bytes=plen, wire_bytes=wire,
                             overhead_bytes=wire - plen,
                             enc_mbps=round(enc_mbps, 3),
                             dec_mbps=round(dec_mbps, 3)))
    return rows


# ==========================================================================
#  2. BROADCAST LATENCY vs N  (real timing of building+delivering N frames)
# ==========================================================================
def bench_broadcast(n_values, reps=2000):
    rows = []
    for N in n_values:
        ids = list(range(1, N + 1))
        keys = KeyAgreement(key_mode="ecdh", ids=ids)
        for mode in MODES:
            chans = [SecureChannel(1, d, keys) for d in ids]
            payload = struct.pack(">fff", 0.25, 0.1, 0.2)
            t0 = time.perf_counter()
            for _ in range(reps):
                for ch in chans:
                    fr = ch.send(mode, P.MSG_CMD_VEL, payload)
                    ch.recv(mode, fr)
            dt = (time.perf_counter() - t0) / reps
            rows.append(dict(N=N, mode=mode, latency_ms=round(dt * 1000.0, 4)))
    return rows


# ==========================================================================
#  3. ATTACK MITIGATION  (real attacker vs channel, inproc)
# ==========================================================================
def bench_attacks(cycles=200, logger=None):
    rows = []
    attacks = ["path_hijack", "stop_command", "replay"]
    keys = KeyAgreement(key_mode="ecdh", ids=(1, 2))
    for attack in attacks:
        for mode in MODES:
            atk = Attacker(); atk.active = True; atk.attack_mode = attack
            tx = SecureChannel(1, 2, keys)
            rx = SecureChannel(1, 2, keys)
            executed_attacks = 0
            for c in range(cycles):
                payload = struct.pack(">fff", 0.25, 0.1, 0.2)
                frame = tx.send(mode, P.MSG_CMD_VEL, payload)
                res = atk.intercept(frame, "robot_1", mode, rx)
                action = outcome = ""
                if res.inject is not None:
                    executed_attacks += 1            # forced stop reached robot
                    action, outcome = "DROP", "attack_succeeded"
                elif res.out is None:
                    action, outcome = "DROP", "dropped"
                else:
                    out, reason = rx.recv(mode, res.out)
                    if out is None:
                        action, outcome = "DROP", reason
                    else:
                        lin, ang, _ = struct.unpack(">fff", out[:12])
                        if abs(ang) > 1.2:           # hijacked turn got through
                            executed_attacks += 1
                        action, outcome = "RECV", "executed"
                if logger:
                    logger.log(robot="robot_1", mode=mode, msg_type="CMD_VEL",
                               wire_size=len(frame), action=action,
                               drop_reason=outcome, attack_type=attack,
                               attack_outcome=outcome, seq=c)
            s = atk.summary()
            rows.append(dict(attack=attack, mode=mode, attempts=s["attempts"],
                             blocked=s["blocked"], block_pct=round(s["block_pct"], 1),
                             attacks_reaching_robot=executed_attacks))
    return rows


# ==========================================================================
#  4. MISSION SUCCESS vs BYZANTINE FRACTION  (real signed-vote BFT, per group)
# ==========================================================================
def bench_mission(n_values, fractions, subswarm, group_size, rounds=6, trials=20):
    """Randomized Byzantine placement over `trials`, per-group quorum when
    sub-swarmed. success_rate = fraction of robots in a committing group (so an
    insider only kills its own group). Smooth curve via randomized placement."""
    rows = []
    rep_cfg = {"start": 1.0, "penalty": 0.34, "isolate_below": 0.34}
    for N in n_values:
        ids = list(range(1, N + 1))
        groups = partition(ids, group_size if subswarm else 0)
        for frac in fractions:
            n_byz = int(math.floor(frac * N))
            rng = _random.Random(1234 + N)
            sr_sum = 0.0
            full_ok = 0
            for _ in range(trials):
                byz = set(rng.sample(ids, n_byz)) if n_byz else set()
                robots_ok = 0
                for g in groups:
                    keys = KeyAgreement(key_mode="ecdh", ids=g)
                    quorum = build_quorum(keys, g, rep_cfg)
                    byz_g = byz & set(g)
                    committed = False
                    for r in range(rounds):
                        res = run_round(r, keys, g, "ADVANCE", byz_g, quorum)
                        committed = (res["committed"] == "ADVANCE")
                    if committed:
                        robots_ok += len(g)
                sr = robots_ok / N
                sr_sum += sr
                full_ok += int(robots_ok == N)
            rows.append(dict(N=N, byzantine_fraction=round(frac, 3),
                             n_byzantine=n_byz, rounds=rounds, trials=trials,
                             committed=full_ok,
                             success_rate=round(sr_sum / trials, 3)))
    return rows


# ==========================================================================
#  4b. COORDINATION COST  (measured msgs/bytes; O(N^2) -> O(g^2))
# ==========================================================================
def bench_coordination(n_values, subswarm, group_size):
    rows = []
    for N in n_values:
        m = measure_coordination(N, group_size, subswarm)
        rows.append(dict(N=N, msgs_total=m["msgs_total"],
                         msgs_per_robot=m["msgs_per_robot"],
                         bytes_total=m["bytes_total"],
                         max_group_size=m["max_group_size"],
                         broadcast_fanout=m["broadcast_fanout"]))
    return rows


# ==========================================================================
#  4c. SECURITY EXPOSURE  (measured blast radius + keys in play)
# ==========================================================================
def bench_exposure(n_values, subswarm, group_size, epoch_len_s):
    rows = []
    for N in n_values:
        ss = SubSwarm(N, group_size, subswarm)
        m = measure_coordination(N, group_size, subswarm)
        # one coordination round per second over the epoch (rate assumption noted)
        messages_in_epoch = m["msgs_total"] * epoch_len_s
        rows.append(dict(N=N, epoch_len_s=epoch_len_s,
                         messages_in_epoch=messages_in_epoch,
                         keys_in_play=ss.keys_in_play(),
                         compromise_blast_radius=ss.blast_radius()))
    return rows


# ==========================================================================
#  4d. MISSION TIME + COLLISIONS  (kinematic multi-robot sim; subswarm-invariant)
# ==========================================================================
def bench_mission_time_collisions(n_values, exp, reps):
    params = {"v_max": 0.25, "lookahead": 0.8,
              "collision_threshold_m": exp.get("collision_threshold_m", 0.35),
              "near_miss_threshold_m": exp.get("near_miss_threshold_m", 0.8),
              "interaction_zone_radius_m": exp.get("interaction_zone_radius_m", 1.0),
              "max_time": exp.get("sim_max_time_s", 320), "dt": exp.get("sim_dt", 0.05)}
    mt_rows, coll_rows = [], []
    for N in n_values:
        runs = [simulate_swarm(N, params, seed=s) for s in range(reps)]
        mt = sum(r["mission_time_s"] for r in runs) / reps
        rtf = sum(r["rtf"] for r in runs) / reps
        comp = sum(int(r["completed"]) for r in runs) / reps
        coll = sum(r["collisions"] for r in runs) / reps
        near = sum(r["near_misses"] for r in runs) / reps
        msep = min(r["min_separation_m"] for r in runs if r["min_separation_m"] != "")
        dwell = sum(r["interaction_zone_dwell_s"] for r in runs) / reps
        mt_rows.append(dict(N=N, reps=reps, mission_time_s=round(mt, 2),
                            rtf_mean=round(rtf, 1), completed_rate=round(comp, 3)))
        coll_rows.append(dict(N=N, reps=reps, collisions=round(coll, 2),
                              near_misses=round(near, 2),
                              min_separation_m=round(msep, 3),
                              interaction_zone_dwell_s=round(dwell, 2)))
    return mt_rows, coll_rows


# ==========================================================================
#  5. TIME-TO-ISOLATION vs REPUTATION THRESHOLD  (real reputation dynamics)
# ==========================================================================
def bench_isolation(thresholds, N=7, rounds=30):
    rows = []
    ids = list(range(1, N + 1))
    insider = N
    for thr in thresholds:
        keys = KeyAgreement(key_mode="ecdh", ids=ids)
        quorum = build_quorum(keys, ids, {"start": 1.0, "penalty": 0.34,
                                          "isolate_below": thr})
        iso_round = None
        for r in range(rounds):
            run_round(r, keys, ids, "ADVANCE", {insider}, quorum)
            if quorum.rep.is_isolated(insider):
                iso_round = r
                break
        rows.append(dict(isolate_below=thr, penalty=0.34,
                         rounds_to_isolation=(iso_round if iso_round is not None else -1),
                         ttx=quorum.rep.time_to_isolation(insider)))
    return rows


# ==========================================================================
#  6. PATH TRACKING  — tracked path + cross-track error per controller
# ==========================================================================
def bench_paths(seconds=90.0, dt=0.05):
    rows = []
    track = worldgen.TRACK_A
    for ctrl_name in ("waypoint", "pure_pursuit", "stanley"):
        c = make_controller(ctrl_name, track,
                            {"v_max": 0.25, "lookahead": 0.8, "wp_tol": 0.4})
        pose = (track[0][0], track[0][1], math.pi / 2)
        t = 0.0
        for _ in range(int(seconds / dt)):
            v, omega, info = c.step(pose)
            pose = unicycle_step(pose, v, omega, dt)
            rows.append(dict(controller=ctrl_name, t=round(t, 3),
                             x=round(pose[0], 4), y=round(pose[1], 4),
                             cte=round(info["cte"], 4)))
            t += dt
    # also dump the ideal track polyline for the figure
    ideal = [dict(controller="ideal", t=i, x=p[0], y=p[1], cte=0.0)
             for i, p in enumerate(track + [track[0]])]
    return rows, ideal


# ==========================================================================
#  7. DELIVERY-AWARE BROADCAST  (upgrade 7g: ACK + retry vs packet loss)
# ==========================================================================
def bench_delivery(reps=300, N=9):
    rows = []
    src = 1
    robots = list(range(2, 2 + N))
    keys = KeyAgreement(key_mode="ecdh", ids=[src] + robots)
    inner = struct.pack(">ff", 1.0, 2.0)
    for retries in (0, 2):
        for dp in (0.0, 0.1, 0.2, 0.3, 0.4, 0.5):
            full = quorum = tx = 0
            for i in range(reps):
                recvs = build_receivers(src, robots, keys, "secure")
                bc = ReliableBroadcaster(src, recvs, keys, "secure", max_retries=retries)
                res = bc.broadcast(inner, LossyMedium(drop_prob=dp, seed=i))
                full += int(res.success)
                quorum += int(res.quorum_ok)
                tx += res.transmissions
            rows.append(dict(N=N, drop_prob=dp, max_retries=retries, reps=reps,
                             full_delivery_rate=round(full / reps, 3),
                             quorum_rate=round(quorum / reps, 3),
                             avg_tx_per_robot=round(tx / reps / N, 3)))
    return rows


# ==========================================================================
#  DRIVER
# ==========================================================================
def _tag(rows, subswarm, group_size):
    out = []
    for r in rows:
        rr = dict(r)
        rr["subswarm"] = subswarm
        rr["group_size"] = group_size
        out.append(rr)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="fast smoke run")
    args = ap.parse_args()

    cfg = cfgmod.load()
    log_dir = cfg.get_path("log.dir", "logs")
    n_values = list(cfg.get_path("batch.n_values", [2, 3, 4, 6, 8, 12, 16, 24]))
    n_max = cfg.get_path("batch.n_max", 32)
    gsize = cfg.get_path("subswarm.group_size", 6)
    exp = cfg.get("experiments", {})
    reps = exp.get("reps", 5)
    epoch_len = exp.get("epoch_len_s", 10)

    over = [n for n in n_values if n > 16]
    if over:
        print(f"  [warning] N>16 requested ({over}) — on Iris Xe integrated graphics the "
              f"LIVE Gazebo real-time factor drops below 1.0 there; the headless batch "
              f"below is unaffected (it reports its own sim RTF in mission_time.csv).")
    n_values = [n for n in n_values if n <= n_max]

    iters = 2000 if args.quick else 20000
    breps = 300 if args.quick else 2000
    cycles = 60 if args.quick else 200
    m_trials = 8 if args.quick else 20
    m_rounds = 4 if args.quick else 6
    sim_reps = max(2, reps // 2) if args.quick else reps

    print(f"  batch runner (headless). N values: {n_values}; group_size={gsize}")
    t0 = time.time()
    run_id = time.strftime("%Y%m%d_%H%M%S")
    pkt_logger = MetricsLogger(log_dir, csv_on=True, jsonl_on=False,
                               run_id=run_id, scenario="batch_attacks")

    # ---- subswarm-INDEPENDENT benches (run once, tagged for both flags) ----
    print("  [1/9] crypto bench ...");        cb = bench_crypto(iters)
    print("  [2/9] broadcast latency ...");    bb = bench_broadcast(n_values, breps)
    print("  [3/9] attack mitigation ...");    ab = bench_attacks(cycles, pkt_logger)
    print("  [4/9] time-to-isolation ...");    ib = bench_isolation([0.1, 0.2, 0.34, 0.5, 0.7])
    print("  [5/9] path tracking ...");        pb, ideal = bench_paths()
    print("  [6/9] delivery vs loss ...");     db = bench_delivery(150 if args.quick else 400)
    print("  [7/9] mission time + collisions ..."); mt, coll = bench_mission_time_collisions(
        n_values, exp, sim_reps)
    pkt_logger.close()

    def both(rows):
        return _tag(rows, False, 0) + _tag(rows, True, gsize)

    write_csv(os.path.join(log_dir, "crypto_bench.csv"), both(cb))
    write_csv(os.path.join(log_dir, "broadcast.csv"), both(bb))
    write_csv(os.path.join(log_dir, "attacks.csv"), both(ab))
    write_csv(os.path.join(log_dir, "isolation.csv"), both(ib))
    write_csv(os.path.join(log_dir, "paths.csv"), both(pb + ideal))
    write_csv(os.path.join(log_dir, "delivery.csv"), both(db))
    write_csv(os.path.join(log_dir, "mission_time.csv"), both(mt))
    write_csv(os.path.join(log_dir, "collisions.csv"), both(coll))

    # ---- subswarm-DEPENDENT benches (per flag) ----
    print("  [8/9] mission vs byzantine (baseline + sub-swarmed) ...")
    fracs = [0.0, 0.1, 0.2, 0.33, 0.5]
    mission_rows, coord_rows, exposure_rows = [], [], []
    for sub in (False, True):
        gs = gsize if sub else 0
        mission_rows += _tag(bench_mission(n_values, fracs, sub, gsize,
                                           rounds=m_rounds, trials=m_trials), sub, gs)
        coord_rows += _tag(bench_coordination(n_values, sub, gsize), sub, gs)
        exposure_rows += _tag(bench_exposure(n_values, sub, gsize, epoch_len), sub, gs)
    print("  [9/9] coordination + exposure ...")
    write_csv(os.path.join(log_dir, "mission.csv"), mission_rows)
    write_csv(os.path.join(log_dir, "coordination.csv"), coord_rows)
    write_csv(os.path.join(log_dir, "exposure_security.csv"), exposure_rows)

    dt = time.time() - t0
    print(f"\n  done in {dt:.1f}s. CSVs in {log_dir}/ (packets: {pkt_logger.rows} rows).")
    print("  Next: python3 regenerate_figures.py   (Chapter-5)")
    print("        python3 gen_attack_resilience.py + gen_swarm_vulnerability.py  (analysis)")


if __name__ == "__main__":
    main()
