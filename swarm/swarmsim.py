import math
import time

from . import worldgen
from .control import PurePursuitController, unicycle_step


def _perimeter(track):
    p = 0.0
    for i in range(len(track)):
        a = track[i]
        b = track[(i + 1) % len(track)]
        p += math.hypot(b[0] - a[0], b[1] - a[1])
    return p


def simulate_swarm(n, params=None, seed=0):
    params = params or {}
    v_max = params.get("v_max", 0.25)
    lookahead = params.get("lookahead", 0.8)
    coll_thr = params.get("collision_threshold_m", 0.35)
    near_thr = params.get("near_miss_threshold_m", 0.8)
    zone_r = params.get("interaction_zone_radius_m", 1.0)
    dt = params.get("dt", 0.05)
    max_time = params.get("max_time", 320.0)

    import random
    rng = random.Random(seed)
    tracks = worldgen.arena_tracks(n)            # bounded-density layout for all N
    controllers = [PurePursuitController(tracks[i], v_max, lookahead) for i in range(n)]
    perim = [_perimeter(tracks[i]) for i in range(n)]
    poses, dist, done = [], [0.0] * n, [False] * n
    for i in range(n):
        k = rng.randrange(len(tracks[i]))            # random phase per robot
        x, y = tracks[i][k]
        nx, ny = tracks[i][(k + 1) % len(tracks[i])]
        poses.append((x, y, math.atan2(ny - y, nx - x)))

    collisions = near_misses = 0
    coll_pairs, near_pairs = set(), set()
    min_sep = float("inf")
    dwell = 0.0
    avoid_r = near_thr
    t_sim = 0.0
    wall0 = time.perf_counter()
    steps = int(max_time / dt)

    for _ in range(steps):
        cmds = []
        for i in range(n):
            if done[i]:
                cmds.append((0.0, 0.0))
                continue
            v, omega, _ = controllers[i].step(poses[i])
            cmds.append((v, omega))

        # pairwise separations -> avoidance slow-down + event counting
        for i in range(n):
            if done[i]:
                continue
            nearest = float("inf")
            for j in range(n):
                if i == j or done[j]:
                    continue
                d = math.hypot(poses[i][0] - poses[j][0], poses[i][1] - poses[j][1])
                nearest = min(nearest, d)
                if i < j:
                    min_sep = min(min_sep, d)
                    pair = (i, j)
                    if d < coll_thr:
                        if pair not in coll_pairs:
                            collisions += 1
                            coll_pairs.add(pair)
                    else:
                        coll_pairs.discard(pair)
                    if d < near_thr:
                        if pair not in near_pairs:
                            near_misses += 1
                            near_pairs.add(pair)
                    else:
                        near_pairs.discard(pair)
            v, omega = cmds[i]
            if nearest < avoid_r:
                v *= max(0.0, nearest / avoid_r)     # reciprocal slow-down
            cmds[i] = (v, omega)

        for i in range(n):
            if done[i]:
                continue
            v, omega = cmds[i]
            poses[i] = unicycle_step(poses[i], v, omega, dt)
            dist[i] += v * dt
            if math.hypot(poses[i][0], poses[i][1]) < zone_r:
                dwell += dt
            if dist[i] >= perim[i]:
                done[i] = True

        t_sim += dt
        if all(done):
            break

    wall = time.perf_counter() - wall0
    return dict(
        mission_time_s=round(t_sim, 2),
        completed=all(done),
        rtf=round(t_sim / wall, 1) if wall > 0 else 0.0,
        collisions=collisions,
        near_misses=near_misses,
        min_separation_m=round(min_sep, 3) if min_sep < float("inf") else "",
        interaction_zone_dwell_s=round(dwell, 2),
    )
