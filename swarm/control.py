import math


def normalize_angle(a):
    while a > math.pi:
        a -= 2 * math.pi
    while a < -math.pi:
        a += 2 * math.pi
    return a


def heading_error(target, yaw):
    """Shortest signed angular error target-yaw, wrapped to (-pi, pi] (7a)."""
    return math.atan2(math.sin(target - yaw), math.cos(target - yaw))


def clamp(v, lo, hi):
    return lo if v < lo else hi if v > hi else v


def unicycle_step(pose, v, omega, dt):
    """Kinematic differential-drive integration (used by tests + batch sim)."""
    x, y, yaw = pose
    return (x + v * math.cos(yaw) * dt,
            y + v * math.sin(yaw) * dt,
            normalize_angle(yaw + omega * dt))

class Track:
    def __init__(self, pts):
        self.pts = [(float(a), float(b)) for a, b in pts]
        self.n = len(self.pts)

    def seg(self, i):
        return self.pts[i], self.pts[(i + 1) % self.n]

    @staticmethod
    def _project(p, a, b):
        ax, ay = a
        bx, by = b
        dx, dy = bx - ax, by - ay
        seg2 = dx * dx + dy * dy
        if seg2 < 1e-12:
            t = 0.0
        else:
            t = ((p[0] - ax) * dx + (p[1] - ay) * dy) / seg2
            t = clamp(t, 0.0, 1.0)
        cx, cy = ax + t * dx, ay + t * dy
        d = math.hypot(p[0] - cx, p[1] - cy)
        return (cx, cy), t, d

    def closest(self, p):
        best = None
        for i in range(self.n):
            a, b = self.seg(i)
            cp, t, d = self._project(p, a, b)
            if best is None or d < best[3]:
                best = (i, t, cp, d)
        return best   # (seg_idx, t, closest_point, dist)

    def lookahead_point(self, i, t, L):
        """Walk forward L metres along the closed polyline from (seg i, frac t)."""
        remaining = L
        cur_i, cur_t = i, t
        for _ in range(2 * self.n + 1):
            a, b = self.seg(cur_i)
            seg_len = math.hypot(b[0] - a[0], b[1] - a[1])
            dist_to_end = (1.0 - cur_t) * seg_len
            if seg_len > 1e-9 and remaining <= dist_to_end:
                frac = cur_t + remaining / seg_len
                return (a[0] + frac * (b[0] - a[0]), a[1] + frac * (b[1] - a[1]))
            remaining -= dist_to_end
            cur_i = (cur_i + 1) % self.n
            cur_t = 0.0
        return self.pts[(i + 1) % self.n]

    def signed_cte(self, p):
        i, t, cp, d = self.closest(p)
        a, b = self.seg(i)
        dirx, diry = b[0] - a[0], b[1] - a[1]
        # left of path direction = positive
        cross = dirx * (p[1] - cp[1]) - diry * (p[0] - cp[0])
        return d if cross >= 0 else -d


# ==========================================================================
#  CONTROLLERS
# ==========================================================================
class WaypointController:
    """Original carrot-chasing follower, with the 7a wrap fix + 7b gating."""
    name = "waypoint"

    def __init__(self, waypoints, v_max=0.25, wp_tol=0.4, omega_gain=1.5, **_):
        self.wps = [(float(a), float(b)) for a, b in waypoints]
        self.idx = 0
        self.v_max = v_max
        self.tol = wp_tol
        self.gain = omega_gain
        self._track = Track(self.wps)

    def step(self, pose):
        x, y, yaw = pose
        wx, wy = self.wps[self.idx]
        dx, dy = wx - x, wy - y
        dist = math.hypot(dx, dy)
        target = math.atan2(dy, dx)
        err = heading_error(target, yaw)            # 7a
        omega = clamp(self.gain * err, -1.0, 1.0)
        v = self.v_max * max(0.0, math.cos(err))    # 7b
        advanced = False
        if dist < self.tol:
            self.idx = (self.idx + 1) % len(self.wps)
            advanced = True
        return v, omega, {"cte": self._track.signed_cte((x, y)),
                          "target": (wx, wy), "wp_idx": self.idx, "advanced": advanced}


class PurePursuitController:
    """Look-ahead point on the track polyline (upgrade 7c, default)."""
    name = "pure_pursuit"

    def __init__(self, waypoints, v_max=0.25, lookahead=0.8, min_speed=0.0, **_):
        self.track = Track(waypoints)
        self.v_max = v_max
        self.L = max(0.2, float(lookahead))
        # optional forward creep floor: with pure speed-gating a robot spawned ~90
        # deg off its track stalls (v=0) and only rotates in place; a small floor
        # keeps it inching forward so it spirals onto the track. 0.0 = original 7b.
        self.min_speed = max(0.0, float(min_speed))

    def step(self, pose):
        x, y, yaw = pose
        i, t, cp, d = self.track.closest((x, y))
        lx, ly = self.track.lookahead_point(i, t, self.L)
        alpha = heading_error(math.atan2(ly - y, lx - x), yaw)   # 7a
        v = max(self.min_speed, self.v_max * max(0.0, math.cos(alpha)))   # 7b (+floor)
        # pure-pursuit curvature kappa = 2 sin(alpha)/L; small creep term keeps
        # turning authority while stopped so it never deadlocks facing 90 deg.
        kappa = 2.0 * math.sin(alpha) / self.L
        omega = clamp((v + 0.05) * kappa * 2.0, -1.0, 1.0)
        a, b = self.track.seg(i)
        cross = (b[0] - a[0]) * (y - cp[1]) - (b[1] - a[1]) * (x - cp[0])
        cte = d if cross >= 0 else -d
        return v, omega, {"cte": cte, "target": (lx, ly), "wp_idx": i}


class StanleyController:
    """Stanley front-axle controller (optional third option, 7c)."""
    name = "stanley"

    def __init__(self, waypoints, v_max=0.25, k=1.0, **_):
        self.track = Track(waypoints)
        self.v_max = v_max
        self.k = k

    def step(self, pose):
        x, y, yaw = pose
        i, t, cp, d = self.track.closest((x, y))
        a, b = self.track.seg(i)
        path_heading = math.atan2(b[1] - a[1], b[0] - a[0])
        cte = self.track.signed_cte((x, y))
        heading_term = heading_error(path_heading, yaw)
        v = self.v_max
        cross_term = math.atan2(self.k * cte, max(v, 0.1))
        omega = clamp(heading_term - cross_term, -1.0, 1.0)
        v = self.v_max * max(0.0, math.cos(heading_term))         # 7b
        return v, omega, {"cte": cte, "target": (b[0], b[1]), "wp_idx": i}


CONTROLLERS = {
    "waypoint": WaypointController,
    "pure_pursuit": PurePursuitController,
    "stanley": StanleyController,
}


def make_controller(name, waypoints, cfg):
    cls = CONTROLLERS.get(name, PurePursuitController)
    return cls(waypoints, v_max=cfg.get("v_max", 0.25),
               lookahead=cfg.get("lookahead", 0.8), wp_tol=cfg.get("wp_tol", 0.4),
               min_speed=cfg.get("min_speed", 0.0))
