import os

try:
    import yaml
    _HAVE_YAML = True
except ImportError:
    _HAVE_YAML = False

DEFAULTS = {
    "N": 3,
    "transport": "native",
    "attacker_transport": "udp",
    "key_mode": "ecdh",
    "modes": ["plain", "auth", "secure"],
    "controller": "pure_pursuit",
    "v_max": 0.5,
    "min_speed": 0.06,
    "lookahead": 0.8,
    "wp_tol": 0.4,
    "rate_hz": 5.0,
    "attack": {"type": "combined", "target": "all", "byzantine_fraction": 0.33},
    "broadcast": {"enabled": True, "max_retries": 2, "quorum_frac": 0.667,
                  "demo_loss": 0.25},
    "subswarm": {"enabled": True, "group_size": 6},
    "experiments": {"reps": 5, "epoch_len_s": 10, "collision_threshold_m": 0.35,
                    "near_miss_threshold_m": 0.8, "interaction_zone_radius_m": 1.0,
                    "sim_max_time_s": 320, "sim_dt": 0.05},
    "quorum": {"enabled": True},
    "reputation": {"start": 1.0, "penalty": 0.34, "isolate_below": 0.34},
    "headless": False,
    "duration_single": 30,
    "duration_combined": 45,
    "batch": {"n_values": [2, 3, 4, 6, 8, 12, 16, 24], "n_max": 32, "seconds_per_run": 8},
    "log": {"dir": "logs", "csv": True, "jsonl": False},
    "figs_dir": "figs",
}


def _deep_merge(base, override):
    out = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


class Config(dict):
    """dict with attribute access and dotted .get_path('a.b.c')."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError as e:
            raise AttributeError(name) from e

    def get_path(self, dotted, default=None):
        node = self
        for part in dotted.split("."):
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                return default
        return node


def _here():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(path=None):
    """Load config.yaml (next to the package root) merged over DEFAULTS."""
    cfg = dict(DEFAULTS)
    if path is None:
        path = os.path.join(_here(), "config.yaml")
    if _HAVE_YAML and os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as f:
            user = yaml.safe_load(f) or {}
        cfg = _deep_merge(cfg, user)
    return Config(cfg)
