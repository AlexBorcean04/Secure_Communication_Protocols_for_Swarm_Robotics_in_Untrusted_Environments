import math
import struct

from . import protocol as P
from .crypto import KeyAgreement, SecureChannel
from .bft import build_quorum


def partition(items, group_size):
    """Split `items` into balanced groups of size <= group_size (sizes differ by
    at most 1; last group may be smaller). group_size<=0 or None => single group."""
    items = list(items)
    n = len(items)
    if not group_size or group_size <= 0 or group_size >= n:
        return [items] if items else []
    k = math.ceil(n / group_size)          # number of groups
    base, rem = divmod(n, k)               # base size, with `rem` groups one larger
    groups, idx = [], 0
    for i in range(k):
        size = base + (1 if i < rem else 0)
        groups.append(items[idx:idx + size])
        idx += size
    return groups


def group_sizes(n, group_size, enabled):
    gs = group_size if enabled else 0
    return [len(g) for g in partition(list(range(1, n + 1)), gs)]


class SecurityDomain:
    """One group = one independent security domain (own keys + own quorum)."""

    def __init__(self, member_ids, key_mode="ecdh", rep_cfg=None):
        self.members = list(member_ids)
        self.key_mode = key_mode
        # per-group handshake: ephemeral keys established WITHIN the group only
        self.keys = KeyAgreement(key_mode=key_mode, ids=self.members)
        self.rep_cfg = rep_cfg or {"start": 1.0, "penalty": 0.34, "isolate_below": 0.34}
        self.quorum = build_quorum(self.keys, self.members, self.rep_cfg)

    def size(self):
        return len(self.members)

    def coordination_messages(self):
        """Directed pairwise coordination messages within this group (O(g^2))."""
        g = len(self.members)
        return g * (g - 1)


class SubSwarm:
    """The whole fleet partitioned into SecurityDomains."""

    def __init__(self, n, group_size=6, enabled=True, key_mode="ecdh", rep_cfg=None):
        self.n = n
        self.enabled = enabled
        self.group_size = group_size
        ids = list(range(1, n + 1))
        self.groups = partition(ids, group_size if enabled else 0)
        self.domains = [SecurityDomain(g, key_mode, rep_cfg) for g in self.groups]
        self._of = {}
        for gi, g in enumerate(self.groups):
            for r in g:
                self._of[r] = gi

    def group_index_of(self, robot_id):
        return self._of[robot_id]

    def domain_of(self, robot_id):
        return self.domains[self._of[robot_id]]

    def max_group_size(self):
        return max((len(g) for g in self.groups), default=0)

    def blast_radius(self, sample_robot=1):
        """Robots whose traffic a single key capture exposes = the size of the
        compromised node's security domain (= N when sub-swarming is disabled,
        = its group size when enabled)."""
        return len(self.groups[self._of.get(sample_robot, 0)]) if self.groups else 0

    def keys_in_play(self):
        """Distinct directed session keys across the fleet (one per ordered
        intra-group pair)."""
        return sum(g * (g - 1) for g in (len(x) for x in self.groups))

    def total_coordination_messages(self):
        return sum(d.coordination_messages() for d in self.domains)


def measure_coordination(n, group_size, enabled, key_mode="ecdh", mode="secure"):
    """Run one all-to-all-within-group coordination epoch and COUNT the real
    frames + bytes produced. Returns a dict (no assertions about scaling)."""
    ids = list(range(1, n + 1))
    groups = partition(ids, group_size if enabled else 0)
    telemetry = struct.pack(">ff", 1.0, 2.0)
    msgs = 0
    byts = 0
    for g in groups:
        keys = KeyAgreement(key_mode=key_mode, ids=g)
        for src in g:
            for dst in g:
                if src == dst:
                    continue
                ch = SecureChannel(src, dst, keys)
                frame = ch.send(mode, P.MSG_TELEMETRY, telemetry)
                msgs += 1
                byts += len(frame)
    max_g = max((len(g) for g in groups), default=0)
    return dict(msgs_total=msgs, bytes_total=byts, max_group_size=max_g,
                msgs_per_robot=round(msgs / n, 3) if n else 0.0,
                broadcast_fanout=max(max_g - 1, 0))
