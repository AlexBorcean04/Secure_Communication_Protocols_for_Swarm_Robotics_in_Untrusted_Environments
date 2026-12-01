"""swarm — secure swarm-robotics communication demo package.

Modules:
    config     load/merge config.yaml with built-in defaults
    protocol   wire header pack/unpack + message-type constants
    crypto     SecureChannel (plain/auth/secure), key agreement (psk/ecdh),
               replay window, per-session nonce-salt hardening
    control    heading helpers + waypoint / pure-pursuit / Stanley controllers
    bft        signed-vote quorum + reputation / IDS isolation
    attacker   outsider MITM (path_hijack/stop/replay) + INSIDER (valid-key) attacker
    metrics    structured CSV/JSONL per-packet logger
    transport  Gazebo I/O (cli | native gz-transport) and UDP wire
    worldgen   emit swarm_world_N.sdf for arbitrary N
"""
__all__ = [
    "config", "protocol", "crypto", "control", "bft",
    "attacker", "metrics", "transport", "worldgen",
]
