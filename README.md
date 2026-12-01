# Swarm Robotics — Secure Communication Demo

Bachelor thesis: **Secure Communication Protocols for Swarm Robotics in Untrusted Environments**
West University of Timișoara — Alexandru Borcean, 2026

Differential-drive robots patrol predefined closed-loop tracks in **Gazebo Sim (Harmonic)**,
driven through a custom security protocol with three modes (`plain` / `auth` HMAC-SHA256 /
`secure` ChaCha20-Poly1305). A network **man-in-the-middle attacker** and a Byzantine
**insider** try to subvert them. The demo shows, visually and in structured logs, that
**cryptography stops outsiders** while a **signed-vote BFT quorum + reputation system stops
insiders**.

---

## Layout

```
swarm_security_demo/
├── config.yaml            # single source of configuration (read by every script)
├── swarm_controller.py    # interactive menu demo (entry point)
├── test_connection.py     # 4-point Gazebo sanity check
├── batch_runner.py        # headless experiment sweep -> CSV logs (no Gazebo)
├── regenerate_figures.py  # CSV logs -> Chapter-5 PNG figures
├── gen_attack_resilience.py   # baseline-vs-sub-swarmed figures (coordination, resilience)
├── gen_swarm_vulnerability.py # vulnerability model from measured T(N), B(N), p_collision
├── swarm_world.sdf         # N=3 Gazebo world (3 robots + track markers)
├── swarm/                  # the package
│   ├── config.py  protocol.py  crypto.py  control.py  broadcast.py
│   ├── bft.py     attacker.py  metrics.py  transport.py  worldgen.py
│   ├── subswarm.py    # partition + per-group security domains (Part A)
│   └── swarmsim.py    # headless multi-robot mission/collision sim (Part B)
├── tests/                  # pytest suite (Gazebo-free): 244 tests
├── requirements.txt
```

---

## 1. Prerequisites

- **Gazebo Sim Harmonic** (`gz` CLI) — for the live GUI demo.
- **Python 3.8+** and the packages in `requirements.txt`:
  ```bash
  pip install -r requirements.txt
  ```
  `cryptography` is required; `PyYAML`/`matplotlib`/`pytest` are for config, figures and tests.

> On this project Gazebo runs inside **WSL2 (Ubuntu)**. Run everything below from a WSL2
> terminal where `gz` is on `PATH`. The headless batch runner, figures and tests need **no
> Gazebo** and run anywhere (they were verified on the Windows host too).

---

## 2. Configuration (`config.yaml`)

Every script reads `config.yaml`. Key options:

| Key                  | Values                              | Meaning |
|----------------------|-------------------------------------|---------|
| `N`                  | int                                 | swarm size for the GUI demo |
| `transport`          | `native` \| `cli`                   | Gazebo I/O: native gz-transport bindings, or `gz topic` CLI |
| `attacker_transport` | `udp` \| `inproc`                   | MITM over real localhost UDP sockets, or in-process |
| `key_mode`           | `ecdh` \| `psk`                     | X25519 ECDH session keys (PFS) or pre-shared key |
| `controller`         | `pure_pursuit` \| `waypoint` \| `stanley` | path-tracking law |
| `attack.type`        | `path_hijack`/`stop_command`/`replay`/`insider`/`combined` | |
| `reputation.*`       | `start`/`penalty`/`isolate_below`   | IDS isolation tuning |
| `broadcast.*`        | `max_retries`/`quorum_frac`/`demo_loss` | reliable-broadcast ACK+retry (7g) |
| `subswarm.enabled`   | `true` \| `false`                   | partition fleet into independent security domains |
| `subswarm.group_size`| int                                 | max robots per domain (N=3 demo → single domain) |
| `experiments.*`      | `reps`/`epoch_len_s`/`*_threshold_m` | empirical sweep params (collision/exposure) |
| `batch.n_values`     | list                                | swarm sizes for the headless sweep |

Defaults are tuned for the thesis hardware (i7 + Iris Xe). `native` silently falls back to
`cli` if the gz-transport Python bindings are not importable.

---

## 3. Live GUI demo (three terminals)

```bash
# Terminal 1 — Gazebo
gz sim -v 4 swarm_world.sdf            # then press the ▶ Play button

# Terminal 2 — sanity check
python3 test_connection.py            # expect 4/4 PASS

# Terminal 3 — the demo
python3 swarm_controller.py
```

Menu:

```
  1) plain   2) auth   3) secure          (baseline patrol, no attacker)
  4) PATH HIJACK   5) STOP COMMAND   6) REPLAY   (only robot_1=plain is disrupted)
  7) Stop all   8) Reset   Q) Quit
```

**Only robot_1 (`plain`) is ever disrupted; robot_2 (`auth`) and robot_3 (`secure`) reject every
forged/replayed frame and stay on their tracks unchanged.** Each attack is distinct and
video-friendly:

- **4) PATH HIJACK** — the attacker forges steering that drives robot_1 off its track straight at
  the **nearest other robot and rams it** (`[ATTACK] … COLLIDED with robot_X`), then releases and
  robot_1 recovers. The protected robots never change their commanded motion — any bump is physics
  (a rogue plain node is a real hazard), not their control reacting.
- **5) STOP COMMAND** — robot_1 patrols, then a forged zero-velocity halts it after a delay.
- **6) REPLAY** — robot_1 re-executes its own stale commands in bursts, visibly stuttering and
  falling behind; the protected robots reject the duplicate sequence numbers.

Every packet is logged to `logs/packets_*.csv`.

### Other N
```bash
python3 -m swarm.worldgen 8           # writes swarm_world_8.sdf (8 robots, 8 tracks)
gz sim -v 4 swarm_world_8.sdf
```
On Iris Xe integrated graphics, N>16 will drop Gazebo's real-time factor below 1.0 (the demo
still runs, just slower). The headless batch is unaffected.

---

## 4. Headless experiments + figures (no Gazebo)

```bash
python3 batch_runner.py               # full sweep (N up to 24, both subswarm modes), ~35 s
python3 regenerate_figures.py         # Chapter-5 figures
python3 gen_attack_resilience.py      # baseline-vs-sub-swarmed figures
python3 gen_swarm_vulnerability.py    # vulnerability model from measured T(N), B(N)
# (python3 batch_runner.py --quick  for a fast smoke run)
```

The batch runs every experiment for **both `subswarm=false` and `subswarm=true`** and tags
every CSV with `subswarm,group_size` so baseline vs sub-swarmed is directly comparable.

Figures (all from measured data except the clearly-labelled energy/vulnerability models):

- `fig_wire_size.png`, `fig_throughput.png`, `fig_broadcast_latency.png` — crypto cost
- `fig_attack_mitigation.png` — % of attacks blocked, per mode × attack
- `fig_mission_success.png` — mission success vs Byzantine fraction (baseline)
- `fig_isolation.png`, `fig_path_tracking.png`, `fig_delivery.png`
- `fig_energy.png` — Cortex-M4 per-message energy **estimate** (model; documented)
- `fig_coordination_cost.png` — coordination msgs/robot vs N: **O(N) → flat** (sub-swarmed)
- `fig_mission_resilience.png` — success vs Byzantine fraction: baseline **cliff** vs
  sub-swarmed **graceful degradation**
- `fig_blast_radius.png` — single-key-capture blast radius vs N (N → group_size)
- `fig_exposure_vs_N.png` — measured exposure time T(N) + blast radius B(N)
- `fig_vulnerability.png` — V(N) = T(N)·p_collision(N)·B(N), baseline vs sub-swarmed

---

## 5. Sub-swarming and the empirical study

Sub-swarming partitions the fleet into independent **security domains** of `<= group_size`:
per-group X25519 keys (a key capture exposes only its group, not all N), per-group BFT
quorum (an insider can only corrupt its own group), and group-confined coordination
(O(N²) → O(N·g)). Enable / tune it in `config.yaml`:

```yaml
subswarm:
  enabled: true      # false reproduces the original single-domain behaviour exactly
  group_size: 6      # N=3 GUI demo => one group => unchanged
```

Which CSV feeds which figure / thesis claim:

| CSV | figure | thesis claim it backs |
|-----|--------|-----------------------|
| `coordination.csv` | `fig_coordination_cost.png` | sub-swarming cuts coordination O(N²)→O(N·g) |
| `exposure_security.csv` | `fig_blast_radius.png`, `fig_exposure_vs_N.png` | key-capture blast radius N → group_size |
| `mission.csv` | `fig_mission_resilience.png` | baseline fails catastrophically; sub-swarming degrades gracefully |
| `mission_time.csv` | `fig_exposure_vs_N.png` | **measured** exposure time T(N) (was assumed) |
| `collisions.csv` | (vulnerability `p_collision`) | **measured** collision/near-miss driver (was modelled) |
| `mission_time`+`collisions`+`exposure` | `fig_vulnerability.png` | V(N) reduced ~N/group_size× by sub-swarming |

Measured result on this hardware: at N=24, sub-swarming gives a **4.0× vulnerability
reduction** (blast radius 24→6) and keeps coordination flat (~5 msgs/robot vs 23), while
`mission_time` (motion) is unchanged — sub-swarming costs nothing in exposure time.

---

## 6. Tests

```bash
pytest -q                             # 244 tests, no Gazebo needed, ~7 s
```

Covers: packet pack/unpack, replay-window edges, AEAD/HMAC encrypt-verify-tamper, ECDH →
matching keys + PFS, nonce non-reuse across a simulated restart, heading-error wrap across
±π, pure-pursuit cross-track stays bounded, BFT honest-commit vs Byzantine-majority-fail,
insider passes crypto but is rejected by quorum, reputation isolation at threshold, the real
UDP MITM, reliable broadcast (ACK/retry/dedup/partial-delivery), **sub-swarm partition /
per-group key isolation / per-group quorum independence / coordination scaling**, the world
generator, and a short live scenario (kinematic fallback).

---

## 7. Troubleshooting

1. **Robots don't move** → press ▶ Play in Gazebo; physics starts paused.
2. `gz topic -l | grep cmd_vel` shows nothing → that's normal (`cmd_vel` is subscriber-only).
   Check `/model/robot_1/odom` and `/model/robot_1/pose` exist instead.
3. **`gz` not found** → wrong shell; use WSL2/Linux where Gazebo is installed.
4. **`No module named cryptography`** → `pip install -r requirements.txt`.
5. **`transport: native` but the startup line logs `gz_backend=cli`** → the gz-transport
   Python bindings aren't importable from the Python you're running. They're installed for the
   **system** Python (`/usr/bin/python3`), so `conda deactivate` first (in *both* the Gazebo
   and controller terminals), then run `python3 swarm_controller.py`. The line should then read
   `gz_backend=native`. If the bindings genuinely aren't installed, the CLI fallback is
   functionally identical, just slower.
6. Software-rendering warnings (`/dev/dri/renderD128`, `kms_swrast`) are harmless CPU-render
   fallbacks; physics and control are unaffected.

#   S e c u r e _ C o m m u n i c a t i o n _ P r o t o c o l s _ f o r _ S w a r m _ R o b o t i c s _ i n _ U n t r u s t e d _ E n v i r o n m e n t s  
 