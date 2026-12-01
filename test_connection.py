#!/usr/bin/env python3
import subprocess
import sys
import time

GREEN = "\033[92m"; RED = "\033[91m"; DIM = "\033[2m"; BOLD = "\033[1m"; RST = "\033[0m"
ROBOTS = ("robot_1", "robot_2", "robot_3")


def ok(msg):   print(f"  [{GREEN}PASS{RST}] {msg}")
def bad(msg):  print(f"  [{RED}FAIL{RST}] {msg}")
def hint(msg): print(f"         {DIM}{msg}{RST}")


def run(args, timeout=5):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def check_gz_cli():
    try:
        r = run(["gz", "--version"], timeout=5)
        ok(f"'gz' CLI found ({r.stdout.strip() or 'version unknown'})")
        return True
    except FileNotFoundError:
        bad("'gz' CLI not in PATH")
        hint("Install Gazebo Harmonic and ensure `gz` is on PATH.")
        return False
    except Exception as e:
        bad(f"'gz' CLI error: {e}")
        return False


def check_sim_running():
    try:
        r = run(["gz", "topic", "-l"], timeout=5)
        topics = r.stdout.strip().splitlines()
        if topics:
            ok(f"Gazebo transport reachable ({len(topics)} topics)")
            return topics
        bad("Gazebo transport returned no topics")
        hint("Is the world loaded?  gz sim -v 4 swarm_world.sdf")
        return None
    except Exception:
        bad("Cannot reach Gazebo transport")
        hint("Launch the world first:  gz sim -v 4 swarm_world.sdf  (then press Play)")
        return None


def check_robot_topics(topics):
    all_ok = True
    for r in ROBOTS:
        t = f"/model/{r}/pose"
        if t in topics:
            ok(f"robot loaded (pose topic present): {t}")
        else:
            bad(f"robot not loaded — missing: {t}")
            all_ok = False
    if not all_ok:
        hint("The world must define robot_1/2/3. Check the Gazebo console for SDF errors.")
    else:
        hint("(cmd_vel is subscriber-only and won't show in `gz topic -l` — that's normal.)")
    return all_ok


def check_robot_moves():
    topic = "/model/robot_1/cmd_vel"
    print(f"  {DIM}driving robot_1 forward for 2s ...{RST}")
    try:
        for _ in range(10):  
            run(["gz", "topic", "-t", topic, "-m", "gz.msgs.Twist",
                 "-p", "linear: {x: 0.3}, angular: {z: 0.0}"], timeout=2)
            time.sleep(0.2)
        run(["gz", "topic", "-t", topic, "-m", "gz.msgs.Twist",
             "-p", "linear: {x: 0.0}, angular: {z: 0.0}"], timeout=2)
        ok("robot_1 cmd_vel published (watch it move + stop in the GUI)")
        return True
    except Exception as e:
        bad(f"could not publish cmd_vel: {e}")
        return False


def main():
    print(f"\n{BOLD}=== Swarm Demo — connection sanity check ==={RST}\n")
    results = []

    results.append(check_gz_cli())
    if not results[-1]:
        summary(results); sys.exit(1)

    topics = check_sim_running()
    results.append(topics is not None)
    if topics is None:
        summary(results); sys.exit(1)

    results.append(check_robot_topics(topics))
    results.append(check_robot_moves())

    summary(results)
    sys.exit(0 if all(results) else 1)


def summary(results):
    n_ok = sum(1 for r in results if r)
    total = len(results)
    color = GREEN if n_ok == total else RED
    print(f"\n  {color}{BOLD}{n_ok}/{total} checks passed{RST}\n")
    if n_ok == total:
        print(f"  {GREEN}Ready — run:  python3 swarm_controller.py{RST}\n")


if __name__ == "__main__":
    main()
