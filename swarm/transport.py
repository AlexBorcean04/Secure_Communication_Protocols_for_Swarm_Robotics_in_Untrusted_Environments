import math
import re
import socket
import subprocess
import threading
import time

from . import protocol as P

def parse_pose(text):
    pos = re.search(r"position\s*\{([^}]+)\}", text, re.DOTALL)
    ori = re.search(r"orientation\s*\{([^}]+)\}", text, re.DOTALL)
    x = y = yaw = 0.0
    if pos:
        xm = re.search(r"\bx:\s*([-\d.eE+]+)", pos.group(1))
        ym = re.search(r"\by:\s*([-\d.eE+]+)", pos.group(1))
        if xm:
            x = float(xm.group(1))
        if ym:
            y = float(ym.group(1))
    if ori:
        wm = re.search(r"\bw:\s*([-\d.eE+]+)", ori.group(1))
        zm = re.search(r"\bz:\s*([-\d.eE+]+)", ori.group(1))
        if wm and zm:
            yaw = 2.0 * math.atan2(float(zm.group(1)), float(wm.group(1)))
    return x, y, yaw

class GzCliIO:
    backend = "cli"

    def __init__(self):
        self.available = self._probe()

    def _probe(self):
        try:
            subprocess.run(["gz", "topic", "-l"], capture_output=True,
                           timeout=5, text=True)
            return True
        except Exception:
            return False

    def cmd_vel(self, robot, lin_x, ang_z):
        topic = f"/model/{robot}/cmd_vel"
        msg = f"linear: {{x: {lin_x}}}, angular: {{z: {ang_z}}}"
        try:
            subprocess.run(["gz", "topic", "-t", topic, "-m", "gz.msgs.Twist",
                            "-p", msg], capture_output=True, timeout=2, text=True)
        except Exception:
            pass

    def read_pose(self, robot):
        topic = f"/model/{robot}/pose"
        try:
            out = subprocess.run(["gz", "topic", "-e", "-t", topic, "-n", "1"],
                                 capture_output=True, timeout=3, text=True)
            return parse_pose(out.stdout)
        except Exception:
            return None

    def start_pose_cache(self, robot):
        """CLI has no subscription; callers poll read_pose in a thread."""
        return None

    def close(self):
        pass

def _probe_native():
    """Return (transport_module, msgs_module) or (None, None)."""
    import importlib
    tmod = mmod = None
    for name in ("gz.transport14", "gz.transport13", "gz.transport12",
                 "gz.transport", "ignition.transport"):
        try:
            tmod = importlib.import_module(name)
            break
        except Exception:
            continue
    for name in ("gz.msgs11", "gz.msgs10", "gz.msgs9", "gz.msgs",
                 "ignition.msgs"):
        try:
            mmod = importlib.import_module(name)
            break
        except Exception:
            continue
    if tmod is None or mmod is None:
        return None, None
    return tmod, mmod


class GzNativeIO:
    backend = "native"

    def __init__(self):
        self._t, self._m = _probe_native()
        self.available = self._t is not None and self._m is not None
        self._pubs = {}
        self._poses = {}
        self._lock = threading.Lock()
        self._warned = False
        if self.available:
            
            self._node = self._t.Node()
            self._Twist = self._resolve([(None, "Twist"), ("twist_pb2", "Twist")])
            self._PoseV = self._resolve([(None, "Pose_V"), ("pose_v_pb2", "Pose_V"),
                                         (None, "PoseV"), ("pose_v_pb2", "PoseV")])

    def _resolve(self, candidates):
        """candidates: list of (submodule|None, classname). Search the msgs
        package top level and its *_pb2 protobuf submodules."""
        import importlib
        base = self._m.__name__
        for sub, cls in candidates:
            try:
                mod = self._m if sub is None else importlib.import_module(f"{base}.{sub}")
                if hasattr(mod, cls):
                    return getattr(mod, cls)
            except Exception:
                continue
        return None

    def _warn_once(self, text):
        if not self._warned:
            self._warned = True
            print(f"  [native gz I/O] {text}", file=__import__("sys").stderr)

    def _publisher(self, robot):
        if robot not in self._pubs:
            topic = f"/model/{robot}/cmd_vel"
            self._pubs[robot] = self._node.advertise(topic, self._Twist)
        return self._pubs[robot]

    def cmd_vel(self, robot, lin_x, ang_z):
        try:
            if self._Twist is None:
                raise RuntimeError("could not resolve the Twist message type "
                                   "(checked top level + twist_pb2)")
            msg = self._Twist()
            msg.linear.x = float(lin_x)
            msg.angular.z = float(ang_z)
            ok = self._publisher(robot).publish(msg)
            if ok is False:
                self._warn_once(f"publish() returned False on /model/{robot}/cmd_vel "
                                "(no subscriber yet? wrong topic/type?)")
        except Exception as e:
            self._warn_once(f"{type(e).__name__}: {e}  ->  set 'transport: cli' "
                            "in config.yaml to use the guaranteed CLI path")

    def start_pose_cache(self, robot):
        """Subscribe to /model/<robot>/pose; cache latest (x,y,yaw). No regex."""
        topic = f"/model/{robot}/pose"

        def cb(msg):
            try:
                # Pose_V: take the model pose (first entry)
                pose = msg.pose[0] if hasattr(msg, "pose") and len(msg.pose) else msg
                px, py = pose.position.x, pose.position.y
                qw, qz = pose.orientation.w, pose.orientation.z
                yaw = 2.0 * math.atan2(qz, qw)
                with self._lock:
                    self._poses[robot] = (px, py, yaw)
            except Exception:
                pass

        try:
            if self._PoseV is None:
                raise RuntimeError("could not resolve the Pose_V message type")
            self._node.subscribe(self._PoseV, topic, cb)
        except Exception as e:
            self._warn_once(f"pose subscribe failed ({type(e).__name__}: {e}); "
                            "using kinematic pose fallback")

    def read_pose(self, robot):
        with self._lock:
            return self._poses.get(robot)

    def close(self):
        pass


def make_gz_io(transport="native"):
    """Pick the gz I/O backend, falling back cli<-native cleanly."""
    if transport == "native":
        io = GzNativeIO()
        if io.available:
            return io
        # bindings not importable on this host -> fall back to CLI
    return GzCliIO()


class UdpWire:
   

    DROP_TIMEOUT = 0.05

    def __init__(self, robot_name, mode, attacker=None, with_mitm=True):
        self.robot_name = robot_name
        self.mode = mode
        self.attacker = attacker
        self.with_mitm = with_mitm and attacker is not None
        self.last_event = None
        self._stop = threading.Event()

        self.recv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.recv_sock.bind(("127.0.0.1", 0))
        self.recv_port = self.recv_sock.getsockname()[1]
        self.send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        if self.with_mitm:
            self.mitm_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.mitm_sock.bind(("127.0.0.1", 0))
            self.mitm_port = self.mitm_sock.getsockname()[1]
            self.target_port = self.mitm_port
            self._relay = threading.Thread(target=self._relay_loop, daemon=True)
            self._relay.start()
        else:
            self.target_port = self.recv_port

    def _relay_loop(self):
        self.mitm_sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                frame, _ = self.mitm_sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            deliver, event = self.attacker.mitm_transform(
                frame, self.robot_name, self.mode)
            self.last_event = event
            for f in deliver:
                self.send_sock.sendto(f, ("127.0.0.1", self.recv_port))

    def transit(self, frame):
        """Send one frame through the wire; return (delivered_frames, latency_ms)."""
        t0 = time.time()
        self.send_sock.sendto(frame, ("127.0.0.1", self.target_port))
        delivered = []
        self.recv_sock.settimeout(self.DROP_TIMEOUT)
        try:
            delivered.append(self.recv_sock.recvfrom(65535)[0])
        except socket.timeout:
            return delivered, (time.time() - t0) * 1000.0
        self.recv_sock.setblocking(False)
        try:
            while True:
                delivered.append(self.recv_sock.recvfrom(65535)[0])
        except OSError:
            pass
        finally:
            self.recv_sock.setblocking(True)
        return delivered, (time.time() - t0) * 1000.0

    def close(self):
        self._stop.set()
        for s in ("recv_sock", "send_sock", "mitm_sock"):
            sock = getattr(self, s, None)
            if sock:
                try:
                    sock.close()
                except OSError:
                    pass
