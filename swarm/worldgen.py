import math
import os
import sys


TRACK_A = [(-2.5, -2.5), (0, -3.5), (2.5, -2.5), (2.5, 0),
           (2.5, 2.5), (0, 3.5), (-2.5, 2.5), (-2.5, 0)]
TRACK_B = [(-2, -2), (0, -3), (2, -2), (2, 0), (2, 2), (0, 3), (-2, 2), (-2, 0)]
TRACK_C = [(0, 0), (1.5, 1.5), (0, 3), (-1.5, 1.5),
           (0, 0), (-1.5, -1.5), (0, -3), (1.5, -1.5)]
ORIG_TRACKS = [TRACK_A, TRACK_B, TRACK_C]

PALETTE = [(0.95, 0.85, 0.10), (0.10, 0.85, 0.30), (0.10, 0.80, 0.85),
           (0.90, 0.45, 0.10), (0.70, 0.30, 0.90), (0.20, 0.55, 0.95),
           (0.95, 0.30, 0.55), (0.55, 0.75, 0.20)]

MODE_COLOURS = {
    "plain":  (0.85, 0.10, 0.10),   # red
    "auth":   (1.0, 0.75, 0.0),     # amber
    "secure": (0.10, 0.70, 0.20),   # green
}
DEFAULT_CHASSIS = (0.10, 0.35, 0.95)   # blue (robots without an assigned mode)
DEFAULT_MODE_MAP = {"robot_1": "plain", "robot_2": "auth", "robot_3": "secure"}


def chassis_rgb(robot_name, mode_map=None):
    """RGB for a robot's chassis, keyed off its protocol mode (not its index)."""
    mode = (mode_map or DEFAULT_MODE_MAP).get(robot_name)
    return MODE_COLOURS.get(mode, DEFAULT_CHASSIS)


def _oval(cx, cy, a, b, n=8, cw=False):
    pts = []
    for k in range(n):
        ang = 2 * math.pi * k / n
        if cw:
            ang = -ang
        pts.append((round(cx + a * math.cos(ang), 3),
                    round(cy + b * math.sin(ang), 3)))
    return pts


def _bounded_tracks(N):
    tracks = [list(TRACK_C)]
    for i in range(1, N):
        r = 1.5 + 4.0 * (i / N)
        tracks.append(_oval(0.0, 0.0, r + 0.4, r, n=8, cw=(i % 2 == 0)))
    return tracks[:N]


def generate_tracks(N):
    if N == 3:
        return [list(t) for t in ORIG_TRACKS]
    return _bounded_tracks(N)


def arena_tracks(N):
    return _bounded_tracks(N)


def robot_init_pose(track):
    (x0, y0) = track[0]
    (x1, y1) = track[1 % len(track)]
    yaw = math.atan2(y1 - y0, x1 - x0)
    return (x0, y0, 0.1, 0.0, 0.0, round(yaw, 4))

def _robot_model(name, pose, rgb=(0.10, 0.35, 0.95)):
    px, py, pz, rr, pp, yy = pose
    r, g, b = rgb
    return f"""
    <model name="{name}">
      <pose>{px} {py} {pz} {rr} {pp} {yy}</pose>
      <link name="base_link">
        <pose>0 0 0.10 0 0 0</pose>
        <inertial><mass>1.0</mass>
          <inertia><ixx>0.004167</ixx><ixy>0</ixy><ixz>0</ixz>
            <iyy>0.014167</iyy><iyz>0</iyz><izz>0.016667</izz></inertia></inertial>
        <collision name="base_collision"><geometry><box><size>0.4 0.2 0.1</size></box></geometry></collision>
        <visual name="base_visual"><geometry><box><size>0.4 0.2 0.1</size></box></geometry>
          <material><ambient>{r} {g} {b} 1</ambient><diffuse>{r} {g} {b} 1</diffuse></material></visual>
      </link>
      <link name="wheel_left_link">
        <pose>0 0.12 0.05 -1.5707963267948966 0 0</pose>
        <inertial><mass>0.1</mass><inertia><ixx>0.000076</ixx><ixy>0</ixy><ixz>0</ixz>
          <iyy>0.000076</iyy><iyz>0</iyz><izz>0.000125</izz></inertia></inertial>
        <collision name="c"><geometry><cylinder><radius>0.05</radius><length>0.04</length></cylinder></geometry>
          <surface><friction><ode><mu>1.0</mu><mu2>1.0</mu2><fdir1>1 0 0</fdir1></ode></friction>
            <contact><ode><kp>1000000.0</kp><kd>100.0</kd><min_depth>0.001</min_depth></ode></contact></surface></collision>
        <visual name="v"><geometry><cylinder><radius>0.05</radius><length>0.04</length></cylinder></geometry>
          <material><ambient>0.1 0.1 0.1 1</ambient><diffuse>0.1 0.1 0.1 1</diffuse></material></visual>
      </link>
      <joint name="wheel_left_joint" type="revolute"><parent>base_link</parent><child>wheel_left_link</child>
        <axis><xyz expressed_in="__model__">0 1 0</xyz>
          <limit><lower>-1.79769e+308</lower><upper>1.79769e+308</upper></limit>
          <dynamics><damping>0.01</damping><friction>0.01</friction></dynamics></axis></joint>
      <link name="wheel_right_link">
        <pose>0 -0.12 0.05 -1.5707963267948966 0 0</pose>
        <inertial><mass>0.1</mass><inertia><ixx>0.000076</ixx><ixy>0</ixy><ixz>0</ixz>
          <iyy>0.000076</iyy><iyz>0</iyz><izz>0.000125</izz></inertia></inertial>
        <collision name="c"><geometry><cylinder><radius>0.05</radius><length>0.04</length></cylinder></geometry>
          <surface><friction><ode><mu>1.0</mu><mu2>1.0</mu2><fdir1>1 0 0</fdir1></ode></friction>
            <contact><ode><kp>1000000.0</kp><kd>100.0</kd><min_depth>0.001</min_depth></ode></contact></surface></collision>
        <visual name="v"><geometry><cylinder><radius>0.05</radius><length>0.04</length></cylinder></geometry>
          <material><ambient>0.1 0.1 0.1 1</ambient><diffuse>0.1 0.1 0.1 1</diffuse></material></visual>
      </link>
      <joint name="wheel_right_joint" type="revolute"><parent>base_link</parent><child>wheel_right_link</child>
        <axis><xyz expressed_in="__model__">0 1 0</xyz>
          <limit><lower>-1.79769e+308</lower><upper>1.79769e+308</upper></limit>
          <dynamics><damping>0.01</damping><friction>0.01</friction></dynamics></axis></joint>
      <link name="caster_link"><pose>0.15 0 0.02 0 0 0</pose>
        <inertial><mass>0.02</mass><inertia><ixx>0.0000032</ixx><ixy>0</ixy><ixz>0</ixz>
          <iyy>0.0000032</iyy><iyz>0</iyz><izz>0.0000032</izz></inertia></inertial>
        <collision name="c"><geometry><sphere><radius>0.02</radius></sphere></geometry>
          <surface><friction><ode><mu>0.0</mu><mu2>0.0</mu2></ode></friction></surface></collision>
        <visual name="v"><geometry><sphere><radius>0.02</radius></sphere></geometry>
          <material><ambient>0.5 0.5 0.5 1</ambient><diffuse>0.5 0.5 0.5 1</diffuse></material></visual></link>
      <joint name="caster_joint" type="fixed"><parent>base_link</parent><child>caster_link</child></joint>
      <plugin filename="gz-sim-diff-drive-system" name="gz::sim::systems::DiffDrive">
        <left_joint>wheel_left_joint</left_joint><right_joint>wheel_right_joint</right_joint>
        <wheel_separation>0.24</wheel_separation><wheel_radius>0.05</wheel_radius>
        <odom_publish_frequency>20</odom_publish_frequency>
        <frame_id>odom</frame_id><child_frame_id>base_link</child_frame_id>
        <max_linear_velocity>1.0</max_linear_velocity><max_angular_velocity>2.0</max_angular_velocity>
      </plugin>
      <plugin filename="gz-sim-pose-publisher-system" name="gz::sim::systems::PosePublisher">
        <update_frequency>10</update_frequency><publish_link_pose>false</publish_link_pose>
        <publish_nested_model_pose>false</publish_nested_model_pose><use_pose_vector_msg>true</use_pose_vector_msg>
      </plugin>
    </model>
"""


def _marker(name, x, y, size, rgb, z=0.01):
    r, g, b = rgb
    sx, sy, sz = size
    return f"""    <model name="{name}"><static>true</static><pose>{x} {y} {z} 0 0 0</pose>
      <link name="link"><visual name="visual"><geometry><box><size>{sx} {sy} {sz}</size></box></geometry>
        <material><ambient>{r} {g} {b} 1</ambient><diffuse>{r} {g} {b} 1</diffuse>
          <emissive>{r*0.4:.3f} {g*0.4:.3f} {b*0.4:.3f} 1</emissive></material></visual></link></model>
"""


HEADER = """<?xml version="1.0" ?>
<!-- swarm_world_{N}.sdf  -  generated by swarm.worldgen for N={N} robots. -->
<sdf version="1.10">
  <world name="swarm_world">
    <physics name="default_physics" type="ode">
      <max_step_size>0.001</max_step_size><real_time_factor>1.0</real_time_factor></physics>
    <plugin filename="gz-sim-physics-system" name="gz::sim::systems::Physics"/>
    <plugin filename="gz-sim-user-commands-system" name="gz::sim::systems::UserCommands"/>
    <plugin filename="gz-sim-scene-broadcaster-system" name="gz::sim::systems::SceneBroadcaster"/>
    <plugin filename="gz-sim-sensors-system" name="gz::sim::systems::Sensors"><render_engine>ogre2</render_engine></plugin>
    <plugin filename="gz-sim-imu-system" name="gz::sim::systems::Imu"/>
    <scene><ambient>0.4 0.4 0.4 1</ambient><background>0.7 0.8 0.9 1</background><grid>true</grid></scene>
    <light type="directional" name="sun"><pose>0 0 10 0 0 0</pose><cast_shadows>true</cast_shadows>
      <diffuse>0.9 0.9 0.9 1</diffuse><specular>0.2 0.2 0.2 1</specular><direction>-0.3 0.2 -0.9</direction></light>
    <model name="ground_plane"><static>true</static><link name="link">
      <collision name="collision"><pose>0 0 -0.005 0 0 0</pose><geometry><box><size>100 100 0.01</size></box></geometry>
        <surface><friction><ode><mu>1.0</mu><mu2>1.0</mu2></ode></friction></surface></collision>
      <visual name="visual"><pose>0 0 -0.005 0 0 0</pose><geometry><box><size>100 100 0.01</size></box></geometry>
        <material><ambient>0.5 0.5 0.5 1</ambient><diffuse>0.55 0.55 0.55 1</diffuse></material></visual></link></model>
"""


def build_world(N, mode_map=None):
    """Emit the SDF world. Chassis colour is keyed off each robot's protocol mode
    via `mode_map` (defaults to robot_1=plain/robot_2=auth/robot_3=secure)."""
    tracks = generate_tracks(N)
    parts = [HEADER.format(N=N)]
    for i, track in enumerate(tracks):
        name = f"robot_{i+1}"
        parts.append(_robot_model(name, robot_init_pose(track),
                                  rgb=chassis_rgb(name, mode_map)))
    parts.append("\n    <!-- track markers -->\n")
    for i, track in enumerate(tracks):
        rgb = PALETTE[i % len(PALETTE)]
        for j, (x, y) in enumerate(track):
            parts.append(_marker(f"track_{i}_wp_{j}", x, y, (0.12, 0.12, 0.02), rgb))
    parts.append(_marker("interaction_zone", 0, 0, (0.5, 0.5, 0.02), (0.9, 0.1, 0.1), z=0.005))
    parts.append("\n  </world>\n</sdf>\n")
    return "".join(parts)


def write_world(N, path=None, mode_map=None):
    if path is None:
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            f"swarm_world_{N}.sdf")
    with open(path, "w", encoding="utf-8") as f:
        f.write(build_world(N, mode_map))
    return path


if __name__ == "__main__":
    N = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    print("wrote", write_world(N))
