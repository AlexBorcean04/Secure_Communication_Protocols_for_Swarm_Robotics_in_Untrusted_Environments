import struct

PROTO_VERSION = 1

MSG_HEARTBEAT = 0x01   # payload: empty
MSG_TELEMETRY = 0x02   # payload: >ff  (x, y)
MSG_CMD_VEL   = 0x03   # payload: >fff (lin_x, ang_z, duration)
MSG_WAYPOINT  = 0x04   # payload: >ff  (wp_x, wp_y)
MSG_ALERT     = 0x05   # payload: utf-8 string
MSG_VOTE      = 0x06   # payload: signed BFT vote blob (see bft.py)
MSG_ACK       = 0x07   # payload: >I msg_id  (delivery-aware broadcast, 7g)

MSG_NAMES = {
    MSG_HEARTBEAT: "HEARTBEAT", MSG_TELEMETRY: "TELEMETRY", MSG_CMD_VEL: "CMD_VEL",
    MSG_WAYPOINT: "WAYPOINT", MSG_ALERT: "ALERT", MSG_VOTE: "VOTE", MSG_ACK: "ACK",
}

FLAG_ACK_REQ  = 0x01
FLAG_PRIORITY = 0x02

HEADER_FMT  = ">BBHHQB"
HEADER_SIZE = struct.calcsize(HEADER_FMT)   # 15
assert HEADER_SIZE == 15

HMAC_SIZE  = 32
NONCE_SIZE = 12
TAG_SIZE   = 16
REPLAY_W   = 64
BROADCAST  = 0xFF


def pack_header(msg_type, src_id, dst_id, seq, flags=0):
    return struct.pack(HEADER_FMT, PROTO_VERSION, msg_type, src_id, dst_id, seq, flags)


def parse_header(frame):
    if len(frame) < HEADER_SIZE:
        return None
    ver, mtype, src, dst, seq, flags = struct.unpack(HEADER_FMT, frame[:HEADER_SIZE])
    return dict(version=ver, msg_type=mtype, src_id=src, dst_id=dst,
                seq_num=seq, flags=flags)


def pack_cmd_vel(lin_x, ang_z, duration=0.2):
    return struct.pack(">fff", lin_x, ang_z, duration)


def unpack_cmd_vel(payload):
    return struct.unpack(">fff", payload[:12])
