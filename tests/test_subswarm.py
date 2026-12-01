import struct
import pytest

from swarm import protocol as P
from swarm.crypto import KeyAgreement, SecureChannel
from swarm.bft import run_round
from swarm.subswarm import (partition, SubSwarm, measure_coordination)

PAYLOAD = struct.pack(">ff", 1.0, 2.0)


@pytest.mark.parametrize("n", list(range(1, 33)))
@pytest.mark.parametrize("g", [2, 3, 4, 6, 8])
def test_partition_balanced_covers_all(n, g):
    groups = partition(list(range(1, n + 1)), g)
    flat = [x for gr in groups for x in gr]
    assert sorted(flat) == list(range(1, n + 1))     # covers all, no dup/loss
    assert all(len(gr) <= g for gr in groups)         # sizes <= group_size
    sizes = [len(gr) for gr in groups]
    assert max(sizes) - min(sizes) <= 1               # balanced


def test_partition_single_group_when_disabled_or_large_g():
    assert partition([1, 2, 3], 0) == [[1, 2, 3]]
    assert partition([1, 2, 3], 6) == [[1, 2, 3]]
    assert partition([1, 2, 3], None) == [[1, 2, 3]]


def test_number_of_groups_minimal():
    # 16 robots, group_size 6 -> ceil(16/6)=3 groups, sizes 6,5,5
    groups = partition(list(range(1, 17)), 6)
    assert [len(g) for g in groups] == [6, 5, 5]


def test_cross_group_has_no_key_material():
    ss = SubSwarm(8, group_size=3, enabled=True)   
    A, B = ss.domains[0], ss.domains[1]
    frame = SecureChannel(1, 2, A.keys).send("secure", P.MSG_TELEMETRY, PAYLOAD)
    # a group-B member holds no keys for a group-A pair: it cannot even build the channel
    with pytest.raises(Exception):
        SecureChannel(1, 2, B.keys)
    # and a *different* ephemeral domain over the same ids still cannot decrypt A's frame
    foreign = KeyAgreement("ecdh", ids=[1, 2, 3])
    out, reason = SecureChannel(1, 2, foreign).recv("secure", frame)
    assert out is None and reason == "bad AEAD tag"


def test_same_group_can_decrypt():
    ss = SubSwarm(8, group_size=3, enabled=True)
    A = ss.domains[0]
    frame = SecureChannel(1, 2, A.keys).send("secure", P.MSG_TELEMETRY, PAYLOAD)
    out, reason = SecureChannel(1, 2, A.keys).recv("secure", frame)
    assert out == PAYLOAD and reason is None


def test_one_corrupt_group_does_not_stop_another():
    ss = SubSwarm(8, group_size=3, enabled=True)  
    g0, g1 = ss.domains[0], ss.domains[1]
    # group 0: 2 of 3 are Byzantine -> no honest quorum (f >= g/3)
    byz0 = {ss.groups[0][1], ss.groups[0][2]}
    res0 = run_round(0, g0.keys, g0.members, "ADVANCE", byz0, g0.quorum)
    # group 1: all honest -> commits, completely independent of group 0
    res1 = run_round(0, g1.keys, g1.members, "ADVANCE", set(), g1.quorum)
    assert res0["committed"] != "ADVANCE"        # corrupt group fails
    assert res1["committed"] == "ADVANCE"        # honest group still commits


def test_insider_confined_to_its_group():
    ss = SubSwarm(9, group_size=3, enabled=True)   # 3 groups of 3
    insider = ss.groups[0][2]
    # run several rounds; the insider only ever appears in group 0's quorum
    g0 = ss.domains[0]
    for r in range(4):
        run_round(r, g0.keys, g0.members, "ADVANCE", {insider}, g0.quorum)
    # other groups' quorums never even know about the insider id
    assert insider not in ss.domains[1].quorum.members
    assert insider not in ss.domains[2].quorum.members


def test_coordination_scaling_flat_when_subswarmed():
    base8 = measure_coordination(8, 6, enabled=False)
    base16 = measure_coordination(16, 6, enabled=False)
    sub8 = measure_coordination(8, 4, enabled=True)
    sub16 = measure_coordination(16, 4, enabled=True)
    # baseline per-robot coordination grows with N (N-1)
    assert base8["msgs_per_robot"] == 7
    assert base16["msgs_per_robot"] == 15
    # sub-swarmed stays bounded by group_size-1 and does NOT grow with N
    assert sub8["msgs_per_robot"] <= 3
    assert sub16["msgs_per_robot"] <= 3
    assert sub16["msgs_per_robot"] <= sub8["msgs_per_robot"] + 1e-9
    # total traffic is far lower once sub-swarmed
    assert sub16["msgs_total"] < base16["msgs_total"]
    assert sub16["bytes_total"] < base16["bytes_total"]


def test_blast_radius_capped_by_group():
    big = SubSwarm(16, group_size=6, enabled=True)
    flat = SubSwarm(16, group_size=6, enabled=False)
    assert big.blast_radius() <= 6
    assert flat.blast_radius() == 16         
