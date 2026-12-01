from swarm.crypto import KeyAgreement
from swarm.bft import (make_vote, verify_vote, QuorumEngine, Reputation,
                       build_quorum, run_round)

REP_CFG = {"start": 1.0, "penalty": 0.34, "isolate_below": 0.34}


def _setup(n):
    ids = list(range(1, n + 1))
    keys = KeyAgreement(key_mode="ecdh", ids=ids)
    quorum = build_quorum(keys, ids, REP_CFG)
    return ids, keys, quorum


def test_honest_majority_commits():
    ids, keys, q = _setup(4)               # n=4, tolerate f=1
    res = run_round(0, keys, ids, "GO", byzantine_ids=set(), quorum=q)
    assert res["committed"] == "GO"
    assert res["alert"] is False


def test_one_insider_does_not_block_n4():
    ids, keys, q = _setup(4)               # 3 honest, 1 insider -> 3 > 2.667
    res = run_round(0, keys, ids, "GO", byzantine_ids={4}, quorum=q)
    assert res["committed"] == "GO"
    assert res["valid_voters"][4] == "MALICIOUS_TURN"


def test_byzantine_majority_fails():
    ids, keys, q = _setup(4)               # 2 honest, 2 insiders -> no quorum
    res = run_round(0, keys, ids, "GO", byzantine_ids={3, 4}, quorum=q)
    assert res["committed"] is None        # liveness lost, but safety preserved
    assert res["alert"] is True


def test_insider_vote_is_cryptographically_valid_but_rejected_semantically():
    ids, keys, q = _setup(7)
    insider = 7
    blob = make_vote(insider, 0, "MALICIOUS_TURN", keys.ed_private(insider))
    assert verify_vote(blob, keys.ed_public(insider)) is True
    res = run_round(0, keys, ids, "GO", byzantine_ids={insider}, quorum=q)
    assert res["committed"] == "GO"
    assert res["valid_voters"][insider] == "MALICIOUS_TURN"  # signed validly...
    assert res["committed"] != "MALICIOUS_TURN"              # ...yet not committed


def test_outsider_forged_vote_rejected_by_signature():
    ids, keys, q = _setup(4)
    attacker_keys = KeyAgreement(key_mode="ecdh", ids=ids)
    forged = make_vote(2, 0, "MALICIOUS_TURN", attacker_keys.ed_private(2))
    res = q.decide(0, [forged])
    assert (2, "bad signature") in res["rejected"]
    assert res["committed"] is None


def test_unknown_member_rejected():
    ids, keys, q = _setup(4)
    outsider_keys = KeyAgreement(key_mode="ecdh", ids=[99])
    blob = make_vote(99, 0, "GO", outsider_keys.ed_private(99))
    res = q.decide(0, [blob])
    assert any(v == 99 for v, _ in res["rejected"])


def test_reputation_isolates_at_threshold():
    rep = Reputation([1, 2, 3], **REP_CFG)
    assert not rep.is_isolated(2)
    rep.penalize(2, "test", round_id=0)     # 1.00 -> 0.66
    assert not rep.is_isolated(2)
    rep.penalize(2, "test", round_id=1)     # 0.66 -> 0.32 <= 0.34 -> isolated
    assert rep.is_isolated(2)
    assert rep.time_to_isolation(2) == 1


def test_persistent_insider_gets_isolated_then_consensus_resumes():
    ids, keys, q = _setup(4)
    insider = 4
    isolated_round = None
    for r in range(6):
        run_round(r, keys, ids, "GO", byzantine_ids={insider}, quorum=q)
        if q.rep.is_isolated(insider):
            isolated_round = r
            break
    assert isolated_round is not None, "insider never isolated"
    res = run_round(isolated_round + 1, keys, ids, "GO",
                    byzantine_ids={insider}, quorum=q)
    assert res["committed"] == "GO"
    assert insider not in res["valid_voters"]   # excluded from quorum
    assert q.rep.time_to_isolation(insider) is not None
