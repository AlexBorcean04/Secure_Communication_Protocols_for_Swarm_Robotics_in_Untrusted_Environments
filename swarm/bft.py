import struct
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

SIG_SIZE = 64


def _plurality(tally):
    """Return the strictly-most-voted decision, or None on an empty tally / tie."""
    if not tally:
        return None
    ranked = sorted(tally.items(), key=lambda kv: kv[1], reverse=True)
    if len(ranked) >= 2 and ranked[0][1] == ranked[1][1]:
        return None
    return ranked[0][0]


def make_vote(voter_id, round_id, decision, ed_priv):
    """Serialize and sign a vote. Wire = len(body):H + body + sig(64B)."""
    body = struct.pack(">HI", voter_id, round_id) + decision.encode("utf-8")
    sig = ed_priv.sign(body)
    return struct.pack(">H", len(body)) + body + sig


def parse_vote(blob):
    """Return dict(voter_id, round_id, decision, body, sig) or None if malformed."""
    if len(blob) < 2 + 6 + SIG_SIZE:
        return None
    (blen,) = struct.unpack(">H", blob[:2])
    body = blob[2:2 + blen]
    sig = blob[2 + blen:]
    if len(body) < 6 or len(sig) != SIG_SIZE:
        return None
    voter_id, round_id = struct.unpack(">HI", body[:6])
    decision = body[6:].decode("utf-8", errors="replace")
    return dict(voter_id=voter_id, round_id=round_id, decision=decision,
                body=body, sig=sig)


def verify_vote(blob, ed_pub):
    p = parse_vote(blob)
    if p is None:
        return False
    try:
        ed_pub.verify(p["sig"], p["body"])
        return True
    except InvalidSignature:
        return False

class Reputation:
    def __init__(self, ids, start=1.0, penalty=0.34, isolate_below=0.34):
        self.score = {i: start for i in ids}
        self.start = start
        self.penalty = penalty
        self.isolate_below = isolate_below
        self.isolated = set()
        self.isolation_round = {}     # id -> round index when isolated
        self.first_penalty_round = {}
        self.events = []              # (round, voter, reason, new_score)

    def penalize(self, voter, reason, round_id=None):
        if voter not in self.score:
            self.score[voter] = self.start
        self.score[voter] = max(0.0, self.score[voter] - self.penalty)
        self.first_penalty_round.setdefault(voter, round_id)
        self.events.append((round_id, voter, reason, self.score[voter]))
        if (self.score[voter] <= self.isolate_below and voter not in self.isolated):
            self.isolated.add(voter)
            self.isolation_round[voter] = round_id

    def is_isolated(self, voter):
        return voter in self.isolated

    def time_to_isolation(self, voter):
        """Rounds between first penalty and isolation (None if never isolated)."""
        if voter not in self.isolation_round:
            return None
        start = self.first_penalty_round.get(voter)
        if start is None or self.isolation_round[voter] is None:
            return None
        return self.isolation_round[voter] - start


class QuorumEngine:
    def __init__(self, member_ids, pubkeys, reputation):
        self.members = set(member_ids)
        self.pubs = dict(pubkeys)             # id -> Ed25519PublicKey
        self.rep = reputation

    def active_members(self):
        return [m for m in self.members if not self.rep.is_isolated(m)]

    def decide(self, round_id, votes):
        """Tally signed votes and commit if > 2n/3 agree. Returns a result dict."""
        tally = {}
        valid_voters = {}
        rejected = []
        for blob in votes:
            p = parse_vote(blob)
            if p is None:
                rejected.append((None, "malformed"))
                continue
            voter = p["voter_id"]
            if voter not in self.members:
                rejected.append((voter, "unknown member"))     # outsider
                continue
            if self.rep.is_isolated(voter):
                rejected.append((voter, "isolated"))
                continue
            pub = self.pubs.get(voter)
            if pub is None or not verify_vote(blob, pub):
                rejected.append((voter, "bad signature"))       # outsider/forgery
                self.rep.penalize(voter, "bad signature", round_id)
                continue
            decision = p["decision"]
            if voter in valid_voters and valid_voters[voter] != decision:
                rejected.append((voter, "conflicting vote"))    # equivocation
                self.rep.penalize(voter, "conflicting vote", round_id)
                continue
            if voter in valid_voters:
                continue
            valid_voters[voter] = decision
            tally[decision] = tally.get(decision, 0) + 1

        n = len(self.active_members())
        committed = None
        for decision, count in tally.items():
            if count > 2 * n / 3.0:
                committed = decision
                break

        ref = committed if committed is not None else _plurality(tally)
        if ref is not None:
            for voter, decision in valid_voters.items():
                if decision != ref:
                    self.rep.penalize(voter, "insider: minority valid decision", round_id)

        return dict(round_id=round_id, committed=committed, tally=tally,
                    valid_voters=dict(valid_voters), rejected=rejected,
                    n=n, threshold=2 * n / 3.0, alert=(committed is None))


def run_round(round_id, keys, members, honest_decision, byzantine_ids,
              quorum, insider_decision="MALICIOUS_TURN", outsider_blobs=None):

    votes = []
    for m in members:
        if quorum.rep.is_isolated(m):
            continue
        decision = insider_decision if m in byzantine_ids else honest_decision
        votes.append(make_vote(m, round_id, decision, keys.ed_private(m)))
    if outsider_blobs:
        votes.extend(outsider_blobs)
    return quorum.decide(round_id, votes)


def build_quorum(keys, member_ids, rep_cfg):
    rep = Reputation(member_ids,
                     start=rep_cfg.get("start", 1.0),
                     penalty=rep_cfg.get("penalty", 0.34),
                     isolate_below=rep_cfg.get("isolate_below", 0.34))
    pubs = {i: keys.ed_public(i) for i in member_ids}
    return QuorumEngine(member_ids, pubs, rep)
