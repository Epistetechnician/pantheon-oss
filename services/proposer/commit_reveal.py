import hashlib
import hmac
import re
import secrets

from state import canonical, digest, need

COMMIT_DOMAIN = "proposer.commit.v1"
ROLES = ("improve", "alien_tech", "falsify", "fresh_start")
REQUIRED_ESCAPE_ROLES = ("fresh_start", "alien_tech")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

ROLE_INSTRUCTIONS = {
    "improve": (
        "Role: improve. Propose a minimal, targeted edit fixing the highest-priority "
        "failing learn cases while preserving passing cases."
    ),
    "alien_tech": (
        "Role: alien_tech. Propose a structurally different algorithm, data representation, "
        "or control flow that escapes the current local optimum."
    ),
    "falsify": (
        "Role: falsify. Try to break the current assumptions and fix hidden edge cases, "
        "boundary conditions, or failure modes that explain the learn failures."
    ),
    "fresh_start": (
        "Role: fresh_start. Rewrite the core logic cleanly from first principles using the "
        "learn failures only, avoiding attachment to the current implementation."
    ),
}


def _check_hex64(value, label):
    need(isinstance(value, str) and bool(_HEX64_RE.fullmatch(value)), f"invalid {label}")
    return value


def generate_nonce(nbytes=16):
    need(type(nbytes) is int and 16 <= nbytes <= 64, "nonce length must be between 16 and 64 bytes")
    return secrets.token_hex(nbytes)


def payload_digest(payload):
    return digest(payload)


def compute_commitment(round_num, role, nonce, payload_sha256):
    need(type(round_num) is int and round_num >= 1, "invalid round number")
    need(isinstance(role, str) and bool(role.strip()) and "\x00" not in role, "invalid role")
    need(isinstance(nonce, str) and len(nonce) >= 8 and "\x00" not in nonce, "invalid nonce")
    _check_hex64(payload_sha256, "payload digest")
    preimage = canonical([COMMIT_DOMAIN, round_num, role, nonce, payload_sha256])
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


def seal_proposal(round_num, role, payload, nonce=None):
    actual_nonce = generate_nonce() if nonce is None else nonce
    p_digest = payload_digest(payload)
    commitment = compute_commitment(round_num, role, actual_nonce, p_digest)
    commit_record = {
        "domain": COMMIT_DOMAIN,
        "round": round_num,
        "role": role,
        "commitment": commitment,
    }
    reveal_record = {
        "round": round_num,
        "role": role,
        "nonce": actual_nonce,
        "payload": payload,
        "payload_digest": p_digest,
    }
    return commit_record, reveal_record


def verify_reveal(commit_record, reveal_record):
    need(isinstance(commit_record, dict), "commit record must be an object")
    need(isinstance(reveal_record, dict), "reveal record must be an object")
    need(commit_record.get("domain") == COMMIT_DOMAIN, "commit domain mismatch", 409)
    round_num = commit_record.get("round")
    role = commit_record.get("role")
    commitment = _check_hex64(commit_record.get("commitment"), "commitment")
    need(reveal_record.get("round") == round_num, "reveal round mismatch", 409)
    need(reveal_record.get("role") == role, "reveal role mismatch", 409)
    need("payload" in reveal_record, "reveal missing payload", 400)
    nonce = reveal_record.get("nonce")
    actual_pd = payload_digest(reveal_record["payload"])
    claimed_pd = reveal_record.get("payload_digest")
    if claimed_pd is not None:
        _check_hex64(claimed_pd, "payload digest")
        need(hmac.compare_digest(actual_pd, claimed_pd), f"payload digest mismatch for role {role}", 409)
    expected = compute_commitment(round_num, role, nonce, actual_pd)
    need(hmac.compare_digest(expected, commitment), f"commitment mismatch for role {role}", 409)
    return actual_pd


class CommitRevealRound:
    def __init__(self, round_num, required_roles=ROLES):
        need(type(round_num) is int and round_num >= 1, "invalid round number")
        roles = tuple(required_roles)
        need(bool(roles) and len(set(roles)) == len(roles), "required_roles must be non-empty and unique")
        for role in roles:
            need(isinstance(role, str) and bool(role.strip()) and "\x00" not in role, "invalid role")
        self.round_num = round_num
        self.required_roles = roles
        self.required_set = frozenset(roles)
        self.phase = "commit"
        self._commits = {}
        self._reveals = {}

    def all_committed(self):
        return frozenset(self._commits) == self.required_set

    def all_revealed(self):
        return frozenset(self._reveals) == self.required_set

    def missing_commits(self):
        return tuple(role for role in self.required_roles if role not in self._commits)

    def missing_reveals(self):
        return tuple(role for role in self.required_roles if role not in self._reveals)

    def commit(self, role, commitment, round_num=None):
        if round_num is not None:
            need(round_num == self.round_num, "commit round mismatch", 409)
        need(self.phase == "commit", f"commit phase is closed (phase={self.phase})", 409)
        need(role in self.required_set, f"unknown role: {role}", 400)
        need(role not in self._commits, f"duplicate commit for role {role}", 409)
        checked = _check_hex64(commitment, "commitment")
        record = {
            "domain": COMMIT_DOMAIN,
            "round": self.round_num,
            "role": role,
            "commitment": checked,
        }
        self._commits[role] = record
        if self.all_committed():
            self.phase = "reveal"
        return dict(record)

    def reveal(self, role, nonce, payload, round_num=None, payload_sha256=None):
        need(
            self.all_committed(),
            f"cannot reveal before all required roles commit; missing: {', '.join(self.missing_commits())}",
            409,
        )
        if round_num is not None:
            need(round_num == self.round_num, "reveal round mismatch", 409)
        need(self.phase == "reveal", f"reveal phase is closed (phase={self.phase})", 409)
        need(role in self.required_set, f"unknown role: {role}", 400)
        need(role not in self._reveals, f"duplicate reveal for role {role}", 409)
        reveal_record = {
            "round": self.round_num,
            "role": role,
            "nonce": nonce,
            "payload": payload,
            "payload_digest": payload_sha256,
        }
        actual_pd = verify_reveal(self._commits[role], reveal_record)
        stored = {
            "round": self.round_num,
            "role": role,
            "nonce": nonce,
            "payload": payload,
            "payload_digest": actual_pd,
        }
        self._reveals[role] = stored
        return dict(stored)

    def commit_hashes(self):
        return {role: self._commits[role]["commitment"] for role in self.required_roles if role in self._commits}

    def synthesize(self, synthesizer=None):
        need(
            self.all_committed(),
            f"cannot synthesize before all required roles commit; missing: {', '.join(self.missing_commits())}",
            409,
        )
        need(
            self.all_revealed(),
            f"cannot synthesize before all required roles reveal; missing: {', '.join(self.missing_reveals())}",
            409,
        )
        need(self.phase == "reveal", "round already synthesized", 409)
        self.phase = "synthesized"
        ordered = {role: self._reveals[role]["payload"] for role in self.required_roles}
        if synthesizer is not None:
            return synthesizer(ordered)
        return ordered

    def transcript(self):
        commits = [dict(self._commits[r]) for r in self.required_roles if r in self._commits]
        reveals = (
            [
                {
                    "round": self._reveals[r]["round"],
                    "role": r,
                    "nonce": self._reveals[r]["nonce"],
                    "payload_digest": self._reveals[r]["payload_digest"],
                }
                for r in self.required_roles
                if r in self._reveals
            ]
            if self.all_committed()
            else []
        )
        return {
            "domain": COMMIT_DOMAIN,
            "round": self.round_num,
            "required_roles": list(self.required_roles),
            "phase": self.phase,
            "commits": commits,
            "reveals": reveals,
        }
