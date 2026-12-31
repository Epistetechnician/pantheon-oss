import json
from dataclasses import dataclass
from pathlib import Path

from bench import (
    SEED,
    build_naive_scalar_kernel,
    build_problem,
    canonical,
    digest,
    output_checksum,
    program_digest,
    reference_solve,
    sha256_hex,
    verify_kernel,
)
from kernels import KernelConfig, build_kernel, with_config

ROLES = ("improve", "alien_tech", "falsify", "fresh_start")
GENESIS = sha256_hex(b"rsi_bench.log.v1")
DEFAULT_RESULTS_DIR = Path(__file__).resolve().parent / "results"


class CommitRevealError(RuntimeError):
    pass


def compute_commitment(round_idx, role, nonce, payload):
    if role not in ROLES:
        raise CommitRevealError(f"unknown role: {role}")
    payload_digest = digest(payload)
    preimage = f"rsi_bench.commit.v1|{round_idx}|{role}|{nonce}|{payload_digest}"
    return sha256_hex(preimage)


def _is_sha256_hex(value):
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


class CommitRevealRound:
    def __init__(self, round_idx, roles=ROLES):
        self.round_idx = round_idx
        self.roles = tuple(roles)
        self._commits = {}
        self._reveals = {}
        self._reveal_started = False

    def commit(self, role, commitment_hex):
        if role not in self.roles:
            raise CommitRevealError(f"unknown role: {role}")
        if self._reveal_started:
            raise CommitRevealError(f"late commit from {role} after reveal started")
        if role in self._commits:
            raise CommitRevealError(f"duplicate commit from {role}")
        if not _is_sha256_hex(commitment_hex):
            raise CommitRevealError(f"invalid commitment digest from {role}")
        self._commits[role] = commitment_hex

    def all_committed(self):
        return len(self._commits) == len(self.roles)

    def reveal(self, role, nonce, payload):
        if not self.all_committed():
            missing = [r for r in self.roles if r not in self._commits]
            raise CommitRevealError(
                f"reveal blocked until all roles commit; missing: {missing}"
            )
        if role not in self.roles:
            raise CommitRevealError(f"unknown role: {role}")
        if role in self._reveals:
            raise CommitRevealError(f"duplicate reveal from {role}")
        self._reveal_started = True
        expected = compute_commitment(self.round_idx, role, nonce, payload)
        if expected != self._commits[role]:
            raise CommitRevealError(f"commitment mismatch for {role}")
        self._reveals[role] = {
            "role": role,
            "nonce": nonce,
            "payload": payload,
            "payload_digest": digest(payload),
            "commitment": self._commits[role],
        }
        return self._reveals[role]

    def revealed(self):
        if len(self._reveals) != len(self.roles):
            raise CommitRevealError("round is not completely revealed")
        return {role: self._reveals[role] for role in self.roles}


def compute_context_hash(best_id, best_cycles, best_config, best_program_sha256):
    return digest({
        "best_id": best_id,
        "best_cycles": best_cycles,
        "best_config": best_config,
        "best_program_sha256": best_program_sha256,
    })


class TrialMemory:
    def __init__(self):
        self.entries = []
        self.blocked = {}

    def is_blocked(self, candidate_id, context_hash):
        return (candidate_id, context_hash) in self.blocked

    def previous_rejections(self, candidate_id):
        return [
            e
            for e in self.entries
            if e["candidate_id"] == candidate_id and not e["accepted"]
        ]

    def reopen_source(self, candidate_id, context_hash):
        if self.is_blocked(candidate_id, context_hash):
            return None
        prior = [
            e
            for e in self.entries
            if e["candidate_id"] == candidate_id
            and e["outcome"] in ("rejected_regression", "rejected_tie")
            and e["context_hash"] != context_hash
        ]
        return prior[-1] if prior else None

    def record(self, entry):
        self.entries.append(entry)
        if entry["outcome"] in (
            "rejected_regression",
            "rejected_tie",
            "rejected_invalid_output",
        ):
            self.blocked[(entry["candidate_id"], entry["context_hash"])] = entry


class AntiQuitGate:
    REQUIRED_ROLES = ("fresh_start", "alien_tech")

    def check(self, attempted_roles_since_best, has_but_hypothesis=False):
        seen = set(attempted_roles_since_best)
        missing = [r for r in self.REQUIRED_ROLES if r not in seen]
        if not missing:
            return True, "fresh_start and alien_tech executed since last improvement"
        if has_but_hypothesis:
            return True, "explicit structured alternate hypothesis recorded"
        return (
            False,
            f"early stop refused until required roles run since last best: {missing}",
        )


class HashChainedLog:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("", encoding="utf-8")
        self.head = GENESIS
        self.seq = 0

    def append(self, event):
        self.seq += 1
        entry_hash = digest([self.seq, self.head, event])
        record = {
            "seq": self.seq,
            "prev": self.head,
            "event": event,
            "hash": entry_hash,
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(canonical(record) + "\n")
            handle.flush()
        self.head = entry_hash
        return record


@dataclass(frozen=True)
class CandidateSpec:
    role: str
    candidate_id: str
    description: str
    overrides: dict
    from_scratch: bool = False


def _round_plan():
    return [
        [
            CandidateSpec(
                role="improve",
                candidate_id="vector_simd",
                description="8-wide SIMD vectorization with round-by-round barriers",
                overrides={"mode": "simd", "scratch_resident": False},
                from_scratch=True,
            ),
            CandidateSpec(
                role="alien_tech",
                candidate_id="alu_scalar_unroll",
                description="4-way scalar unroll targeting the 12-wide ALU pipe without SIMD",
                overrides={"mode": "alu_unroll"},
                from_scratch=True,
            ),
            CandidateSpec(
                role="falsify",
                candidate_id="bad_hash_const",
                description="mutated hash stage 0 constant (+1) to verify bit-exact rejection",
                overrides={"mode": "simd", "scratch_resident": False, "bug": "bad_hash_const"},
                from_scratch=True,
            ),
            CandidateSpec(
                role="fresh_start",
                candidate_id="scratch_resident",
                description="keep all 256 walkers resident in scratchpad across all 16 rounds",
                overrides={"mode": "simd", "scratch_resident": True},
                from_scratch=True,
            ),
        ],
        [
            CandidateSpec(
                role="improve",
                candidate_id="algebraic_hash_fusion",
                description="fuse hash stages 0, 2, 4 and index step via VALU multiply_add",
                overrides={"fuse_hash": True},
            ),
            CandidateSpec(
                role="alien_tech",
                candidate_id="depth3_valu_mux",
                description="preload forest[7..14] and replace depth-3 gathers with 8-way VALU mux",
                overrides={"depth3_valu_mux": True},
            ),
            CandidateSpec(
                role="falsify",
                candidate_id="bad_wrap_bounds",
                description="off-by-one tree wrap threshold (n_nodes + 1)",
                overrides={"bug": "bad_wrap_bounds"},
            ),
            CandidateSpec(
                role="fresh_start",
                candidate_id="depth0_2_mux",
                description="preload forest[0..6] and eliminate gathers at depths 0, 1, 2",
                overrides={"depth0_2_mux": True},
            ),
        ],
        [
            CandidateSpec(
                role="improve",
                candidate_id="alu_stage5_offload",
                description="offload hash stage 5 from VALU to the 12-wide scalar ALU pipe",
                overrides={"alu_stage5_offload": True},
            ),
            CandidateSpec(
                role="alien_tech",
                candidate_id="alu_hash_offload_full",
                description="offload hash stages 1 and 5 onto scalar ALU",
                overrides={"alu_hash_offload_full": True},
            ),
            CandidateSpec(
                role="falsify",
                candidate_id="bad_depth2_xor_order",
                description="corrupt depth-2 node mix op (+ instead of ^)",
                overrides={"depth0_2_mux": True, "bug": "bad_depth2_xor_order"},
            ),
            CandidateSpec(
                role="fresh_start",
                candidate_id="depth0_2_mux",
                description="preload forest[0..6] and eliminate gathers at depths 0, 1, 2",
                overrides={"depth0_2_mux": True},
            ),
        ],
        [
            CandidateSpec(
                role="improve",
                candidate_id="exact_wrap_round",
                description="skip mathematically redundant wrap checks below max depth",
                overrides={"exact_wrap_round": True},
            ),
            CandidateSpec(
                role="alien_tech",
                candidate_id="depth3_flow_vselect",
                description="replace depth-3 gathers with 8-way flow vselect mux",
                overrides={"depth3_flow_vselect": True},
            ),
            CandidateSpec(
                role="falsify",
                candidate_id="bad_scheduler_skip_war",
                description="drop WAR hazard edges in list scheduler",
                overrides={"bug": "bad_scheduler_skip_war"},
            ),
            CandidateSpec(
                role="fresh_start",
                candidate_id="alu_stage5_offload",
                description="offload hash stage 5 from VALU to the 12-wide scalar ALU pipe",
                overrides={"alu_stage5_offload": True},
            ),
        ],
        [
            CandidateSpec(
                role="improve",
                candidate_id="exact_wrap_round",
                description="skip mathematically redundant wrap checks below max depth",
                overrides={"exact_wrap_round": True},
            ),
            CandidateSpec(
                role="alien_tech",
                candidate_id="depth3_valu_mux",
                description="preload forest[7..14] and replace depth-3 gathers with 8-way VALU mux",
                overrides={"depth3_valu_mux": True},
            ),
            CandidateSpec(
                role="falsify",
                candidate_id="bad_depth3_offset",
                description="load forest[8..15] instead of forest[7..14] for depth-3 mux",
                overrides={"depth3_valu_mux": True, "bug": "bad_depth3_offset"},
            ),
            CandidateSpec(
                role="fresh_start",
                candidate_id="cross_round_pipeline",
                description="remove inter-round scheduler barriers so groups overlap across rounds",
                overrides={"cross_round_pipeline": True},
            ),
        ],
        [
            CandidateSpec(
                role="improve",
                candidate_id="exact_wrap_round",
                description="skip mathematically redundant wrap checks below max depth",
                overrides={"exact_wrap_round": True},
            ),
            CandidateSpec(
                role="alien_tech",
                candidate_id="depth3_alu_bit_extract",
                description="depth-3 VALU mux with index bit extraction offloaded to scalar ALU",
                overrides={"depth3_valu_mux": True, "alu_bit_extract_depth3": True},
            ),
            CandidateSpec(
                role="falsify",
                candidate_id="bad_final_store_mask",
                description="drop final vstore for group 31",
                overrides={"bug": "bad_final_store_mask"},
            ),
            CandidateSpec(
                role="fresh_start",
                candidate_id="alu_hash_offload_full",
                description="offload hash stages 1 and 5 onto scalar ALU",
                overrides={"alu_hash_offload_full": True},
            ),
        ],
    ]


def _deterministic_nonce(seed, round_idx, role, candidate_id):
    return sha256_hex(f"rsi_bench.nonce.v1|{seed}|{round_idx}|{role}|{candidate_id}")[:32]


def run_benchmark(output_dir=DEFAULT_RESULTS_DIR, seed=SEED):
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    log = HashChainedLog(out_dir / "trials.jsonl")
    memory = TrialMemory()
    anti_quit = AntiQuitGate()

    problem = build_problem(seed=seed)
    exp_indices, exp_values = reference_solve(problem)
    exp_checksum = output_checksum(exp_indices, exp_values)

    baseline_bundles = build_naive_scalar_kernel(problem)
    baseline_res = verify_kernel(baseline_bundles, problem, exp_indices, exp_values, exp_checksum)
    if not baseline_res["verified_exact"]:
        raise RuntimeError(f"baseline failed verification: {baseline_res['error']}")

    baseline_id = "naive_scalar"
    baseline_config = {"mode": "scalar_loop"}
    baseline_prog_digest = program_digest(baseline_bundles)
    best_id = baseline_id
    best_cycles = baseline_res["cycles"]
    best_config = KernelConfig()
    best_config_dict = baseline_config
    best_prog_digest = baseline_prog_digest
    context_hash = compute_context_hash(best_id, best_cycles, best_config_dict, best_prog_digest)

    log.append({
        "kind": "baseline",
        "candidate_id": baseline_id,
        "seed": seed,
        "batch_size": len(problem.init_values),
        "rounds": problem.rounds,
        "forest_height": len(problem.forest).bit_length() - 1,
        "expected_checksum": exp_checksum,
        "cycles": baseline_res["cycles"],
        "bundles": baseline_res["bundles"],
        "slot_counts": baseline_res["slot_counts"],
        "verified_exact": True,
        "program_sha256": baseline_prog_digest,
        "context_hash": context_hash,
    })

    rounds_summary = []
    autophagy_flips = []
    anti_quit_refusals = []
    total_trials = 0
    invalid_rejections = 0
    regression_rejections = 0
    tie_rejections = 0
    attempted_roles_since_best = []
    final_stop_decision = None

    for round_idx, specs in enumerate(_round_plan(), start=1):
        round_context_hash = context_hash
        round_start_best_id = best_id
        round_start_best_cycles = best_cycles
        round_base_cfg = best_config if best_id != baseline_id else KernelConfig()

        cr = CommitRevealRound(round_idx=round_idx, roles=ROLES)
        staged = []
        for spec in specs:
            payload = {
                "candidate_id": spec.candidate_id,
                "role": spec.role,
                "description": spec.description,
                "overrides": spec.overrides,
                "from_scratch": spec.from_scratch,
                "context_hash": round_context_hash,
            }
            nonce = _deterministic_nonce(seed, round_idx, spec.role, spec.candidate_id)
            commitment = compute_commitment(round_idx, spec.role, nonce, payload)
            cr.commit(spec.role, commitment)
            log.append({
                "kind": "commit",
                "round": round_idx,
                "role": spec.role,
                "commitment": commitment,
                "context_hash": round_context_hash,
            })
            staged.append((spec, nonce, payload, commitment))

        revealed_records = []
        for spec, nonce, payload, _ in staged:
            rev = cr.reveal(spec.role, nonce, payload)
            log.append({
                "kind": "reveal",
                "round": round_idx,
                "role": spec.role,
                "nonce": nonce,
                "payload": payload,
                "payload_digest": rev["payload_digest"],
                "commitment": rev["commitment"],
                "context_hash": round_context_hash,
            })
            revealed_records.append((spec, rev))

        evaluated = []
        round_roles_run = []
        for spec, rev in revealed_records:
            total_trials += 1
            round_roles_run.append(spec.role)
            if round_idx == 4 and spec.role == "improve":
                allow, reason = anti_quit.check(attempted_roles_since_best + round_roles_run)
                if not allow:
                    refusal_event = {
                        "kind": "anti_quit_check",
                        "round": round_idx,
                        "allow_quit": False,
                        "reason": reason,
                        "roles_seen": sorted(set(attempted_roles_since_best + round_roles_run)),
                        "context_hash": round_context_hash,
                    }
                    log.append(refusal_event)
                    anti_quit_refusals.append(refusal_event)

            reopen_src = memory.reopen_source(spec.candidate_id, round_context_hash)
            cfg = KernelConfig(**spec.overrides) if spec.from_scratch else with_config(round_base_cfg, **spec.overrides)
            bundles = build_kernel(problem, cfg)
            prog_sha = program_digest(bundles)
            ver = verify_kernel(bundles, problem, exp_indices, exp_values, exp_checksum)

            delta_vs_start = None if ver["cycles"] is None else ver["cycles"] - round_start_best_cycles
            if not ver["verified_exact"]:
                outcome = "rejected_invalid_output"
                invalid_rejections += 1
            elif ver["cycles"] < round_start_best_cycles:
                outcome = "candidate_beats_best"
            elif ver["cycles"] == round_start_best_cycles:
                outcome = "rejected_tie"
                tie_rejections += 1
            else:
                outcome = "rejected_regression"
                regression_rejections += 1

            evaluated.append({
                "spec": spec,
                "cfg": cfg,
                "prog_sha": prog_sha,
                "ver": ver,
                "outcome": outcome,
                "delta_vs_start": delta_vs_start,
                "reopen_src": reopen_src,
                "commitment": rev["commitment"],
            })

        winners = [e for e in evaluated if e["outcome"] == "candidate_beats_best"]
        best_in_round = min(winners, key=lambda e: e["ver"]["cycles"]) if winners else None

        for item in evaluated:
            spec = item["spec"]
            ver = item["ver"]
            is_winner = best_in_round is not None and item is best_in_round
            if is_winner:
                final_outcome = "accepted"
                accepted = True
            elif item["outcome"] == "candidate_beats_best":
                final_outcome = "rejected_superseded_in_round"
                accepted = False
                regression_rejections += 1
            else:
                final_outcome = item["outcome"]
                accepted = False

            trial_event = {
                "kind": "trial",
                "round": round_idx,
                "role": spec.role,
                "candidate_id": spec.candidate_id,
                "description": spec.description,
                "commitment": item["commitment"],
                "context_hash": round_context_hash,
                "baseline_for_round": round_start_best_id,
                "baseline_cycles_for_round": round_start_best_cycles,
                "cycles": ver["cycles"],
                "delta_cycles": item["delta_vs_start"],
                "verified_exact": ver["verified_exact"],
                "error": ver["error"],
                "slot_counts": ver["slot_counts"],
                "bundles": ver["bundles"],
                "program_sha256": item["prog_sha"],
                "config": item["cfg"].to_dict(),
                "outcome": final_outcome,
                "accepted": accepted,
                "reopened_from_context_hash": (
                    item["reopen_src"]["context_hash"] if item["reopen_src"] is not None else None
                ),
                "reopened_from_trial_seq": (
                    item["reopen_src"]["trial_seq"] if item["reopen_src"] is not None else None
                ),
            }
            rec = log.append(trial_event)
            mem_entry = dict(trial_event)
            mem_entry["trial_seq"] = rec["seq"]
            memory.record(mem_entry)

            if item["reopen_src"] is not None and accepted:
                autophagy_flips.append({
                    "candidate_id": spec.candidate_id,
                    "role": spec.role,
                    "prior_round": item["reopen_src"]["round"],
                    "prior_context_hash": item["reopen_src"]["context_hash"],
                    "prior_trial_seq": item["reopen_src"]["trial_seq"],
                    "prior_cycles": item["reopen_src"]["cycles"],
                    "prior_delta_cycles": item["reopen_src"]["delta_cycles"],
                    "new_round": round_idx,
                    "new_context_hash": round_context_hash,
                    "new_trial_seq": rec["seq"],
                    "new_cycles": ver["cycles"],
                    "new_delta_cycles": item["delta_vs_start"],
                })

        if best_in_round is not None:
            best_id = best_in_round["spec"].candidate_id
            best_cycles = best_in_round["ver"]["cycles"]
            best_config = best_in_round["cfg"]
            best_config_dict = best_config.to_dict()
            best_prog_digest = best_in_round["prog_sha"]
            context_hash = compute_context_hash(best_id, best_cycles, best_config_dict, best_prog_digest)
            attempted_roles_since_best = []
            log.append({
                "kind": "context_shift",
                "round": round_idx,
                "from_context_hash": round_context_hash,
                "to_context_hash": context_hash,
                "winner_candidate_id": best_id,
                "winner_cycles": best_cycles,
                "previous_best_cycles": round_start_best_cycles,
            })
        else:
            attempted_roles_since_best.extend(round_roles_run)
            allow, reason = anti_quit.check(attempted_roles_since_best)
            stop_event = {
                "kind": "anti_quit_check",
                "round": round_idx,
                "allow_quit": allow,
                "reason": reason,
                "roles_seen": sorted(set(attempted_roles_since_best)),
                "context_hash": round_context_hash,
            }
            log.append(stop_event)
            final_stop_decision = stop_event

        rounds_summary.append({
            "round": round_idx,
            "start_best_id": round_start_best_id,
            "start_best_cycles": round_start_best_cycles,
            "end_best_id": best_id,
            "end_best_cycles": best_cycles,
            "context_hash": round_context_hash,
            "winner": best_in_round["spec"].candidate_id if best_in_round else None,
        })

    summary = {
        "benchmark": "pantheon_rsi_bench_vliw_tree_walk_sim",
        "disclaimer": (
            "Independent deterministic Python VLIW simulator benchmark modeled on a "
            "256-path binary tree traversal kernel. Not Anthropic's proprietary harness score."
        ),
        "seed": seed,
        "batch_size": len(problem.init_values),
        "rounds_simulated": problem.rounds,
        "forest_height": len(problem.forest).bit_length() - 1,
        "expected_checksum": exp_checksum,
        "baseline_id": baseline_id,
        "baseline_cycles": baseline_res["cycles"],
        "final_id": best_id,
        "final_cycles": best_cycles,
        "speedup": round(baseline_res["cycles"] / best_cycles, 4),
        "total_rsi_rounds": len(rounds_summary),
        "total_trials": total_trials,
        "accepted_wins": sum(1 for r in rounds_summary if r["winner"] is not None),
        "rejected_invalid_output": invalid_rejections,
        "rejected_regression_or_superseded": regression_rejections,
        "rejected_tie": tie_rejections,
        "autophagy_flips": autophagy_flips,
        "anti_quit_refusals": len(anti_quit_refusals),
        "final_stop_decision": final_stop_decision,
        "log_head": log.head,
        "log_entries": log.seq,
        "rounds": rounds_summary,
    }
    (out_dir / "summary.json").write_text(canonical(summary) + "\n", encoding="utf-8")
    return summary


if __name__ == "__main__":
    result = run_benchmark()
    print(json.dumps(result, indent=2, sort_keys=True))
