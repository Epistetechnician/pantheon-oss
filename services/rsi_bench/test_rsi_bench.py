import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from bench import (
    SimulatorError,
    build_naive_scalar_kernel,
    build_problem,
    output_checksum,
    reference_solve,
    simulate,
    verify_kernel,
)
from kernels import KernelConfig, build_kernel
from run_rsi_bench import (
    ROLES,
    AntiQuitGate,
    CommitRevealError,
    CommitRevealRound,
    TrialMemory,
    compute_commitment,
    run_benchmark,
)
from verify_log import VerificationError, verify_results


class TestRsiBench(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.problem = build_problem()
        cls.exp_idx, cls.exp_val = reference_solve(cls.problem)
        cls.exp_cs = output_checksum(cls.exp_idx, cls.exp_val)

    def test_determinism_and_baseline_exact(self):
        p2 = build_problem()
        idx2, val2 = reference_solve(p2)
        self.assertEqual(self.exp_idx, idx2)
        self.assertEqual(self.exp_val, val2)
        self.assertEqual(self.exp_cs, output_checksum(idx2, val2))
        bundles = build_naive_scalar_kernel(self.problem)
        res = verify_kernel(bundles, self.problem, self.exp_idx, self.exp_val, self.exp_cs)
        self.assertTrue(res["verified_exact"])
        self.assertEqual(res["mismatch_count"], 0)
        self.assertEqual(res["checksum"], self.exp_cs)
        res2 = simulate(bundles, self.problem)
        self.assertEqual(res["cycles"], res2["cycles"])

    def test_bit_exactness_rejects_tampered_and_invalid_kernels(self):
        for bug in (
            "bad_hash_const",
            "bad_depth2_xor_order",
            "bad_scheduler_skip_war",
            "bad_depth3_offset",
            "bad_final_store_mask",
        ):
            cfg = KernelConfig(
                scratch_resident=True,
                fuse_hash=True,
                depth0_2_mux=True,
                depth3_valu_mux=(bug == "bad_depth3_offset"),
                bug=bug,
            )
            bundles = build_kernel(self.problem, cfg)
            res = verify_kernel(bundles, self.problem, self.exp_idx, self.exp_val, self.exp_cs)
            self.assertFalse(res["verified_exact"], bug)
            self.assertGreater(res["mismatch_count"], 0, bug)

        conflict_prog = [
            {"load": [("const", 0, 1), ("const", 0, 2)]},
            {"flow": [("halt",)]},
        ]
        with self.assertRaises(SimulatorError):
            simulate(conflict_prog, self.problem)
        res_conflict = verify_kernel(conflict_prog, self.problem, self.exp_idx, self.exp_val, self.exp_cs)
        self.assertFalse(res_conflict["verified_exact"])
        self.assertIn("write conflict", res_conflict["error"])

        bad_len_prog = [
            {"alu": [("+", i, 0, 0) for i in range(13)]},
            {"flow": [("halt",)]},
        ]
        res_len = verify_kernel(bad_len_prog, self.problem, self.exp_idx, self.exp_val, self.exp_cs)
        self.assertFalse(res_len["verified_exact"])
        self.assertIn("exceeds limit", res_len["error"])

    def test_commit_reveal_fail_closed_and_tamper_detection(self):
        cr = CommitRevealRound(round_idx=1, roles=ROLES)
        payloads = {r: {"role": r, "candidate_id": f"c_{r}"} for r in ROLES}
        nonces = {r: f"nonce_{r}_01234567" for r in ROLES}
        commits = {
            r: compute_commitment(1, r, nonces[r], payloads[r])
            for r in ROLES
        }

        with self.assertRaises(CommitRevealError):
            cr.commit("unknown", commits["improve"])
        with self.assertRaises(CommitRevealError):
            cr.commit("improve", "not-hex")

        for r in ROLES[:3]:
            cr.commit(r, commits[r])
        with self.assertRaises(CommitRevealError):
            cr.reveal("improve", nonces["improve"], payloads["improve"])
        with self.assertRaises(CommitRevealError):
            cr.commit("improve", commits["improve"])

        cr.commit("fresh_start", commits["fresh_start"])
        with self.assertRaises(CommitRevealError):
            cr.reveal("improve", "wrong_nonce", payloads["improve"])
        with self.assertRaises(CommitRevealError):
            cr.reveal("improve", nonces["improve"], {"role": "improve", "candidate_id": "tampered"})

        for r in ROLES:
            cr.reveal(r, nonces[r], payloads[r])
        with self.assertRaises(CommitRevealError):
            cr.commit("improve", commits["improve"])
        self.assertEqual(set(cr.revealed().keys()), set(ROLES))

    def test_autophagy_reopens_under_new_context_hash(self):
        mem = TrialMemory()
        rejected = {
            "candidate_id": "alu_stage5_offload",
            "context_hash": "ctx_old",
            "outcome": "rejected_regression",
            "accepted": False,
            "round": 3,
            "trial_seq": 10,
            "cycles": 2458,
            "delta_cycles": 16,
        }
        mem.record(rejected)
        self.assertTrue(mem.is_blocked("alu_stage5_offload", "ctx_old"))
        self.assertIsNone(mem.reopen_source("alu_stage5_offload", "ctx_old"))
        self.assertFalse(mem.is_blocked("alu_stage5_offload", "ctx_new"))
        src = mem.reopen_source("alu_stage5_offload", "ctx_new")
        self.assertIsNotNone(src)
        self.assertEqual(src["context_hash"], "ctx_old")
        self.assertEqual(len(mem.entries), 1)

    def test_anti_quit_gate(self):
        gate = AntiQuitGate()
        ok, reason = gate.check(["improve", "falsify"])
        self.assertFalse(ok)
        self.assertIn("fresh_start", reason)
        self.assertIn("alien_tech", reason)
        ok_one, _ = gate.check(["improve", "alien_tech"])
        self.assertFalse(ok_one)
        ok_other, _ = gate.check(["improve", "fresh_start"])
        self.assertFalse(ok_other)
        ok_both, _ = gate.check(["fresh_start", "alien_tech"])
        self.assertTrue(ok_both)
        ok_but, _ = gate.check(["improve"], has_but_hypothesis=True)
        self.assertTrue(ok_but)

    def test_full_run_determinism_autophagy_and_tamper_verification(self):
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            s1 = run_benchmark(output_dir=d1)
            s2 = run_benchmark(output_dir=d2)
            self.assertEqual(s1, s2)
            self.assertEqual(
                (Path(d1) / "trials.jsonl").read_bytes(),
                (Path(d2) / "trials.jsonl").read_bytes(),
            )
            self.assertLess(s1["final_cycles"], s1["baseline_cycles"])
            self.assertGreaterEqual(len(s1["autophagy_flips"]), 1)
            self.assertGreaterEqual(s1["anti_quit_refusals"], 1)
            self.assertGreaterEqual(s1["rejected_invalid_output"], 5)

            flip = s1["autophagy_flips"][0]
            self.assertEqual(flip["candidate_id"], "alu_stage5_offload")
            self.assertGreater(flip["prior_delta_cycles"], 0)
            self.assertLess(flip["new_delta_cycles"], 0)
            self.assertNotEqual(flip["prior_context_hash"], flip["new_context_hash"])

            report = verify_results(d1)
            self.assertTrue(report["ok"])
            self.assertEqual(report["log_head"], s1["log_head"])

            lines = (Path(d1) / "trials.jsonl").read_text(encoding="utf-8").splitlines()

            tamper_edit = Path(d1) / "tamper_edit"
            tamper_edit.mkdir()
            (tamper_edit / "summary.json").write_text(
                (Path(d1) / "summary.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            edited = list(lines)
            rec = json.loads(edited[12])
            rec["event"]["cycles"] = 1
            edited[12] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
            (tamper_edit / "trials.jsonl").write_text("\n".join(edited) + "\n", encoding="utf-8")
            with self.assertRaises(VerificationError):
                verify_results(tamper_edit)

            tamper_drop = Path(d1) / "tamper_drop"
            tamper_drop.mkdir()
            (tamper_drop / "summary.json").write_text(
                (Path(d1) / "summary.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            dropped = lines[:10] + lines[11:]
            (tamper_drop / "trials.jsonl").write_text("\n".join(dropped) + "\n", encoding="utf-8")
            with self.assertRaises(VerificationError):
                verify_results(tamper_drop)

            tamper_summary = Path(d1) / "tamper_summary"
            tamper_summary.mkdir()
            (tamper_summary / "trials.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
            bad_sum = dict(s1)
            bad_sum["final_cycles"] = 999
            (tamper_summary / "summary.json").write_text(json.dumps(bad_sum), encoding="utf-8")
            with self.assertRaises(VerificationError):
                verify_results(tamper_summary)


if __name__ == "__main__":
    unittest.main()
