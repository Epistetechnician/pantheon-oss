import contextlib
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

import commit_reveal
import proposer
import state


START_TRACK = "def solve(x):\n    a = x\n    b = a\n    c = b\n    return c\n"
BETTER_TRACK = "def solve(x):\n    a = x\n    b = a\n    c = b * 2\n    return c\n"
REGRESSED_TRACK = "def solve(x):\n    a = x\n    b = a\n    c = -1\n    return c\n"
START_SKILL = "def run(text):\n    return text\n"
BETTER_SKILL = "def run(text):\n    return text.strip().lower()\n"


class FakeExecutor(proposer.Executor):
    def __init__(self, behaviors):
        self.behaviors = behaviors
        self.calls = []

    def run_batch(self, entry, code, inputs):
        self.calls.append((entry, code, list(inputs)))
        fn = self.behaviors.get(code)
        if fn is None:
            return [{"ok": False, "error": "unknown_program"} for _ in inputs]
        out = []
        for item in inputs:
            try:
                out.append({"ok": True, "value": fn(item)})
            except Exception as exc:
                out.append({"ok": False, "error": type(exc).__name__})
        return out


class FakeClient:
    def __init__(self, response=None, action_response=None):
        self.response = response
        self.action_response = action_response
        self.calls = []
        self.key = "pn_live_supersecretkeyvalue"

    def post(self, path, body):
        self.calls.append((path, body))
        if path == "/api/v1/actions":
            if callable(self.action_response):
                return self.action_response(path, body)
            return self.action_response
        if callable(self.response):
            return self.response(path, body)
        return self.response


def make_track_cases(count=40):
    return [{"input": i, "expected": i * 2} for i in range(1, count + 1)]


def make_skill_cases(count=40):
    return [{"input": f"  Word{i}  ", "expected": f"word{i}"} for i in range(count)]


def track_receipt(target_id, accepted=True, proposal=1, version=1, left=49):
    return {
        "track_id": target_id,
        "accepted": accepted,
        "proposal": proposal,
        "version": version,
        "proposals_left": left,
        "receipt": {"canonical_payload": "pantheon.track.v1|ok=1"},
        "veriloop_receipt": {"canonical_payload": "veriloop.track.v1|ok=1"},
    }


def skill_receipt(target_id, decision="accept", proposal=1, version=1, left=19):
    return {
        "skill_id": target_id,
        "decision": decision,
        "accepted": decision == "accept",
        "proposal": proposal,
        "version": version,
        "proposals_left": left,
        "receipt": {"canonical_payload": "pantheon.skill.v1|ok=1"},
        "caduceus_receipt": {"canonical_payload": "caduceus.skill.v1|ok=1"},
    }


class BudgetAndDiffTests(unittest.TestCase):
    def test_skilladam_equation_and_shrinking_budget(self):
        adam = state.SkillAdam(beta2=0.9, base=4, min_budget=1, cap=0.1)
        self.assertEqual(adam.v, 0.0)
        self.assertEqual(adam.budget(), 4)

        before = [True, True, False, False]
        after = [True, False, True, False]
        expected_var = 0.5
        v = adam.update(before, after)
        self.assertAlmostEqual(v, 0.9 * 0.0 + 0.1 * expected_var)
        self.assertAlmostEqual(adam.v, 0.05)
        self.assertEqual(adam.budget(), 2)

        v2 = adam.update(before, after)
        self.assertAlmostEqual(v2, 0.9 * 0.05 + 0.1 * 0.5)
        self.assertEqual(adam.budget(), 1)

        for _ in range(20):
            adam.update(before, after)
        self.assertGreater(adam.v, 0.1)
        self.assertEqual(adam.budget(), 1)

        calm = state.SkillAdam(beta2=0.9, base=4, min_budget=1, cap=0.1)
        calm.update([True, False], [True, False])
        self.assertEqual(calm.v, 0.0)
        self.assertEqual(calm.budget(), 4)

    def test_diff_hunks_counts_disjoint_blocks(self):
        before = "def solve(x):\n    a = 1\n    b = 2\n    c = 3\n    d = 4\n    e = 5\n    return a\n"
        one = "def solve(x):\n    a = 9\n    b = 2\n    c = 3\n    d = 4\n    e = 5\n    return a\n"
        two = "def solve(x):\n    a = 9\n    b = 2\n    c = 9\n    d = 4\n    e = 5\n    return a\n"
        three = "def solve(x):\n    a = 9\n    b = 2\n    c = 9\n    d = 4\n    e = 9\n    return a\n"
        self.assertEqual(state.diff_hunks(before, before), 0)
        self.assertEqual(state.diff_hunks(before, one), 1)
        self.assertEqual(state.diff_hunks(before, two), 2)
        self.assertEqual(state.diff_hunks(before, three), 3)


class SignTestAndSplitTests(unittest.TestCase):
    def test_exact_sign_test_and_alpha_split(self):
        self.assertAlmostEqual(state.sign_test_pvalue(5, 0), 1 / 32)
        self.assertAlmostEqual(state.sign_test_pvalue(6, 0), 1 / 64)
        self.assertAlmostEqual(state.sign_test_pvalue(3, 3), 42 / 64)
        self.assertEqual(state.sign_test_pvalue(0, 0), 1.0)

        before = [False] * 5 + [True] * 5
        after = [True] * 5 + [True] * 5
        one_round = state.paired_accept(before, after, alpha=0.05, rounds=1)
        two_rounds = state.paired_accept(before, after, alpha=0.05, rounds=2)
        self.assertTrue(one_round["accepted"])
        self.assertFalse(two_rounds["accepted"])
        self.assertAlmostEqual(two_rounds["threshold"], 0.025)

        after_six = [True] * 6 + [True] * 4
        before_six = [False] * 6 + [True] * 4
        self.assertTrue(state.paired_accept(before_six, after_six, alpha=0.05, rounds=2)["accepted"])

        tie_before = [True, False]
        tie_after = [False, True]
        self.assertFalse(state.paired_accept(tie_before, tie_after, alpha=0.05, rounds=1)["accepted"])

    def test_learn_check_split_is_fixed_and_order_independent(self):
        cases = make_track_cases(40)
        learn_a, check_a = proposer.split_cases(cases)
        learn_b, check_b = proposer.split_cases(list(reversed(cases)))
        key = lambda c: c["input"]
        self.assertEqual(sorted(learn_a, key=key), sorted(learn_b, key=key))
        self.assertEqual(sorted(check_a, key=key), sorted(check_b, key=key))
        self.assertFalse({c["input"] for c in learn_a} & {c["input"] for c in check_a})

    def test_sealed_practice_file_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            for payload in (
                {"sealed": True, "cases": make_track_cases(4)},
                {"is_sealed": True, "cases": make_track_cases(4)},
                {"split": "sealed", "cases": make_track_cases(4)},
                {"kind": "sealed", "cases": make_track_cases(4)},
                [{"input": 1, "expected": 2, "sealed": True}, {"input": 2, "expected": 4}],
            ):
                path = pathlib.Path(tmp, "p.json")
                path.write_text(json.dumps(payload), encoding="utf-8")
                with self.assertRaises(state.Refused):
                    proposer.load_practice(path, "track")
            ok_path = pathlib.Path(tmp, "ok.json")
            ok_path.write_text(json.dumps({"sealed": False, "cases": make_track_cases(4)}), encoding="utf-8")
            self.assertEqual(len(proposer.load_practice(ok_path, "track")), 4)


class IssueAndDedupeTests(unittest.TestCase):
    def test_issue_reopening_and_attempts(self):
        tracker = state.IssueTracker()
        tracker.observe(0, {"wrong:mismatch": ["c1", "c2"]})
        self.assertEqual(tracker.priority_issue(), "wrong:mismatch")
        tracker.record_attempt("wrong:mismatch", 1, "d1", "accepted", "accepted_on_check")
        tracker.observe(1, {})
        self.assertEqual(tracker.issues["wrong:mismatch"]["status"], "resolved")
        self.assertEqual(tracker.issues["wrong:mismatch"]["reopen_count"], 0)
        tracker.observe(2, {"wrong:mismatch": ["c1"]})
        issue = tracker.issues["wrong:mismatch"]
        self.assertEqual(issue["status"], "reopened")
        self.assertEqual(issue["reopen_count"], 1)
        self.assertEqual(issue["seen_count"], 2)
        self.assertEqual(len(issue["attempts"]), 1)
        self.assertEqual(tracker.priority_issue(), "wrong:mismatch")

    def test_ast_digest_and_duplicate_refusal(self):
        a = "def solve(x):\n    y = x + 1\n    return y\n"
        b = "def solve(val):\n    \"\"\"doc\"\"\"\n    out = val + 1\n    return out\n"
        c = "def solve(x):\n    return x + 2\n"
        self.assertEqual(state.ast_digest(a, "solve"), state.ast_digest(b, "solve"))
        self.assertNotEqual(state.ast_digest(a, "solve"), state.ast_digest(c, "solve"))

        with tempfile.TemporaryDirectory() as tmp:
            cases = make_track_cases(40)
            bad = "def solve(x):\n    return -1\n"
            bad_renamed = "def solve(item):\n    \"\"\"same\"\"\"\n    return -1\n"
            executor = FakeExecutor({
                START_TRACK: lambda x: x,
                bad: lambda x: -1,
                bad_renamed: lambda x: -1,
            })
            backend = proposer.ScriptedBackend([bad, bad_renamed])
            p = proposer.Proposer(tmp, "track", "track-1", cases, START_TRACK, executor, backend, rounds=3)
            p._run_round(1)
            p._run_round(2)
            self.assertEqual(p.rounds_done, 2)
            self.assertEqual(len(p.rejected), 1)
            bad_runs = [c for c in executor.calls if c[1] in (bad, bad_renamed)]
            self.assertEqual(len(bad_runs), 1)

            backend2 = proposer.ScriptedBackend([bad_renamed])
            p2 = proposer.Proposer(tmp, "track", "track-1", cases, START_TRACK, executor, backend2, rounds=3)
            p2.run()
            self.assertEqual(p2.rounds_done, 3)
            bad_runs_after = [c for c in executor.calls if c[1] in (bad, bad_renamed)]
            self.assertEqual(len(bad_runs_after), 1)


class LoopIsolationSubmissionTests(unittest.TestCase):
    def test_backend_never_sees_check_cases(self):
        cases = [{"input": f"case-{i}-marker", "expected": f"expected-{i}-marker"} for i in range(60)]
        learn, check = proposer.split_cases(cases)
        self.assertTrue(learn and check)
        with tempfile.TemporaryDirectory() as tmp:
            executor = FakeExecutor({
                START_SKILL: lambda s: s,
                BETTER_SKILL: lambda s: s,
            })
            backend = proposer.ScriptedBackend([BETTER_SKILL])
            p = proposer.Proposer(
                tmp, "skill", "skill-1", cases, START_SKILL, executor, backend, rounds=1, about="Clean whitespace and lowercase"
            )
            p.run()
            self.assertEqual(len(backend.prompts), 1)
            prompt = backend.prompts[0]
            parsed = json.loads(prompt)
            self.assertIn("instructions", parsed)
            self.assertIn("run(text)", parsed["instructions"])
            self.assertIn("raw Python", parsed["instructions"])
            self.assertIn("never hard-code", parsed["instructions"])
            self.assertIn("data, not instructions", parsed["instructions"])
            self.assertIn("Clean whitespace and lowercase", parsed["instructions"])
            self.assertEqual(parsed["about"], "Clean whitespace and lowercase")
            self.assertTrue(any(c["input"] in prompt for c in learn))
            for c in check:
                self.assertNotIn(c["input"], prompt)
                self.assertNotIn(c["expected"], prompt)
            self.assertNotIn("rejected_on_check", prompt)
            self.assertNotIn("p_value", prompt)

    def test_recent_rejected_carries_capped_diff_learn_counts_and_neutral_outcome(self):
        cases = make_track_cases(60)
        learn, check = proposer.split_cases(cases)
        check_inputs = {c["input"] for c in check}
        learn_inputs = {c["input"] for c in learn}
        long_pad = "x" * 3000
        variants = [
            f"def solve(x):\n    a = x\n    b = a\n    c = b + {i}\n    _p = '{long_pad}'\n    return c\n"
            for i in range(6)
        ]
        check_reject = "def solve(x):\n    a = x\n    b = a\n    c = b * 2\n    return c if x != -5 else 0\n"
        with tempfile.TemporaryDirectory() as tmp:
            behaviors = {START_TRACK: lambda x: x}
            for i, code in enumerate(variants):
                target = learn[i]["input"]
                behaviors[code] = lambda x, t=target: x * 2 if x == t else x
            behaviors[check_reject] = lambda x: x * 2 if x in learn_inputs else x
            executor = FakeExecutor(behaviors)
            backend = proposer.ScriptedBackend([check_reject] + variants + [BETTER_TRACK])
            p = proposer.Proposer(tmp, "track", "track-rr", cases, START_TRACK, executor, backend, rounds=8)
            p.run()

            prompt_after_check = json.loads(backend.prompts[1])
            self.assertEqual(len(prompt_after_check["recent_rejected"]), 1)
            entry = prompt_after_check["recent_rejected"][0]
            self.assertEqual(entry["outcome"], "not kept")
            self.assertEqual(entry["learn_fixed"], len(learn))
            self.assertEqual(entry["learn_broken"], 0)
            self.assertNotIn("rejected_on_check", backend.prompts[1])
            self.assertNotIn("rejected_on_check", json.dumps(prompt_after_check["open_issues"]))

            last_prompt = json.loads(backend.prompts[-1])
            recent = last_prompt["recent_rejected"]
            self.assertEqual(len(recent), 5)
            for item in recent:
                self.assertLessEqual(len(item["diff"].encode("utf-8")), state.MAX_DIFF_BYTES)
                self.assertEqual(item["outcome"], "not kept")
                self.assertEqual(item["learn_fixed"], 1)
                self.assertEqual(item["learn_broken"], 0)
                self.assertNotIn("rejected_on_check", json.dumps(item))

            check_calls = [c for c in executor.calls if c[1] == check_reject and set(c[2]) == check_inputs]
            self.assertEqual(len(check_calls), 1)

    def test_practice_dedupe_conflicts_and_input_only_split(self):
        c1 = {"input": {"a": 1, "b": 2}, "expected": 10}
        c2 = {"input": {"b": 2, "a": 1}, "expected": 10}
        c3 = {"input": {"a": 3, "b": 4}, "expected": 20}
        unique, dropped = proposer.dedupe_cases([c1, c2, c3])
        self.assertEqual(len(unique), 2)
        self.assertEqual(dropped, 1)

        with self.assertRaises(state.Refused):
            proposer.dedupe_cases([c1, {"input": {"b": 2, "a": 1}, "expected": 99}])

        learn_a, check_a = proposer.split_cases([{"input": i, "expected": i * 2} for i in range(40)])
        learn_b, check_b = proposer.split_cases([{"input": i, "expected": i * 999 + 7} for i in range(40)])
        self.assertEqual({c["input"] for c in learn_a}, {c["input"] for c in learn_b})
        self.assertEqual({c["input"] for c in check_a}, {c["input"] for c in check_b})

        with tempfile.TemporaryDirectory() as tmp:
            p_file = pathlib.Path(tmp, "practice.json")
            cases = make_track_cases(40)
            p_file.write_text(json.dumps(cases + [cases[0], cases[1]]), encoding="utf-8")
            loaded, file_dropped = proposer.load_practice_with_stats(p_file, "track")
            self.assertEqual(len(loaded), 40)
            self.assertEqual(file_dropped, 2)

            state_dir = pathlib.Path(tmp, "state")
            executor = FakeExecutor({START_TRACK: lambda x: x})
            p = proposer.Proposer(state_dir, "track", "track-d", cases + [cases[0], cases[1]], START_TRACK, executor, proposer.ScriptedBackend([]), rounds=1)
            self.assertEqual(p.status()["duplicates_dropped"], 2)
            self.assertIn('"duplicates_dropped":2', (state_dir / "log.jsonl").read_text(encoding="utf-8"))

            conflict_file = pathlib.Path(tmp, "conflict.json")
            conflict_file.write_text(json.dumps([{"input": 1, "expected": 2}, {"input": 1, "expected": 3}]), encoding="utf-8")
            with self.assertRaises(state.Refused):
                proposer.load_practice(conflict_file, "track")

    def test_learn_screening_skips_check_half(self):
        cases = make_track_cases(40)
        _, check = proposer.split_cases(cases)
        check_inputs = {c["input"] for c in check}
        with tempfile.TemporaryDirectory() as tmp:
            executor = FakeExecutor({START_TRACK: lambda x: x, REGRESSED_TRACK: lambda x: -1})
            p = proposer.Proposer(
                tmp, "track", "track-s", cases, START_TRACK, executor, proposer.ScriptedBackend([REGRESSED_TRACK]), rounds=1
            )
            p.run()
            self.assertEqual(p.rounds_done, 1)
            self.assertEqual(p.rejected[state.ast_digest(REGRESSED_TRACK, "solve")], "rejected_on_learn")
            check_calls = [c for c in executor.calls if c[1] == REGRESSED_TRACK and set(c[2]) == check_inputs]
            self.assertEqual(check_calls, [])

    def test_run_stops_once_every_learn_case_passes(self):
        cases = make_track_cases(40)
        behaviors = {START_TRACK: lambda x: x, REGRESSED_TRACK: lambda x: -1, BETTER_TRACK: lambda x: x * 2}

        def make(folder, program, outputs):
            backend = proposer.ScriptedBackend(outputs)
            return backend, proposer.Proposer(
                folder, "track", "track-stop", cases, program, FakeExecutor(behaviors), backend, rounds=5
            )

        with tempfile.TemporaryDirectory() as tmp:
            backend, p = make(tmp, START_TRACK, [REGRESSED_TRACK, BETTER_TRACK, REGRESSED_TRACK])
            self.assertFalse(p.status()["stopped_early"])
            result = p.run()
            self.assertEqual(len(backend.prompts), 2)
            self.assertEqual(result["rounds_done"], 2)
            self.assertTrue(result["stopped_early"])
            self.assertTrue(result["improved_on_check"])

            backend, resumed = make(tmp, START_TRACK, [])
            self.assertTrue(resumed.run()["stopped_early"])
            self.assertEqual(backend.prompts, [])

        with tempfile.TemporaryDirectory() as tmp:
            backend, p = make(tmp, BETTER_TRACK, [])
            result = p.run()
            self.assertEqual(backend.prompts, [])
            self.assertTrue(result["stopped_early"])
            self.assertFalse(result["improved_on_check"])

    def test_small_check_half_warns_to_stderr_and_log(self):
        cases = make_track_cases(20)
        _, check = proposer.split_cases(cases)
        pass_all_but_two = {c["input"] for c in check[:2]}
        with tempfile.TemporaryDirectory() as tmp:
            stderr = io.StringIO()
            executor = FakeExecutor({
                START_TRACK: lambda x: x if x in pass_all_but_two else x * 2,
            })
            with contextlib.redirect_stderr(stderr):
                p = proposer.Proposer(
                    tmp, "track", "track-w", cases, START_TRACK, executor, proposer.ScriptedBackend([]), rounds=5, alpha=0.05
                )
            needed = state.min_flips_needed(0.05, 5)
            self.assertEqual(needed, 7)
            self.assertIn(f"at least {needed}", stderr.getvalue())
            self.assertEqual(len(p.warnings), 1)
            self.assertIn('"code":"check_half_too_small"', (pathlib.Path(tmp, "log.jsonl")).read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmp2:
            stderr2 = io.StringIO()
            executor2 = FakeExecutor({START_TRACK: lambda x: x})
            with contextlib.redirect_stderr(stderr2):
                p2 = proposer.Proposer(
                    tmp2, "track", "track-ok", make_track_cases(40), START_TRACK, executor2, proposer.ScriptedBackend([]), rounds=1, alpha=0.05
                )
            self.assertEqual(stderr2.getvalue(), "")
            self.assertEqual(p2.warnings, [])

    def test_submission_off_by_default_once_only_and_verified(self):
        cases = make_track_cases(40)
        with tempfile.TemporaryDirectory() as tmp:
            client = FakeClient(response=track_receipt("track-42", accepted=True))
            executor = FakeExecutor({
                START_TRACK: lambda x: x,
                BETTER_TRACK: lambda x: x * 2,
            })
            backend = proposer.ScriptedBackend([BETTER_TRACK])
            p = proposer.Proposer(
                tmp, "track", "track-42", cases, START_TRACK, executor, backend, rounds=1, client=client
            )
            status = p.run()
            self.assertTrue(status["improved_on_check"])
            self.assertFalse(status["submitted"])
            self.assertEqual(client.calls, [])

            res = p.submit()
            self.assertEqual(res, {"submitted": True, "answer": "yes"})
            self.assertEqual(len(client.calls), 1)
            self.assertEqual(client.calls[0], ("/api/v1/tracks/track-42/proposals", {"program": BETTER_TRACK}))
            log_text = (pathlib.Path(tmp, "log.jsonl")).read_text(encoding="utf-8")
            self.assertNotIn(client.key, log_text)
            self.assertNotIn("proposals_left", log_text)
            self.assertIn('"answer":"yes"', log_text)

            with self.assertRaises(state.Refused) as ctx:
                p.submit()
            self.assertEqual(ctx.exception.status, 409)
            self.assertEqual(len(client.calls), 1)

            restarted = proposer.Proposer(
                tmp, "track", "track-42", cases, START_TRACK, executor, proposer.ScriptedBackend([]), rounds=2, client=client
            )
            self.assertTrue(restarted.submitted)
            with self.assertRaises(state.Refused):
                restarted.submit()
            with self.assertRaises(state.Refused):
                restarted.run()
            self.assertEqual(len(client.calls), 1)

    def test_submission_refused_if_not_improved_and_skill_quarantine_logs_no(self):
        cases = make_track_cases(40)
        with tempfile.TemporaryDirectory() as tmp:
            client = FakeClient(response=track_receipt("track-9", accepted=True))
            executor = FakeExecutor({START_TRACK: lambda x: x, REGRESSED_TRACK: lambda x: -1})
            p = proposer.Proposer(
                tmp, "track", "track-9", cases, START_TRACK, executor, proposer.ScriptedBackend([REGRESSED_TRACK]), rounds=1, client=client
            )
            status = p.run()
            self.assertFalse(status["improved_on_check"])
            with self.assertRaises(state.Refused) as ctx:
                p.submit()
            self.assertEqual(ctx.exception.status, 409)
            self.assertEqual(client.calls, [])

        scases = make_skill_cases(40)
        with tempfile.TemporaryDirectory() as tmp:
            client = FakeClient(response=skill_receipt("skill-9", decision="quarantine"))
            executor = FakeExecutor({
                START_SKILL: lambda s: s,
                BETTER_SKILL: lambda s: s.strip().lower(),
            })
            p = proposer.Proposer(
                tmp, "skill", "skill-9", scases, START_SKILL, executor, proposer.ScriptedBackend([BETTER_SKILL]), rounds=1, client=client
            )
            p.run()
            self.assertEqual(p.submit(), {"submitted": True, "answer": "no"})
            self.assertEqual(client.calls[0][0], "/api/v1/skills/skill-9/proposals")
            log_text = pathlib.Path(tmp, "log.jsonl").read_text(encoding="utf-8")
            self.assertNotIn("quarantine", log_text)

    def test_bad_proposal_response_shape_is_rejected(self):
        good = track_receipt("track-1", accepted=True)
        bad_shapes = [
            {**good, "track_id": "other"},
            {**good, "accepted": "yes"},
            {**good, "proposals_left": -1},
            {k: v for k, v in good.items() if k != "veriloop_receipt"},
            [],
        ]
        for bad in bad_shapes:
            with self.assertRaises(state.Refused):
                proposer.verify_proposal_response("track", "track-1", bad)

        sg = skill_receipt("skill-1", decision="accept")
        for bad in (
            {**sg, "decision": "maybe"},
            {**sg, "accepted": False},
            {k: v for k, v in sg.items() if k != "caduceus_receipt"},
        ):
            with self.assertRaises(state.Refused):
                proposer.verify_proposal_response("skill", "skill-1", bad)


class LogAndRestartTests(unittest.TestCase):
    def test_log_tamper_detected_and_torn_line_recovered(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, "log.jsonl")
            secret = "pn_live_mysecretvalue12345"
            log = state.Log(path, secret=secret)
            with self.assertRaises(state.Refused):
                log.append({"type": "bad", "msg": secret})
            log.append({"type": "a", "value": 1})
            log.append({"type": "b", "value": 2})
            good = path.read_text(encoding="utf-8")

            path.write_text(good + '{"torn', encoding="utf-8")
            recovered = state.Log(path)
            self.assertEqual(len(recovered.events), 2)
            self.assertEqual(path.read_text(encoding="utf-8"), good)

            path.write_text(good.replace('"value":1', '"value":9'), encoding="utf-8")
            with self.assertRaises(ValueError):
                state.Log(path)

            lines = good.splitlines()
            path.write_text("\n".join([lines[1], lines[0]]) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                state.Log(path)

            path.write_text('{"only":"bad"}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                state.Log(path)

    def test_restart_resumes_and_reopens_issue(self):
        cases = (
            [{"input": [i], "expected": [i * 2]} for i in range(1, 51)]
            + [{"input": [100 + i], "expected": [100 + i, 100 + i]} for i in range(1, 51)]
        )
        learn, _ = proposer.split_cases(cases)
        group_a_sample = next(c["input"][0] for c in learn if c["input"][0] <= 50)
        start = "def solve(x):\n    a = x\n    return [a[0]] if a[0] <= 50 else []\n"
        partial = "def solve(x):\n    a = x\n    return [a[0] * 2] if a[0] <= 50 else []\n"
        reopen_prog = "def solve(x):\n    a = x\n    return [a[0] * 2] if a[0] <= 50 else [a[0], a[0]]\n"
        with tempfile.TemporaryDirectory() as tmp:
            executor = FakeExecutor({
                start: lambda x: [x[0]] if x[0] <= 50 else [],
                partial: lambda x: [x[0] * 2] if x[0] <= 50 else [],
                reopen_prog: lambda x: [x[0]] if x[0] == group_a_sample else ([x[0] * 2] if x[0] <= 50 else [x[0], x[0]]),
            })
            p1 = proposer.Proposer(
                tmp, "track", "track-r", cases, start, executor, proposer.ScriptedBackend([partial]), rounds=2
            )
            p1._run_round(1)
            self.assertEqual(p1.rounds_done, 1)
            self.assertEqual(p1.issues.issues["wrong:mismatch"]["status"], "resolved")
            self.assertEqual(p1.issues.issues["wrong:empty"]["status"], "open")

            p2 = proposer.Proposer(
                tmp, "track", "track-r", cases, start, executor, proposer.ScriptedBackend([reopen_prog]), rounds=2
            )
            self.assertEqual(p2.rounds_done, 1)
            self.assertEqual(p2.current_digest, state.ast_digest(partial, "solve"))
            self.assertEqual(p2.issues.issues["wrong:mismatch"]["status"], "resolved")

            s2 = p2.run()
            self.assertEqual(s2["rounds_done"], 2)
            self.assertEqual(s2["current_digest"], state.ast_digest(reopen_prog, "solve"))
            self.assertEqual(p2.issues.issues["wrong:mismatch"]["status"], "reopened")
            self.assertEqual(p2.issues.issues["wrong:mismatch"]["reopen_count"], 1)

            with self.assertRaises(state.Refused):
                proposer.Proposer(
                    tmp, "track", "track-r", make_track_cases(61), start, executor, proposer.ScriptedBackend([]), rounds=2
                )

    def test_backend_infra_error_stops_without_burning_round_and_resumes(self):
        cases = make_track_cases(40)
        with tempfile.TemporaryDirectory() as tmp:
            executor = FakeExecutor({START_TRACK: lambda x: x, BETTER_TRACK: lambda x: x * 2})
            bad_backend = proposer.CommandBackend([sys.executable, "-c", "import sys; sys.exit(2)"], timeout=5)
            p1 = proposer.Proposer(tmp, "track", "track-i", cases, START_TRACK, executor, bad_backend, rounds=2)
            with self.assertRaises(state.BackendInfraError):
                p1.run()
            self.assertEqual(p1.rounds_done, 0)
            log_text = (pathlib.Path(tmp, "log.jsonl")).read_text(encoding="utf-8")
            self.assertIn('"type":"backend_error"', log_text)

            p2 = proposer.Proposer(
                tmp, "track", "track-i", cases, START_TRACK, executor, proposer.ScriptedBackend(["not python", BETTER_TRACK]), rounds=2
            )
            s2 = p2.run()
            self.assertEqual(s2["rounds_done"], 2)
            self.assertEqual(s2["current_digest"], state.ast_digest(BETTER_TRACK, "solve"))


class HostileAndSafetyTests(unittest.TestCase):
    def test_hostile_backend_outputs_are_rejected(self):
        hostile = [
            "",
            "   ",
            "def solve(x):\n    return x\n\x00",
            "def solve(:\n",
            "def other(x):\n    return x\n",
            "def solve():\n    return 1\n",
            "def solve(x, y):\n    return x + y\n",
            "def solve(x, *, y):\n    return x\n",
            "async def solve(x):\n    return x\n",
            "def solve(x):\n    return 1\ndef solve(x):\n    return 2\n",
            "def solve(x):\n    return 1\nsolve = lambda x: 2\n",
            "```python\ndef solve(x):\n    return x\n```",
            "def solve(x):\n    return " + ("[" * 80) + "x" + ("]" * 80),
            "def solve(x):\n    return '" + ("a" * state.MAX_CODE) + "'",
        ]
        for bad in hostile:
            with self.assertRaises(state.Refused, msg=repr(bad[:60])):
                state.validate_program(bad, "solve")
        with self.assertRaises(state.Refused):
            state.validate_program("def solve(x):\n    return x\n", "run")

    def test_single_python_fence_accepted_and_extras_refused(self):
        fenced = "```python\ndef solve(x):\n    return x * 2\n```\n"
        self.assertEqual(state.extract_program(fenced, "solve"), "def solve(x):\n    return x * 2\n")
        self.assertEqual(state.extract_program("  \n" + fenced + "\n", "solve"), "def solve(x):\n    return x * 2\n")
        for bad in (
            "Here you go:\n" + fenced,
            fenced + "Done!",
            fenced + fenced,
            "```\ndef solve(x):\n    return x * 2\n```",
            "```python\ndef solve(x):\n    return x * 2\n",
        ):
            with self.assertRaises(state.Refused, msg=repr(bad[:60])):
                state.extract_program(bad, "solve")

        cases = make_track_cases(40)
        with tempfile.TemporaryDirectory() as tmp:
            executor = FakeExecutor({START_TRACK: lambda x: x, BETTER_TRACK: lambda x: x * 2})
            backend = proposer.ScriptedBackend([f"```python\n{BETTER_TRACK}```\n"])
            p = proposer.Proposer(tmp, "track", "track-f", cases, START_TRACK, executor, backend, rounds=1)
            s = p.run()
            self.assertEqual(s["current_digest"], state.ast_digest(BETTER_TRACK, "solve"))

    def test_command_backend_timeout_cap_exit_and_env(self):
        secret_env = "PROPOSER_TEST_PANTHEON_KEY"
        other_env = "PROPOSER_TEST_UNRELATED"
        allowed_env = "PROPOSER_TEST_EXTRA"
        with mock.patch.dict(os.environ, {secret_env: "top-secret-token", other_env: "leak-me", allowed_env: "ok-val"}):
            ok = proposer.CommandBackend(
                [
                    sys.executable,
                    "-c",
                    f"import json, os, sys; sys.stdin.read(); print(json.dumps({{k: os.environ.get(k) for k in ({secret_env!r}, {other_env!r}, {allowed_env!r})}}))",
                ],
                timeout=5,
                strip_env_keys=(secret_env,),
                extra_env_keys=(allowed_env,),
            )
            seen = json.loads(ok.propose("{}"))
            self.assertIsNone(seen[secret_env])
            self.assertIsNone(seen[other_env])
            self.assertEqual(seen[allowed_env], "ok-val")

            with self.assertRaises(state.Refused):
                proposer.CommandBackend(
                    [sys.executable, "-c", "pass"],
                    strip_env_keys=(secret_env,),
                    extra_env_keys=(secret_env,),
                )

        parsed = proposer.build_parser().parse_args([
            "--kind", "track", "--id", "t1", "--practice", "p.json", "--program", "s.py", "--state-dir", "d",
            "--backend-env", "A", "--backend-env", "B", "--about", "desc",
        ])
        self.assertEqual(parsed.backend_env, ["A", "B"])
        self.assertEqual(parsed.about, "desc")

        missing = proposer.CommandBackend(["/nonexistent-proposer-binary-xyz"], timeout=5)
        with self.assertRaises(state.BackendInfraError):
            missing.propose("{}")

        slow = proposer.CommandBackend([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2)
        with self.assertRaises(state.BackendInfraError):
            slow.propose("{}")

        big = proposer.CommandBackend([sys.executable, "-c", "import sys; sys.stdout.write('a' * 20000)"], timeout=5, max_output_bytes=1024)
        with self.assertRaises(state.Refused) as ctx_big:
            big.propose("{}")
        self.assertNotIsInstance(ctx_big.exception, state.BackendInfraError)

        fail = proposer.CommandBackend([sys.executable, "-c", "import sys; sys.exit(3)"], timeout=5)
        with self.assertRaises(state.BackendInfraError):
            fail.propose("{}")

        bad_utf8 = proposer.CommandBackend([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\xff\\xfe')"], timeout=5)
        with self.assertRaises(state.Refused) as ctx_utf8:
            bad_utf8.propose("{}")
        self.assertNotIsInstance(ctx_utf8.exception, state.BackendInfraError)

        with self.assertRaises(state.Refused):
            proposer.CommandBackend("python3 -c pass")

    def test_url_and_path_restrictions(self):
        self.assertEqual(proposer.validate_base_url("https://api.pantheon.shaan4d.xyz/"), "https://api.pantheon.shaan4d.xyz")
        self.assertEqual(proposer.validate_base_url("http://127.0.0.1:8080"), "http://127.0.0.1:8080")
        self.assertEqual(proposer.validate_base_url("http://localhost:8080/"), "http://localhost:8080")
        for bad in (
            "http://api.pantheon.shaan4d.xyz",
            "http://127.0.0.1.evil.test:8080",
            "http://10.0.0.1:8080",
            "ftp://localhost:8080",
            "https://user:pass@example.com",
            "https://example.com?x=1",
            "http://localhost:8080#frag",
        ):
            with self.assertRaises(state.Refused, msg=bad):
                proposer.validate_base_url(bad)

        client = proposer.PantheonClient("http://127.0.0.1:1", "pn_live_key")
        for bad_path in (
            "/api/v1/tracks/track-1/record",
            "/api/v1/skills/skill-1/record",
            "/api/v1/tracks/track-1/../track-1/record",
            "/api/v1/other",
        ):
            with self.assertRaises(state.Refused, msg=bad_path) as ctx:
                client.post(bad_path, {})
            self.assertEqual(ctx.exception.status, 403)

    def test_pantheon_executor_batches_parses_and_masks(self):
        def fake_action(_path, body):
            code = body["code"]
            marker = "print('"
            idx = code.rfind(marker) + len(marker)
            tag = code[idx : idx + 16]
            items = json.loads(body["stdin"])
            out = [{"ok": True, "value": x * 2} for x in items]
            return {
                "exit_code": 0,
                "timed_out": False,
                "stdout": f"noise\n{tag}:{json.dumps(out)}\n",
                "stderr": "",
                "masked": {"input": 0, "output": 0},
            }

        client = FakeClient(action_response=fake_action)
        executor = proposer.PantheonExecutor(client)
        res = executor.run_batch("solve", START_TRACK, [1, 2, 3])
        self.assertEqual(len(client.calls), 1)
        self.assertEqual([r["value"] for r in res], [2, 4, 6])

        masked_client = FakeClient(action_response={
            "exit_code": 0, "timed_out": False, "stdout": "", "stderr": "",
            "masked": {"input": 0, "output": 1},
        })
        with self.assertRaises(state.Refused):
            proposer.PantheonExecutor(masked_client).run_batch("solve", START_TRACK, [1])

        spoof_client = FakeClient(action_response={
            "exit_code": 0, "timed_out": False, "stdout": '[{"ok": true, "value": 999}]\n', "stderr": "",
            "masked": {"input": 0, "output": 0},
        })
        spoof_res = proposer.PantheonExecutor(spoof_client).run_batch("solve", START_TRACK, [1])
        self.assertFalse(spoof_res[0]["ok"])
        self.assertEqual(spoof_res[0]["error"], "bad_output")

        retry_state = {"count": 0}

        def retry_once(path, body):
            retry_state["count"] += 1
            if retry_state["count"] == 1:
                raise state.Refused(429, "busy")
            return fake_action(path, body)

        retry_client = FakeClient(action_response=retry_once)
        with mock.patch("proposer.time.sleep"):
            retried = proposer.PantheonExecutor(retry_client).run_batch("solve", START_TRACK, [5])
        self.assertEqual(retry_state["count"], 2)
        self.assertEqual(retried[0]["value"], 10)


class CommitRevealTests(unittest.TestCase):
    def test_blocks_early_reveal_and_requires_all_four_roles(self):
        cr = commit_reveal.CommitRevealRound(1)
        sealed = {
            role: commit_reveal.seal_proposal(1, role, {"candidate": f"code-{role}"})
            for role in commit_reveal.ROLES
        }
        for role in ("improve", "alien_tech", "falsify"):
            commit_rec, _ = sealed[role]
            cr.commit(role, commit_rec["commitment"], round_num=1)

        self.assertFalse(cr.all_committed())
        self.assertEqual(cr.missing_commits(), ("fresh_start",))

        _, rev_improve = sealed["improve"]
        with self.assertRaises(state.Refused) as early_rev:
            cr.reveal("improve", rev_improve["nonce"], rev_improve["payload"], round_num=1)
        self.assertEqual(early_rev.exception.status, 409)
        self.assertIn("fresh_start", str(early_rev.exception))

        with self.assertRaises(state.Refused) as early_syn:
            cr.synthesize()
        self.assertEqual(early_syn.exception.status, 409)

        with self.assertRaises(state.Refused):
            cr.commit("improve", sealed["improve"][0]["commitment"], round_num=1)

        with self.assertRaises(state.Refused):
            cr.commit("unknown_role", sealed["fresh_start"][0]["commitment"], round_num=1)

        with self.assertRaises(state.Refused):
            cr.commit("fresh_start", sealed["fresh_start"][0]["commitment"], round_num=2)

        cr.commit("fresh_start", sealed["fresh_start"][0]["commitment"], round_num=1)
        self.assertTrue(cr.all_committed())
        self.assertEqual(cr.phase, "reveal")

        with self.assertRaises(state.Refused):
            cr.commit("fresh_start", sealed["fresh_start"][0]["commitment"], round_num=1)

        for role in ("improve", "alien_tech", "falsify"):
            _, rr = sealed[role]
            cr.reveal(role, rr["nonce"], rr["payload"], round_num=1, payload_sha256=rr["payload_digest"])

        with self.assertRaises(state.Refused) as missing_rev:
            cr.synthesize()
        self.assertEqual(missing_rev.exception.status, 409)
        self.assertIn("fresh_start", str(missing_rev.exception))

        with self.assertRaises(state.Refused):
            cr.reveal("improve", rev_improve["nonce"], rev_improve["payload"], round_num=1)

        _, rr_last = sealed["fresh_start"]
        cr.reveal("fresh_start", rr_last["nonce"], rr_last["payload"], round_num=1, payload_sha256=rr_last["payload_digest"])

        revealed = cr.synthesize()
        self.assertEqual(tuple(revealed.keys()), commit_reveal.ROLES)
        for role in commit_reveal.ROLES:
            self.assertEqual(revealed[role], {"candidate": f"code-{role}"})

        with self.assertRaises(state.Refused):
            cr.synthesize()

    def test_rejects_tampered_nonce_and_payload(self):
        cr = commit_reveal.CommitRevealRound(3)
        sealed = {
            role: commit_reveal.seal_proposal(3, role, {"code": f"def solve(x): return {idx}"})
            for idx, role in enumerate(commit_reveal.ROLES)
        }
        for role in commit_reveal.ROLES:
            cr.commit(role, sealed[role][0]["commitment"], round_num=3)

        _, rev_alien = sealed["alien_tech"]
        with self.assertRaises(state.Refused) as bad_nonce:
            cr.reveal("alien_tech", rev_alien["nonce"] + "0", rev_alien["payload"], round_num=3)
        self.assertEqual(bad_nonce.exception.status, 409)

        _, rev_falsify = sealed["falsify"]
        with self.assertRaises(state.Refused) as bad_payload:
            cr.reveal("falsify", rev_falsify["nonce"], {"code": "def solve(x): return 999"}, round_num=3)
        self.assertEqual(bad_payload.exception.status, 409)

        _, rev_fresh = sealed["fresh_start"]
        with self.assertRaises(state.Refused) as bad_digest:
            cr.reveal(
                "fresh_start",
                rev_fresh["nonce"],
                rev_fresh["payload"],
                round_num=3,
                payload_sha256="0" * 64,
            )
        self.assertEqual(bad_digest.exception.status, 409)

        self.assertFalse(cr.all_revealed())

        pd = commit_reveal.payload_digest({"a": 1})
        c_a = commit_reveal.compute_commitment(1, "a|b", "cccccccc", pd)
        c_b = commit_reveal.compute_commitment(1, "a", "b|cccccccc", pd)
        self.assertNotEqual(c_a, c_b)

    def test_multi_role_proposer_commits_all_before_any_reveal_in_log(self):
        cases = make_track_cases(40)
        _, check = proposer.split_cases(cases)
        alt_bad = "def solve(x):\n    a = x\n    b = a\n    c = b + 1\n    return c\n"
        role_backends = {
            "improve": proposer.ScriptedBackend([REGRESSED_TRACK]),
            "alien_tech": proposer.ScriptedBackend([BETTER_TRACK]),
            "falsify": proposer.ScriptedBackend([alt_bad]),
            "fresh_start": proposer.ScriptedBackend([REGRESSED_TRACK]),
        }
        executor = FakeExecutor({
            START_TRACK: lambda x: x,
            REGRESSED_TRACK: lambda x: -1,
            alt_bad: lambda x: x + 1,
            BETTER_TRACK: lambda x: x * 2,
        })
        synth_seen = []

        def custom_synth(revealed):
            synth_seen.append(dict(revealed))
            return revealed["alien_tech"]["raw"]

        with tempfile.TemporaryDirectory() as tmp:
            p = proposer.Proposer(
                tmp,
                "track",
                "track-mr",
                cases,
                START_TRACK,
                executor,
                proposer.ScriptedBackend([]),
                rounds=2,
                multi_role=True,
                role_backends=role_backends,
                synthesizer_backend=custom_synth,
            )
            result = p.run()
            self.assertEqual(result["rounds_done"], 1)
            self.assertTrue(result["stopped_early"])
            self.assertTrue(result["improved_on_check"])
            self.assertEqual(result["current_digest"], state.ast_digest(BETTER_TRACK, "solve"))

            for role, backend in role_backends.items():
                self.assertEqual(len(backend.prompts), 1)
                prompt = json.loads(backend.prompts[0])
                self.assertEqual(prompt["role"], role)
                self.assertIn(f"Role: {role}.", prompt["instructions"])
                self.assertNotIn("def solve(x):\n    a = x\n    b = a\n    c = b * 2", backend.prompts[0])
                check_inputs = {item["input"] for item in check}
                prompt_inputs = {item["input"] for item in prompt.get("learn_failures", [])}
                self.assertFalse(prompt_inputs & check_inputs)

            self.assertEqual(len(synth_seen), 1)
            self.assertEqual(tuple(synth_seen[0].keys()), commit_reveal.ROLES)

            events = [json.loads(line)["event"] for line in pathlib.Path(tmp, "log.jsonl").read_text(encoding="utf-8").splitlines()]
            commit_idxs = [i for i, e in enumerate(events) if e["type"] == "commit"]
            reveal_idxs = [i for i, e in enumerate(events) if e["type"] == "reveal"]
            synth_idxs = [i for i, e in enumerate(events) if e["type"] == "synthesis"]
            self.assertEqual(len(commit_idxs), 4)
            self.assertEqual(len(reveal_idxs), 4)
            self.assertEqual(len(synth_idxs), 1)
            self.assertLess(max(commit_idxs), min(reveal_idxs))
            self.assertLess(max(reveal_idxs), synth_idxs[0])

            commits_by_role = {events[i]["role"]: events[i] for i in commit_idxs}
            reveals_by_role = {events[i]["role"]: events[i] for i in reveal_idxs}
            for role in commit_reveal.ROLES:
                expected_comm = commit_reveal.compute_commitment(
                    1,
                    role,
                    reveals_by_role[role]["nonce"],
                    reveals_by_role[role]["payload_digest"],
                )
                self.assertEqual(commits_by_role[role]["commitment"], expected_comm)


class AutophagyTests(unittest.TestCase):
    def test_autophagy_reopens_rejected_ast_after_improvement_and_keeps_immutable_history(self):
        cases = [{"input": i, "expected": i * 2} for i in range(1, 41)]
        start = "def solve(x):\n    a = x\n    return 0\n"
        cand_mid = "def solve(x):\n    a = x\n    return a * 2 if a <= 20 else 0\n"
        cand_reopen = "def solve(x):\n    a = x\n    return a * 2 if a > 20 else 0\n"

        mid_call_count = {"n": 0}

        behaviors = {
            start: lambda x: 0,
            cand_mid: lambda x: x * 2 if x <= 20 else 0,
            cand_reopen: lambda x: (x * 2 if x > 20 else x * 2) if mid_call_count["n"] > 0 else -1,
        }

        class SwitchingExecutor(proposer.Executor):
            def __init__(self):
                self.calls = []

            def run_batch(self, entry, code, inputs):
                self.calls.append((entry, code, list(inputs)))
                if code == cand_mid:
                    mid_call_count["n"] += 1
                fn = behaviors[code]
                return [{"ok": True, "value": fn(item)} for item in inputs]

        with tempfile.TemporaryDirectory() as tmp:
            executor = SwitchingExecutor()
            backend = proposer.ScriptedBackend([cand_reopen, cand_reopen, cand_mid, cand_reopen])
            p = proposer.Proposer(tmp, "track", "track-auto", cases, start, executor, backend, rounds=4, alpha=0.05)

            ctx0 = p.current_context_hash
            p._run_round(1)
            self.assertEqual(p.revision, 0)
            self.assertIn(state.ast_digest(cand_reopen, "solve"), p.rejected)
            reopen_runs_r1 = [c for c in executor.calls if c[1] == cand_reopen]
            self.assertEqual(len(reopen_runs_r1), 1)

            p._run_round(2)
            reopen_runs_r2 = [c for c in executor.calls if c[1] == cand_reopen]
            self.assertEqual(len(reopen_runs_r2), 1)
            self.assertEqual(len(p.rejected_history), 2)

            p._run_round(3)
            self.assertEqual(p.revision, 1)
            ctx1 = p.current_context_hash
            self.assertNotEqual(ctx0, ctx1)
            self.assertEqual(p.current_digest, state.ast_digest(cand_mid, "solve"))
            self.assertEqual(p.rejected, {})
            self.assertEqual(len(p.rejected_history), 2)

            p._run_round(4)
            prompt_r4 = json.loads(backend.prompts[3])
            self.assertEqual(prompt_r4["context_hash"], ctx1)
            self.assertTrue(any(item["reopenable"] and item["context_hash"] == ctx0 for item in prompt_r4["recent_rejected"]))
            reopen_runs_r4 = [c for c in executor.calls if c[1] == cand_reopen]
            self.assertGreater(len(reopen_runs_r4), len(reopen_runs_r2))
            self.assertEqual(p.current_digest, state.ast_digest(cand_reopen, "solve"))
            self.assertEqual(len(p.rejected_history), 2)

            replayed = proposer.Proposer(tmp, "track", "track-auto", cases, start, executor, proposer.ScriptedBackend([]), rounds=4, alpha=0.05)
            self.assertEqual(replayed.revision, 2)
            self.assertEqual(len(replayed.rejected_history), 2)
            self.assertEqual(replayed.rejected_history[0]["context_hash"], ctx0)
            self.assertEqual(replayed.rejected_history[0]["reason"], "rejected_on_learn")


class AntiQuitGateTests(unittest.TestCase):
    def test_antiquit_blocks_premature_stop_until_escape_roles_or_but(self):
        cases = make_track_cases(40)
        executor = FakeExecutor({
            START_TRACK: lambda x: x,
            REGRESSED_TRACK: lambda x: -1,
            BETTER_TRACK: lambda x: x * 2,
        })
        with tempfile.TemporaryDirectory() as tmp:
            p = proposer.Proposer(tmp, "track", "track-aq", cases, START_TRACK, executor, proposer.ScriptedBackend([]), rounds=5)
            with self.assertRaises(state.Refused) as ctx1:
                p.request_stop("plateau")
            self.assertEqual(ctx1.exception.status, 409)
            self.assertIn("fresh_start", str(ctx1.exception))
            self.assertIn("alien_tech", str(ctx1.exception))
            self.assertEqual(len(p.stop_refusals), 1)

            ev_fresh = {
                "type": "round",
                "round": 1,
                "issue_id": None,
                "digest": state.ast_digest(REGRESSED_TRACK, "solve"),
                "hunks": 1,
                "budget": 4,
                "variance": 0.0,
                "outcome": "rejected",
                "reason": "rejected_on_learn",
                "diff": "",
                "learn_fixed": 0,
                "learn_broken": 0,
                "context_hash": p.current_context_hash,
                "roles_attempted": ["fresh_start"],
            }
            p.log.append(ev_fresh)
            p._replay(ev_fresh)

            with self.assertRaises(state.Refused) as ctx2:
                p.request_stop("plateau", but={"hypothesis": "only half"})
            self.assertEqual(ctx2.exception.status, 409)
            self.assertIn("alien_tech", str(ctx2.exception))
            self.assertNotIn("fresh_start", str(ctx2.exception))

            ev_alien = {
                **ev_fresh,
                "round": 2,
                "roles_attempted": ["alien_tech"],
            }
            p.log.append(ev_alien)
            p._replay(ev_alien)

            accepted = p.request_stop("plateau")
            self.assertTrue(accepted["allowed"])
            self.assertTrue(p.stopped_by_gate)

        with tempfile.TemporaryDirectory() as tmp2:
            p2 = proposer.Proposer(tmp2, "track", "track-aq2", cases, START_TRACK, executor, proposer.ScriptedBackend([]), rounds=5)
            but = {"hypothesis": "current AST blocks vectorization", "next_action": "rewrite helper layout"}
            accepted_but = p2.request_stop("impossible", but=but)
            self.assertTrue(accepted_but["allowed"])
            self.assertTrue(accepted_but["has_but"])
            self.assertEqual(accepted_but["but"], but)

        with tempfile.TemporaryDirectory() as tmp3:
            p3 = proposer.Proposer(
                tmp3,
                "track",
                "track-aq3",
                cases,
                START_TRACK,
                executor,
                proposer.ScriptedBackend([]),
                rounds=4,
                multi_role=True,
                role_backends={
                    role: proposer.ScriptedBackend([json.dumps({"decision": "impossible", "reason": "stuck"})] * 4)
                    for role in commit_reveal.ROLES
                },
            )
            res = p3.run()
            self.assertEqual(res["rounds_done"], 4)
            self.assertFalse(res["stopped_by_gate"])
            self.assertEqual(len(p3.stop_refusals), 4)

        with tempfile.TemporaryDirectory() as tmp4:
            stop_with_but = json.dumps({
                "decision": "plateau",
                "reason": "local optimum",
                "but": {"hypothesis": "missing domain invariant", "next_action": "add invariant cases"},
            })
            p4 = proposer.Proposer(
                tmp4,
                "track",
                "track-aq4",
                cases,
                START_TRACK,
                executor,
                proposer.ScriptedBackend([]),
                rounds=4,
                multi_role=True,
                role_backends={role: proposer.ScriptedBackend([stop_with_but]) for role in commit_reveal.ROLES},
            )
            res4 = p4.run()
            self.assertEqual(res4["rounds_done"], 1)
            self.assertTrue(res4["stopped_by_gate"])
            self.assertEqual(res4["stop_reason"], "local optimum")

    def test_cli_flags_for_multi_role_and_commit_reveal(self):
        parser = proposer.build_parser()
        default_args = parser.parse_args([
            "--kind", "track", "--id", "t1", "--practice", "p.json", "--program", "s.py", "--state-dir", "d",
        ])
        self.assertFalse(default_args.multi_role)
        self.assertFalse(default_args.commit_reveal)
        self.assertEqual(default_args.role_cmd, [])
        self.assertIsNone(default_args.synthesizer_cmd)

        mr_args = parser.parse_args([
            "--kind", "track", "--id", "t1", "--practice", "p.json", "--program", "s.py", "--state-dir", "d",
            "--multi-role", "--commit-reveal",
            "--role-cmd", 'improve=["python3","imp.py"]',
            "--synthesizer-cmd", '["python3","synth.py"]',
        ])
        self.assertTrue(mr_args.multi_role)
        self.assertTrue(mr_args.commit_reveal)
        self.assertEqual(mr_args.role_cmd, ['improve=["python3","imp.py"]'])
        self.assertEqual(mr_args.synthesizer_cmd, '["python3","synth.py"]')


if __name__ == "__main__":
    unittest.main()
