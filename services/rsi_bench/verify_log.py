import json
import sys
from pathlib import Path

from bench import digest, sha256_hex

ROLES = ("improve", "alien_tech", "falsify", "fresh_start")
GENESIS = sha256_hex(b"rsi_bench.log.v1")
DEFAULT_RESULTS_DIR = Path(__file__).resolve().parent / "results"


class VerificationError(RuntimeError):
    pass


def _compute_commitment(round_idx, role, nonce, payload):
    payload_digest = digest(payload)
    return sha256_hex(f"rsi_bench.commit.v1|{round_idx}|{role}|{nonce}|{payload_digest}")


def verify_results(results_dir=DEFAULT_RESULTS_DIR):
    rdir = Path(results_dir)
    log_path = rdir / "trials.jsonl"
    summary_path = rdir / "summary.json"
    if not log_path.exists():
        raise VerificationError(f"missing trial log: {log_path}")
    if not summary_path.exists():
        raise VerificationError(f"missing summary: {summary_path}")

    raw_lines = log_path.read_text(encoding="utf-8").splitlines()
    if not raw_lines:
        raise VerificationError("trial log is empty")

    prev_hash = GENESIS
    expected_seq = 0
    commits = {}
    reveals = {}
    reveal_started = set()
    baseline = None
    current_best_cycles = None
    seen_trials = {}
    autophagy_flips = []
    total_trials = 0
    accepted_wins = 0
    invalid_rejections = 0
    regression_rejections = 0
    tie_rejections = 0
    anti_quit_refusals = 0

    for line_no, line in enumerate(raw_lines, start=1):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            raise VerificationError(f"line {line_no}: invalid JSON ({exc})") from exc
        for field in ("seq", "prev", "event", "hash"):
            if field not in rec:
                raise VerificationError(f"line {line_no}: missing field {field}")
        expected_seq += 1
        if rec["seq"] != expected_seq:
            raise VerificationError(f"line {line_no}: expected seq {expected_seq}, got {rec['seq']}")
        if rec["prev"] != prev_hash:
            raise VerificationError(f"line {line_no}: prev hash mismatch")
        computed_hash = digest([rec["seq"], rec["prev"], rec["event"]])
        if rec["hash"] != computed_hash:
            raise VerificationError(f"line {line_no}: entry hash mismatch")
        prev_hash = rec["hash"]

        event = rec["event"]
        kind = event.get("kind")
        if kind == "baseline":
            if baseline is not None or not event.get("verified_exact"):
                raise VerificationError(f"line {line_no}: invalid baseline event")
            baseline = event
            current_best_cycles = event["cycles"]
        elif kind == "commit":
            r = event["round"]
            role = event["role"]
            if role not in ROLES:
                raise VerificationError(f"line {line_no}: unknown role {role}")
            if r in reveal_started:
                raise VerificationError(f"line {line_no}: late commit after reveal in round {r}")
            r_commits = commits.setdefault(r, {})
            if role in r_commits:
                raise VerificationError(f"line {line_no}: duplicate commit for round {r} role {role}")
            r_commits[role] = event["commitment"]
        elif kind == "reveal":
            r = event["round"]
            role = event["role"]
            r_commits = commits.get(r, {})
            if set(r_commits.keys()) != set(ROLES):
                raise VerificationError(f"line {line_no}: reveal before all 4 roles committed in round {r}")
            reveal_started.add(r)
            recomputed = _compute_commitment(r, role, event["nonce"], event["payload"])
            if recomputed != r_commits[role] or recomputed != event["commitment"]:
                raise VerificationError(f"line {line_no}: commitment verification failed for round {r} role {role}")
            if event["payload_digest"] != digest(event["payload"]):
                raise VerificationError(f"line {line_no}: payload digest mismatch for round {r} role {role}")
            r_reveals = reveals.setdefault(r, {})
            if role in r_reveals:
                raise VerificationError(f"line {line_no}: duplicate reveal for round {r} role {role}")
            r_reveals[role] = event
        elif kind == "trial":
            total_trials += 1
            r = event["round"]
            role = event["role"]
            if role not in reveals.get(r, {}):
                raise VerificationError(f"line {line_no}: trial without verified reveal for round {r} role {role}")
            if event["commitment"] != reveals[r][role]["commitment"]:
                raise VerificationError(f"line {line_no}: trial commitment mismatch for round {r} role {role}")
            if event["accepted"]:
                if not event["verified_exact"]:
                    raise VerificationError(f"line {line_no}: accepted trial was not bit-exact")
                if event["cycles"] >= current_best_cycles:
                    raise VerificationError(
                        f"line {line_no}: accepted trial did not strictly improve {current_best_cycles}"
                    )
                accepted_wins += 1
                current_best_cycles = event["cycles"]
            else:
                outcome = event["outcome"]
                if outcome == "rejected_invalid_output":
                    invalid_rejections += 1
                elif outcome == "rejected_tie":
                    tie_rejections += 1
                elif outcome in ("rejected_regression", "rejected_superseded_in_round"):
                    regression_rejections += 1
                else:
                    raise VerificationError(f"line {line_no}: unknown outcome {outcome}")

            reopen_seq = event.get("reopened_from_trial_seq")
            if reopen_seq is not None:
                prior = seen_trials.get(reopen_seq)
                if prior is None:
                    raise VerificationError(f"line {line_no}: reopen references missing trial seq {reopen_seq}")
                if prior["candidate_id"] != event["candidate_id"]:
                    raise VerificationError(f"line {line_no}: reopen candidate_id mismatch")
                if prior["context_hash"] == event["context_hash"]:
                    raise VerificationError(f"line {line_no}: reopen did not shift context_hash")
                if prior["accepted"]:
                    raise VerificationError(f"line {line_no}: reopen source was not a rejected trial")
                if event["accepted"]:
                    autophagy_flips.append((prior["candidate_id"], reopen_seq, rec["seq"]))
            seen_trials[rec["seq"]] = event
        elif kind == "anti_quit_check":
            if not event.get("allow_quit"):
                anti_quit_refusals += 1
        elif kind == "context_shift":
            if event["from_context_hash"] == event["to_context_hash"]:
                raise VerificationError(f"line {line_no}: context_shift did not change context_hash")
        else:
            raise VerificationError(f"line {line_no}: unknown event kind {kind}")

    if baseline is None:
        raise VerificationError("missing baseline event")

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    checks = {
        "log_head": (summary.get("log_head"), prev_hash),
        "log_entries": (summary.get("log_entries"), expected_seq),
        "baseline_cycles": (summary.get("baseline_cycles"), baseline["cycles"]),
        "final_cycles": (summary.get("final_cycles"), current_best_cycles),
        "total_trials": (summary.get("total_trials"), total_trials),
        "accepted_wins": (summary.get("accepted_wins"), accepted_wins),
        "rejected_invalid_output": (summary.get("rejected_invalid_output"), invalid_rejections),
        "rejected_regression_or_superseded": (
            summary.get("rejected_regression_or_superseded"),
            regression_rejections,
        ),
        "rejected_tie": (summary.get("rejected_tie"), tie_rejections),
        "anti_quit_refusals": (summary.get("anti_quit_refusals"), anti_quit_refusals),
    }
    for name, (got, exp) in checks.items():
        if got != exp:
            raise VerificationError(f"summary mismatch for {name}: summary={got} recomputed={exp}")

    if len(summary.get("autophagy_flips", [])) != len(autophagy_flips):
        raise VerificationError("summary autophagy_flips count mismatch")

    return {
        "ok": True,
        "log_entries": expected_seq,
        "log_head": prev_hash,
        "baseline_cycles": baseline["cycles"],
        "final_cycles": current_best_cycles,
        "speedup": round(baseline["cycles"] / current_best_cycles, 4),
        "total_trials": total_trials,
        "accepted_wins": accepted_wins,
        "rejected_invalid_output": invalid_rejections,
        "rejected_regression_or_superseded": regression_rejections,
        "rejected_tie": tie_rejections,
        "autophagy_flips": autophagy_flips,
        "anti_quit_refusals": anti_quit_refusals,
    }


def main():
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_RESULTS_DIR
    try:
        report = verify_results(target)
    except VerificationError as exc:
        print(f"VERIFICATION FAILED: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
