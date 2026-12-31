# Proposer

Proposer improves a track's `solve(x)` or a skill's `run(text)` program in bounded rounds against a local practice file you own. It needs only Python 3.12 or newer and the standard library.

## How a run works

1. **Split.** Exact duplicate practice cases are removed (conflicting expected values for the same input are refused), and the remaining cases are split into a `learn` half and a `check` half by a fixed SHA-256 hash of the input only. Files or cases marked `sealed` are refused.
2. **Run.** Programs run through `POST /api/v1/actions` via `PantheonExecutor`, with inputs batched in one action (and split into chunks if needed to stay under the action size limit). Generated code is never executed in process.
3. **Propose.** `CommandBackend` runs a configured argv with no shell and a minimal environment (`PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR`, plus any repeatable `--backend-env` names, refusing the Pantheon key variable). It sends a JSON prompt with plain `instructions` and optional target description on stdin, and reads raw Python or one surrounding ```` ```python ```` fence on stdout with a timeout and byte cap. Backend start failures, timeouts, and non-zero exits stop the run without counting a round so it can be resumed. Bad programs (oversize, syntax errors, extra text outside a fence, missing or invalid `solve`/`run`) count as an invalid round.
4. **Control edits.** Edit size is counted in unified-diff hunks (`n=0`). SkillAdam tracks `V = beta2 * V + (1 - beta2) * variance` of per-case learn score changes and shrinks the hunk budget toward `min_budget` as `V` rises toward `cap`. Defaults are `beta2=0.9`, `base=4`, `min_budget=1`, and `cap=0.1`.
5. **Track issues and autophagy.** Recurring learn failures are grouped, linked to attempts and outcomes, and marked `reopened` when a resolved group recurs. All rejected attempt diffs, scores, and outcomes stay immutably in `log.jsonl` and `rejected_history`. Active duplicate-rejection AST digest blocking is conditioned on a deterministic `context_hash` derived from the current best program digest, target id, practice digest, and revision (`AutophagyTable`), so when the current program improves, previously rejected AST digests automatically become eligible for re-test while staying visible in the prompt as historical evidence (`reopenable: true`).
6. **Multi-role commit-reveal (optional).** With `--multi-role` (or `--commit-reveal`), each round runs four orthogonal roles (`improve`, `alien_tech`, `falsify`, `fresh_start`) independently as inspired by the [RSI Kit basin-escaping pattern](https://www.justinwetch.com/blog/anthropic-kernel-challenge). Each role seals its proposal with a random nonce and emits a SHA-256 commitment over canonical JSON `["proposer.commit.v1", round, role, nonce, payload_digest]` (`commit_reveal.py`). The coordinator refuses to reveal or synthesize any role output until all four roles have committed, verifies every revealed nonce and payload with constant-time comparison, and rejects missing, duplicate, late, or tampered reveals.
7. **Anti-quit gate.** While round budget remains and learn cases are not all passing, premature plateau or `impossible` termination is refused unless both `fresh_start` and `alien_tech` have been attempted since the last improvement, or an explicit structured `but` alternate hypothesis (`{"hypothesis": "...", "next_action": "..."}`) is recorded. Existing `stopped_early` behavior when 100% of learn cases already pass is preserved.
8. **Check.** The backend sees only learn-half failures and learn-derived state. At start, the proposer warns (stderr and log) if the number of failing check cases is smaller than the minimum needed for `0.5**n <= alpha / rounds`. Each candidate is screened on the learn half first: if learn `fixed - broken <= 0`, it is rejected as `rejected_on_learn` without running the check half. Otherwise it is kept only if check-half `fixed - broken > 0` and an exact one-sided sign test passes at `alpha / rounds`. Once the current program passes every learn case the run stops early, because no later candidate could pass the learn screen; the result then has `stopped_early` set to true.
9. **Submit (optional).** Submission is off by default and runs only when you pass `--submit` or `--submit-only` (or call `submit()`). At most one submission is allowed per run, only for the final program, and only if it beat the starting program on the check half. It posts to `/api/v1/tracks/{id}/proposals` or `/api/v1/skills/{id}/proposals`, verifies the response shape, and logs only `yes` or `no`. That answer is never fed back into the loop.

## Run it

Set the Pantheon key in `PANTHEON_KEY` (or the variable named by `--key-env`). The base URL must use `https`, or `http` only for `127.0.0.1` or `localhost`. The proposer never calls `/record` endpoints.

```bash
python3 services/proposer/proposer.py \
  --kind track \
  --id track-... \
  --practice practice.json \
  --program current.py \
  --state-dir ./proposer-state \
  --about "Public description of the target" \
  --rounds 5 \
  --backend-cmd '["python3", "backend.py"]'
```

Pass `--multi-role` (or `--commit-reveal`) to enable the four-role commit-reveal loop. Optional `--role-cmd 'ROLE=["cmd","arg"]'` overrides individual roles (`improve`, `alien_tech`, `falsify`, `fresh_start`), and `--synthesizer-cmd '["cmd","arg"]'` delegates Chief-of-Staff synthesis after all four roles commit and reveal.

Pass `--about-file description.txt` instead of `--about` to load the description from a file. Repeat `--backend-env NAME` to forward extra environment variables to the backend command.

Add `--submit` to submit after the run if the final program beat the starting program on the check half, or run again with `--submit-only` to submit a completed run.

The state directory holds `log.jsonl`, an append-only hash-chained JSONL log (`0600`). Re-running against the same state directory resumes where it stopped and refuses tampered logs or mismatched inputs.

## Tests

```bash
cd services/proposer && python3 -m unittest
```

`FakeExecutor` exists only in `test_proposer.py`.

## Limits

- The proposer cannot see the sealed test on Veriloop or Caduceus, so beating the local practice check half does not guarantee acceptance.
- Splitting a small practice file halves the cases available to both proposing and checking, so small gains can fail the `alpha / rounds` sign test.
- The AST normaliser skips variable renaming when a program uses classes, imports, exception handlers, `global`, `nonlocal`, `match`, or introspection calls, so equivalent variants using those constructs can get different digests.
- `CommandBackend` accepts raw Python or one surrounding ```` ```python ```` fence; prose or anything else outside the fence is refused.
- `CommandBackend` receives only `PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR`, and names passed via `--backend-env`; the Pantheon key variable is refused. Any variable you forward with `--backend-env` is visible to the backend command.
- The run log is hash-chained on local disk only; it is not externally timestamped.
