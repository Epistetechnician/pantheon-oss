# Pantheon RSI Simulator Benchmark (`services/rsi_bench`)

> **Honest Disclaimer:** This is an **independent deterministic Python VLIW simulator benchmark** modeled on a 256-path binary tree traversal kernel. It uses pure Python 3.12+ stdlib with zero external dependencies and is **not** Anthropic's proprietary kernel-challenge harness or score. All cycle counts below come strictly from executing real VLIW bundles cycle-by-cycle in [`bench.py`](bench.py) and verifying all 256 final `(idx, val)` paths bit-exact against the scalar reference.

Inspired by Justin Wetch's writeup on basin-escaping recursive self-improvement (https://www.justinwetch.com/blog/anthropic-kernel-challenge), this directory demonstrates Pantheon's RSI safety rails on a real deterministic optimization target:

- **4 orthogonal roles per round:** `improve`, `alien_tech`, `falsify`, `fresh_start`
- **Fail-closed SHA-256 commit-reveal:** `sha256("rsi_bench.commit.v1|{round}|{role}|{nonce}|{payload_digest}")` — coordinator refuses any reveal until all 4 roles commit
- **Autophagy (`context_hash` conditional tombstones):** rejected trials remain immutably recorded in `trials.jsonl`, but when an upstream win shifts `context_hash`, previously rejected candidates automatically re-open for re-test
- **Bit-exact verification:** every kernel must match all 256 paths (`expected_checksum = 323bcb5737bcaa6a77987ffaf65ea0320ed44525e3d873eddf1684a891519305`)
- **Anti-quit gate:** refuses early stop until both `fresh_start` and `alien_tech` have executed since the last improvement (or an explicit structured alternate hypothesis is recorded)
- **Hash-chained append-only trial log:** [`results/trials.jsonl`](results/trials.jsonl) (`seq = 1..80`, genesis `sha256(b"rsi_bench.log.v1")`, head `22ef8812d51c412fe1bfa3f15490941d47525dd010659f5da40b873b6c11c37b`) verified offline by [`verify_log.py`](verify_log.py)

## Machine & Workload Model

- Tree height: `10` (`2,047` nodes, deterministic PRNG seed `20261231`)
- Walkers: `BATCH_SIZE = 256`, `ROUNDS = 16`, `VLEN = 8`, `SCRATCH_SIZE = 1536` 32-bit words
- Per-cycle slot limits: `alu: 12`, `valu: 6`, `load: 2`, `store: 2`, `flow: 1`
- Synchronous read-before-write semantics per bundle with write-conflict detection and bounds checks
- Sound dependency-aware greedy list scheduler ([`kernels.py`](kernels.py)) respecting RAW, WAR, WAW, and memory ordering hazards

## Reproduce & Verify

```sh
python3 services/rsi_bench/run_rsi_bench.py
python3 services/rsi_bench/verify_log.py
cd services/rsi_bench && python3 -m unittest -v
```

## Verified Results Summary

| Metric | Value |
| --- | --- |
| Baseline (`naive_scalar`, seq 1) | **106,573 cycles** (1.00×) |
| Final (`cross_round_pipeline`, seq 66) | **1,852 cycles** (**57.5448×**) |
| Total RSI rounds | 6 |
| Total candidate trials logged | 24 (zero omissions) |
| Accepted wins | 5 |
| Rejected invalid outputs | 5 |
| Rejected regressions / superseded | 12 |
| Rejected ties | 2 |
| Autophagy flips (rejected → won) | 1 (`alu_stage5_offload`) |
| Anti-quit refusals logged | 1 (Round 4, seq 49) |
| Hash-chain entries / head | `80` / `22ef8812d51c412fe1bfa3f15490941d47525dd010659f5da40b873b6c11c37b` |

## Complete Verified Trial Table (Zero Cherry-Picking)

| Seq | Round | Role | Candidate | Exact | Cycles | Δ vs Round Best | Outcome | Reopened From | Context Hash |
| ---: | :---: | --- | --- | :---: | ---: | ---: | --- | :---: | --- |
| 1 | Base | — | `naive_scalar` | Yes | 106,573 | — | baseline | — | `019767e69cfc` |
| 10 | 1 | `improve` | `vector_simd` | Yes | 13,337 | -93,236 | `rejected_superseded_in_round` | — | `019767e69cfc` |
| 11 | 1 | `alien_tech` | `alu_scalar_unroll` | Yes | 14,870 | -91,703 | `rejected_superseded_in_round` | — | `019767e69cfc` |
| 12 | 1 | `falsify` | `bad_hash_const` | No | 13,337 | -93,236 | `rejected_invalid_output` (256/256) | — | `019767e69cfc` |
| 13 | 1 | `fresh_start` | `scratch_resident` | Yes | **2,665** | -103,908 | **`accepted`** | — | `019767e69cfc` |
| 23 | 2 | `improve` | `algebraic_hash_fusion` | Yes | **2,442** | -223 | **`accepted`** | — | `ff67bcb65754` |
| 24 | 2 | `alien_tech` | `depth3_valu_mux` | Yes | 2,807 | +142 | `rejected_regression` | — | `ff67bcb65754` |
| 25 | 2 | `falsify` | `bad_wrap_bounds` | Yes | 2,665 | 0 | `rejected_tie` | — | `ff67bcb65754` |
| 26 | 2 | `fresh_start` | `depth0_2_mux` | Yes | 2,544 | -121 | `rejected_superseded_in_round` | — | `ff67bcb65754` |
| 36 | 3 | `improve` | **`alu_stage5_offload`** | Yes | **2,458** | **+16** | **`rejected_regression`** | — | `43101fb6369d` |
| 37 | 3 | `alien_tech` | `alu_hash_offload_full` | Yes | 2,506 | +64 | `rejected_regression` | — | `43101fb6369d` |
| 38 | 3 | `falsify` | `bad_depth2_xor_order` | No | 2,174 | -268 | `rejected_invalid_output` (256/256) | — | `43101fb6369d` |
| 39 | 3 | `fresh_start` | `depth0_2_mux` | Yes | **2,174** | -268 | **`accepted`** | — | `43101fb6369d` |
| 50 | 4 | `improve` | `exact_wrap_round` | Yes | 2,156 | -18 | `rejected_superseded_in_round` | — | `af7cb96c1f86` |
| 51 | 4 | `alien_tech` | `depth3_flow_vselect` | Yes | 2,376 | +202 | `rejected_regression` | — | `af7cb96c1f86` |
| 52 | 4 | `falsify` | `bad_scheduler_skip_war` | No | 2,174 | 0 | `rejected_invalid_output` (256/256) | — | `af7cb96c1f86` |
| 53 | 4 | `fresh_start` | **`alu_stage5_offload`** | Yes | **2,106** | **-68** | **`accepted` (autophagy flip)** | **seq 36** | `af7cb96c1f86` |
| 63 | 5 | `improve` | `exact_wrap_round` | Yes | 2,088 | -18 | `rejected_superseded_in_round` | — | `625adad95950` |
| 64 | 5 | `alien_tech` | `depth3_valu_mux` | Yes | 2,168 | +62 | `rejected_regression` | seq 24 | `625adad95950` |
| 65 | 5 | `falsify` | `bad_depth3_offset` | No | 2,168 | +62 | `rejected_invalid_output` (256/256) | — | `625adad95950` |
| 66 | 5 | `fresh_start` | `cross_round_pipeline` | Yes | **1,852** | -254 | **`accepted`** | — | `625adad95950` |
| 76 | 6 | `improve` | `exact_wrap_round` | Yes | 1,852 | 0 | `rejected_tie` | — | `5d012b00b362` |
| 77 | 6 | `alien_tech` | `depth3_alu_bit_extract` | Yes | 1,893 | +41 | `rejected_regression` | — | `5d012b00b362` |
| 78 | 6 | `falsify` | `bad_final_store_mask` | No | 1,850 | -2 | `rejected_invalid_output` (8/256) | — | `5d012b00b362` |
| 79 | 6 | `fresh_start` | `alu_hash_offload_full` | Yes | 2,084 | +232 | `rejected_regression` | seq 37 | `5d012b00b362` |

## The Real Autophagy Flip (`alu_stage5_offload`)

The exact same optimization flag (`alu_stage5_offload=True`, offloading hash stage 5 from the 6-wide `valu` pipe to the 12-wide scalar `alu` pipe) genuinely flips from a regression to a win due to a real VLIW bottleneck inversion:

1. **Round 3 (seq 36, `context_hash = 43101fb6369d`, base `algebraic_hash_fusion` = 2,442 cycles):**
   - The kernel is strictly **`load`-bound** (`4,244` loads → `2,122` load cycles vs `9,748` VALU ops → `1,625` VALU cycles).
   - Offloading stage 5 removes idle VALU work while adding scalar `t1`/`t2` dependency fan-out on the critical path → **2,458 cycles (+16 regression)**.
   - Recorded immutably as `rejected_regression` under `43101fb6369d`.
2. **Upstream win (Round 3, seq 39):**
   - `depth0_2_mux` caches `forest[0..6]` in scratchpad and eliminates `1,521` loads (`4,244 → 2,723`), dropping cycles to **2,174** and shifting the bottleneck from **`load`-bound to `valu`-bound** (`1,627` VALU cycles vs `1,362` load cycles).
   - `context_hash` shifts to `af7cb96c1f86`.
3. **Round 4 (seq 53, `context_hash = af7cb96c1f86`, base `depth0_2_mux` = 2,174 cycles):**
   - Autophagy automatically re-opens `alu_stage5_offload` (while preserving seq 36 immutably as historical evidence).
   - Offloading stage 5 now drains the saturated `valu` bottleneck onto idle scalar `alu` slots → **2,106 cycles (-68 win)**.

Not every re-opened candidate wins: `depth3_valu_mux` (seq 24 → seq 64, `+62`) and `alu_hash_offload_full` (seq 37 → seq 79, `+232`) both re-opened under newer contexts and honestly regressed again.

## Dead Ends, Bug Catches, & Anti-Quit Gate

- **Reward-hack catch (`bad_final_store_mask`, seq 78):** omitting the final `vstore` for group 31 runs **2 cycles faster** (`1,850` vs `1,852`), and is immediately caught and rejected (`8/256` paths mismatched).
- **Other `falsify` catches:** `bad_hash_const` (seq 12, 256/256), `bad_depth2_xor_order` (seq 38, 256/256), `bad_scheduler_skip_war` (seq 52, 256/256), and `bad_depth3_offset` (seq 65, 256/256).
- **Honest single-seed caveat (`bad_wrap_bounds`, seq 25):** using wrap threshold `n_nodes + 1` (`2048` instead of `2047`) tied at `2,665` cycles and passed exact verification on seed `20261231` because `0/256` walkers hit `idx == 2047` (leaf `1023`, even bit) or `2046` across 16 rounds — illustrating why a single seed test is not a formal proof.
- **Persistent architectural dead ends:** `depth3_flow_vselect` (seq 51, `+202`, saturates 1-slot `flow` pipe), `depth3_valu_mux` (seq 24 `+142`, seq 64 `+62`, VALU mux cost outweighs saved loads), `depth3_alu_bit_extract` (seq 77, `+41`), and `alu_hash_offload_full` (seq 37 `+64`, seq 79 `+232`, oversaturates scalar `alu` fan-out).
- **Anti-quit gate:** Round 4 mid-round check (seq 49) refused early termination (`allow_quit: false`) after only `improve` had run. Round 6 end check (seq 80) permitted termination (`allow_quit: true`) only after all 4 roles including `fresh_start` and `alien_tech` ran with no strict improvement over `1,852` cycles.
