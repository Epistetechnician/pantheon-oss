# Pantheon: The Verifiable Safety Rail for RSI Harnesses

**Sign · Redact · Gate · Verify · Commit-Reveal · Autophagy**

Autonomous and recursive self-improvement (RSI) loops can optimize real targets rapidly, as shown in deterministic kernel-optimization runs such as [Justin Wetch's Anthropic kernel challenge write-up](https://www.justinwetch.com/blog/anthropic-kernel-challenge) (simulated wide-issue VLIW tree-walk kernel reduced from a 147,734-cycle baseline to 854 cycles).

Raw optimization speed alone breaks down once an agent loop touches production skills, shared memory, external APIs, or live credentials. Pantheon wraps autonomous research harnesses in fail-closed cryptographic, statistical, and isolation rails so every kept improvement is provable and every rejected attempt remains auditable evidence.

## Unconstrained RSI Loop vs. Pantheon-Railed RSI Loop

| Failure Mode | Unconstrained Deterministic Loop | Pantheon Safety Rail |
| :--- | :--- | :--- |
| Metric overfitting (Goodhart) | Keeps patches that win on noisy or search-set scores | Anytime Empirical-Bernstein + MDL `e`-process on held-out observations (`crates/pantheon-crypto/src/eprocess.rs`) |
| Permanent dead-end pruning | "Failed once" turns into "never retry" even after upstream wins shift the bottleneck | **Autophagy**: immutable append-only history, with active duplicate-failure blocking scoped to `context_hash` (`services/mallorn/claims.py`, `services/proposer/state.py`) |
| Correlated multi-role groupthink | Coordinator reads early drafts and anchors all agents to the first idea | **Commit-Reveal**: fail-closed 4-role rounds (`improve`, `alien_tech`, `falsify`, `fresh_start`) that refuse reveal/synthesis until all roles commit (`services/proposer/commit_reveal.py`, `crates/pantheon-node/src/rooms.rs`) |
| Premature plateau quitting | Loop declares a task "impossible" after local edits stall | Anti-quit gate refuses early stop while budget remains until both `fresh_start` and `alien_tech` have run since the last improvement (or an explicit alternate hypothesis is recorded) |
| Secret leakage & prompt injection | Prompts, tool args, or logs carry raw tokens or tainted instructions | Local secret redaction & injection screening before egress or logging (`crates/pantheon-crypto/src/firewall.rs`, `POST /api/v1/firewall/inspect`, `pantheon-cli proxy`) |
| Unsandboxed candidate execution | Generated code executes in-process alongside signing keys | Isolated **Abzu** execution host (`infra/abzu-host/`), reached only over one-way `wg-abzu` via `abzu-link.socket`, holding zero Pantheon signing keys |
| Unverified heuristic reuse | Learned strategies propagate as unsigned prompts with no held-out proof | Signed heuristic artifacts (`crates/pantheon-crypto/src/heuristics.rs`) promoted **only** when signature, metadata/`context_hash`, and `e`-process holdout checks pass |
| Mutable / cherry-picked logs | Runs keep only winning diffs; failed attempts disappear | Append-only hash-chained logs, Merkle checkpoints, offline verification (`pantheon-cli verify-history`), and RFC 3161 TSA timestamps (`digicert`, `globalsign`, `sslcom`, min 2) |

## The Six Core Verbs

1. **Sign** — Hybrid `Ed25519` + optional `FIPS 205 SLH-DSA-SHA2-128f` signatures over every receipt, checkpoint, and heuristic artifact (`crates/pantheon-crypto/src/signing.rs`). `pantheon-cli proxy` generates a `0600` local keypair automatically with zero network dependency.
2. **Redact** — Mask secrets and screen prompt-injection signals locally before arguments or outputs leave the host (`crates/pantheon-crypto/src/firewall.rs`, `web/src/lib/firewall.ts`).
3. **Gate** — Fail-closed admission before changes stick:
   - Statistical anti-Goodhart admission (`crates/pantheon-crypto/src/eprocess.rs`: `evaluate_candidate`).
   - RBAC-scoped API keys (`pn_live_...`) and skill admission (`crates/pantheon-node/src/skills.rs`, `POST /api/v1/verify`).
   - Anti-quit gate preventing premature plateau exits before orthogonal basin-escaping roles run (`services/proposer/`).
4. **Verify** — Zero-trust offline verification via `pantheon-cli verify-history`, `scripts/verify_transparency.py`, and RFC 3161 TSA-stamped lake checkpoints (`crates/pantheon-node/src/lake.rs`).
5. **Commit-Reveal** — Orthogonal 4-role rounds (`improve`, `alien_tech`, `falsify`, `fresh_start`) where no role's plaintext proposal is revealed or synthesized until every required role commits:
   - **Proposer (SHA-256 canonical JSON array):** `["proposer.commit.v1", round_num, role, nonce, payload_sha256]` (`services/proposer/commit_reveal.py`, part of `v1.1.0` RSI release).
   - **Node Rooms (BLAKE3 length-prefixed):** domain `pantheon.room-commit.v1` over `(room_id, round_id, role, nonce, content)` exposed via:
     - `POST /api/v1/rooms/{room_id}/rounds`
     - `POST /api/v1/rooms/{room_id}/rounds/{round_id}/commit`
     - `POST /api/v1/rooms/{room_id}/rounds/{round_id}/reveal`
     - `GET /api/v1/rooms/{room_id}/rounds/{round_id}`
6. **Autophagy** — Conditional tombstones over immutable evidence:
   - Every failed attempt stays forever in the hash-chained JSONL log.
   - Duplicate-failure blocking matches `(task, shape, context_hash)` instead of banning a candidate globally.
   - When an upstream improvement changes `context_hash`, previously rejected programs become eligible for re-test automatically while historical failures remain visible as context.

## Integration Pattern for External Harnesses (Skill RSI & MCP Agents)

### 1. Wrap MCP Tool Calls Offline-First

Put `pantheon-cli proxy` in front of any stdio JSON-RPC 2.0 MCP server so every tool call made by an autonomous loop is redacted, gated, and receipt-signed locally:

```bash
pantheon-cli proxy \
  --allow-tool read_file \
  --allow-tool run_tests \
  --fail-closed-policy \
  -- node ./your-harness-mcp-server.js
```

Verify the full run log offline when the loop exits:

```bash
pantheon-cli verify-history \
  ~/.config/pantheon/proxy-ledger.jsonl \
  --signer ~/.config/pantheon/local-key.pub.json
```

### 2. Gate Multi-Role RSI Rounds Through Rooms & `e`-Process

For a research harness running parallel candidate generators (`improve`, `alien_tech`, `falsify`, `fresh_start`):

1. **Open a commit-reveal round** via `POST /api/v1/rooms/{room_id}/rounds` (or locally with `services/proposer/commit_reveal.py`).
2. **Execute candidates in isolation** on the dedicated Abzu host (`infra/abzu-host/`), never in-process with signing keys.
3. **Commit digests first** (`POST .../commit` with `{role, commitment_hex}` — plaintext is refused during commit phase).
4. **Reveal only after quorum** (`POST .../reveal` fails closed until every role commits; tampered nonces or payloads are rejected).
5. **Admit improvements & heuristics through the `e`-process:**
   - Score paired held-out gains via `evaluate_candidate` (`crates/pantheon-crypto/src/eprocess.rs` or `POST /api/v1/eprocess/evaluate`).
   - Admit reusable heuristics only through `admit_heuristic` (`crates/pantheon-crypto/src/heuristics.rs`), returning `Promoted`, `Rejected`, or `Quarantined`.
6. **Scope failed-attempt memory to `context_hash`:** whenever the current best baseline improves, recompute `context_hash` so previously rejected strategies re-open cleanly without deleting immutable failure evidence.
7. **Anchor & audit:** optionally pass `--notary https://api.pantheon.shaan4d.xyz` (read-only checkpoint GET; zero payloads leave the host) and verify history offline with `pantheon-cli verify-history`.

### 3. Reproducible Simulator Reference

The `v1.1.0` RSI branch set includes `services/rsi_bench/`, a pure-stdlib **independent deterministic VLIW tree-walk simulator benchmark** demonstrating 4-role commit-reveal, an autophagy flip across shifted `context_hash`, bit-exact verification, an anti-quit gate, and hash-chained offline log verification (`verify_log.py`). It is explicitly **not** Anthropic's proprietary harness score.

## Live Status & Honest Limits

| Capability | Status |
| :--- | :--- |
| Hybrid `Ed25519` + `FIPS 205` signing, firewall, `e`-process, ledger, `pantheon-cli proxy` | Live on `main` |
| Isolated Abzu execution host (`infra/abzu-host/`) | Live infra scripts; residual trust: a compromised Abzu host can still sign false Abzu results and read sent code |
| RFC 3161 TSA timestamps (`digicert`, `globalsign`, `sslcom`, min 2) | Live (`crates/pantheon-node/src/lake.rs`) |
| Conditional-tombstone autophagy, commit-reveal rooms/proposer, signed heuristics, `rsi_bench` | `v1.1.0` RSI release branches (pending merge into `main`) |
| External independent witnesses | **0 active** (see [docs/witness/README.md](witness/README.md)) |
| Independent security audit | **None yet** (`LocalDevelopmentUnreviewed` / `MachineAttestedReproduction`) |
