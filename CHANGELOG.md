# Changelog

## 1.2.0

- `pantheon-crypto`: added `heuristics` (`HeuristicArtifact`, `HeuristicDecision`, `admit_heuristic`) for hybrid-signed reusable heuristics admitted only via anytime `e`-process lift on held-out evidence.
- `services/mallorn/claims.py`: added conditional-tombstone autophagy (`context_hash`-scoped blocking over immutable append-only `Log`/`Ontology.entries` plus `Ontology.history()`).
- `services/proposer/`: added 4 orthogonal roles (`improve`, `alien_tech`, `falsify`, `fresh_start`), fail-closed SHA-256 commit-reveal (`commit_reveal.py`), autophagy AST re-opening (`state.py`), and anti-quit homeostasis gate.
- `services/rsi_bench/`: added independent pure-stdlib 256-path deterministic VLIW tree-walk simulator benchmark (`106,573 -> 1,852` cycles, `57.5448x`), autophagy flip (`alu_stage5_offload`), 80-entry hash-chained log, and offline verifier `verify_log.py`.
- `docs/rsi-safety-rail.md` and `infra/ci/`: zero-lore RSI safety-rail guide and loopback-only hardened Woodpecker CI config.

## 1.1.0

- `pantheon-cli proxy`: offline-first stdio MCP proxy wrapping any downstream MCP server with secret redaction, allowlist/denylist and `--fail-closed-policy` controls, and chained Ed25519 + SLH-DSA-SHA2-128f JSONL receipts. Optional read-only `--notary` support is available with `--features notary`.
- `pantheon-cli verify-history`: offline verification for JSONL proxy receipt logs and history bundles, including RFC 9162 Merkle consistency proofs.
- `pantheon-crypto`: added `inclusion` (RFC 9162 leaf/inclusion proof verification) and `merkle` (append-only tree and consistency proof verification), plus `mask_in_place`, `injection_signals`, and `CustodyLedger::verify_entries`.
- `spec/`: added the zero-lore receipt wire spec (`RECEIPT_WIRE_SPEC.md`), MCP/A2A/OTel GenAI adapters, 24 conformance vectors (7 positive, 17 negative), and stdlib verifier `spec/verify_vector.py`.
- `docs/mcp-wedge-quickstart.md`: offline-first quickstart for `pantheon-cli proxy` and `verify-history`.

## 1.0.0

First stable release.

- `pantheon-cli`: sign, verify, mask, gate, pre-tool hook and MCP server.
- `pantheon-node`: self-hosted HTTP service with signed receipts, a hash-chained ledger and scoped keys.
- `pantheon-crypto`: the library behind both.
