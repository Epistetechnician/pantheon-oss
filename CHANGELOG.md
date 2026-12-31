# Changelog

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
