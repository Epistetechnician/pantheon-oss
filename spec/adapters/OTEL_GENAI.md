# OpenTelemetry GenAI Adapter: Span Attribute Mapping

Maps Pantheon receipt metadata onto OpenTelemetry GenAI span attributes for audit correlation and offline export.

Span attributes are **transport and indexing metadata only**. Verifiers **MUST** verify the exact signed bytes (`canonical_line` UTF-8 for v1 or `canonical_bytes` inside deterministic CBOR for v2) and **MUST NOT** reconstruct signed bytes from OTel attributes.

## 1. Span Attribute Table

| Attribute | Type | Required | Description |
| --- | --- | --- | --- |
| `gen_ai.operation.name` | string | standard | Existing OTel GenAI operation name (e.g., `execute_tool`). |
| `gen_ai.tool.name` | string | standard | Existing OTel GenAI tool name when applicable. |
| `gen_ai.tool.call.id` | string | standard | Existing OTel GenAI tool call identifier when applicable. |
| `pantheon.receipt.version` | string | yes | `"v1"` or `"v2"`. |
| `pantheon.receipt.seq` | int | yes | Zero-based receipt sequence number (`u64`). |
| `pantheon.receipt.entry_hash` | string | yes | 64 lowercase hex chars (`BLAKE3` of canonical bytes). |
| `pantheon.receipt.prev_hash` | string | yes | 64 lowercase hex chars (64 zeros for genesis). |
| `pantheon.receipt.payload_digest` | string | yes | 64 lowercase hex chars (`BLAKE3` of payload bytes). |
| `pantheon.receipt.canonical_line` | string | v1 only | Exact UTF-8 `canonical_line` bytes (never re-serialized). |
| `pantheon.receipt.envelope_cbor_b64` | string | v2 only | Standard base64 of the RFC 8949 §4.2 deterministic CBOR envelope. |
| `pantheon.receipt.alg` | string | yes | `"Ed25519+SLH-DSA-SHA2-128f"` or `"Ed25519"`. |
| `pantheon.receipt.key_id` | string | yes | Signer key identifier. |
| `pantheon.receipt.pq_verified` | bool | yes | `true` only when the collector cryptographically verified a full 17,088-byte `SLH-DSA-SHA2-128f` signature. |
| `pantheon.merkle.root` | string | optional | 64 lowercase hex chars (RFC 9162 SHA-256 Merkle root). |
| `pantheon.merkle.size` | int | optional | Tree size covered by `pantheon.merkle.root`. |
| `pantheon.capability.depth` | int | optional | `attenuation_depth` of the bound `CapabilityGrant`. |

## 2. Cardinality and Secret-Safety Rules

- Do **NOT** put raw `slh_dsa_sig_b64` (17,088 bytes) in high-cardinality metric labels; emit it only in span attributes, span events, or linked artifact storage when full offline PQ auditability is required.
- Do **NOT** emit unredacted tool payloads or secrets in span attributes; record only `pantheon.receipt.payload_digest`.
- Never treat `pantheon.receipt.pq_verified = true` from an untrusted producer as proof; downstream auditors **MUST** recompute verification from the exact envelope bytes.
- Do **NOT** emit IEEE-754 floating-point values inside v2 receipts referenced by `pantheon.receipt.envelope_cbor_b64`.
