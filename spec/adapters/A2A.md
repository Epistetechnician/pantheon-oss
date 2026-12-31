# A2A Adapter: Artifact Metadata Mapping

Maps Pantheon v1 and v2 receipts into Agent-to-Agent (A2A) `Artifact.metadata` and `Message.metadata` objects for cross-organization offline verification without visiting any hosted endpoint.

## 1. Metadata Keys

| Key | Format | Description |
| --- | --- | --- |
| `"pantheon.receipt.v1"` | JSON object | Inline v1 receipt carrying exact `canonical_line`, `entry_hash_hex`, `hybrid_signature`, and optional `checkpoint`. |
| `"pantheon.receipt.v2.cbor_b64"` | string (base64) | Raw RFC 8949 §4.2 deterministic CBOR v2 envelope encoded in standard base64. |
| `"pantheon.capability.chain"` | JSON array | Ordered `CapabilityGrant` objects from root (`depth = 0`) to leaf grant. |
| `"pantheon.history_bundle.v1"` | JSON object | Optional full or partial `pantheon.history-bundle.v1` with signed checkpoints and RFC 9162 consistency proofs. |

## 2. Example A2A Artifact

```json
{
  "artifactId": "art-001",
  "name": "tool-output",
  "parts": [
    { "kind": "text", "text": "..." }
  ],
  "metadata": {
    "pantheon.receipt.v2.cbor_b64": "<standard-base64-of-deterministic-cbor>",
    "pantheon.capability.chain": [
      {
        "grant_id": "grant-root",
        "room_id": "room-01",
        "subject": "agent-alpha",
        "max_cpu_millis": 2000,
        "max_mem_mib": 1024,
        "max_timeout_secs": 60,
        "allow_egress": false,
        "expires_epoch_s": 1900000000,
        "attenuation_depth": 0
      }
    ]
  }
}
```

## 3. Payload Binding

For an artifact whose raw body is `part_bytes`:

- Compute `BLAKE3(part_bytes)` locally and compare against `payload_digest` inside the verified receipt.
- For multi-part artifacts, define the payload digest over an explicit length-prefixed concatenation rather than re-serializing JSON.

## 4. Offline Verification Rules for Receiving Agents

1. Decode `pantheon.receipt.v2.cbor_b64` using a strict RFC 8949 §4.2 decoder (reject floats, duplicate keys, unsorted keys, non-canonical ints, indefinite lengths, trailing bytes).
2. For v1, verify the exact UTF-8 `canonical_line` bytes carried in `pantheon.receipt.v1.canonical_line`; reject `|` in `subsystem` or `action`.
3. Validate signer identity against the peer's pinned public key (`ed25519_pubkey` and `slh_dsa_pubkey`). Do not trust self-asserted `signer` fields as authentication.
4. Derive `pq_verified` strictly from verifying the full 17,088-byte `SLH-DSA-SHA2-128f` signature. Treat Ed25519-only receipts as classical-only.
5. Validate every hop of `pantheon.capability.chain` for `room_id` equality, `subject` equality, non-increasing resource/expiry limits, no `allow_egress` widening, and `attenuation_depth == prev + 1`.
