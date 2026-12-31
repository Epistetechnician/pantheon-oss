# MCP Adapter: Receipt Envelope Mapping

Maps Pantheon v1 and v2 receipts into Model Context Protocol (MCP) JSON-RPC 2.0 `tools/call` `_meta` fields so any client can verify receipts offline without contacting a hosted service.

Current live baseline (`crates/pantheon-cli/src/main.rs`): `tools/call` returns `{ content: [{ type: "text", text: "<json>" }], isError: <bool> }`. Carrying receipt envelopes in `_meta` keeps existing `content` consumers unchanged.

## 1. `_meta` Namespace Keys

- v1 live format: `"pantheon.receipt/v1"`
- v2 deterministic format (draft): `"pantheon.receipt/v2"`

## 2. `tools/call` Response Mapping

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "result": {
    "content": [
      { "type": "text", "text": "{...tool result...}" }
    ],
    "isError": false,
    "_meta": {
      "pantheon.receipt/v1": {
        "schema": "pantheon.receipt.v1",
        "canonical_line": "pantheon.receipt.v1|0|000000...|mcp-proxy|tools/call|HashPqai|<blake3-hex>",
        "entry_hash_hex": "<blake3-hex>",
        "prev_hash_hex": "000000...",
        "seq": 0,
        "tier": "hash_pqai",
        "payload_digest_hex": "<blake3-hex>",
        "signer": {
          "algorithm": "Ed25519+SLH-DSA-SHA2-128f",
          "key_id": "<key-id>",
          "ed25519_pubkey_hex": "<64-hex>",
          "slh_dsa_pubkey_hex": "<64-hex>"
        },
        "hybrid_signature": { "...": "see RECEIPT_WIRE_SPEC.md §2.7" },
        "pq_verified": true
      }
    }
  }
}
```

For v2, place the base64-encoded RFC 8949 §4.2 deterministic CBOR bytes in `_meta["pantheon.receipt/v2"]`:

```json
{
  "_meta": {
    "pantheon.receipt/v2": {
      "encoding": "cbor-det-b64",
      "envelope_b64": "<standard-base64-of-deterministic-cbor>",
      "entry_hash_hex": "<64-hex-convenience-index>",
      "pq_verified": false
    }
  }
}
```

## 3. Request Attenuation Pass-Through

Callers passing a delegated capability grant in `tools/call` request `_meta`:

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "method": "tools/call",
  "params": {
    "name": "example_tool",
    "arguments": {},
    "_meta": {
      "pantheon.capability/v1": {
        "chain": [ { "...": "CapabilityGrant depth 0" }, { "...": "depth 1" } ]
      }
    }
  }
}
```

## 4. Offline Verification Rules for MCP Clients

1. Verify `canonical_line` UTF-8 bytes directly (v1) or decode `envelope_b64` with a strict RFC 8949 §4.2 decoder (v2) and verify `canonical_bytes`. **NEVER** re-serialize `content` or `_meta` JSON to reconstruct signed bytes.
2. Verify `BLAKE3(canonical_bytes) == entry_hash`.
3. Pin the server's `ed25519_pubkey` and `slh_dsa_pubkey` out-of-band before trusting `signer`.
4. Ignore the producer's `pq_verified` boolean; compute `pq_verified` locally as `true` **only** when the full 17,088-byte FIPS 205 `SLH-DSA-SHA2-128f` signature verifies.
5. Reject v1 receipts containing `|` in `subsystem` or `action`.
