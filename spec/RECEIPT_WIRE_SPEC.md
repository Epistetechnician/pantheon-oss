# Pantheon Receipt Wire Specification

Status: v1 is normative and matches live code at commit `dd87183`; v2 is a draft deterministic envelope.

## 1. Purpose and Scope

This document defines the exact byte formats, hash commitments, signature verification rules, and capability attenuation rules required for an independent verifier to validate Pantheon receipts offline without network access to any hosted service.

Two versions are defined:

- **v1 (live):** UTF-8 pipe-delimited `canonical_line` bytes committed with BLAKE3, aggregated in an RFC 9162 §2.1 SHA-256 Merkle tree, and signed with `Ed25519+SLH-DSA-SHA2-128f`.
- **v2 (draft):** Length-prefixed binary `canonical_bytes` with neutral domain tags, encoded in RFC 8949 §4.2 deterministic CBOR (no floats, no duplicate keys, no indefinite lengths, shortest integer encoding, sorted map keys).

Keywords `MUST`, `MUST NOT`, `SHOULD`, and `MAY` are used as specified in RFC 2119.

---

## 2. Format v1 (Live Format at `dd87183`)

Reference implementations:
- `crates/pantheon-crypto/src/receipts.rs`
- `crates/pantheon-crypto/src/assumption_ladder.rs`
- `crates/pantheon-crypto/src/signing.rs`
- `crates/pantheon-crypto/src/inclusion.rs`
- `crates/pantheon-crypto/src/multisig.rs`
- `crates/pantheon-lake/src/tree.rs`
- `crates/pantheon-node/src/anchors.rs`
- `crates/pantheon-cli/src/history.rs`

### 2.1 Critical Byte-Preservation Rule

Verifiers **MUST** hash and verify the exact UTF-8 `canonical_line` bytes carried on the wire. Verifiers **MUST NOT** re-serialize JSON or CBOR structures to reconstruct signed bytes.

### 2.2 Receipt Entry Fields (`ReceiptEntry`)

| Field | Type | Encoding | Description |
| --- | --- | --- | --- |
| `seq` | unsigned integer (`u64`) | JSON integer | Contiguous zero-based sequence number (`0, 1, 2, ...`). |
| `prev_hash_hex` | string | 64 lowercase hex chars | `entry_hash_hex` of entry `seq - 1`, or `"0"` repeated 64 times for `seq = 0`. |
| `subsystem` | string | UTF-8 | Subsystem identifier that emitted the entry. |
| `action` | string | UTF-8 | Action identifier performed by the subsystem. |
| `tier` | enum string | JSON `snake_case` | One of `"classical"`, `"lattice_pq"`, `"hash_pqai"`, `"info_theoretic_otp"`. |
| `payload_digest_hex` | string | 64 lowercase hex chars | `BLAKE3(raw_payload_bytes)` as lowercase hex. |
| `entry_hash_hex` | string | 64 lowercase hex chars | `BLAKE3(canonical_line_utf8_bytes)` as lowercase hex. |

### 2.3 Exact v1 `canonical_line` Format

```text
pantheon.receipt.v1|{seq}|{prev_hash_hex}|{subsystem}|{action}|{tier_token}|{payload_digest_hex}
```

Exact `{tier_token}` mapping (Rust `Debug` formatting in `receipts.rs`, NOT JSON `snake_case`):

| JSON `tier` value | `canonical_line` `{tier_token}` | Numeric level |
| --- | --- | --- |
| `"classical"` | `Classical` | `0` |
| `"lattice_pq"` | `LatticePq` | `1` |
| `"hash_pqai"` | `HashPqai` | `2` |
| `"info_theoretic_otp"` | `InfoTheoreticOtp` | `3` |

Example genesis entry `canonical_line`:

```text
pantheon.receipt.v1|0|0000000000000000000000000000000000000000000000000000000000000000|gateway|bootstrap|HashPqai|<64-hex-blake3>
```

#### Known v1 Delimiter Hazard

Live v1 code at `dd87183` does not reject `|` characters inside `subsystem` or `action`. Two distinct tuples `("a|b", "c")` and `("a", "b|c")` serialize to identical `canonical_line` bytes and identical `entry_hash_hex` values. Strict verifiers **MUST** reject v1 entries whose `subsystem` or `action` contains `|` (error code `delimiter_collision`). Format v2 eliminates this hazard structurally via length prefixing.

### 2.4 Chain Verification Algorithm (v1)

Given ordered entries `entries[0..N]`:

1. Set `expected_prev = "0" * 64`.
2. For each `(idx, entry)` in `enumerate(entries)`:
   - Verify `entry.seq == idx`.
   - Verify `entry.prev_hash_hex == expected_prev`.
   - Verify `"|" not in entry.subsystem` and `"|" not in entry.action`.
   - If `canonical_lines[idx]` is supplied, verify it equals the exact formatted v1 line and hash its UTF-8 bytes.
   - Verify `entry.entry_hash_hex == BLAKE3(line_utf8_bytes).hex()` (lowercase).
   - Set `expected_prev = entry.entry_hash_hex`.
3. If `expected_head_hash_hex` is present, verify it equals `expected_prev` (or `"0" * 64` when `N == 0`).

### 2.5 Hash Commitments and RFC 9162 Merkle Tree

- Entry and payload digests: **BLAKE3-256** (32 bytes, lowercase hex).
- Merkle tree (`crates/pantheon-lake/src/tree.rs`, `crates/pantheon-crypto/src/inclusion.rs`): **SHA-256** following RFC 9162 §2.1:
  - Empty root (`size = 0`): `SHA-256(b"")`
  - Leaf hash: `SHA-256(0x00 || canonical_line_utf8_bytes)`
  - Interior node: `SHA-256(0x01 || left_32 || right_32)`
  - Split point for non-power-of-two `n > 1`: largest power of two strictly less than `n`
- Verifiers **MUST** check:
  - Inclusion proofs: `index < size <= N` and `root_from(leaf, index, size, path) == expected_root`.
  - Consistency proofs: `first <= second <= N`, `first_root == tree.root(first)`, `second_root == tree.root(second)`, and RFC 9162 `verify_consistency(first, second, first_root, second_root, path) == true`.

### 2.6 Signed Checkpoint and History Bundle (`pantheon.history-bundle.v1`)

Checkpoint canonical payload (UTF-8, pipe-delimited):

```text
pantheon.ledger-checkpoint.v1|size={size}|root={merkle_root_hex}|epoch={unix_epoch_seconds}
```

History bundle JSON fields:

| Field | Required | Type | Notes |
| --- | --- | --- | --- |
| `schema` | yes | string | Must equal `"pantheon.history-bundle.v1"`. |
| `signer` | optional | `HybridPublicKey` | Self-asserted key; only authenticates signer if pinned externally. |
| `entries` | yes | array of `ReceiptEntry` | Ordered from `seq = 0`. |
| `expected_head_hash_hex` | optional | string | 64 lowercase hex chars. |
| `checkpoints` | optional | array of `SignedCheckpoint` | Each holds `canonical_payload` and `hybrid_signature`. |
| `consistency_proofs` | optional | array | `{ first, second, first_root, second_root, path[] }`. |

If `checkpoint.size > len(entries)`, verifiers **MUST** reject with `truncated_chain`.
If two verified checkpoints carry the same `size` with different `root` values, verifiers **MUST** reject with `equivocation`.

### 2.7 Signature Scheme and Post-Quantum Honesty Rule

Algorithm identifier: `"Ed25519+SLH-DSA-SHA2-128f"`

| Field | Size / Format | Description |
| --- | --- | --- |
| `algorithm` | string | Must equal `"Ed25519+SLH-DSA-SHA2-128f"`. |
| `key_id` | string | Wire-level v1 key identifier emitted as `"lorien-"` followed by first 16 lowercase hex chars of `BLAKE3(ed25519_pk_32 || slh_dsa_pk_32)`. |
| `message_sha256_hex` | 64 lowercase hex | `SHA-256(message_bytes)`. |
| `ed25519_pubkey_hex` | 64 lowercase hex | 32-byte RFC 8032 Ed25519 verifying key. |
| `ed25519_sig_hex` | 128 lowercase hex | 64-byte Ed25519 signature (strict verification: `S < L`, canonical `R` and `A`, no small-order points). |
| `slh_dsa_pubkey_hex` | 64 lowercase hex | 32-byte FIPS 205 `SLH-DSA-SHA2-128f` public key (`PK.seed \|\| PK.root`). |
| `slh_dsa_sig_sha256_hex` | 64 lowercase hex | `SHA-256(slh_dsa_sig_bytes)`. |
| `slh_dsa_sig_bytes` | integer | Must equal `17088`. |
| `slh_dsa_sig_b64` | optional base64 | Full 17,088-byte FIPS 205 signature (pure mode, `M' = 0x00 \|\| len(ctx) \|\| ctx \|\| message`). |

Exact v1 FIPS 205 context byte string literal: `b"pantheon.lorien.v1"` (18 bytes; frozen for v1 compatibility in `crates/pantheon-crypto/src/signing.rs:13`).

**Mandatory Post-Quantum Honesty Rule:**
- When `slh_dsa_sig_b64` is absent or `null`, only Ed25519 is cryptographically verified.
- Such a signature is **NOT post-quantum verified**. Verifiers **MUST** report `pq_verified = false` and **MUST** reject any envelope or checkpoint that asserts `claimed_pq_verified = true` (or requests `require_full_slh_dsa = true`) without a valid full 17,088-byte `SLH-DSA-SHA2-128f` signature.

### 2.8 Independent k-of-n Multisig Scheme

Scheme identifier: `"independent-k-of-n-Ed25519+SLH-DSA-SHA2-128f-multisig"`

- Roster holds `n` entries of `{ provider, public_key }` with unique normalized lowercase `provider`, unique `key_id`, unique `ed25519_pubkey_hex`, and unique `slh_dsa_pubkey_hex`.
- Verification requires at least `k` (`1 <= k <= n`) distinct roster signers with full `Ed25519+SLH-DSA-SHA2-128f` signatures over the identical message bytes.
- This is independent k-of-n multisig verification; it is **NOT** dealerless FROST DKG or threshold MPC.

### 2.9 Capability Attenuation Chain (`CapabilityGrant`)

| Field | Type | Attenuation Rule (parent -> child) |
| --- | --- | --- |
| `grant_id` | string | Unique identifier of this grant. |
| `room_id` | string | Must equal `parent.room_id`. |
| `subject` | string | **Spec requirement:** must equal `parent.subject` (note: live v1 Rust at `dd87183` omits this check). |
| `max_cpu_millis` | `u32` | `child <= parent`. |
| `max_mem_mib` | `u32` | `child <= parent`. |
| `max_timeout_secs` | `u32` | `child <= parent`. |
| `allow_egress` | `bool` | `false -> true` forbidden (`not (child and not parent)`). |
| `expires_epoch_s` | `u64` | `child <= parent`. |
| `attenuation_depth` | `u32` | `child == parent + 1` (checked arithmetic; overflow rejected). |

Note on v1 limitation: `CapabilityGrant` structs in `dd87183` carry no embedded issuer signature; binding grants to receipts requires digest commitment or signature verification in the enclosing protocol.

---

## 3. Format v2 (Draft Deterministic Envelope)

Format v2 resolves v1's delimiter collision hazard, neutralizes domain tags, binds optional capability digests directly into signed bytes, and defines strict RFC 8949 §4.2 deterministic CBOR serialization.

### 3.1 Neutral Domain Tags

| Purpose | v2 ASCII Literal |
| --- | --- |
| Receipt canonical domain tag | `pantheon.receipt.v2` |
| Checkpoint canonical domain tag | `pantheon.ledger-checkpoint.v2` |
| FIPS 205 SLH-DSA context string | `pantheon.sig.v2` |
| Key identifier prefix | `pk-` + first 16 lowercase hex chars of `BLAKE3(ed25519_pk_32 \|\| slh_dsa_pk_32)` |

### 3.2 Length-Prefixed Canonical Bytes

Delimiters are **NOT** used. Every byte slice is prefixed by its 4-byte unsigned big-endian byte length:

```text
len_prefix(x) = u32_be(len(x)) || x

canonical_bytes_v2 =
    len_prefix("pantheon.receipt.v2")
 || u32_be(field_count)
 || len_prefix(u64_be(seq))
 || len_prefix(prev_hash_32)
 || len_prefix(utf8(subsystem))
 || len_prefix(utf8(action))
 || len_prefix(u8(tier_code))
 || len_prefix(payload_digest_32)
 [|| len_prefix(capability_digest_32)]
```

- `field_count` is `6` when `capability_digest` is absent/null, and `7` when `capability_digest` (32 bytes) is present.
- `tier_code` is a single byte: `0` (`classical`), `1` (`lattice_pq`), `2` (`hash_pqai`), `3` (`info_theoretic_otp`).
- Arbitrary UTF-8 bytes including `|`, `\n`, `\0`, and multi-byte sequences are unambiguous and collision-free.
- `entry_hash = BLAKE3(canonical_bytes_v2)` (32 raw bytes in CBOR; 64 lowercase hex chars in JSON).
- Signatures sign `canonical_bytes_v2` directly.

### 3.3 RFC 8949 §4.2 Deterministic CBOR Rules

Every v2 CBOR envelope **MUST** satisfy all rules below. Decoders **MUST** fail closed on any violation:

| Rule | Requirement | Error Code |
| --- | --- | --- |
| Definite lengths only | Indefinite-length major types 2, 3, 4, 5 (`ai = 31`) and break byte `0xff` are forbidden. | `cbor_indefinite_length` |
| Shortest integer encoding | Arguments for major types 0, 1, 2, 3, 4, 5, 6 MUST use the fewest bytes (`<24` inline, `<256` 1B, `<65536` 2B, `<2^32` 4B, `<2^64` 8B). | `cbor_non_canonical_int` |
| Sorted map keys | Map keys MUST appear in strictly ascending bytewise lexicographic order of their encoded CBOR bytes (RFC 8949 §4.2.1). | `cbor_unsorted_keys` |
| No duplicate map keys | Repeated map keys (raw-byte equal or semantically equal) are forbidden. | `cbor_duplicate_key` |
| No floating-point numbers | IEEE-754 float16 (`0xf9`), float32 (`0xfa`), and float64 (`0xfb`) are forbidden anywhere in the envelope. | `cbor_float_forbidden` |
| Restricted simple values | Only `false` (`0xf4`), `true` (`0xf5`), and `null` (`0xf6`) are allowed; `undefined` (`0xf7`) and other simple values are forbidden. | `cbor_invalid_simple` |
| No CBOR tags | Major type 6 tags are forbidden in the deterministic envelope. | `cbor_tag_forbidden` |
| Strict UTF-8 | Major type 3 text strings MUST decode as strict UTF-8. | `cbor_invalid_utf8` |
| No trailing bytes | Decoding MUST consume the entire byte buffer. | `cbor_trailing_bytes` |
| Round-trip equality | Re-encoding the decoded object deterministically MUST reproduce the exact input bytes. | `cbor_non_canonical_reencode` |

### 3.4 v2 Envelope Map Keys

Top-level CBOR map (JSON representation uses lowercase hex for `prev_hash`, `payload_digest`, `capability_digest`, `canonical_bytes`, `entry_hash`, `ed25519_pubkey`, `ed25519_sig`, `slh_dsa_pubkey`, and standard base64 for `slh_dsa_sig`):

| Key | CBOR Type | Required | Description |
| --- | --- | --- | --- |
| `"action"` | text | yes | Action identifier (any valid UTF-8). |
| `"canonical_bytes"` | bytes | yes | Exact `canonical_bytes_v2` byte string. |
| `"capability_digest"` | bytes(32) or null | optional | BLAKE3 digest of bound capability grant. |
| `"claimed_pq_verified"` | bool | yes | Caller claim; MUST be `false` when `slh_dsa_sig` is null/absent. |
| `"domain"` | text | yes | Must equal `"pantheon.receipt.v2"`. |
| `"entry_hash"` | bytes(32) | yes | `BLAKE3(canonical_bytes)`. |
| `"payload_digest"` | bytes(32) | yes | `BLAKE3(raw_payload_bytes)`. |
| `"prev_hash"` | bytes(32) | yes | Previous entry's `entry_hash`, or 32 zero bytes for `seq = 0`. |
| `"seq"` | uint | yes | Zero-based sequence number. |
| `"signature"` | map | yes | Signature sub-map (see below). |
| `"subsystem"` | text | yes | Subsystem identifier (any valid UTF-8). |
| `"tier"` | uint | yes | `0`, `1`, `2`, or `3`. |

Signature sub-map keys:

| Key | CBOR Type | Required | Description |
| --- | --- | --- | --- |
| `"ed25519_pubkey"` | bytes(32) | yes | Ed25519 verifying key. |
| `"ed25519_sig"` | bytes(64) | yes | Ed25519 signature over `canonical_bytes`. |
| `"key_id"` | text | yes | `"pk-"` + first 16 hex chars of `BLAKE3(ed25519_pubkey \|\| slh_dsa_pubkey)`. |
| `"slh_dsa_pubkey"` | bytes(32) | yes | FIPS 205 `SLH-DSA-SHA2-128f` public key. |
| `"slh_dsa_sig"` | bytes(17088) or null | optional | Full FIPS 205 signature with context `b"pantheon.sig.v2"`. |

When verifying JSON representations of v2 envelopes, decoders **MUST** additionally reject duplicate JSON object keys (`json_duplicate_key`) and floating-point tokens (`json_float_forbidden`).

---

## 4. Test Vectors and Independent Verifier

All normative vectors reside in `spec/vectors/` and are indexed by `spec/vectors/manifest.json`.

Run the dependency-free stdlib Python 3 verifier from the repository root:

```sh
python3 spec/verify_vector.py
```

The verifier implements BLAKE3-256, strict Ed25519 (RFC 8032), FIPS 205 `SLH-DSA-SHA2-128f` verification, RFC 9162 §2.1 SHA-256 Merkle proofs, strict RFC 8949 §4.2 deterministic CBOR decoding/encoding, and strict JSON parsing without importing any Pantheon code or third-party packages. It exits `0` if and only if every positive vector passes and every negative vector fails with its declared error code.
