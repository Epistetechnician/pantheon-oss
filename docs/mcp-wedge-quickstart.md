# Pantheon MCP Wedge Quickstart (Offline-First)

`pantheon-cli proxy` wraps **any** stdio JSON-RPC 2.0 MCP server locally with zero network dependency and zero hosted account required. It redacts secrets in tool arguments and results before forwarding or logging, enforces optional allowlist/denylist or fail-closed policy gates, and signs every tool call into an append-only local JSONL receipt chain using a local Ed25519 + NIST FIPS 205 (SLH-DSA-SHA2-128f) keypair.

`api.pantheon.shaan4d.xyz` is strictly **optional** (`--notary`).

## 1. Build & Install Today (Source)

> **Distribution status (honest):** Homebrew (`brew`), npm (`npx @pantheon-oss/cli`), and `cargo binstall pantheon-cli` are **not published yet**. Do not run those package-manager commands today.

Build a release binary or install into `~/.cargo/bin` (add `--features notary` if you want optional read-only `--notary` checkpoint checks):

```bash
cargo build --release -p pantheon-cli
# or:
cargo install --locked --path crates/pantheon-cli
```

## 2. Run the Offline-First Stdio Proxy

Wrap any downstream MCP server command after `--`:

```bash
pantheon-cli proxy \
  --deny-tool delete_file \
  -- node ./path/to/your-mcp-server.js
```

Defaults (no hosted key needed):

- **Local signing key:** `~/.config/pantheon/local-key.json` (auto-generated with mode `0600` on first run; refuses group/world-readable files).
- **Companion public key:** `~/.config/pantheon/local-key.pub.json` (safe to share for offline verification).
- **Receipt ledger:** `~/.config/pantheon/proxy-ledger.jsonl` (append-only JSONL chaining `prev_hash_hex` and `entry_hash_hex`).
- **Signing algorithm:** `Ed25519+SLH-DSA-SHA2-128f` with full SLH-DSA signature included by default (`pq_signature_included: true`). Passing `--ed25519-only` explicitly labels entries `ed25519_only` with `pq_signature_included: false`.

### Useful Flags

| Flag | Effect |
| :--- | :--- |
| `--key <path>` | Override local signing key path (`0600` required) |
| `--ledger <path>` | Override append-only JSONL receipt ledger path |
| `--allow-tool <name>` | Repeatable allowlist; when set, only listed tools may execute |
| `--deny-tool <name>` | Repeatable denylist; blocked before touching the downstream server |
| `--fail-closed-policy` | Require explicit `--allow-tool` entries and block calls containing secrets or prompt-injection signals instead of masking and forwarding |
| `--ed25519-only` | Omit full SLH-DSA signature bytes (honestly marked `ed25519_only`; never reported as PQ-verified) |
| `--notary <url>` | Optional read-only `https://` public notary check (`GET /api/v1/ledger/checkpoint/latest`) storing only the checkpoint BLAKE3 digest; sends zero tool data |

### Claude Code Registration Example

```bash
claude mcp add --scope user my-wrapped-server -- \
  ~/.cargo/bin/pantheon-cli proxy -- node ./path/to/your-mcp-server.js
```

## 3. Verify Your Receipt Log Offline

Verify the hash chain, Merkle root, and every entry signature completely offline using your companion `.pub.json` key:

```bash
pantheon-cli verify-history \
  ~/.config/pantheon/proxy-ledger.jsonl \
  --signer ~/.config/pantheon/local-key.pub.json
```

If any line was tampered with, truncated, reordered, or signed by a different key, `verify-history` exits non-zero. If any entry was written with `--ed25519-only`, `verify-history` emits an explicit warning noting it is **not** post-quantum verified.

## 4. Optional Public Notary Mode

Pass `--notary https://api.pantheon.shaan4d.xyz` to record the latest public checkpoint digest alongside each local receipt. Zero arguments, outputs, or secrets leave your machine — the proxy only performs a read-only `GET /api/v1/ledger/checkpoint/latest` and records `notary_status: "unreachable:..."` if offline.

## 5. Built-In Pantheon MCP Server (Secondary)

`pantheon-cli mcp` exposes Pantheon's own offline demo tools (`pantheon_firewall`, `pantheon_invariants`, `pantheon_mpc_sign`, `pantheon_replay`) plus optional live tools when `~/.config/pantheon/agent.json` is configured.

- `pantheon_mpc_sign` is an offline simulation, not a production signature.
- Live API endpoints remain optional: `POST /api/v1/firewall/inspect`, `POST /api/v1/verify`, `POST /api/v1/verify/receipt`, `GET /api/v1/ledger/checkpoint/latest`, `GET /api/v1/pubkey`.

## 6. Current Capability Status

| Capability | Status |
| :--- | :--- |
| Transparent offline stdio MCP proxy (`pantheon-cli proxy -- <cmd>`) | Live in source (`crates/pantheon-cli/src/proxy.rs`) |
| Local secret redaction (args + results) before forwarding/logging | Live in source (`pantheon_crypto::firewall::mask_in_place`) |
| Local Ed25519 + FIPS 205 keygen (`0600`) & chained JSONL receipts | Live in source (`~/.config/pantheon/local-key.json`) |
| Offline JSONL & bundle verification (`pantheon-cli verify-history`) | Live in source (`crates/pantheon-cli/src/history.rs`) |
| Tool allowlist / denylist / `--fail-closed-policy` | Live in source |
| Optional public notary anchor (`--notary`) | Available when built with `--features notary` (read-only checkpoint GET) |
| Published `brew` / `npx` / `cargo binstall` packages | Pending release automation |
