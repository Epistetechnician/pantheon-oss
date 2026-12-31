# Pantheon

Signed receipts, secret masking and scoped keys for software agents. Self-hosted, written in Rust, MIT licensed.

- **Receipts:** sign any text with Ed25519 and SLH-DSA-SHA2-128f ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)). Anyone can check a receipt offline.
- **Masking:** replace known key formats, private key blocks and email addresses before text leaves your machine.
- **Evidence gate:** decide whether measured gains justify a change, even if you check after every sample.
- **Node:** an HTTP service with a hash-chained ledger and API keys that can be scoped, expired and revoked.

## Install

Download the binaries for Linux (x86_64) or macOS (Apple silicon) from [Releases](https://github.com/Epistetechnician/pantheon-oss/releases) and check them against `SHA256SUMS`. Or build them with Rust 1.90 or later:

```bash
cargo install --locked --git https://github.com/Epistetechnician/pantheon-oss --tag v1.1.0 pantheon-cli pantheon-node
```

## Sign and verify

```bash
export PANTHEON_SEED="$(pantheon-cli keygen)"
pantheon-cli pubkey > signer.json
pantheon-cli sign "release 1.0 approved" > receipt.json
pantheon-cli verify receipt.json --signer signer.json
```

Keep the seed secret and backed up: it is the signing key. Without `--signer`, `verify` only shows that the receipt matches the key inside it, not who signed it.

## Use it with an agent

`pantheon-cli proxy -- node ./server.js` wraps any stdio MCP server offline with local secret masking, optional `--allow-tool` / `--deny-tool` / `--fail-closed-policy` gates, and chained Ed25519 + SLH-DSA JSONL receipts verified by `pantheon-cli verify-history`. See [docs/mcp-wedge-quickstart.md](docs/mcp-wedge-quickstart.md). Build with `--features notary` to enable optional read-only `--notary` checkpoint anchoring.

The receipt wire format (v1 frozen, v2 deterministic CBOR), MCP/A2A/OTel GenAI adapters, conformance vectors, and stdlib verifier live in [spec/](spec/). Run `python3 spec/verify_vector.py` to check all 24 vectors.

`pantheon-cli mcp` is an MCP server over stdio with three tools: `pantheon_mask`, `pantheon_verify` and `pantheon_gate`. For Claude Code:

```bash
claude mcp add pantheon -- pantheon-cli mcp
```

`pantheon-cli hook` is a pre-tool hook. It reads the tool call on stdin and exits with code 2 if the call holds a known secret format.

## Run a node

```bash
export PANTHEON_API_TOKEN="$(pantheon-cli keygen)"
export PANTHEON_SEED="$(pantheon-cli keygen)"
pantheon-node
curl http://127.0.0.1:8080/api/v1/status
```

| Variable | Default | Purpose |
|---|---|---|
| `PANTHEON_API_TOKEN` | required | Admin token, at least 32 characters |
| `PANTHEON_SEED` | required | Signing seed, at least 32 characters, different from the token |
| `PANTHEON_BIND` | `127.0.0.1:8080` | Listen address |
| `PANTHEON_STATE_PATH` | `pantheon-state.json` | State file |
| `PANTHEON_PUBLIC_URL` | the listen address | Base URL used in badges |
| `PANTHEON_TRUST_PROXY` | off | Set to `1` only behind a proxy that sets `X-Forwarded-For` |

The node speaks plain HTTP, so put a TLS proxy in front of it before exposing it. See [docs/api.md](docs/api.md) for the endpoints.

## Limits

- No independent security audit has been done.
- Masking recognises known formats only. It will miss secrets it has no pattern for.
- Injection detection is a short phrase list, not a defence on its own.
- The ledger shows edits to past entries. An operator who controls the node can still rewrite the whole chain, so store the head hash elsewhere if that matters.
- Signing keys are derived from the seed and held in memory. There is no hardware key support.

## Versions

Releases follow [semantic versioning](https://semver.org). The CLI, HTTP API and receipt format stay compatible within 1.x. See [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
