# HTTP API

Send JSON. Endpoints marked with a scope need `Authorization: Bearer <token>`: the admin token or a key granted by it. Open `POST` endpoints allow 60 calls a minute per address.

| Method and path | Access | Purpose |
|---|---|---|
| `GET /healthz` | open | Liveness |
| `GET /metrics` | open | Prometheus counters |
| `GET /api/v1/status` | open | Version, identity, ledger head |
| `GET /api/v1/pubkey` | open | Public key for `verify --signer` |
| `GET /api/v1/ledger` | open | Last 50 ledger entries |
| `GET /api/v1/variations/{slug}/manifest` | open | Signed description of a variation |
| `GET /api/v1/badge/{status}` | open | SVG badge |
| `POST /api/v1/firewall/inspect` | open | Mask `payload` |
| `POST /api/v1/verify/receipt` | open | Check a receipt from this node |
| `POST /api/v1/eprocess/evaluate` | open | Evidence gate |
| `POST /api/v1/grants/attenuate` | open | Check that a child grant is no wider than its parent |
| `POST /api/v1/verify` | `verify:write` | Inspect `payload` and issue a signed receipt |
| `POST /api/v1/ladder/step-up` | admin | Raise the minimum assumption tier |
| `GET /api/v1/auth/me` | any key | Show what the key may do |
| `GET /api/v1/admin/variations` | `variations:read` | List variations |
| `POST /api/v1/admin/variations` | admin | Create or update a variation |
| `POST /api/v1/admin/variations/{slug}/toggle` | admin | Pause or resume |
| `DELETE /api/v1/admin/variations/{slug}` | admin | Delete |
| `GET /api/v1/admin/access` | admin | List keys |
| `POST /api/v1/admin/access/grant` | admin | Create a key, shown once |
| `POST /api/v1/admin/access/{id}/revoke` | admin | Revoke a key |
| `GET /api/v1/admin/audit` | admin | Full ledger and counts |

A *variation* is a named tenant. A key tied to one cannot act on another.

`/metrics`, `/status`, `/ledger` and manifests are public by design. Block them at your proxy if you do not want that.

## Example

```bash
curl -s http://127.0.0.1:8080/api/v1/verify \
  -H "Authorization: Bearer $PANTHEON_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"label":"build-42","payload":"tests passed","include_full_slh_sig":true}' > receipt.json
curl -s http://127.0.0.1:8080/api/v1/pubkey > signer.json
pantheon-cli verify receipt.json --signer signer.json
```
