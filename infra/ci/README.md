# Right-Sized Woodpecker CI Runner (Hardened)

Replaces the always-on `vhp-8c-16gb-intel` (`$96/mo`) with a single **`vhp-2c-4gb-intel`** (`$24/mo`: 2 vCPU, 4 GB RAM, 100 GB NVMe) running Woodpecker v3 bound strictly to loopback with a shared persistent cache volume mounted into every step container.

## Round 6 Public Exposure Regression (Action Required)

Audit Round 6 caught a live public exposure on the CI host (`207.246.83.103`):

- `https://207-246-83-103.sslip.io/` returned HTTP `200` with:
  - `x-woodpecker-version: 3.21.0`
  - `access-control-allow-origin: *`
- Why this matters: `sslip.io` is a public wildcard DNS hostname mapped straight to the CI host IP. Exposing Woodpecker there broadcasts the exact server version, permits wildcard CORS from any browser origin, and bypasses private admin access boundaries.

> **Do not run Woodpecker behind `sslip.io`.** Bind `woodpecker-server` strictly to `127.0.0.1:8000:8000`, remove any `sslip.io` Caddy vhost, restrict TCP `80/443` on the CI box, and keep `WOODPECKER_OPEN=false` enforced in `docker-compose.yml` (`environment:` overrides `.env`).

## Compose Hardening Summary

`infra/ci/docker-compose.yml` enforces:

- `ports: ["127.0.0.1:8000:8000"]` (HTTP UI/API on loopback only; gRPC `9000` stays internal to the Compose network).
- `WOODPECKER_OPEN: "false"` (cannot be accidentally enabled by `.env`).
- `WOODPECKER_HOST: "${WOODPECKER_HOST:-http://127.0.0.1:8000}"` (defaults to loopback; set a dedicated non-`sslip.io` HTTPS domain only if webhooks are required).
- `security_opt: ["no-new-privileges:true"]` on `woodpecker-server`.
- `WOODPECKER_MAX_WORKFLOWS=1` and `WOODPECKER_BACKEND_DOCKER_VOLUMES=/var/cache/pantheon-ci:/var/cache/pantheon-ci` for safe 2 vCPU / 4 GB operation.

## Operator SSH Cutover: Close the `sslip.io` Exposure

Run directly on the CI host (`207.246.83.103`) over SSH:

1. **Locate and remove any `sslip.io` Caddy vhost:**
   ```sh
   sudo grep -rn "sslip.io" /etc/caddy/ /etc/nginx/ /opt/ 2>/dev/null || true
   sudo cp -a /etc/caddy/Caddyfile "/etc/caddy/Caddyfile.bak.$(date +%Y%m%d%H%M%S)"
   ```
   Edit `/etc/caddy/Caddyfile` (and any imported file under `/etc/caddy/conf.d/`) to delete the `207-246-83-103.sslip.io` site block. If Caddy serves nothing else on this CI runner, stop and disable it:
   ```sh
   sudo systemctl disable --now caddy
   ```
   If Caddy still serves another approved non-`sslip.io` webhook vhost, validate and reload:
   ```sh
   sudo caddy validate --config /etc/caddy/Caddyfile
   sudo systemctl reload caddy
   ```

2. **Restrict ports `80/443` (and check `8000/9000` are closed) on the host:**
   ```sh
   sudo ufw status numbered
   sudo ufw delete allow 80/tcp || true
   sudo ufw delete allow 443/tcp || true
   sudo ufw delete allow 8000/tcp || true
   sudo ufw delete allow 9000/tcp || true
   sudo ufw reload
   ```
   Also delete inbound TCP `80`, `443`, `8000`, and `9000` rules in the **Vultr cloud firewall** attached to the CI host (keep `22/tcp` restricted to admin IP / mesh, and `9100/tcp` restricted to the Prometheus scraper only if still scraped).

3. **Redeploy hardened Compose config:**
   Inspect `.env` to confirm `WOODPECKER_HOST` is not set to `sslip.io` (use `http://127.0.0.1:8000` for SSH-tunnel admin, or a dedicated webhook domain):
   ```sh
   cd /opt/woodpecker-ci
   sudo sed -i 's|^WOODPECKER_HOST=.*sslip\.io.*|WOODPECKER_HOST=http://127.0.0.1:8000|' .env
   sudo sed -i 's|^WOODPECKER_OPEN=.*|WOODPECKER_OPEN=false|' .env
   sudo chmod 600 .env
   ```
   Copy the updated `infra/ci/docker-compose.yml` into `/opt/woodpecker-ci/docker-compose.yml`, then restart:
   ```sh
   sudo docker compose up -d --force-recreate
   sudo ss -lntp | grep -E ':(80|443|8000|9000)\b' || true
   ```
   Confirm `8000` appears only as `127.0.0.1:8000` and `80`, `443`, and `9000` are not listening on `0.0.0.0` or `::`.

4. **Verify closure from an external machine (mandatory):**
   ```sh
   curl -sS -D - --max-time 8 -o /dev/null https://207-246-83-103.sslip.io/ ; echo "curl_exit=$?"
   ```
   **Pass criteria:** HTTP status is `404` **or** the request fails/times out (`curl_exit` non-zero, e.g., `7` or `28`). Headers must **not** contain `x-woodpecker-version` or `access-control-allow-origin: *`.

   On the CI host itself, confirm loopback access still works:
   ```sh
   curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8000/healthz
   ```
   Access the UI locally over an SSH tunnel:
   ```sh
   ssh -L 8000:127.0.0.1:8000 root@<ci-host>
   ```

5. **Optional webhook exposure rule:** If GitHub must deliver webhooks directly to this runner, route only `/api/hook` through a dedicated non-`sslip.io` domain (or Cloudflare Tunnel) with TLS, and block UI/API paths from the public internet.

## Resize Migration: `vhp-8c-16gb-intel` (`$96/mo`) → `vhp-2c-4gb-intel` (`$24/mo`)

Vultr does not allow in-place downsize to smaller NVMe disks. Migrate cleanly to save `$72/mo`:

1. **Provision** a new Ubuntu 24.04 Vultr **`vhp-2c-4gb-intel`** (`$24/mo`: 2 vCPU, 4 GB RAM, 100 GB NVMe) with a strict Vultr firewall (admin SSH/mesh only; no public `80`, `443`, `8000`, or `9000`).
2. **Prepare host** using the setup steps below (4 GB swapfile, `/var/cache/pantheon-ci/*`, `.env` mode `600`, hardened `docker-compose.yml`).
3. **Copy Woodpecker SQLite state** from the old host (`207.246.83.103`) while stopped so build history and secrets stay intact:
   ```sh
   ssh root@207.246.83.103 'cd /opt/woodpecker-ci && docker compose stop woodpecker-server woodpecker-agent'
   ssh root@207.246.83.103 'docker run --rm -v woodpecker-ci_woodpecker-server-data:/data -v /tmp:/backup alpine tar czf /backup/woodpecker-server-data.tgz -C /data .'
   scp root@207.246.83.103:/tmp/woodpecker-server-data.tgz /tmp/
   scp /tmp/woodpecker-server-data.tgz root@<new-ci-ip>:/tmp/
   ssh root@<new-ci-ip> 'docker volume create woodpecker-ci_woodpecker-server-data && docker run --rm -v woodpecker-ci_woodpecker-server-data:/data -v /tmp:/backup alpine tar xzf /backup/woodpecker-server-data.tgz -C /data && cd /opt/woodpecker-ci && docker compose up -d'
   ```
   (Verify the exact volume name first with `docker volume ls | grep woodpecker`.)
4. **Update Prometheus scrape target** in `infra/sovereign-core/monitoring/prometheus.yml` (replace `207.246.83.103:9100` with `<new-ci-ip>:9100`) and reload Prometheus.
5. **Confirm green pipeline + external closure check** on `<new-ci-ip>`.
6. **Destroy `207.246.83.103`** in the Vultr console after confirming zero remaining references (see [docs/phase0-2-cutover-runbook.md](../../docs/phase0-2-cutover-runbook.md#4-decommission-legacy-hosts-20724683103--pantheon-tessera-3)).

## Why This Runner Beats the `$96/mo` Box

- **Shared cache eliminates repeated downloads:** `/var/cache/pantheon-ci` persists `rustup/`, `cargo/`, `target/`, `sccache/`, and `npm/` across builds, cutting most of the 76 GiB / 47h ingress.
- **No `Trusted -> Volumes` flag needed:** `WOODPECKER_BACKEND_DOCKER_VOLUMES` injects `/var/cache/pantheon-ci` from the agent host into every step container automatically.
- **4 GB RAM-safe:** `WOODPECKER_MAX_WORKFLOWS=1`, `CARGO_BUILD_JOBS=2`, and `rust-desktop` running after `rust-core` prevent `CARGO_TARGET_DIR` lock contention and OOMs when linking `gpui-kit`.

## Host Setup (Ubuntu 24.04)

1. Provision a Vultr **`vhp-2c-4gb-intel`** (or `vc2-2c-4gb` at `$20/mo` if NVMe speed matters less).
2. Add a 4 GB swapfile as headroom for `gpui-kit` debug linking:
   ```sh
   sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile
   sudo mkswap /swapfile && sudo swapon /swapfile
   echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
   ```
3. Create the shared cache directories:
   ```sh
   sudo mkdir -p /var/cache/pantheon-ci/{rustup,cargo,target,sccache,npm}
   ```
4. Copy `docker-compose.yml` into `/opt/woodpecker-ci/` and create a `.env` next to it (mode `600`) with your GitHub OAuth credentials and `WOODPECKER_AGENT_SECRET`:
   ```env
   WOODPECKER_OPEN=false
   WOODPECKER_ADMIN=<your-github-username>
   WOODPECKER_HOST=http://127.0.0.1:8000
   WOODPECKER_GITHUB=true
   WOODPECKER_GITHUB_CLIENT=<oauth-client-id>
   WOODPECKER_GITHUB_SECRET=<oauth-client-secret>
   WOODPECKER_AGENT_SECRET=<openssl-rand-hex-32>
   ```
   Replace `WOODPECKER_HOST` with a dedicated non-`sslip.io` HTTPS domain only if webhooks are routed behind restricted TLS ingress.
5. Start the stack:
   ```sh
   docker compose up -d
   ```

## Optional: Pre-warmed Rust Image (Zero `apt` Ingress)

To eliminate the `apt-get install` step in `rust-desktop` and enable `sccache` inside `rust-core`/`rust-desktop`, install `sccache` plus the `gpui-kit` dev libraries into your runner's local `rust:1-bookworm` image (or build a local derivative image tagged for the runner) and keep `WOODPECKER_BACKEND_DOCKER_VOLUMES` enabled. `.woodpecker.yml` automatically detects both `sccache` and the installed `pkg-config` libraries and skips installing them when present.

## Maintenance

Keep the 100 GB NVMe disk healthy with a weekly cron:

```sh
0 4 * * 0 docker image prune -af --filter "until=168h" && docker builder prune -af
```

`SCCACHE_CACHE_SIZE` is already capped at `10G`. If `/var/cache/pantheon-ci/target` grows large after dependency bumps, remove it safely (`rm -rf /var/cache/pantheon-ci/target`) and the next build will repopulate it from `cargo/` and `sccache/`.

## Cutover

Once this Woodpecker runner reports green checks on `main`, set the GitHub repository variable `USE_WOODPECKER_ONLY=true` to retire duplicate push/PR runs in `.github/workflows/ci.yml` while keeping manual `workflow_dispatch` fallback and keeping `.github/workflows/release.yml` on GitHub Actions for multi-OS release builds.
