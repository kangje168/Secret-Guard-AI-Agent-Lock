# Attaching Your Own Application Containers to Secret Guard

Secret Guard is designed as a reusable **Docker Air-Gap Enclave** (`secret-guard-isolated`, `internal: true`) paired with a single Zero-MITM egress proxy (`secret-guard-egress`). Any other project on the same Docker host can attach its containers without modifying Secret Guard's code.

---

## Step 1: Allowlist Your Approved Upstream Endpoint

Edit `Secret-Guard/.env`:

```dotenv
SG_UPSTREAM_BASE_URL=https://your-approved-ai-gateway.example.corp
SG_EXTRA_ALLOWED_HOSTS=registry.internal.corp:443
```

Then restart `secret-guard-egress`:

```powershell
docker compose up -d secret-guard-egress
```

## Step 2: Attach Your App Container ONLY to `secret-guard-isolated`

In your application's `docker-compose.yml`:

```yaml
services:
  my-app:
    build: .
    networks:
      - secret-guard-isolated
    environment:
      HTTP_PROXY: http://secret-guard-egress:3128
      HTTPS_PROXY: http://secret-guard-egress:3128
      NO_PROXY: localhost,127.0.0.1

networks:
  secret-guard-isolated:
    external: true
    name: secret-guard-isolated
```

> **Tip for Python `httpx` / `requests` apps:** For strict determinism inside corporate environments, prefer explicit proxy wiring (`httpx.AsyncClient(trust_env=False, proxy="http://secret-guard-egress:3128")`) so unexpected system environment variables cannot override loopback routing.

## Step 3: Optional Loopback Ingress Forwarding for Your App UI/API

Because containers attached solely to an `internal: true` network cannot bind host ports directly, forward your app's port cleanly through `secret-guard-egress`:

1. Append your service to `SG_INGRESS_FORWARDS` in `Secret-Guard/.env`:
   ```dotenv
   SG_INGRESS_FORWARDS=8109:secret-guard-dashboard:8009,8080:my-app:8080
   ```
2. Add `- "127.0.0.1:8080:8080"` under `secret-guard-egress.ports` in `docker-compose.yml` (or a `docker-compose.override.yml`).
3. Your app remains **100% air-gapped** from direct internet access while reachable strictly on `http://127.0.0.1:8080/`.

## Step 4: Optional Layer-2 Secret DLP Fingerprinting

To scan plain-HTTP egress payloads for your application's API keys in RAM (zero plaintext logged), copy or bind-mount your `.env` / secret files read-only into `Secret-Guard/vault/`. `secret-guard-egress` fingerprints them on startup (`sha256:...`) and blocks plaintext, Base64, and URL-encoded exfiltration with `HTTP 403 secret_dlp_blocked`.
