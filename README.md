# Secret Guard — Standalone 3-Layer Docker Isolation & Zero-Leak Enclave

A self-contained, plug-and-play Docker security enclave and 3-layer secret-leak prevention toolkit for AI applications and coding agents.

- **Interactive Product Showcase & Attack Simulator:** https://kangje168.github.io/Secret-Guard-AI-Agent-Lock/
- **Core principle:** *Prove zero-leak by architecture, not by promise* — zero MITM certificates, zero Docker socket mounts, zero plaintext secrets logged.

---

## Architecture Overview

| Layer | Component | What It Enforces |
| --- | --- | --- |
| **Layer 2 (Docker Air-Gap)** | `secret-guard-egress` + `secret-guard-isolated` (`internal: true`) | Isolated containers have **no default internet route** (`Linux Errno 101`). Every outbound connection must traverse `secret-guard-egress:3128`, which enforces an explicit host allowlist, inspects cleartext RFC 5246/8446 `ClientHello` SNI & `ServerHello` cipher suites (zero MITM CA), terminates TLS SNI-spoofing mid-handshake (`TLSV1_UNRECOGNIZED_NAME`), blocks external AI domains (`HTTP 403`), and runs plain-HTTP Secret DLP. |
| **Layer 2 (Live Proof Enclave)** | `secret-guard-probe` (`internal: true` only) | Lightweight air-gapped verification container on `secret-guard-isolated` only. Runs live 5-step red-team proofs (kernel routing, genuine TLSv1.3 handshake, OpenAI/Anthropic/Gemini `403`, SNI spoofing drop, synthetic secret DLP block) without ever mounting `/var/run/docker.sock`. |
| **Layer 2 (Unified Web UI)** | `secret-guard-dashboard` (`internal: true` only) | Zero-CDN visual compliance dashboard exposed strictly on host loopback (`http://127.0.0.1:8109/`) through `secret-guard-egress` ingress forwarding. |
| **Layer 1 (IDE Hooks)** | `src/secret_guard.py` + `scripts/Install-IdeHooks.ps1` | Optional host IDE lifecycle hooks (`PreToolUse` hard-deny on `.env`/secret `.txt`/`*.key` + `PreInvocation` raw/Base64/URL-encoded transcript kill switch). |
| **Layer 3 (Host OS & SIEM)** | `src/os_audit.py`, `scripts/Start-LiveMonitor.ps1`, `/api/siem/*`, `/metrics` | Windows NTFS universal-SID ACL hardening (`S-1-5-18`, `S-1-5-32-544`, owner), pure PowerShell ngrok-style live traffic-light monitor, Elastic ECS `8.11.0` NDJSON, ArcSight CEF, Prometheus metrics, and opt-in Splunk HEC / ELK / Syslog push. |

---

## Quick Start (Docker)

1. Copy the template environment file and set your approved upstream HTTPS host:

   ```powershell
   Copy-Item .env.example .env
   ```

2. Build and start the 3-container enclave:

   ```powershell
   docker compose up -d --build
   ```

3. Run the live 5-step red-team proof from inside the air-gapped enclave:

   ```powershell
   .\scripts\Verify-SecretGuard.ps1
   ```

4. Open the local-only proof interfaces (zero port conflict with default `8009`/`8010` services):
   - **Web Dashboard:** `http://127.0.0.1:8109/`
   - **Egress Guard Health:** `http://127.0.0.1:8110/healthz`
   - **SIEM ECS NDJSON:** `http://127.0.0.1:8110/api/siem/ndjson`
   - **SIEM ArcSight CEF:** `http://127.0.0.1:8110/api/siem/cef`
   - **Prometheus Metrics:** `http://127.0.0.1:8110/metrics`
   - **Native PowerShell Live Monitor:** double-click `Watch Secret Guard Monitor.cmd` or run `.\scripts\Start-LiveMonitor.ps1`

---

## Plugging Your Own App Containers Into Secret Guard

Because `docker-compose.yml` creates the deterministic air-gapped Docker network `secret-guard-isolated` (`internal: true`), **any other project's `docker-compose.yml`** can attach its containers directly without rebuilding Secret Guard:

```yaml
services:
  my-ai-app:
    image: my-ai-app:latest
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

See [docs/attach-your-app.md](docs/attach-your-app.md) and [examples/docker-compose.attach-app.yml](examples/docker-compose.attach-app.yml) for full ingress-forwarding and secret-DLP setup.

---

## Directory Layout

- `docker-compose.yml` — Standalone 3-service air-gapped Docker stack (`egress`, `dashboard`, `probe`).
- `docker/` — Minimal `python:3.12-slim` Dockerfiles (stdlib only; zero external pip packages required).
- `src/` — Core Python modules (`egress_guard.py`, `dashboard.py`, `probe_server.py`, `terminal_proof.py`, `secret_guard.py`, `os_audit.py`).
- `scripts/` — PowerShell verification, live ngrok-style monitor, Windows NTFS ACL/Event-4663 helper, and IDE hook setup helper.
- `docs/` — Architecture, app attachment guide, and Splunk/ELK/Prometheus SIEM guide.
- `tests/` — Offline unit test suite (`python -m unittest discover -s tests -v`).
