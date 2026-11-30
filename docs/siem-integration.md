# SIEM & Observability Integration (Splunk, ELK, Syslog CEF, Prometheus)

Standalone Secret Guard exposes standardized, **zero-plaintext-secret** telemetry endpoints so enterprise SIEM platforms (Splunk, Elastic/ELK, QRadar, Microsoft Sentinel, Prometheus/Grafana) can ingest live TLS handshakes, blocked external AI calls, SNI-spoofing drops, and secret DLP blocks.

> **Security boundary:** No plaintext `.env` values, API keys, or secret payloads are ever written to logs or SIEM streams. Secret detections emit only masked key names and truncated `sha256:` fingerprints.

---

## 1. Ingestion Interfaces

| Interface | Endpoint / Path | Format | Typical Consumer |
| --- | --- | --- | --- |
| **ECS NDJSON File** | `data/siem-events.jsonl` | Elastic Common Schema `8.11.0` NDJSON | Filebeat, Elastic Agent, Splunk Universal Forwarder, Fluent Bit |
| **HTTP Pull (ECS NDJSON)** | `GET http://127.0.0.1:8110/api/siem/ndjson` | `application/x-ndjson` | Logstash HTTP poller, Splunk REST modular input |
| **HTTP Pull (ArcSight CEF)** | `GET http://127.0.0.1:8110/api/siem/cef` | `text/plain` CEF `0` | Splunk, QRadar, Microsoft Sentinel |
| **Prometheus Metrics** | `GET http://127.0.0.1:8110/metrics` | Prometheus text `0.0.4` | Prometheus, Grafana, Alertmanager |
| **Native Shell Stream** | `.\scripts\Start-LiveMonitor.ps1 -SiemJson` or `-Cef` | ECS NDJSON / CEF on `stdout` | Splunk Scripted Input, pipeline forwarding |
| **Opt-in Real-Time Push** | Configured in `.env` (`SIEM_*`) | Splunk HEC / ELK HTTP / Syslog UDP | Direct push to approved collectors |

---

## 2. Prometheus Metrics Exposed (`/metrics`)

- `secret_guard_egress_allowed_total`
- `secret_guard_egress_blocked_total`
- `secret_guard_egress_external_ai_blocked_total`
- `secret_guard_egress_sni_spoof_blocked_total`
- `secret_guard_egress_secret_dlp_blocked_total`
- `secret_guard_egress_tls_handshakes_verified_total`
- `secret_guard_egress_leaked_secrets_total` (verified `0`)

---

## 3. Collector Examples

### Elastic Filebeat (`filebeat.yml`)

```yaml
filebeat.inputs:
  - type: filestream
    id: secret-guard-siem
    paths:
      - /path/to/Secret-Guard/data/siem-events.jsonl
    parsers:
      - ndjson:
          keys_under_root: true
          overwrite_keys: true
          add_error_key: true
```

### Prometheus (`prometheus.yml`)

```yaml
scrape_configs:
  - job_name: secret-guard-egress
    static_configs:
      - targets: ["127.0.0.1:8110"]
```
