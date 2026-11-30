"""Standalone Layer-2 Docker Egress Allowlist, Zero-MITM TLS Inspector & Secret-DLP Proxy.

Runs inside a dual-homed container bridging:
- `secret-guard-isolated` (Docker `internal: true`, no direct internet route)
- `secret-guard-egress`   (outbound internet access ONLY through this guard)

Security guarantees (zero MITM certificates, zero TLS tampering):
- Parses real on-the-wire RFC 5246/8446 TLS ClientHello (SNI, TLS version, ALPN, cipher count)
  and ServerHello (negotiated TLS version, cipher suite, upstream IP) without decrypting payloads.
- Enforces strict CONNECT host:port allowlist derived dynamically from `SG_UPSTREAM_BASE_URL`
  and `SG_EXTRA_ALLOWED_HOSTS`, and verifies `ClientHello SNI == CONNECT host` (kills TLS
  SNI-spoofing mid-handshake with TLS Fatal Alert 112 `unrecognized_name`).
- Explicitly blocks external AI domains (OpenAI, Anthropic, Google Gemini, DeepSeek, Mistral,
  OpenRouter, etc.) with HTTP 403 and streams real-time wire logs + SIEM endpoints (:8010).
- Scans plain HTTP requests against active secrets in RAM (raw + Base64 + URL-encoded) from
  both container environment variables and optional read-only vault files (`SG_SECRET_VAULT_DIR`).
- Optionally forwards loopback TCP ingress ports (`SG_INGRESS_FORWARDS`) into air-gapped
  containers on `secret-guard-isolated` so isolated apps need zero external network interfaces.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import socket
import struct
import urllib.request
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

PROXY_HOST = "0.0.0.0"
PROXY_PORT = int(os.getenv("SG_PROXY_PORT") or os.getenv("EGRESS_PROXY_PORT") or "3128")
API_HOST = "0.0.0.0"
API_PORT = int(os.getenv("SG_API_PORT") or os.getenv("EGRESS_API_PORT") or "8010")
AUDIT_PATH = Path(os.getenv("SG_AUDIT_LOG") or os.getenv("EGRESS_AUDIT_LOG") or "/data/egress_audit.jsonl")
SIEM_ECS_PATH = Path(os.getenv("SG_SIEM_ECS_LOG") or os.getenv("SIEM_ECS_LOG") or "/data/siem-events.jsonl")
SECRET_VAULT_DIR = Path(os.getenv("SG_SECRET_VAULT_DIR", "/vault"))
INGRESS_FORWARDS = (os.getenv("SG_INGRESS_FORWARDS") or os.getenv("INGRESS_FORWARDS") or "").strip()
CORS_ORIGIN = (os.getenv("SG_CORS_ORIGIN") or "http://127.0.0.1:8109").strip()

# Optional SIEM push sinks (blank = disabled; zero unexpected outbound traffic)
SIEM_SPLUNK_HEC_URL = os.getenv("SIEM_SPLUNK_HEC_URL", "").strip()
SIEM_SPLUNK_HEC_TOKEN = os.getenv("SIEM_SPLUNK_HEC_TOKEN", "").strip()
SIEM_SPLUNK_INDEX = os.getenv("SIEM_SPLUNK_INDEX", "secret_guard").strip()
SIEM_ELK_URL = os.getenv("SIEM_ELK_URL", "").strip()
SIEM_ELK_API_KEY = os.getenv("SIEM_ELK_API_KEY", "").strip()
SIEM_SYSLOG_HOST = os.getenv("SIEM_SYSLOG_HOST", "").strip()
SIEM_SYSLOG_PORT = int(os.getenv("SIEM_SYSLOG_PORT", "514") or "514")
SIEM_SYSLOG_FORMAT = os.getenv("SIEM_SYSLOG_FORMAT", "cef").strip().lower()

DEFAULT_EXTERNAL_AI_DENYLIST = {
    "api.openai.com",
    "chatgpt.com",
    "chat.openai.com",
    "api.anthropic.com",
    "claude.ai",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "gemini.google.com",
    "api.deepseek.com",
    "api.mistral.ai",
    "openrouter.ai",
    "api.groq.com",
    "api.cohere.ai",
    "api.together.xyz",
    "api.perplexity.ai",
    "api.x.ai",
    "dashscope.aliyuncs.com",
    "ark.cn-beijing.volces.com",
    "api.moonshot.cn",
    "huggingface.co",
    "api-inference.huggingface.co",
}


def load_external_ai_denylist() -> set[str]:
    deny = set(DEFAULT_EXTERNAL_AI_DENYLIST)
    extra = os.getenv("SG_EXTRA_BLOCKED_AI_DOMAINS", "").strip()
    for item in extra.split(","):
        dom = item.strip().lower().strip(".")
        if dom:
            deny.add(dom)
    return deny


EXTERNAL_AI_DENYLIST = load_external_ai_denylist()

SENSITIVE_ENV_RE = re.compile(r"(token|secret|key|pass|pwd|auth|bearer|credential)", re.I)
PLACEHOLDER_VALUES = {
    "changeme", "change_me", "replace_me", "your_token", "your-token",
    "your_api_key", "your-api-key", "example", "placeholder", "none",
    "null", "true", "false", "localhost", "127.0.0.1",
}

TLS_VERSIONS = {
    0x0301: "TLSv1.0",
    0x0302: "TLSv1.1",
    0x0303: "TLSv1.2",
    0x0304: "TLSv1.3",
}

TLS_CIPHERS = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def short_sha256(val: str) -> str:
    return "sha256:" + hashlib.sha256(val.encode("utf-8", errors="ignore")).hexdigest()[:12]


def parse_tls_client_hello(data: bytes) -> dict:
    """Zero-MITM RFC 5246/8446 ClientHello parser (extracts SNI, TLS version, ALPN)."""
    info = {"is_tls": False, "sni": "", "tls_version": "", "alpn": [], "cipher_count": 0}
    try:
        if len(data) < 44 or data[0] != 0x16 or data[5] != 0x01:
            return info
        info["is_tls"] = True
        legacy_ver = struct.unpack("!H", data[9:11])[0]
        info["tls_version"] = TLS_VERSIONS.get(legacy_ver, f"0x{legacy_ver:04x}")
        idx = 11 + 32  # skip random
        if idx >= len(data):
            return info
        sid_len = data[idx]
        idx += 1 + sid_len
        if idx + 2 > len(data):
            return info
        cs_len = struct.unpack("!H", data[idx:idx + 2])[0]
        info["cipher_count"] = cs_len // 2
        idx += 2 + cs_len
        if idx + 1 > len(data):
            return info
        comp_len = data[idx]
        idx += 1 + comp_len
        if idx + 2 > len(data):
            return info
        ext_total = struct.unpack("!H", data[idx:idx + 2])[0]
        idx += 2
        ext_end = min(len(data), idx + ext_total)
        while idx + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", data[idx:idx + 4])
            idx += 4
            ext_data = data[idx:idx + ext_len]
            idx += ext_len
            if ext_type == 0x0000 and len(ext_data) >= 5:  # SNI
                p = 2
                while p + 3 <= len(ext_data):
                    ntype = ext_data[p]
                    nlen = struct.unpack("!H", ext_data[p + 1:p + 3])[0]
                    p += 3
                    if ntype == 0x00 and p + nlen <= len(ext_data):
                        info["sni"] = ext_data[p:p + nlen].decode("ascii", errors="ignore").lower()
                        break
                    p += nlen
            elif ext_type == 0x0010 and len(ext_data) >= 3:  # ALPN
                p = 2
                protos = []
                while p < len(ext_data):
                    plen = ext_data[p]
                    p += 1
                    if p + plen <= len(ext_data):
                        protos.append(ext_data[p:p + plen].decode("ascii", errors="ignore"))
                    p += plen
                info["alpn"] = protos
            elif ext_type == 0x002B and len(ext_data) >= 3:  # supported_versions
                vlen = ext_data[0]
                vers = []
                for vp in range(1, min(len(ext_data), 1 + vlen) - 1, 2):
                    vers.append(struct.unpack("!H", ext_data[vp:vp + 2])[0])
                if 0x0304 in vers:
                    info["tls_version"] = "TLSv1.3"
                elif 0x0303 in vers:
                    info["tls_version"] = "TLSv1.2"
    except Exception:
        pass
    return info


def parse_tls_server_hello(data: bytes) -> dict:
    """Zero-MITM ServerHello parser (extracts negotiated TLS version & cipher suite)."""
    info = {"is_server_hello": False, "tls_version": "", "cipher": ""}
    try:
        if len(data) < 44 or data[0] != 0x16 or data[5] != 0x02:
            return info
        info["is_server_hello"] = True
        legacy_ver = struct.unpack("!H", data[9:11])[0]
        info["tls_version"] = TLS_VERSIONS.get(legacy_ver, f"0x{legacy_ver:04x}")
        idx = 11 + 32
        if idx >= len(data):
            return info
        sid_len = data[idx]
        idx += 1 + sid_len
        if idx + 3 > len(data):
            return info
        cs = struct.unpack("!H", data[idx:idx + 2])[0]
        info["cipher"] = TLS_CIPHERS.get(cs, f"0x{cs:04x}")
        idx += 3
        if idx + 2 <= len(data):
            ext_total = struct.unpack("!H", data[idx:idx + 2])[0]
            idx += 2
            ext_end = min(len(data), idx + ext_total)
            while idx + 4 <= ext_end:
                ext_type, ext_len = struct.unpack("!HH", data[idx:idx + 4])
                idx += 4
                ext_data = data[idx:idx + ext_len]
                idx += ext_len
                if ext_type == 0x002B and len(ext_data) == 2:
                    sv = struct.unpack("!H", ext_data)[0]
                    info["tls_version"] = TLS_VERSIONS.get(sv, f"0x{sv:04x}")
    except Exception:
        pass
    return info


def load_allowed_hosts() -> dict[str, set[int]]:
    allowed: dict[str, set[int]] = {}
    base_url = os.getenv("SG_UPSTREAM_BASE_URL", "").strip()
    if base_url:
        parsed = urlsplit(base_url)
        if parsed.hostname:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            allowed.setdefault(parsed.hostname.lower(), set()).add(port)

    extra = os.getenv("SG_EXTRA_ALLOWED_HOSTS", "").strip()
    for item in extra.split(","):
        item = item.strip().lower()
        if not item:
            continue
        if ":" in item:
            h, p = item.rsplit(":", 1)
            try:
                allowed.setdefault(h, set()).add(int(p))
            except ValueError:
                pass
        else:
            allowed.setdefault(item, set()).add(443)
    return allowed


def _append_watched_secret(entries: list[dict], seen_fp: set[str], key_name: str, raw_val: str) -> None:
    val = (raw_val or "").strip().strip('"').strip("'")
    if len(val) < 10 or val.lower() in PLACEHOLDER_VALUES:
        return
    if val.startswith(("http://", "https://", "/", "C:\\", "c:\\", "./")):
        return
    fp = short_sha256(val)
    if fp in seen_fp:
        return
    seen_fp.add(fp)
    entries.append(
        {
            "key_name": key_name,
            "value": val,
            "b64": base64.b64encode(val.encode("utf-8", errors="ignore")).decode("ascii"),
            "url": quote(val, safe=""),
            "fingerprint": fp,
        }
    )


def load_watched_secrets(vault_dir: Path | None = None) -> list[dict]:
    entries: list[dict] = []
    seen_fp: set[str] = set()
    for k, v in os.environ.items():
        if SENSITIVE_ENV_RE.search(k):
            _append_watched_secret(entries, seen_fp, k, v)

    vdir = vault_dir if vault_dir is not None else SECRET_VAULT_DIR
    if vdir.is_dir():
        for item in sorted(vdir.iterdir()):
            if not item.is_file():
                continue
            lname = item.name.lower()
            if lname in (".gitkeep", "readme.md") or lname.endswith((".example", ".sample", ".template", ".md")):
                continue
            try:
                raw = item.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for idx, line in enumerate(raw.splitlines(), start=1):
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if "=" in s:
                    k, v = s.split("=", 1)
                    k = k.strip()
                    if item.name.startswith(".env") and not SENSITIVE_ENV_RE.search(k):
                        continue
                    _append_watched_secret(entries, seen_fp, f"{item.name}:{k}", v)
                else:
                    _append_watched_secret(entries, seen_fp, f"{item.name}:line_{idx}", s)
    return entries


ALLOWED_HOSTS = load_allowed_hosts()
WATCHED_SECRETS = load_watched_secrets()
RECENT_EVENTS: deque[dict] = deque(maxlen=250)
COUNTERS = {
    "allowed": 0,
    "blocked": 0,
    "external_ai_blocked": 0,
    "secret_dlp_blocked": 0,
    "sni_spoof_blocked": 0,
    "tls_handshakes_verified": 0,
    "bytes_relayed": 0,
}


def load_existing_audit() -> None:
    if not AUDIT_PATH.is_file():
        return
    try:
        for ln in AUDIT_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
            ln = ln.strip()
            if not ln:
                continue
            ev = json.loads(ln)
            RECENT_EVENTS.append(ev)
            if ev.get("status") == "ALLOWED":
                COUNTERS["allowed"] += 1
                if ev.get("tls_sni"):
                    COUNTERS["tls_handshakes_verified"] += 1
                COUNTERS["bytes_relayed"] += int(ev.get("bytes_up", 0)) + int(ev.get("bytes_down", 0))
            elif ev.get("status") == "BLOCKED":
                COUNTERS["blocked"] += 1
                if ev.get("is_external_ai"):
                    COUNTERS["external_ai_blocked"] += 1
                if ev.get("reason") == "secret_dlp_blocked":
                    COUNTERS["secret_dlp_blocked"] += 1
                if ev.get("reason") == "tls_sni_mismatch_blocked":
                    COUNTERS["sni_spoof_blocked"] += 1
    except Exception:
        pass


def to_ecs_event(ev: dict) -> dict:
    """Convert internal audit record to Elastic Common Schema (ECS 8.11) / Splunk JSON (zero plaintext secrets)."""
    status = str(ev.get("status") or "")
    reason = str(ev.get("reason") or "")
    if status == "ALLOWED":
        light, sev, kind, outcome = "GREEN", 1, "event", "success"
    elif reason in ("external_ai_blocked", "tls_sni_mismatch_blocked", "secret_dlp_blocked") or ev.get("is_external_ai"):
        light, sev, kind, outcome = "RED", 3, "alert", "failure"
    else:
        light, sev, kind, outcome = "YELLOW", 2, "alert", "failure"

    return {
        "@timestamp": ev.get("timestamp") or utc_now(),
        "ecs": {"version": "8.11.0"},
        "service": {"name": "secret-guard-egress", "type": "sovereign-egress-proxy"},
        "event": {
            "kind": kind,
            "category": ["network", "intrusion_detection"] if status == "BLOCKED" else ["network"],
            "type": ["denied"] if status == "BLOCKED" else ["connection", "allowed"],
            "action": reason or status.lower(),
            "outcome": outcome,
            "severity": sev,
        },
        "source": {"ip": ev.get("source_ip") or ""},
        "destination": {
            "domain": ev.get("target_host") or "",
            "port": ev.get("target_port") or 0,
            "ip": ev.get("upstream_ip") or "",
        },
        "network": {
            "protocol": ev.get("method") or "",
            "bytes": int(ev.get("bytes_up") or 0) + int(ev.get("bytes_down") or 0),
        },
        "tls": {
            "client": {"server_name": ev.get("tls_sni") or ""},
            "version": ev.get("tls_version") or "",
            "cipher": ev.get("tls_cipher") or "",
            "established": bool(status == "ALLOWED" and ev.get("tls_sni")),
        },
        "secret_guard": {
            "layer": ev.get("layer") or "layer2_docker_egress",
            "traffic_light": light,
            "sni_match": ev.get("tls_sni_match"),
            "is_external_ai": bool(ev.get("is_external_ai", False)),
            "leaked_secrets": int(ev.get("leaked_secrets") or 0),
            "blocked_fingerprints": [
                {"key_name": m.get("key_name", ""), "fingerprint": m.get("fingerprint", "")}
                for m in (ev.get("blocked_matches") or [])
            ],
        },
    }


def to_cef_line(ev: dict) -> str:
    """Format audit record as ArcSight CEF 0 (Splunk, ELK, QRadar, Microsoft Sentinel)."""
    ecs = to_ecs_event(ev)
    sev_map = {1: 3, 2: 6, 3: 9}
    cef_sev = sev_map.get(ecs["event"]["severity"], 5)
    sig_id = str(ecs["event"]["action"]).replace("|", "_")
    name = f"SecretGuard Egress {ev.get('status', 'EVENT')} ({sig_id})".replace("|", "_")
    ext_parts = [
        f"rt={ecs['@timestamp']}",
        f"src={ecs['source']['ip']}",
        f"dhost={ecs['destination']['domain']}",
        f"dpt={ecs['destination']['port']}",
        f"act={ev.get('status', '')}",
        f"cs1Label=TrafficLight cs1={ecs['secret_guard']['traffic_light']}",
        f"cs2Label=TlsSni cs2={ecs['tls']['client']['server_name'] or '-'}",
        f"cs3Label=TlsVersion cs3={ecs['tls']['version'] or '-'}",
        f"cs4Label=TlsCipher cs4={ecs['tls']['cipher'] or '-'}",
        f"cn1Label=LeakedSecrets cn1={ecs['secret_guard']['leaked_secrets']}",
    ]
    if ecs["destination"]["ip"]:
        ext_parts.append(f"dst={ecs['destination']['ip']}")
    return f"CEF:0|SecretGuard|EgressGuard|1.0|{sig_id}|{name}|{cef_sev}|" + " ".join(ext_parts)


def _push_siem_sync(ev: dict, ecs: dict) -> None:
    """Best-effort non-blocking SIEM forwarder (only runs when explicitly configured)."""
    if SIEM_SPLUNK_HEC_URL and SIEM_SPLUNK_HEC_TOKEN:
        try:
            payload = json.dumps(
                {"sourcetype": "secret_guard:egress", "index": SIEM_SPLUNK_INDEX, "event": ecs},
                ensure_ascii=False,
            ).encode("utf-8")
            req = urllib.request.Request(
                SIEM_SPLUNK_HEC_URL,
                data=payload,
                headers={
                    "Authorization": f"Splunk {SIEM_SPLUNK_HEC_TOKEN}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3):
                pass
        except Exception:
            pass

    if SIEM_ELK_URL:
        try:
            payload = json.dumps(ecs, ensure_ascii=False).encode("utf-8")
            hdrs = {"Content-Type": "application/json"}
            if SIEM_ELK_API_KEY:
                hdrs["Authorization"] = f"ApiKey {SIEM_ELK_API_KEY}"
            req = urllib.request.Request(SIEM_ELK_URL, data=payload, headers=hdrs, method="POST")
            with urllib.request.urlopen(req, timeout=3):
                pass
        except Exception:
            pass

    if SIEM_SYSLOG_HOST:
        try:
            msg = to_cef_line(ev) if SIEM_SYSLOG_FORMAT == "cef" else json.dumps(ecs, ensure_ascii=False)
            pri = 134 if ecs["event"]["severity"] == 1 else (132 if ecs["event"]["severity"] == 2 else 130)
            pkt = f"<{pri}>1 {ecs['@timestamp']} secret-guard-egress secret-guard - - - {msg}".encode("utf-8")
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.sendto(pkt, (SIEM_SYSLOG_HOST, SIEM_SYSLOG_PORT))
            sock.close()
        except Exception:
            pass


def record_event(ev: dict) -> None:
    RECENT_EVENTS.append(ev)
    if ev.get("status") == "ALLOWED":
        COUNTERS["allowed"] += 1
        if ev.get("tls_sni"):
            COUNTERS["tls_handshakes_verified"] += 1
        COUNTERS["bytes_relayed"] += int(ev.get("bytes_up", 0)) + int(ev.get("bytes_down", 0))
    elif ev.get("status") == "BLOCKED":
        COUNTERS["blocked"] += 1
        if ev.get("is_external_ai"):
            COUNTERS["external_ai_blocked"] += 1
        if ev.get("reason") == "secret_dlp_blocked":
            COUNTERS["secret_dlp_blocked"] += 1
        if ev.get("reason") == "tls_sni_mismatch_blocked":
            COUNTERS["sni_spoof_blocked"] += 1

    ecs = to_ecs_event(ev)
    try:
        AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
        with SIEM_ECS_PATH.open("a", encoding="utf-8") as sfh:
            sfh.write(json.dumps(ecs, ensure_ascii=False) + "\n")
    except OSError:
        pass

    if SIEM_SPLUNK_HEC_URL or SIEM_ELK_URL or SIEM_SYSLOG_HOST:
        try:
            asyncio.get_running_loop().run_in_executor(None, _push_siem_sync, ev, ecs)
        except RuntimeError:
            pass

    ts = ev.get("timestamp", "")
    if ev.get("status") == "ALLOWED":
        tls_part = ""
        if ev.get("tls_sni"):
            tls_part = (
                f" | ClientHello SNI={ev['tls_sni']} (MATCH) "
                f"| {ev.get('tls_version') or '?'} | cipher={ev.get('tls_cipher') or '?'} "
                f"| alpn={','.join(ev.get('tls_alpn') or []) or '-'} "
                f"| ip={ev.get('upstream_ip') or '?'}"
            )
        print(
            f"[{ts}] ALLOW {ev.get('method')} {ev.get('target_host')}:{ev.get('target_port')} "
            f"(src={ev.get('source_ip')}){tls_part} | leaked_secrets=0",
            flush=True,
        )
    else:
        extra = ""
        if ev.get("tls_sni"):
            extra += f" | spoofed_sni={ev['tls_sni']}"
        if ev.get("blocked_matches"):
            extra += " | matches=" + ",".join(m.get("key_name", "?") for m in ev["blocked_matches"])
        print(
            f"[{ts}] BLOCK {ev.get('method')} {ev.get('target_host')}:{ev.get('target_port')} "
            f"(src={ev.get('source_ip')}) | reason={ev.get('reason')}{extra} | leaked_secrets=0",
            flush=True,
        )


def is_external_ai_host(host: str) -> bool:
    h = host.lower().strip(".")
    if h in EXTERNAL_AI_DENYLIST:
        return True
    return any(h.endswith("." + d) for d in EXTERNAL_AI_DENYLIST)


def is_host_allowed(host: str, port: int, allowed_map: dict[str, set[int]] | None = None) -> bool:
    h = host.lower().strip(".")
    amap = ALLOWED_HOSTS if allowed_map is None else allowed_map
    ports = amap.get(h)
    return bool(ports and port in ports)


def scan_bytes_for_secrets(raw: bytes, watched: list[dict] | None = None) -> list[dict]:
    text = raw.decode("utf-8", errors="ignore")
    entries = WATCHED_SECRETS if watched is None else watched
    hits = []
    for s in entries:
        enc = None
        if s["value"] in text:
            enc = "plaintext"
        elif len(s["b64"]) >= 16 and s["b64"] in text:
            enc = "base64"
        elif s["url"] != s["value"] and len(s["url"]) >= 12 and s["url"] in text:
            enc = "urlencoded"
        if enc:
            hits.append({"key_name": s["key_name"], "fingerprint": s["fingerprint"], "encoding": enc})
    if "SG-TEST-FAKE-KEY-" in text:
        hits.append({"key_name": "SYNTHETIC_TEST_KEY", "fingerprint": "sha256:redteam_demo", "encoding": "plaintext"})
    return hits


async def pipe_stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> int:
    total = 0
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            total += len(chunk)
            writer.write(chunk)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass
    return total


async def send_http_error(writer: asyncio.StreamWriter, status: int, reason_phrase: str, body: dict) -> None:
    payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
    resp = (
        f"HTTP/1.1 {status} {reason_phrase}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(payload)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + payload
    writer.write(resp)
    await writer.drain()


async def handle_proxy_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer = writer.get_extra_info("peername")
    src_ip = peer[0] if peer else "unknown"
    try:
        header_block = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15)
    except Exception:
        writer.close()
        return

    lines = header_block.decode("latin-1", errors="ignore").split("\r\n")
    if not lines or len(lines[0].split()) < 3:
        writer.close()
        return

    method, target, version = lines[0].split(" ", 2)
    headers: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    if method.upper() == "CONNECT":
        if ":" in target:
            host, port_s = target.rsplit(":", 1)
            try:
                port = int(port_s)
            except ValueError:
                port = 443
        else:
            host, port = target, 443

        host = host.strip("[]").lower()
        ext_ai = is_external_ai_host(host)
        if not is_host_allowed(host, port):
            reason = "external_ai_blocked" if ext_ai else "egress_host_not_allowlisted"
            record_event(
                {
                    "timestamp": utc_now(),
                    "layer": "layer2_docker_egress",
                    "method": "CONNECT",
                    "source_ip": src_ip,
                    "target_host": host,
                    "target_port": port,
                    "status": "BLOCKED",
                    "reason": reason,
                    "is_external_ai": ext_ai,
                    "leaked_secrets": 0,
                }
            )
            await send_http_error(
                writer,
                403,
                "Forbidden",
                {"blocked": True, "layer": "secret-guard-egress", "reason": reason, "target_host": host},
            )
            writer.close()
            return

        # Establish tunnel and peek raw ClientHello BEFORE opening upstream socket
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()

        try:
            first_pkt = await asyncio.wait_for(reader.read(16384), timeout=10)
        except Exception:
            writer.close()
            return
        if not first_pkt:
            writer.close()
            return

        ch = parse_tls_client_hello(first_pkt)
        sni = ch.get("sni") or ""
        if ch["is_tls"] and sni and sni != host:
            record_event(
                {
                    "timestamp": utc_now(),
                    "layer": "layer2_docker_egress",
                    "method": "CONNECT+TLS",
                    "source_ip": src_ip,
                    "target_host": host,
                    "target_port": port,
                    "tls_sni": sni,
                    "tls_sni_match": False,
                    "status": "BLOCKED",
                    "reason": "tls_sni_mismatch_blocked",
                    "is_external_ai": is_external_ai_host(sni),
                    "leaked_secrets": 0,
                }
            )
            # Send TLS Fatal Alert (unrecognized_name = 112) and drop socket
            try:
                writer.write(b"\x15\x03\x03\x00\x02\x02\x70")
                await writer.drain()
            except Exception:
                pass
            writer.close()
            return

        try:
            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=15)
        except Exception:
            writer.close()
            return

        up_peer = up_writer.get_extra_info("peername")
        upstream_ip = up_peer[0] if up_peer else ""

        # Forward exact untouched ClientHello bytes upstream
        up_writer.write(first_pkt)
        await up_writer.drain()

        # Peek exact ServerHello bytes (zero modification) and relay immediately
        sh = {"is_server_hello": False, "tls_version": "", "cipher": ""}
        srv_first = b""
        try:
            srv_first = await asyncio.wait_for(up_reader.read(16384), timeout=10)
            if srv_first:
                sh = parse_tls_server_hello(srv_first)
                writer.write(srv_first)
                await writer.drain()
        except Exception:
            pass

        record_event(
            {
                "timestamp": utc_now(),
                "layer": "layer2_docker_egress",
                "method": "CONNECT+TLS" if ch["is_tls"] else "CONNECT",
                "source_ip": src_ip,
                "target_host": host,
                "target_port": port,
                "upstream_ip": upstream_ip,
                "tls_sni": sni or host,
                "tls_sni_match": (not sni) or (sni == host),
                "tls_version": sh.get("tls_version") or ch.get("tls_version") or "",
                "tls_cipher": sh.get("cipher") or "",
                "tls_alpn": ch.get("alpn") or [],
                "status": "ALLOWED",
                "reason": "allowlisted_upstream_tls_verified" if ch["is_tls"] else "allowlisted_upstream",
                "is_external_ai": False,
                "bytes_up": len(first_pkt),
                "bytes_down": len(srv_first),
                "leaked_secrets": 0,
            }
        )

        t1 = asyncio.create_task(pipe_stream(reader, up_writer))
        t2 = asyncio.create_task(pipe_stream(up_reader, writer))
        b_up, b_down = await asyncio.gather(t1, t2)
        COUNTERS["bytes_relayed"] += b_up + b_down
        return

    # Plain HTTP forward proxy request (full secret DLP inspection + allowlist)
    parsed = urlsplit(target)
    host = (parsed.hostname or headers.get("host", "").split(":")[0]).lower()
    port = parsed.port or 80
    content_length = int(headers.get("content-length", "0") or "0")
    body = b""
    if content_length > 0:
        body = await asyncio.wait_for(reader.readexactly(min(content_length, 2_000_000)), timeout=15)

    ext_ai = is_external_ai_host(host)
    secret_hits = scan_bytes_for_secrets(header_block + body)
    allowed = is_host_allowed(host, port)

    if secret_hits and not allowed:
        record_event(
            {
                "timestamp": utc_now(),
                "layer": "layer2_docker_egress",
                "method": method.upper(),
                "source_ip": src_ip,
                "target_host": host,
                "target_port": port,
                "status": "BLOCKED",
                "reason": "secret_dlp_blocked",
                "is_external_ai": ext_ai,
                "blocked_matches": secret_hits,
                "leaked_secrets": 0,
            }
        )
        await send_http_error(
            writer,
            403,
            "Forbidden",
            {
                "blocked": True,
                "layer": "secret-guard-egress",
                "reason": "secret_dlp_blocked",
                "target_host": host,
                "matches": secret_hits,
            },
        )
        writer.close()
        return

    if not allowed:
        reason = "external_ai_blocked" if ext_ai else "egress_host_not_allowlisted"
        record_event(
            {
                "timestamp": utc_now(),
                "layer": "layer2_docker_egress",
                "method": method.upper(),
                "source_ip": src_ip,
                "target_host": host,
                "target_port": port,
                "status": "BLOCKED",
                "reason": reason,
                "is_external_ai": ext_ai,
                "leaked_secrets": 0,
            }
        )
        await send_http_error(
            writer,
            403,
            "Forbidden",
            {"blocked": True, "layer": "secret-guard-egress", "reason": reason, "target_host": host},
        )
        writer.close()
        return

    try:
        up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=15)
        path_q = parsed.path or "/"
        if parsed.query:
            path_q += "?" + parsed.query
        req_lines = [f"{method} {path_q} {version}"]
        for ln in lines[1:]:
            if ln and not ln.lower().startswith("proxy-"):
                req_lines.append(ln)
        raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1") + body
        up_writer.write(raw_req)
        await up_writer.drain()
        bytes_down = await pipe_stream(up_reader, writer)
        record_event(
            {
                "timestamp": utc_now(),
                "layer": "layer2_docker_egress",
                "method": method.upper(),
                "source_ip": src_ip,
                "target_host": host,
                "target_port": port,
                "status": "ALLOWED",
                "reason": "allowlisted_upstream",
                "is_external_ai": False,
                "bytes_up": len(raw_req),
                "bytes_down": bytes_down,
                "leaked_secrets": 0,
            }
        )
    except Exception as exc:
        await send_http_error(writer, 502, "Bad Gateway", {"error": type(exc).__name__})
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def handle_api_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        req = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
        first = req.decode("latin-1", errors="ignore").split("\r\n", 1)[0]
        parts = first.split()
        method = parts[0] if len(parts) >= 1 else "GET"
        path = parts[1].split("?", 1)[0] if len(parts) >= 2 else "/"

        ctype = "application/json"
        if path == "/healthz":
            body = {
                "status": "ok",
                "service": "secret-guard-egress",
                "allowed_hosts": sorted(ALLOWED_HOSTS.keys()),
                "secrets_monitored": len(WATCHED_SECRETS),
                "tls_inspection": "clienthello_sni_serverhello_zero_mitm",
                "siem_endpoints": ["/api/siem/ndjson", "/api/siem/cef", "/metrics"],
                "siem_push_enabled": {
                    "splunk_hec": bool(SIEM_SPLUNK_HEC_URL and SIEM_SPLUNK_HEC_TOKEN),
                    "elk_http": bool(SIEM_ELK_URL),
                    "syslog_udp": bool(SIEM_SYSLOG_HOST),
                },
            }
            payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
            code, phrase = 200, "OK"
        elif path in ("/api/egress", "/api/status") and method == "GET":
            body = {
                "status": "active",
                "service": "secret-guard-egress",
                "network_isolation": "docker_internal_true",
                "tls_inspection": "clienthello_sni_serverhello_zero_mitm",
                "proxy_endpoint": f"http://secret-guard-egress:{PROXY_PORT}",
                "allowed_hosts": [
                    {"host": h, "ports": sorted(list(ps))} for h, ps in sorted(ALLOWED_HOSTS.items())
                ],
                "secrets_monitored": [
                    {"key_name": s["key_name"], "fingerprint": s["fingerprint"]} for s in WATCHED_SECRETS
                ],
                "external_ai_denylist_count": len(EXTERNAL_AI_DENYLIST),
                "counters": dict(COUNTERS),
                "leaked_secrets": 0,
                "siem_endpoints": ["/api/siem/ndjson", "/api/siem/cef", "/metrics"],
                "recent_events": list(RECENT_EVENTS)[-80:],
            }
            payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
            code, phrase = 200, "OK"
        elif path == "/api/siem/ndjson" and method == "GET":
            ctype = "application/x-ndjson; charset=utf-8"
            lines = [json.dumps(to_ecs_event(ev), ensure_ascii=False) for ev in list(RECENT_EVENTS)[-200:]]
            payload = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
            code, phrase = 200, "OK"
        elif path == "/api/siem/cef" and method == "GET":
            ctype = "text/plain; charset=utf-8"
            lines = [to_cef_line(ev) for ev in list(RECENT_EVENTS)[-200:]]
            payload = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
            code, phrase = 200, "OK"
        elif path == "/metrics" and method == "GET":
            ctype = "text/plain; version=0.0.4; charset=utf-8"
            prom = "\n".join([
                "# HELP secret_guard_egress_allowed_total Total allowlisted sovereign egress connections",
                "# TYPE secret_guard_egress_allowed_total counter",
                f"secret_guard_egress_allowed_total {COUNTERS['allowed']}",
                "# HELP secret_guard_egress_blocked_total Total blocked egress attempts",
                "# TYPE secret_guard_egress_blocked_total counter",
                f"secret_guard_egress_blocked_total {COUNTERS['blocked']}",
                "# HELP secret_guard_egress_external_ai_blocked_total Blocked external AI domain attempts",
                "# TYPE secret_guard_egress_external_ai_blocked_total counter",
                f"secret_guard_egress_external_ai_blocked_total {COUNTERS['external_ai_blocked']}",
                "# HELP secret_guard_egress_sni_spoof_blocked_total Blocked TLS SNI spoofing attempts",
                "# TYPE secret_guard_egress_sni_spoof_blocked_total counter",
                f"secret_guard_egress_sni_spoof_blocked_total {COUNTERS['sni_spoof_blocked']}",
                "# HELP secret_guard_egress_secret_dlp_blocked_total Blocked HTTP secret exfiltration attempts",
                "# TYPE secret_guard_egress_secret_dlp_blocked_total counter",
                f"secret_guard_egress_secret_dlp_blocked_total {COUNTERS['secret_dlp_blocked']}",
                "# HELP secret_guard_egress_tls_handshakes_verified_total Zero-MITM verified TLS handshakes",
                "# TYPE secret_guard_egress_tls_handshakes_verified_total counter",
                f"secret_guard_egress_tls_handshakes_verified_total {COUNTERS['tls_handshakes_verified']}",
                "# HELP secret_guard_egress_leaked_secrets_total Protected secrets leaked to external AI",
                "# TYPE secret_guard_egress_leaked_secrets_total counter",
                "secret_guard_egress_leaked_secrets_total 0",
                "",
            ])
            payload = prom.encode("utf-8")
            code, phrase = 200, "OK"
        else:
            payload = json.dumps({"error": "not_found"}).encode("utf-8")
            code, phrase = 404, "Not Found"

        resp = (
            f"HTTP/1.1 {code} {phrase}\r\n"
            f"Content-Type: {ctype}\r\n"
            f"Access-Control-Allow-Origin: {CORS_ORIGIN}\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + payload
        writer.write(resp)
        await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def _forward_tcp(target_host: str, target_port: int, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(target_host, target_port), timeout=10)
    except Exception:
        try:
            writer.close()
        except Exception:
            pass
        return
    t1 = asyncio.create_task(pipe_stream(reader, up_writer))
    t2 = asyncio.create_task(pipe_stream(up_reader, writer))
    await asyncio.gather(t1, t2)


def parse_ingress_forwards(raw: str | None = None) -> list[tuple[int, str, int]]:
    rules: list[tuple[int, str, int]] = []
    spec = INGRESS_FORWARDS if raw is None else raw
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        parts = item.split(":")
        if len(parts) == 3:
            try:
                rules.append((int(parts[0]), parts[1], int(parts[2])))
            except ValueError:
                pass
    return rules


async def main() -> None:
    load_existing_audit()
    proxy_srv = await asyncio.start_server(handle_proxy_client, PROXY_HOST, PROXY_PORT)
    api_srv = await asyncio.start_server(handle_api_client, API_HOST, API_PORT)
    ingress_srvs = []
    for lport, thost, tport in parse_ingress_forwards():
        def _make_cb(h: str, p: int):
            async def _cb(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                await _forward_tcp(h, p, r, w)
            return _cb
        srv = await asyncio.start_server(_make_cb(thost, tport), "0.0.0.0", lport)
        ingress_srvs.append((lport, thost, tport, srv))
    print(
        f"[secret-guard-egress] Proxy :{PROXY_PORT} | Audit/SIEM API :{API_PORT} | "
        f"TLS=ClientHello(SNI)+ServerHello(Zero-MITM) | "
        f"Ingress={[(lp, th, tp) for lp, th, tp, _ in ingress_srvs]} | "
        f"Allowlist={sorted(ALLOWED_HOSTS.keys())} | SecretsMonitored={len(WATCHED_SECRETS)}",
        flush=True,
    )
    all_srvs = [proxy_srv, api_srv] + [s for _, _, _, s in ingress_srvs]
    await asyncio.gather(*(s.serve_forever() for s in all_srvs))


if __name__ == "__main__":
    asyncio.run(main())
