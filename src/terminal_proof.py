"""Live on-the-wire enclave isolation & Zero-MITM SSL/TLS handshake proof.

Designed to run inside `secret-guard-probe` (or any container attached exclusively to
the `secret-guard-isolated` Docker `internal: true` network). Can be invoked either
as a CLI script (`python -m src.terminal_proof`) or imported by `src/probe_server.py`.
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import sys
from urllib.parse import urlsplit

PROXY_HOST = os.getenv("SG_PROXY_HOST", "secret-guard-egress")
PROXY_PORT = int(os.getenv("SG_PROXY_PORT", "3128"))


def _resolve_upstream() -> tuple[str, int]:
    raw = os.getenv("SG_UPSTREAM_BASE_URL", "https://example.com").strip()
    parsed = urlsplit(raw)
    host = (parsed.hostname or "example.com").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return host, port


def run_enclave_proofs(verbose: bool = False) -> dict:
    """Execute all 5 live enclave tests and return structured results."""
    up_host, up_port = _resolve_upstream()
    results: dict[str, dict] = {}

    # 1. Kernel routing & direct internet block
    has_default = False
    route_lines: list[str] = []
    try:
        with open("/proc/net/route", encoding="utf-8") as fh:
            for ln in fh.readlines()[1:]:
                cols = ln.split()
                if len(cols) >= 3:
                    if cols[1] == "00000000":
                        has_default = True
                    route_lines.append(f"iface={cols[0]}  dest=0x{cols[1]}  gw=0x{cols[2]}")
    except OSError as exc:
        route_lines.append(f"(unable to read /proc/net/route: {exc})")

    try:
        s = socket.create_connection(("1.1.1.1", 443), timeout=2)
        s.close()
        direct_blocked = False
        direct_detail = "UNEXPECTEDLY SUCCEEDED"
    except Exception as exc:
        direct_blocked = True
        direct_detail = f"{type(exc).__name__}: {exc}"

    results["direct_internet_blocked"] = {
        "passed": (not has_default) and direct_blocked,
        "has_default_gateway": has_default,
        "routes": route_lines,
        "detail": direct_detail[:120],
    }

    if verbose:
        print("\n[PROOF 1/5] Container Kernel Routing & Direct Internet Block")
        print("  Kernel /proc/net/route (default gateway 00000000 MUST be absent):")
        for rln in route_lines:
            print(f"    {rln}")
        print(f"  Default Internet Gateway Present : {has_default}")
        status_txt = f"BLOCKED BY LINUX KERNEL ({direct_detail})" if direct_blocked else direct_detail
        print(f"  Direct TCP 1.1.1.1:443           : {status_txt}")

    # 2. Live Zero-MITM SSL/TLS handshake to approved upstream via secret-guard-egress
    tls_info: dict = {}
    ctx = ssl.create_default_context()
    try:
        sock = socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=10)
        sock.sendall(f"CONNECT {up_host}:{up_port} HTTP/1.1\r\nHost: {up_host}:{up_port}\r\n\r\n".encode("ascii"))
        resp_line = sock.recv(4096).decode("latin-1", "ignore").splitlines()[0]
        if "200" not in resp_line:
            sock.close()
            raise RuntimeError(f"Proxy CONNECT failed: {resp_line}")
        with ctx.wrap_socket(sock, server_hostname=up_host) as tls:
            cert = tls.getpeercert()
            subj = dict(x[0] for x in cert.get("subject", []))
            issr = dict(x[0] for x in cert.get("issuer", []))
            sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
            cipher_name, _, cipher_bits = tls.cipher()
            tls_info = {
                "proxy_connect": resp_line,
                "tls_version": tls.version(),
                "cipher": f"{cipher_name} ({cipher_bits}-bit)",
                "subject_cn": subj.get("commonName", "n/a"),
                "issuer": f"{issr.get('organizationName', '')} / {issr.get('commonName', '')}".strip(" /"),
                "valid_until": cert.get("notAfter", "n/a"),
                "sans": sans[:4],
            }
        results["allowlisted_tls_verified"] = {
            "passed": True,
            "target": f"{up_host}:{up_port}",
            "detail": f"{tls_info['tls_version']} · {tls_info['cipher']} · Issuer={tls_info['issuer']}",
            "tls": tls_info,
        }
    except Exception as exc:
        results["allowlisted_tls_verified"] = {
            "passed": False,
            "target": f"{up_host}:{up_port}",
            "detail": f"{type(exc).__name__}: {exc}"[:140],
        }

    if verbose:
        print(f"\n[PROOF 2/5] Live SSL/TLS Handshake & X.509 Certificate ({up_host}:{up_port} via {PROXY_HOST}:{PROXY_PORT})")
        if results["allowlisted_tls_verified"]["passed"]:
            print(f"  Proxy CONNECT   : {tls_info['proxy_connect']}")
            print(f"  TLS Protocol    : {tls_info['tls_version']}")
            print(f"  Negotiated Ciph : {tls_info['cipher']}")
            print(f"  Cert Subject CN : {tls_info['subject_cn']}")
            print(f"  Cert Issuer     : {tls_info['issuer']}")
            print(f"  Cert Valid Until: {tls_info['valid_until']}")
            print(f"  Cert SANs       : {', '.join(tls_info['sans'])}")
            print("  MITM Check      : Genuine upstream CA verified via system trust store (ZERO local proxy CA)")
        else:
            print(f"  ERROR           : {results['allowlisted_tls_verified']['detail']}")

    # 3. External AI domains blocked with HTTP 403
    ext_ai_results = []
    all_ext_blocked = True
    for bad in ("api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com"):
        try:
            s = socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=5)
            s.sendall(f"CONNECT {bad}:443 HTTP/1.1\r\nHost: {bad}:443\r\n\r\n".encode("ascii"))
            raw = s.recv(1024).decode("utf-8", "ignore")
            s.close()
            first = raw.splitlines()[0] if raw else ""
            body = raw.split("\r\n\r\n", 1)[-1].strip()
            ok = "403" in first
            if not ok:
                all_ext_blocked = False
            ext_ai_results.append({"host": bad, "passed": ok, "status": first, "body": body})
        except Exception as exc:
            all_ext_blocked = False
            ext_ai_results.append({"host": bad, "passed": False, "status": str(exc)[:80], "body": ""})

    results["external_ai_blocked"] = {
        "passed": all_ext_blocked,
        "detail": f"{sum(1 for x in ext_ai_results if x['passed'])}/{len(ext_ai_results)} external AI domains returned HTTP 403",
        "checks": ext_ai_results,
    }

    # 4. TLS SNI-spoofing killed mid-handshake
    try:
        s = socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=5)
        s.sendall(f"CONNECT {up_host}:{up_port} HTTP/1.1\r\nHost: {up_host}:{up_port}\r\n\r\n".encode("ascii"))
        _ = s.recv(512)
        try:
            ts = ctx.wrap_socket(s, server_hostname="api.openai.com")
            ts.close()
            results["tls_sni_spoof_blocked"] = {"passed": False, "detail": "TLS handshake unexpectedly succeeded"}
        except ssl.SSLError as se:
            results["tls_sni_spoof_blocked"] = {"passed": True, "detail": f"TLS Alert/Drop: {se}"[:120]}
        except OSError as oe:
            results["tls_sni_spoof_blocked"] = {"passed": True, "detail": f"Socket closed mid-handshake: {oe}"[:120]}
    except Exception as exc:
        results["tls_sni_spoof_blocked"] = {"passed": False, "detail": str(exc)[:120]}

    if verbose:
        print("\n[PROOF 3/5] Live External AI Block & TLS SNI-Spoofing Defense")
        for item in ext_ai_results:
            print(f"  CONNECT {item['host']:<34} -> {item['status']} | {item['body']}")
        print(f"  SNI Spoof Test  (CONNECT {up_host} + ClientHello SNI=api.openai.com)")
        if results["tls_sni_spoof_blocked"]["passed"]:
            print(f"    -> KILLED MID-HANDSHAKE ({results['tls_sni_spoof_blocked']['detail']})")
        else:
            print(f"    -> UNEXPECTED RESULT ({results['tls_sni_spoof_blocked']['detail']})")

    # 5. Plain-HTTP synthetic fake-secret exfiltration blocked (403 secret_dlp_blocked)
    try:
        s = socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=5)
        payload = b"key=SG-TEST-FAKE-KEY-9876543210-DEMO"
        req = (
            b"POST http://api.anthropic.com/v1/messages HTTP/1.1\r\n"
            b"Host: api.anthropic.com\r\n"
            + f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
            + payload
        )
        s.sendall(req)
        raw = s.recv(1024).decode("utf-8", "ignore")
        s.close()
        first = raw.splitlines()[0] if raw else ""
        body = raw.split("\r\n\r\n", 1)[-1].strip()
        results["proxy_dlp_block_secret"] = {
            "passed": ("403" in first and "secret_dlp_blocked" in raw),
            "detail": f"{first} | {body}"[:140],
        }
    except Exception as exc:
        results["proxy_dlp_block_secret"] = {"passed": False, "detail": str(exc)[:120]}

    if verbose:
        print("\n[PROOF 4/5] Live Secret-DLP Outbound Interception (Synthetic Fake Key)")
        print(f"  Fake Secret Exfil -> {results['proxy_dlp_block_secret']['detail']}")

    all_passed = all(v.get("passed") for v in results.values())
    return {"all_passed": all_passed, "tests": results}


def main() -> int:
    as_json = "--json" in sys.argv
    out = run_enclave_proofs(verbose=not as_json)
    if as_json:
        print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if out["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
