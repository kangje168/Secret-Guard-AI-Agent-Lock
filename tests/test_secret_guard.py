"""Offline unit tests for standalone Secret Guard (Layer 1, Layer 2, Layer 3)."""
from __future__ import annotations

import base64
import struct
import tempfile
import unittest
from pathlib import Path

from src import egress_guard, os_audit, secret_guard


def _build_client_hello(sni: str, tls13: bool = True, alpn: list[str] | None = None) -> bytes:
    exts = bytearray()
    # SNI extension (0x0000)
    host_b = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(host_b)) + host_b
    sni_body = struct.pack("!H", len(sni_entry)) + sni_entry
    exts += struct.pack("!HH", 0x0000, len(sni_body)) + sni_body

    # ALPN extension (0x0010)
    if alpn:
        proto_list = b"".join(bytes([len(p)]) + p.encode("ascii") for p in alpn)
        alpn_body = struct.pack("!H", len(proto_list)) + proto_list
        exts += struct.pack("!HH", 0x0010, len(alpn_body)) + alpn_body

    # supported_versions extension (0x002B)
    if tls13:
        sv_body = b"\x04\x03\x04\x03\x03"
        exts += struct.pack("!HH", 0x002B, len(sv_body)) + sv_body

    body = bytearray()
    body += b"\x03\x03"  # legacy version TLS 1.2
    body += b"\x11" * 32  # random
    body += b"\x00"  # session_id len
    body += struct.pack("!H", 4) + b"\x13\x01\x13\x02"  # 2 cipher suites
    body += b"\x01\x00"  # compression
    body += struct.pack("!H", len(exts)) + exts

    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
    return bytes(record)


def _build_server_hello(cipher: int = 0x1301, tls13: bool = True) -> bytes:
    exts = bytearray()
    if tls13:
        exts += struct.pack("!HHH", 0x002B, 2, 0x0304)
    body = bytearray()
    body += b"\x03\x03"
    body += b"\x22" * 32
    body += b"\x00"
    body += struct.pack("!H", cipher)
    body += b"\x00"
    body += struct.pack("!H", len(exts)) + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


class TestLayer1SecretGuard(unittest.TestCase):
    def test_self_test_passes_all_five_checks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            orig_dir, orig_cfg, orig_log = secret_guard.STATE_DIR, secret_guard.CONFIG_PATH, secret_guard.AUDIT_LOG
            try:
                secret_guard.STATE_DIR = Path(td)
                secret_guard.CONFIG_PATH = Path(td) / "protected_files.json"
                secret_guard.AUDIT_LOG = Path(td) / "audit.jsonl"
                res = secret_guard.run_self_test()
                self.assertTrue(res["all_passed"], res)
                self.assertEqual(len(res["tests"]), 5)
            finally:
                secret_guard.STATE_DIR, secret_guard.CONFIG_PATH, secret_guard.AUDIT_LOG = orig_dir, orig_cfg, orig_log

    def test_fake_marker_skipped_in_generic_regex(self) -> None:
        hits = secret_guard.scan_text_for_secrets("example sk-test-FAKE1234567890ABCDEFGHIJ", [], include_generic=True)
        self.assertEqual(hits, [])


class TestLayer2EgressGuard(unittest.TestCase):
    def test_parse_tls_client_and_server_hello(self) -> None:
        ch_bytes = _build_client_hello("api.sovereign.example", tls13=True, alpn=["h2", "http/1.1"])
        ch = egress_guard.parse_tls_client_hello(ch_bytes)
        self.assertTrue(ch["is_tls"])
        self.assertEqual(ch["sni"], "api.sovereign.example")
        self.assertEqual(ch["tls_version"], "TLSv1.3")
        self.assertEqual(ch["alpn"], ["h2", "http/1.1"])
        self.assertEqual(ch["cipher_count"], 2)

        sh_bytes = _build_server_hello(cipher=0x1301, tls13=True)
        sh = egress_guard.parse_tls_server_hello(sh_bytes)
        self.assertTrue(sh["is_server_hello"])
        self.assertEqual(sh["tls_version"], "TLSv1.3")
        self.assertEqual(sh["cipher"], "TLS_AES_128_GCM_SHA256")

    def test_allowlist_and_external_ai_denylist(self) -> None:
        self.assertTrue(egress_guard.is_external_ai_host("api.openai.com"))
        self.assertTrue(egress_guard.is_external_ai_host("sub.api.anthropic.com"))
        self.assertFalse(egress_guard.is_external_ai_host("example.com"))

        amap = {"example.com": {443}}
        self.assertTrue(egress_guard.is_host_allowed("example.com", 443, amap))
        self.assertFalse(egress_guard.is_host_allowed("example.com", 80, amap))
        self.assertFalse(egress_guard.is_host_allowed("api.openai.com", 443, amap))

    def test_vault_loading_and_secret_dlp(self) -> None:
        secret_val = "ULTRA_SECRET_VAL_9988776655"
        b64_val = base64.b64encode(secret_val.encode("utf-8")).decode("ascii")
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / ".gitkeep").write_text("ignore me", encoding="utf-8")
            (Path(td) / ".env.example").write_text("API_KEY=SHOULD_BE_SKIPPED_123456\n", encoding="utf-8")
            (Path(td) / "service.env").write_text(f"SERVICE_API_KEY={secret_val}\n", encoding="utf-8")
            watched = egress_guard.load_watched_secrets(Path(td))
            keys = [w["key_name"] for w in watched]
            self.assertIn("service.env:SERVICE_API_KEY", keys)

            hits_plain = egress_guard.scan_bytes_for_secrets(f"token={secret_val}".encode(), watched)
            self.assertEqual(hits_plain[0]["encoding"], "plaintext")

            hits_b64 = egress_guard.scan_bytes_for_secrets(f"blob={b64_val}".encode(), watched)
            self.assertEqual(hits_b64[0]["encoding"], "base64")

            hits_syn = egress_guard.scan_bytes_for_secrets(b"key=SG-TEST-FAKE-KEY-12345", [])
            self.assertEqual(hits_syn[0]["key_name"], "SYNTHETIC_TEST_KEY")

    def test_ecs_and_cef_formatting_zero_plaintext(self) -> None:
        ev = {
            "timestamp": "2026-11-30T15:00:00+00:00",
            "method": "CONNECT+TLS",
            "source_ip": "172.25.0.3",
            "target_host": "example.com",
            "target_port": 443,
            "upstream_ip": "93.184.216.34",
            "tls_sni": "example.com",
            "tls_sni_match": True,
            "tls_version": "TLSv1.3",
            "tls_cipher": "TLS_AES_128_GCM_SHA256",
            "status": "ALLOWED",
            "reason": "allowlisted_upstream_tls_verified",
            "leaked_secrets": 0,
        }
        ecs = egress_guard.to_ecs_event(ev)
        self.assertEqual(ecs["ecs"]["version"], "8.11.0")
        self.assertEqual(ecs["secret_guard"]["traffic_light"], "GREEN")
        self.assertEqual(ecs["secret_guard"]["leaked_secrets"], 0)
        cef = egress_guard.to_cef_line(ev)
        self.assertTrue(cef.startswith("CEF:0|SecretGuard|EgressGuard|1.0|"))
        self.assertIn("cs1=GREEN", cef)

    def test_parse_ingress_forwards(self) -> None:
        rules = egress_guard.parse_ingress_forwards("8109:secret-guard-dashboard:8009, 8080:my-app:8080")
        self.assertEqual(rules, [(8109, "secret-guard-dashboard", 8009), (8080, "my-app", 8080)])


class TestLayer3OsAudit(unittest.TestCase):
    def test_collect_os_audit_returns_expected_keys(self) -> None:
        data = os_audit.collect_os_audit()
        for key in ("timestamp", "runtime", "files_total", "files_acl_hardened", "event_4663"):
            self.assertIn(key, data)


if __name__ == "__main__":
    unittest.main()
