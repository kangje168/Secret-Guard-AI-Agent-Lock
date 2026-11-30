"""Internal Air-Gapped Enclave Probe Server (runs inside `secret-guard-probe`).

Listens ONLY on the `secret-guard-isolated` Docker `internal: true` network (never
published on host ports and never granted `/var/run/docker.sock`). Allows the
containerized `secret-guard-dashboard` to trigger live Layer-2 kernel, TLS, SNI,
and Secret-DLP red-team proofs from inside the air-gapped enclave.
"""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from src.terminal_proof import run_enclave_proofs

PROBE_HOST = "0.0.0.0"
PROBE_PORT = int(os.getenv("SG_PROBE_PORT", "8011"))


class ProbeHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_json(self, code: int, obj: dict) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path in ("/healthz", "/health"):
            self._send_json(200, {"status": "ok", "service": "secret-guard-probe", "network": "secret-guard-isolated"})
        else:
            self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path == "/run-redteam":
            self._send_json(200, run_enclave_proofs(verbose=False))
        else:
            self._send_json(404, {"error": "not_found"})


def main() -> None:
    srv = ThreadingHTTPServer((PROBE_HOST, PROBE_PORT), ProbeHandler)
    print(f"[secret-guard-probe] Listening inside isolated enclave on :{PROBE_PORT}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
