from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

RUNBOOKS_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RUNBOOKS_DIR))

import verify_recovery  # noqa: E402
import webhook_alert  # noqa: E402


def test_hmac_signature_signing_and_verification() -> None:
    payload = webhook_alert.build_alert_payload(
        event="canary_threshold_breached",
        severity="critical",
        summary="3 consecutive canary probes failed",
        trace_id="4bf92f3577b34da6a3ce929d0e0e4736",
        consecutive_failures=3,
    )
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = webhook_alert.sign_payload(raw, "test-secret")
    assert sig.startswith("sha256=")
    assert webhook_alert.verify_signature(raw, "test-secret", sig)
    assert not webhook_alert.verify_signature(raw, "wrong-secret", sig)


def test_send_signed_webhook_delivers_verifiable_signature() -> None:
    received: dict[str, Any] = {}

    class Receiver(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            received["sig"] = self.headers.get("X-GhostUser-Signature", "")
            received["body"] = body
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"accepted":true}')

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        payload = webhook_alert.build_alert_payload(
            event="sre_remediation_recovered",
            severity="info",
            summary="Recovered",
        )
        code, _ = webhook_alert.send_signed_webhook(
            f"http://127.0.0.1:{srv.server_address[1]}/webhook",
            "my-secret",
            payload,
        )
        assert code == 200
        assert webhook_alert.verify_signature(received["body"], "my-secret", received["sig"])
    finally:
        srv.shutdown()


def test_verify_recovery_polls_canary_probe() -> None:
    calls = {"n": 0}

    class MockCP(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            calls["n"] += 1
            healthy = calls["n"] >= 2
            payload = {
                "run": {"id": f"r{calls['n']}", "status": "passed" if healthy else "failed"},
                "canary": {"healthy": healthy, "consecutive_failures": 0 if healthy else 1},
            }
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockCP)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        ok, _ = verify_recovery.verify_recovery(
            f"http://127.0.0.1:{srv.server_address[1]}", max_attempts=3, delay_seconds=0.05
        )
        assert ok is True
        assert calls["n"] == 2
    finally:
        srv.shutdown()


def test_bash_runbooks_syntax_and_dry_run() -> None:
    for script in ["capture_diagnostics.sh", "auto_remediate.sh"]:
        res = subprocess.run(["bash", "-n", str(RUNBOOKS_DIR / script)], capture_output=True, text=True)
        assert res.returncode == 0, f"{script} syntax check failed: {res.stderr}"

    dry = subprocess.run(
        ["bash", str(RUNBOOKS_DIR / "auto_remediate.sh"), "--dry-run"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "DRY-RUN" in dry.stdout
    assert "sha256=" in dry.stdout
