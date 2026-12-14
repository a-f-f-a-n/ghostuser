from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

RUNBOOKS_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RUNBOOKS_DIR))

import circuit_breaker
import verify_recovery
import webhook_alert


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
        res = subprocess.run(["bash", "-n", str(RUNBOOKS_DIR / script)], check=False, capture_output=True, text=True)
        assert res.returncode == 0, f"{script} syntax check failed: {res.stderr}"

    dry = subprocess.run(
        ["bash", str(RUNBOOKS_DIR / "auto_remediate.sh"), "--dry-run"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "DRY-RUN" in dry.stdout
    assert "sha256=" in dry.stdout


def test_send_signed_webhook_handles_unreachable_endpoint() -> None:
    import socket

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    dead_port = sock.getsockname()[1]
    sock.close()

    payload = webhook_alert.build_alert_payload(
        event="sre_remediation_triggered",
        severity="critical",
        summary="Unreachable webhook test",
    )
    code, msg = webhook_alert.send_signed_webhook(
        f"http://127.0.0.1:{dead_port}/webhook", "test-secret", payload, timeout=1.0
    )
    assert code == 0
    assert len(msg) > 0


def test_verify_recovery_rejects_gate_failed_and_forwards_api_key(monkeypatch) -> None:
    seen_headers: list[str] = []

    class MockGateFailCP(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            seen_headers.append(self.headers.get("X-API-Key", ""))
            payload = {
                "run": {"id": "r-gate-fail", "status": "passed", "gate_passed": False},
                "canary": {"healthy": True, "consecutive_failures": 0},
            }
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockGateFailCP)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("CONTROL_PLANE_API_KEY", "test-cp-key")
    try:
        ok, _ = verify_recovery.verify_recovery(
            f"http://127.0.0.1:{srv.server_address[1]}", max_attempts=1, delay_seconds=0.01, timeout=5.0
        )
        assert ok is False
        assert seen_headers == ["test-cp-key"]
    finally:
        srv.shutdown()


def test_auto_remediate_rejects_unknown_argument() -> None:
    res = subprocess.run(
        ["bash", str(RUNBOOKS_DIR / "auto_remediate.sh"), "--bogus-flag"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 2
    assert "Unknown argument" in res.stderr


def test_circuit_breaker_state_transitions(tmp_path: Path) -> None:
    state_file = tmp_path / "cb.json"
    policy = {"max_failures": 3, "window_seconds": 900.0, "cooldown_seconds": 300.0}

    allowed, view = circuit_breaker.check_circuit(state_file, now=1000.0, **policy)
    assert allowed is True
    assert view["state"] == "closed"

    # Failures below max_failures keep breaker closed
    v1 = circuit_breaker.record_outcome(state_file, "failure", now=1010.0, **policy)
    assert v1["state"] == "closed"
    assert v1["failures_in_window"] == 1
    assert v1["consecutive_failures"] == 1

    v2 = circuit_breaker.record_outcome(state_file, "failure", now=1020.0, **policy)
    assert v2["state"] == "closed"
    assert v2["failures_in_window"] == 2

    # 3rd failure opens breaker
    v3 = circuit_breaker.record_outcome(state_file, "failure", now=1030.0, **policy)
    assert v3["state"] == "open"
    assert v3["allowed"] is False

    # Check within cooldown blocks and increments total_blocked
    allowed_blocked, v_block = circuit_breaker.check_circuit(state_file, now=1200.0, **policy)
    assert allowed_blocked is False
    assert v_block["state"] == "open"
    assert v_block["total_blocked"] == 1
    assert v_block["retry_after_seconds"] == 130.0

    # After cooldown expires, check transitions to half_open and allows 1 probe
    allowed_probe, v_half = circuit_breaker.check_circuit(state_file, now=1330.0, **policy)
    assert allowed_probe is True
    assert v_half["state"] == "half_open"

    # Concurrent second check while half_open probe is active blocks
    allowed_dup, v_dup = circuit_breaker.check_circuit(state_file, now=1340.0, **policy)
    assert allowed_dup is False
    assert v_dup["state"] == "half_open"
    assert v_dup["total_blocked"] == 2

    # Failed probe in half_open immediately re-opens breaker
    v_reopen = circuit_breaker.record_outcome(state_file, "failure", now=1350.0, **policy)
    assert v_reopen["state"] == "open"
    assert v_reopen["opened_at"] == 1350.0

    # Wait cooldown again, enter half_open, then succeed -> closes and resets failures
    allowed_probe2, v_half2 = circuit_breaker.check_circuit(state_file, now=1650.0, **policy)
    assert allowed_probe2 is True
    assert v_half2["state"] == "half_open"

    v_closed = circuit_breaker.record_outcome(state_file, "success", now=1660.0, **policy)
    assert v_closed["state"] == "closed"
    assert v_closed["consecutive_failures"] == 0
    assert v_closed["failures_in_window"] == 0


def test_circuit_breaker_window_pruning_and_cli(tmp_path: Path) -> None:
    state_file = tmp_path / "nested" / "cb.json"
    policy = {"max_failures": 2, "window_seconds": 60.0, "cooldown_seconds": 100.0}

    # First failure at t=100, second at t=200 (first has aged out of 60s window) -> stays closed
    circuit_breaker.record_outcome(state_file, "failure", now=100.0, **policy)
    v2 = circuit_breaker.record_outcome(state_file, "failure", now=200.0, **policy)
    assert v2["state"] == "closed"
    assert v2["failures_in_window"] == 1

    # Verify strict 0600 file permissions on persisted state
    mode = stat.S_IMODE(os.stat(state_file).st_mode)
    assert mode == 0o600

    # Third failure within 60s of t=200 opens circuit
    script = str(RUNBOOKS_DIR / "circuit_breaker.py")
    common = [
        "--state-file",
        str(state_file),
        "--max-failures",
        "2",
        "--window-seconds",
        "60",
        "--cooldown-seconds",
        "100",
    ]
    rec = subprocess.run(
        [sys.executable, script, "record", *common, "--outcome", "failure", "--now", "210"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert json.loads(rec.stdout)["state"] == "open"

    # CLI check returns exit code 3 when open
    chk = subprocess.run(
        [sys.executable, script, "check", *common, "--now", "220"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert chk.returncode == 3
    assert json.loads(chk.stdout)["allowed"] is False

    # CLI reset closes circuit
    rst = subprocess.run(
        [sys.executable, script, "reset", *common, "--now", "225"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert json.loads(rst.stdout)["state"] == "closed"


def test_auto_remediate_suppresses_when_circuit_open(tmp_path: Path) -> None:
    remediations: list[dict[str, Any]] = []
    webhooks: list[dict[str, Any]] = []

    class MockControlPlane(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/api/v1/canary/status":
                body = json.dumps({"consecutive_failures": 4, "last_trace_id": "trace-cb-open-1"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8"))
            if self.path == "/api/v1/remediations":
                remediations.append(payload)
                self.send_response(201)
                self.end_headers()
                self.wfile.write(b"{}")
                return
            if self.path == "/api/v1/webhook/test-receiver":
                webhooks.append(
                    {
                        "sig": self.headers.get("X-GhostUser-Signature", ""),
                        "raw": raw,
                        "payload": payload,
                    }
                )
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"accepted":true}')
                return
            self.send_response(404)
            self.end_headers()

    state_file = tmp_path / "cb_open.json"
    circuit_breaker.record_outcome(state_file, "failure", max_failures=1, window_seconds=900, cooldown_seconds=3600)

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_docker = fake_bin / "docker"
    fake_docker.write_text("#!/usr/bin/env bash\necho DOCKER_SHOULD_NOT_RUN >&2\nexit 99\n", encoding="utf-8")
    fake_docker.chmod(0o755)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockControlPlane)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base_url = f"http://127.0.0.1:{srv.server_address[1]}"
        env = os.environ.copy()
        env["PATH"] = f"{fake_bin}:{env['PATH']}"
        env["CONTROL_PLANE_URL"] = base_url
        env["WEBHOOK_URL"] = f"{base_url}/api/v1/webhook/test-receiver"
        env["WEBHOOK_SECRET"] = "cb-test-secret"
        env["CIRCUIT_BREAKER_STATE_FILE"] = str(state_file)
        env["CIRCUIT_BREAKER_MAX_FAILURES"] = "1"
        env["CIRCUIT_BREAKER_COOLDOWN_SECONDS"] = "3600"

        res = subprocess.run(
            ["bash", str(RUNBOOKS_DIR / "auto_remediate.sh")],
            env=env,
            check=False,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 3, f"expected exit 3, got {res.returncode}\nstdout={res.stdout}\nstderr={res.stderr}"
        assert "Circuit breaker is OPEN" in res.stdout
        assert "DOCKER_SHOULD_NOT_RUN" not in res.stderr
        assert len(remediations) == 1
        assert remediations[0]["outcome"] == "circuit_open"
        assert remediations[0]["action"] == "suppressed_by_circuit_breaker"
        assert len(webhooks) == 1
        assert webhooks[0]["payload"]["event"] == "sre_remediation_circuit_open"
        assert webhook_alert.verify_signature(webhooks[0]["raw"], "cb-test-secret", webhooks[0]["sig"])
    finally:
        srv.shutdown()

