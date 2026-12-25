from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import stat
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

RUNBOOKS_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = RUNBOOKS_DIR.parent


def _verify_signature(body_bytes: bytes, secret: str, signature_header: str) -> bool:
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(f"sha256={digest}", signature_header)


@pytest.fixture(scope="session")
def ghostuser_bin(tmp_path_factory: pytest.TempPathFactory) -> str:
    go_bin = shutil.which("go") or ("/usr/local/go/bin/go" if Path("/usr/local/go/bin/go").exists() else None)
    assert go_bin is not None, "Go toolchain is required to build ghostuser CLI for runbook tests"
    out_dir = tmp_path_factory.mktemp("ghostuser-bin")
    bin_path = out_dir / "ghostuser"
    subprocess.run(
        [go_bin, "build", "-o", str(bin_path), "./cmd/ghostuser"],
        cwd=str(REPO_ROOT / "control-plane"),
        check=True,
        capture_output=True,
        text=True,
    )
    return str(bin_path)


def test_bash_runbooks_syntax_and_dry_run(ghostuser_bin: str) -> None:
    for script in ["capture_diagnostics.sh", "auto_remediate.sh"]:
        res = subprocess.run(
            ["bash", "-n", str(RUNBOOKS_DIR / script)],
            check=False,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, f"{script} syntax check failed: {res.stderr}"

    env = os.environ.copy()
    env["GHOSTUSER_BIN"] = ghostuser_bin
    dry = subprocess.run(
        ["bash", str(RUNBOOKS_DIR / "auto_remediate.sh"), "--dry-run"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "DRY-RUN" in dry.stdout
    assert "sha256=" in dry.stdout


def test_auto_remediate_rejects_unknown_argument(ghostuser_bin: str) -> None:
    env = os.environ.copy()
    env["GHOSTUSER_BIN"] = ghostuser_bin
    res = subprocess.run(
        ["bash", str(RUNBOOKS_DIR / "auto_remediate.sh"), "--bogus-flag"],
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 2
    assert "bogus-flag" in res.stderr or "provided but not defined" in res.stderr


def test_capture_diagnostics_creates_restricted_bundle(tmp_path: Path) -> None:
    class MockHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            raw = json.dumps({"path": self.path, "ok": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base_url = f"http://127.0.0.1:{srv.server_address[1]}"
        incidents_dir = tmp_path / "incidents"
        env = os.environ.copy()
        env["CONTROL_PLANE_URL"] = base_url
        env["TARGET_URL"] = base_url
        env["INCIDENTS_DIR"] = str(incidents_dir)
        res = subprocess.run(
            ["bash", str(RUNBOOKS_DIR / "capture_diagnostics.sh")],
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        bundle_dir = Path(res.stdout.strip().splitlines()[-1])
        assert bundle_dir.is_dir()
        assert stat.S_IMODE(incidents_dir.stat().st_mode) == 0o700
        for fname in (
            "target_health.json",
            "target_chaos_flags.json",
            "canary_status.json",
            "recent_defects.json",
            "target_docker_stats.txt",
        ):
            assert (bundle_dir / fname).is_file()
    finally:
        srv.shutdown()


def test_capture_diagnostics_uses_curl_config_for_api_key(tmp_path: Path) -> None:
    script_text = (RUNBOOKS_DIR / "capture_diagnostics.sh").read_text(encoding="utf-8")
    assert '-H "X-API-Key:' not in script_text
    assert "-K " in script_text

    seen_headers: dict[str, str] = {}

    class AuthMockHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path.startswith("/api/v1/"):
                seen_headers[self.path] = self.headers.get("X-API-Key", "")
            raw = json.dumps({"ok": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), AuthMockHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base_url = f"http://127.0.0.1:{srv.server_address[1]}"
        env = os.environ.copy()
        env["CONTROL_PLANE_URL"] = base_url
        env["TARGET_URL"] = base_url
        env["CONTROL_PLANE_API_KEY"] = "secret-cp-key-123"
        env["INCIDENTS_DIR"] = str(tmp_path / "incidents")
        res = subprocess.run(
            ["bash", str(RUNBOOKS_DIR / "capture_diagnostics.sh")],
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        bundle_dir = Path(res.stdout.strip().splitlines()[-1])
        assert bundle_dir.is_dir()
        assert seen_headers.get("/api/v1/canary/status") == "secret-cp-key-123"
        assert seen_headers.get("/api/v1/defects") == "secret-cp-key-123"
    finally:
        srv.shutdown()



def test_auto_remediate_suppresses_when_circuit_open(tmp_path: Path, ghostuser_bin: str) -> None:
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
            if self.path == "/api/v1/remediations/circuit-breaker/check":
                view = json.dumps(
                    {
                        "target": "demo-target",
                        "state": "open",
                        "allowed": False,
                        "retry_after_seconds": 3600.0,
                        "total_blocked": 1,
                    }
                ).encode("utf-8")
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(view)))
                self.end_headers()
                self.wfile.write(view)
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
        env["GHOSTUSER_BIN"] = ghostuser_bin
        env["CONTROL_PLANE_URL"] = base_url
        env["WEBHOOK_URL"] = f"{base_url}/api/v1/webhook/test-receiver"
        env["WEBHOOK_SECRET"] = "cb-test-secret"
        env["CIRCUIT_BREAKER_MAX_FAILURES"] = "1"
        env["CIRCUIT_BREAKER_COOLDOWN_SECONDS"] = "3600"

        res = subprocess.run(
            ["bash", str(RUNBOOKS_DIR / "auto_remediate.sh")],
            env=env,
            check=False,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 3, (
            f"expected exit 3, got {res.returncode}\nstdout={res.stdout}\nstderr={res.stderr}"
        )
        assert "Circuit breaker is OPEN" in res.stdout
        assert "DOCKER_SHOULD_NOT_RUN" not in res.stderr
        assert len(remediations) == 1
        assert remediations[0]["outcome"] == "circuit_open"
        assert remediations[0]["action"] == "suppressed_by_circuit_breaker"
        assert len(webhooks) == 1
        assert webhooks[0]["payload"]["event"] == "sre_remediation_circuit_open"
        assert _verify_signature(webhooks[0]["raw"], "cb-test-secret", webhooks[0]["sig"])
    finally:
        srv.shutdown()
