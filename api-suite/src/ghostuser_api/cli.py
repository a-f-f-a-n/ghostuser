from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import json
import os
import signal
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from .concurrency_checks import run_concurrency_checks
from .models import ApiSuiteResponse, DefectFinding, StepResult
from .profile import load_target_profile
from .schema_fuzzer import login_as_alice, run_schema_and_stateful_checks
from .security_checks import run_security_checks
from .tracing import parse_or_create_trace_context


def _validate_target_url(raw: str) -> str:
    clean = raw.strip().rstrip("/")
    parsed = urlparse(clean)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid target_url scheme or host: {raw!r}")
    return clean


def _origin(raw: str) -> str | None:
    parsed = urlparse(raw.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    port = parsed.port
    default_port = 443 if parsed.scheme == "https" else 80
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = host if (port is None or port == default_port) else f"{host}:{port}"
    return f"{parsed.scheme.lower()}://{netloc.lower()}"


def _is_allowed_target_origin(target_url: str) -> bool:
    target_origin = _origin(target_url)
    if not target_origin:
        return False
    raw_list = os.environ.get("ALLOWED_TARGET_ORIGINS", "").strip()
    if raw_list:
        entries = [item.strip() for item in raw_list.split(",") if item.strip()]
        if "*" in entries:
            return True
        return any(_origin(entry) == target_origin for entry in entries)
    default_target = os.environ.get("TARGET_URL", "http://demo-target:3000").strip()
    return _origin(default_target) == target_origin


def _is_authorized_worker_request(headers: Any) -> bool:
    expected = (os.environ.get("RUNNER_API_KEY") or os.environ.get("CONTROL_PLANE_API_KEY") or "").strip()
    if not expected:
        return True
    provided = (headers.get("X-API-Key") or "").strip()
    if not provided:
        auth_hdr = (headers.get("Authorization") or "").strip()
        if auth_hdr.lower().startswith("bearer "):
            provided = auth_hdr[7:].strip()
    if not provided:
        return False
    exp_hash = hashlib.sha256(expected.encode("utf-8")).digest()
    got_hash = hashlib.sha256(provided.encode("utf-8")).digest()
    return hmac.compare_digest(got_hash, exp_hash)


def _resolve_seed(raw_seed: Any) -> int | None:
    if raw_seed is None:
        env_seed = os.environ.get("GHOSTUSER_SEED", "").strip()
        if not env_seed:
            return None
        try:
            parsed = int(env_seed)
        except ValueError as exc:
            raise ValueError(f"Invalid GHOSTUSER_SEED value: {env_seed!r}") from exc
        if parsed < 0:
            raise ValueError("GHOSTUSER_SEED must be non-negative")
        return parsed
    if isinstance(raw_seed, bool) or not isinstance(raw_seed, int):
        raise ValueError("seed must be an integer")
    if raw_seed < 0:
        raise ValueError("seed must be non-negative")
    return raw_seed


async def execute_api_suite(
    target_url: str,
    run_id: str,
    traceparent: str | None = None,
    seed: int | None = None,
) -> ApiSuiteResponse:
    t0 = time.monotonic()
    clean_url = _validate_target_url(target_url)
    resolved_seed = _resolve_seed(seed)
    trace_ctx = parse_or_create_trace_context(traceparent)
    prof = load_target_profile()

    all_steps: list[StepResult] = []
    all_defects: list[DefectFinding] = []
    drift_count = 0

    async with httpx.AsyncClient(timeout=15.0) as client:
        try:
            token = await login_as_alice(client, clean_url, trace_ctx, profile=prof)
        except Exception as exc:
            all_steps.append(
                StepResult(
                    persona="api-fuzzer",
                    step_name="api_login_setup",
                    status="failed",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    endpoint=prof.routes.api_login,
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    detail=str(exc),
                )
            )
            all_defects.append(
                DefectFinding(
                    persona="api-fuzzer",
                    category="reliability",
                    severity="critical",
                    code="API_LOGIN_SETUP_FAILED",
                    title="API suite login setup failed",
                    description=str(exc),
                    endpoint=prof.routes.api_login,
                    stack_trace=repr(exc),
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    evidence={"error": str(exc)},
                )
            )
            return ApiSuiteResponse(
                run_id=run_id,
                target_url=clean_url,
                status="failed",
                duration_ms=int((time.monotonic() - t0) * 1000),
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                schema_drift_count=0,
                steps=all_steps,
                defects=all_defects,
            )

        try:
            s_steps, s_defects, drift_count = await run_schema_and_stateful_checks(
                client, clean_url, token, trace_ctx, profile=prof, seed=resolved_seed
            )
            all_steps.extend(s_steps)
            all_defects.extend(s_defects)
        except Exception as exc:
            all_steps.append(
                StepResult(
                    persona="api-fuzzer",
                    step_name="schema_fuzzer_execution",
                    status="failed",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    endpoint=prof.routes.openapi,
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    detail=str(exc),
                )
            )
            all_defects.append(
                DefectFinding(
                    persona="api-fuzzer",
                    category="reliability",
                    severity="high",
                    code="API_SCHEMA_SUITE_ERROR",
                    title="Schema & stateful API checks failed unexpectedly",
                    description=str(exc),
                    endpoint=prof.routes.openapi,
                    stack_trace=repr(exc),
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    evidence={"error": str(exc)},
                )
            )

        for phase_name, endpoint, fn in (
            ("security_checks", prof.routes.api_orders, run_security_checks),
            ("concurrency_checks", prof.routes.api_transfers, run_concurrency_checks),
        ):
            try:
                p_steps, p_defects = await fn(client, clean_url, token, trace_ctx, profile=prof)
                all_steps.extend(p_steps)
                all_defects.extend(p_defects)
            except Exception as exc:
                all_steps.append(
                    StepResult(
                        persona="api-fuzzer",
                        step_name=f"{phase_name}_execution",
                        status="failed",
                        duration_ms=int((time.monotonic() - t0) * 1000),
                        endpoint=endpoint,
                        trace_id=trace_ctx.trace_id,
                        traceparent=trace_ctx.traceparent,
                        detail=str(exc),
                    )
                )
                all_defects.append(
                    DefectFinding(
                        persona="api-fuzzer",
                        category="reliability",
                        severity="high",
                        code=f"API_{phase_name.upper()}_PHASE_ERROR",
                        title=f"API {phase_name} failed unexpectedly",
                        description=str(exc),
                        endpoint=endpoint,
                        stack_trace=repr(exc),
                        trace_id=trace_ctx.trace_id,
                        traceparent=trace_ctx.traceparent,
                        evidence={"phase": phase_name, "error": str(exc)},
                    )
                )

    failed = len(all_defects) > 0 or any(s.status == "failed" for s in all_steps)

    return ApiSuiteResponse(
        run_id=run_id,
        target_url=clean_url,
        status="failed" if failed else "passed",
        duration_ms=int((time.monotonic() - t0) * 1000),
        trace_id=trace_ctx.trace_id,
        traceparent=trace_ctx.traceparent,
        schema_drift_count=drift_count,
        steps=all_steps,
        defects=all_defects,
    )


MAX_BODY_BYTES = 1024 * 1024


def _serve(port: int) -> None:
    run_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        timeout = 15

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "service": "ghostuser-api"})
            else:
                self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if self.path != "/run":
                self._send_json(404, {"error": "not_found"})
                return
            if not _is_authorized_worker_request(self.headers):
                self._send_json(401, {"error": "unauthorized", "message": "Valid worker API key required"})
                return
            if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
                self._send_json(400, {"error": "bad_request", "message": "Chunked encoding is not supported"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "bad_request", "message": "Invalid Content-Length header"})
                return
            if length < 0 or length > MAX_BODY_BYTES:
                self._send_json(413, {"error": "payload_too_large", "message": "Request body exceeds 1 MiB limit"})
                return
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8"))
                if not isinstance(body, dict):
                    raise ValueError("Expected JSON object")
                raw_target = body.get("target_url")
                if raw_target is not None and not isinstance(raw_target, str):
                    raise ValueError("target_url must be a string")
                env_target = os.environ.get("TARGET_URL", "http://demo-target:3000")
                target_url = _validate_target_url(raw_target if raw_target and raw_target.strip() else env_target)
                raw_run_id = body.get("run_id")
                if raw_run_id is not None and (not isinstance(raw_run_id, str) or not raw_run_id.strip()):
                    raise ValueError("run_id must be a non-empty string")
                run_id = raw_run_id.strip() if raw_run_id else f"api-{int(time.time())}"
                raw_tp = body.get("traceparent")
                if raw_tp is not None and not isinstance(raw_tp, str):
                    raise ValueError("traceparent must be a string")
                tp = raw_tp or self.headers.get("traceparent")
                seed = _resolve_seed(body.get("seed"))
            except Exception as exc:
                self._send_json(400, {"error": "bad_request", "message": str(exc)})
                return
            if not _is_allowed_target_origin(target_url):
                self._send_json(403, {"error": "forbidden_target_url", "message": "target_url origin is not allowed"})
                return
            try:
                with run_lock:
                    result = asyncio.run(execute_api_suite(target_url, run_id, tp, seed=seed))
                self._send_json(200, result.model_dump())
            except Exception as exc:
                self._send_json(500, {"error": "api_suite_error", "message": str(exc)})

    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)

    def _handle_sig(_signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    print(f"ghostuser-api HTTP daemon listening on http://0.0.0.0:{port}", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(prog="ghostuser-api")
    sub = parser.add_subparsers(dest="command")

    run_p = sub.add_parser("run", help="Execute OpenAPI fuzzer + security + concurrency suite")
    run_p.add_argument("--target", default=os.environ.get("TARGET_URL", "http://localhost:3000"))
    run_p.add_argument("--run-id", default=f"api-cli-{int(time.time())}")
    run_p.add_argument("--traceparent", default=None)
    run_p.add_argument("--seed", type=int, default=None, help="Optional deterministic seed for Schemathesis fuzzing")
    run_p.add_argument("--report", default="api-report.json")
    run_p.add_argument("--fail-on-error", action="store_true")

    serve_p = sub.add_parser("serve", help="Run HTTP daemon for Go Control Plane orchestration")
    serve_p.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8092")))

    args = parser.parse_args()
    if args.command == "run":
        result = asyncio.run(execute_api_suite(args.target, args.run_id, args.traceparent, seed=args.seed))
        out_path = Path(args.report)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(result.model_dump_json(indent=2), encoding="utf-8")
        print(
            json.dumps(
                {
                    "run_id": result.run_id,
                    "status": result.status,
                    "duration_ms": result.duration_ms,
                    "schema_drift_count": result.schema_drift_count,
                    "defects": len(result.defects),
                }
            )
        )
        if args.fail_on_error and result.status != "passed":
            raise SystemExit(1)
    else:
        port = getattr(args, "port", int(os.environ.get("PORT", "8092")))
        _serve(port)


if __name__ == "__main__":
    main()
