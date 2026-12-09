from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx

from .concurrency_checks import run_concurrency_checks
from .models import ApiSuiteResponse
from .schema_fuzzer import login_as_alice, run_schema_and_stateful_checks
from .security_checks import run_security_checks
from .tracing import parse_or_create_trace_context


async def execute_api_suite(
    target_url: str,
    run_id: str,
    traceparent: str | None = None,
) -> ApiSuiteResponse:
    t0 = time.monotonic()
    clean_url = target_url.rstrip("/")
    trace_ctx = parse_or_create_trace_context(traceparent)

    async with httpx.AsyncClient(timeout=15.0) as client:
        token = await login_as_alice(client, clean_url, trace_ctx)

        schema_steps, schema_defects, drift_count = await run_schema_and_stateful_checks(
            client, clean_url, token, trace_ctx
        )
        sec_steps, sec_defects = await run_security_checks(client, clean_url, token, trace_ctx)
        conc_steps, conc_defects = await run_concurrency_checks(client, clean_url, token, trace_ctx)

    all_steps = schema_steps + sec_steps + conc_steps
    all_defects = schema_defects + sec_defects + conc_defects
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
            except Exception as exc:
                self._send_json(400, {"error": "bad_request", "message": str(exc)})
                return
            try:
                target_url = body.get("target_url") or os.environ.get("TARGET_URL", "http://demo-target:3000")
                run_id = body.get("run_id") or f"api-{int(time.time())}"
                tp = body.get("traceparent") or self.headers.get("traceparent")
                with run_lock:
                    result = asyncio.run(execute_api_suite(target_url, run_id, tp))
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
    run_p.add_argument("--report", default="api-report.json")
    run_p.add_argument("--fail-on-error", action="store_true")

    serve_p = sub.add_parser("serve", help="Run HTTP daemon for Go Control Plane orchestration")
    serve_p.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8092")))

    args = parser.parse_args()
    if args.command == "run":
        result = asyncio.run(execute_api_suite(args.target, args.run_id, args.traceparent))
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
