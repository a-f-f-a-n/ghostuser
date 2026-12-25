from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from ghostuser_api.cli import execute_api_suite


class _MockTargetState:
    schema_drift: bool = False
    idor_bypass: bool = False
    idor_not_found: bool = False
    sqli_leak: bool = False
    sqli_status: int | None = None
    patch_force_409: bool = False
    idem_force_429: bool = False
    skip_trace_echo: bool = False
    skip_idem_conflict: bool = False
    skip_spec_metadata: bool = False
    balance: int = 250000
    orders: dict[str, dict[str, Any]] = {}
    idem: dict[str, dict[str, Any]] = {}
    rl_count: int = 0


def _start_mock_target(state: _MockTargetState) -> tuple[ThreadingHTTPServer, int]:
    state.orders = {
        "ord-acme-1": {
            "id": "ord-acme-1",
            "tenant_id": "acme",
            "title": "Sample",
            "amount_cents": 1000,
            "currency": "CAD",
            "status": "APPROVED",
            "notes": "",
            "scheduled_at": "2026-12-10T10:00:00Z",
            "version": 1,
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z",
        },
        "ord-globex-1": {
            "id": "ord-globex-1",
            "tenant_id": "globex",
            "title": "Secret",
            "amount_cents": 9000,
            "currency": "USD",
            "status": "APPROVED",
            "notes": "",
            "scheduled_at": "2026-12-10T10:00:00Z",
            "version": 1,
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z",
        },
    }

    lock = threading.Lock()

    class MockHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8") if payload is not None else b""
            self.send_response(code)
            if not state.skip_trace_echo:
                tp = self.headers.get("traceparent", "")
                parts = tp.split("-")
                if len(parts) == 4 and len(parts[1]) == 32:
                    self.send_header("X-Trace-Id", parts[1])
            if payload is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _authed(self) -> bool:
            return self.headers.get("Authorization") == "Bearer tok-alice"

        def do_GET(self) -> None:
            path = self.path.split("?")[0]
            if path == "/openapi.json":
                schemas: dict[str, Any] = {
                    "Order": {
                        "type": "object",
                        "required": ["id", "amount_cents", "currency", "status"],
                        "properties": {
                            "id": {"type": "string"},
                            "amount_cents": {"type": "integer"},
                            "currency": {"type": "string", "enum": ["CAD", "USD", "EUR"]},
                            "status": {
                                "type": "string",
                                "enum": ["PENDING", "APPROVED", "SETTLED", "CANCELLED"],
                            },
                        },
                    }
                }
                paths: dict[str, Any] = {
                    "/api/health": {"get": {"responses": {"200": {"description": "ok"}}}}
                }
                if not state.skip_spec_metadata:
                    schemas["Transfer"] = {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "amount_cents": {"type": "integer"},
                            "idempotency_key": {"type": "string", "nullable": True},
                        },
                    }
                    paths["/api/orders"] = {
                        "post": {
                            "responses": {
                                "201": {
                                    "description": "Created",
                                    "links": {
                                        "GetCreatedOrder": {
                                            "operationId": "getOrder",
                                            "parameters": {"order_id": "$response.body#/id"},
                                        },
                                        "PatchCreatedOrder": {
                                            "operationId": "patchOrder",
                                            "parameters": {"order_id": "$response.body#/id"},
                                        },
                                        "DeleteCreatedOrder": {
                                            "operationId": "deleteOrder",
                                            "parameters": {"order_id": "$response.body#/id"},
                                        },
                                    },
                                },
                                "401": {"description": "Unauthorized"},
                            }
                        }
                    }
                    paths["/api/orders/{order_id}"] = {
                        "parameters": [
                            {"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}
                        ],
                        "get": {
                            "operationId": "getOrder",
                            "responses": {
                                "200": {"description": "OK"},
                                "401": {"description": "Unauthorized"},
                                "403": {"description": "Forbidden"},
                                "404": {"description": "Not Found"},
                            },
                        },
                        "patch": {
                            "operationId": "patchOrder",
                            "responses": {
                                "200": {"description": "OK"},
                                "401": {"description": "Unauthorized"},
                                "403": {"description": "Forbidden"},
                                "404": {"description": "Not Found"},
                                "409": {"description": "Conflict"},
                            },
                        },
                        "delete": {
                            "operationId": "deleteOrder",
                            "responses": {
                                "204": {"description": "No Content"},
                                "401": {"description": "Unauthorized"},
                            },
                        },
                    }
                spec = {
                    "openapi": "3.0.3",
                    "info": {"title": "Mock", "version": "1.0.0"},
                    "components": {"schemas": schemas},
                    "paths": paths,
                }
                self._json(200, spec)
                return
            if path == "/api/health":
                self._json(200, {"status": "ok"})
                return
            if not self._authed():
                self._json(401, {"error": "unauthorized", "message": "auth required"})
                return
            if path == "/api/orders":
                if self.headers.get("X-RateLimit-Client"):
                    with lock:
                        state.rl_count += 1
                        if state.rl_count > 12:
                            self._json(429, {"error": "rate_limit", "message": "too many"})
                            return
                if (
                    "limit=-1" in self.path
                    or "limit=999999" in self.path
                    or "offset=-5" in self.path
                    or "status=INVALID" in self.path
                ):
                    self._json(400, {"error": "bad_request", "message": "invalid query"})
                    return
                if "q=" in self.path and state.sqli_status is not None:
                    self._json(state.sqli_status, {"error": "blocked", "message": "sqli rejected or error"})
                    return
                if "q=" in self.path and state.sqli_leak:
                    items = list(state.orders.values())
                else:
                    items = [o for o in state.orders.values() if o["tenant_id"] == "acme"]
                if state.schema_drift and items:
                    drifted = dict(items[0])
                    drifted["amount_cents"] = str(drifted["amount_cents"])
                    drifted.pop("currency", None)
                    items[0] = drifted
                self._json(200, {"items": items, "total": len(items), "limit": 20, "offset": 0})
                return
            if path.startswith("/api/orders/"):
                oid = path.rsplit("/", 1)[-1]
                order = state.orders.get(oid)
                if not order:
                    self._json(404, {"error": "not_found", "message": "missing"})
                    return
                if order["tenant_id"] != "acme" and not state.idor_bypass:
                    code = 404 if state.idor_not_found else 403
                    self._json(code, {"error": "denied", "message": "denied"})
                    return
                out = dict(order)
                if state.schema_drift:
                    out["amount_cents"] = str(out["amount_cents"])
                    out.pop("currency", None)
                self._json(200, out)
                return
            if path == "/api/transfers":
                self._json(200, {"items": [], "balance_cents": state.balance})
                return
            self._json(404, {"error": "not_found", "message": "not found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(raw.decode("utf-8"))
            if self.path == "/api/auth/login":
                self._json(
                    200,
                    {"token": "tok-alice", "csrf_token": "csrf", "user": {"id": "u1", "balance_cents": state.balance}},
                )
                return
            if not self._authed():
                self._json(401, {"error": "unauthorized", "message": "auth required"})
                return
            if self.path == "/api/orders":
                with lock:
                    oid = f"ord-acme-{len(state.orders) + 10}"
                    order = {
                        "id": oid,
                        "tenant_id": "acme",
                        "title": data.get("title", "Order"),
                        "amount_cents": data.get("amount_cents", 100),
                        "currency": data.get("currency", "CAD"),
                        "status": "PENDING",
                        "notes": data.get("notes", ""),
                        "scheduled_at": "2026-12-10T10:00:00Z",
                        "version": 1,
                        "created_at": "2026-12-01T00:00:00Z",
                        "updated_at": "2026-12-01T00:00:00Z",
                    }
                    state.orders[oid] = order
                out = dict(order)
                if state.schema_drift:
                    out["amount_cents"] = str(out["amount_cents"])
                    out.pop("currency", None)
                self._json(201, out)
                return
            if self.path == "/api/transfers":
                idem_key = self.headers.get("Idempotency-Key")
                if idem_key and state.idem_force_429:
                    self._json(429, {"error": "rate_limit", "message": "throttled"})
                    return
                amt = int(data.get("amount_cents", 0))
                with lock:
                    if idem_key and idem_key in state.idem:
                        recorded = state.idem[idem_key]
                        if not state.skip_idem_conflict and recorded["amount_cents"] != amt:
                            self._json(409, {"error": "idempotency_conflict", "message": "payload mismatch"})
                            return
                        self._json(200, recorded["tx"])
                        return
                    state.balance -= amt
                    tx = {
                        "id": f"tx-{len(state.idem) + 1}-{state.balance}",
                        "amount_cents": amt,
                        "balance_after_cents": state.balance,
                    }
                    if idem_key:
                        state.idem[idem_key] = {"amount_cents": amt, "tx": tx}
                self._json(201, tx)
                return
            self._json(404, {"error": "not_found", "message": "not found"})

        def do_PATCH(self) -> None:
            if not self._authed():
                self._json(401, {"error": "unauthorized", "message": "auth required"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(raw_body) if (raw_body := self.rfile.read(length).decode("utf-8")) else {}
            oid = self.path.rsplit("/", 1)[-1]
            with lock:
                order = state.orders.get(oid)
                if not order:
                    self._json(404, {"error": "not_found", "message": "missing"})
                    return
                if order["tenant_id"] != "acme" and not state.idor_bypass:
                    code = 404 if state.idor_not_found else 403
                    self._json(code, {"error": "denied", "message": "denied"})
                    return
                if state.patch_force_409:
                    self._json(409, {"error": "conflict", "message": "forced conflict"})
                    return
                if "version" in data and data["version"] != order["version"]:
                    self._json(409, {"error": "conflict", "message": "stale version"})
                    return
                order["version"] += 1
                order["status"] = data.get("status", order["status"])
                self._json(200, order)

        def do_DELETE(self) -> None:
            if not self._authed():
                self._json(401, {"error": "unauthorized", "message": "auth required"})
                return
            oid = self.path.rsplit("/", 1)[-1]
            with lock:
                state.orders.pop(oid, None)
            self.send_response(204)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def test_api_suite_clean_and_drift_detection() -> None:
    state = _MockTargetState()
    server, port = _start_mock_target(state)
    try:
        clean = asyncio.run(execute_api_suite(f"http://127.0.0.1:{port}", "test-clean"))
        assert clean.status == "passed"
        assert clean.schema_drift_count == 0
        assert len(clean.defects) == 0

        state.schema_drift = True
        state.idor_bypass = True
        drifted = asyncio.run(execute_api_suite(f"http://127.0.0.1:{port}", "test-drift"))
        assert drifted.status == "failed"
        assert drifted.schema_drift_count >= 1
        categories = {d.category for d in drifted.defects}
        assert "schema_drift" in categories
        assert "security" in categories
    finally:
        server.shutdown()


def test_idor_404_accepted_and_sqli_leak_and_concurrency_failures() -> None:
    import httpx

    from ghostuser_api.concurrency_checks import run_concurrency_checks
    from ghostuser_api.security_checks import run_security_checks
    from ghostuser_api.tracing import parse_or_create_trace_context

    state = _MockTargetState()
    state.idor_not_found = True
    server, port = _start_mock_target(state)
    base_url = f"http://127.0.0.1:{port}"
    trace_ctx = parse_or_create_trace_context()

    async def _run_cases() -> None:
        async with httpx.AsyncClient(timeout=10.0) as client:
            steps, defects = await run_security_checks(client, base_url, "tok-alice", trace_ctx)
            assert all(s.status == "passed" for s in steps)
            assert defects == []

            state.sqli_leak = True
            steps_leak, defects_leak = await run_security_checks(client, base_url, "tok-alice", trace_ctx)
            assert any(s.step_name == "pagination_filter_boundaries" and s.status == "failed" for s in steps_leak)
            assert any(d.severity == "critical" and d.category == "security" for d in defects_leak)

            state.idem_force_429 = True
            state.patch_force_409 = True
            c_steps, c_defects = await run_concurrency_checks(client, base_url, "tok-alice", trace_ctx)
            step_map = {s.step_name: s.status for s in c_steps}
            assert step_map["idempotency_key_parallel_replay"] == "failed"
            assert step_map["optimistic_lock_parallel_patch"] == "failed"
            assert len(c_defects) >= 2

    try:
        asyncio.run(_run_cases())
    finally:
        server.shutdown()


def test_migrated_contract_checks_traceparent_idem_conflict_and_spec_metadata() -> None:
    import httpx

    from ghostuser_api.concurrency_checks import run_concurrency_checks
    from ghostuser_api.schema_fuzzer import run_schema_and_stateful_checks
    from ghostuser_api.security_checks import run_security_checks
    from ghostuser_api.tracing import parse_or_create_trace_context

    state = _MockTargetState()
    state.skip_trace_echo = True
    state.skip_idem_conflict = True
    state.skip_spec_metadata = True
    server, port = _start_mock_target(state)
    base_url = f"http://127.0.0.1:{port}"
    trace_ctx = parse_or_create_trace_context()

    async def _run_cases() -> None:
        async with httpx.AsyncClient(timeout=10.0) as client:
            sec_steps, sec_defects = await run_security_checks(client, base_url, "tok-alice", trace_ctx)
            assert any(s.step_name == "traceparent_header_propagation" and s.status == "failed" for s in sec_steps)
            assert any(d.code == "CONTRACT_TRACEPARENT_PROPAGATION" for d in sec_defects)

            conc_steps, conc_defects = await run_concurrency_checks(client, base_url, "tok-alice", trace_ctx)
            assert any(s.step_name == "idempotency_key_conflict_409" and s.status == "failed" for s in conc_steps)
            assert any(d.code == "IDEMPOTENCY_CONFLICT_NOT_ENFORCED" for d in conc_defects)

            schema_steps, schema_defects, _ = await run_schema_and_stateful_checks(
                client, base_url, "tok-alice", trace_ctx
            )
            assert any(s.step_name == "openapi_spec_metadata_contract" and s.status == "failed" for s in schema_steps)
            assert any(d.code == "SCHEMA_OPENAPI_METADATA_CONTRACT" for d in schema_defects)

    try:
        asyncio.run(_run_cases())
    finally:
        server.shutdown()


def test_sqli_probe_accepts_waf_and_validation_rejections_fails_500() -> None:
    import httpx

    from ghostuser_api.security_checks import run_security_checks
    from ghostuser_api.tracing import parse_or_create_trace_context

    state = _MockTargetState()
    server, port = _start_mock_target(state)
    base_url = f"http://127.0.0.1:{port}"
    trace_ctx = parse_or_create_trace_context()

    async def _run_cases() -> None:
        async with httpx.AsyncClient(timeout=10.0) as client:
            for allowed_status in (400, 403, 422):
                state.sqli_status = allowed_status
                steps, defects = await run_security_checks(client, base_url, "tok-alice", trace_ctx)
                step_map = {s.step_name: s.status for s in steps}
                assert step_map["pagination_filter_boundaries"] == "passed"
                assert not defects, f"unexpected defects for status {allowed_status}: {defects}"

            state.sqli_status = 500
            steps_500, defects_500 = await run_security_checks(client, base_url, "tok-alice", trace_ctx)
            step_map_500 = {s.step_name: s.status for s in steps_500}
            assert step_map_500["pagination_filter_boundaries"] == "failed"
            assert any(d.code == "FUNCTIONAL_BOUNDARY_VALIDATION" for d in defects_500)

    try:
        asyncio.run(_run_cases())
    finally:
        server.shutdown()


def test_login_failure_returns_valid_failed_api_suite_response() -> None:
    class Login500Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            body = json.dumps({"error": "internal_server_error"}).encode("utf-8")
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Login500Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base_url = f"http://127.0.0.1:{server.server_address[1]}"
        resp = asyncio.run(execute_api_suite(base_url, "run-login-500"))
        assert resp.status == "failed"
        assert resp.run_id == "run-login-500"
        assert len(resp.steps) == 1
        assert resp.steps[0].step_name == "api_login_setup"
        assert resp.steps[0].status == "failed"
        assert any(d.code == "API_LOGIN_SETUP_FAILED" and d.severity == "critical" for d in resp.defects)
    finally:
        server.shutdown()
