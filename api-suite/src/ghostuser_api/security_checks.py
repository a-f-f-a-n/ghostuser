from __future__ import annotations

import asyncio
import time

import httpx

from .models import DefectFinding, StepResult
from .profile import TargetProfile, load_target_profile
from .repro import build_curl_repro
from .tracing import TraceContext


async def run_security_checks(
    client: httpx.AsyncClient,
    target_url: str,
    token: str,
    trace_ctx: TraceContext,
    profile: TargetProfile | None = None,
) -> tuple[list[StepResult], list[DefectFinding]]:
    prof = profile or load_target_profile()
    steps: list[StepResult] = []
    defects: list[DefectFinding] = []
    headers = {"Authorization": f"Bearer {token}", "traceparent": trace_ctx.traceparent}

    # 1. Unauthenticated 401 enforcement (fresh cookie-less client)
    t0 = time.monotonic()
    async with httpx.AsyncClient(timeout=10.0) as anon_client:
        unauth_orders, unauth_transfers = await asyncio.gather(
            anon_client.get(
                f"{target_url}{prof.routes.api_orders}", headers={"traceparent": trace_ctx.traceparent}
            ),
            anon_client.get(
                f"{target_url}{prof.routes.api_transfers}", headers={"traceparent": trace_ctx.traceparent}
            ),
        )
    ok_401 = unauth_orders.status_code == 401 and unauth_transfers.status_code == 401
    steps.append(
        StepResult(
            persona="api-fuzzer",
            step_name="auth_401_enforcement",
            status="passed" if ok_401 else "failed",
            duration_ms=int((time.monotonic() - t0) * 1000),
            endpoint=prof.routes.api_orders,
            trace_id=trace_ctx.trace_id,
            traceparent=trace_ctx.traceparent,
            detail=f"orders={unauth_orders.status_code}, transfers={unauth_transfers.status_code}",
        )
    )
    if not ok_401:
        defects.append(
            DefectFinding(
                persona="api-fuzzer",
                category="security",
                severity="critical",
                code="SECURITY_AUTH_401_BYPASS",
                title="Unauthenticated request bypassed 401 auth gate",
                description=(
                    f"Expected 401 on unauthenticated GETs; got "
                    f"orders={unauth_orders.status_code}, transfers={unauth_transfers.status_code}"
                ),
                endpoint=prof.routes.api_orders,
                stack_trace="AuthBypassError: expected HTTP 401",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                repro_curl=build_curl_repro("GET", f"{target_url}{prof.routes.api_orders}"),
                evidence={
                    "ordersStatus": unauth_orders.status_code,
                    "transfersStatus": unauth_transfers.status_code,
                },
            )
        )

    echoed_trace_id = unauth_orders.headers.get("x-trace-id", "").strip()
    ok_trace = echoed_trace_id == trace_ctx.trace_id
    steps.append(
        StepResult(
            persona="api-fuzzer",
            step_name="traceparent_header_propagation",
            status="passed" if ok_trace else "failed",
            duration_ms=int((time.monotonic() - t0) * 1000),
            endpoint=prof.routes.api_orders,
            trace_id=trace_ctx.trace_id,
            traceparent=trace_ctx.traceparent,
            detail=f"X-Trace-Id={echoed_trace_id or '<missing>'}",
        )
    )
    if not ok_trace:
        defects.append(
            DefectFinding(
                persona="api-fuzzer",
                category="reliability",
                severity="medium",
                code="CONTRACT_TRACEPARENT_PROPAGATION",
                title="W3C traceparent trace ID not echoed in X-Trace-Id response header",
                description=(
                    f"Expected X-Trace-Id header '{trace_ctx.trace_id}' on GET {prof.routes.api_orders}, "
                    f"got '{echoed_trace_id or '<missing>'}'."
                ),
                endpoint=prof.routes.api_orders,
                stack_trace=f"TraceHeaderMismatch: expected={trace_ctx.trace_id} actual={echoed_trace_id}",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                repro_curl=build_curl_repro(
                    "GET", f"{target_url}{prof.routes.api_orders}", headers={"traceparent": trace_ctx.traceparent}
                ),
                evidence={"expectedTraceId": trace_ctx.trace_id, "actualTraceId": echoed_trace_id},
            )
        )

    # 2. Cross-tenant IDOR 403/404 enforcement
    t1 = time.monotonic()
    idor_id = prof.idor.cross_tenant_order_id
    idor_get, idor_patch = await asyncio.gather(
        client.get(f"{target_url}{prof.routes.api_orders}/{idor_id}", headers=headers),
        client.patch(
            f"{target_url}{prof.routes.api_orders}/{idor_id}",
            json={"notes": "cross-tenant probe"},
            headers=headers,
        ),
    )
    ok_idor = idor_get.status_code in (403, 404) and idor_patch.status_code in (403, 404)
    steps.append(
        StepResult(
            persona="api-fuzzer",
            step_name="cross_tenant_idor_403",
            status="passed" if ok_idor else "failed",
            duration_ms=int((time.monotonic() - t1) * 1000),
            endpoint=f"{prof.routes.api_orders}/:id",
            trace_id=trace_ctx.trace_id,
            traceparent=trace_ctx.traceparent,
            detail=f"GET={idor_get.status_code}, PATCH={idor_patch.status_code}",
        )
    )
    if not ok_idor:
        leaked = (200 <= idor_get.status_code < 300) or (200 <= idor_patch.status_code < 300)
        is_sec = leaked or (idor_get.status_code < 500 and idor_patch.status_code < 500)
        defects.append(
            DefectFinding(
                persona="api-fuzzer",
                category="security" if is_sec else "reliability",
                severity="critical" if leaked else "high",
                code=(
                    "SECURITY_CROSS_TENANT_IDOR"
                    if leaked
                    else ("SECURITY_IDOR_UNEXPECTED_STATUS" if is_sec else "RELIABILITY_IDOR_PROBE_5XX")
                ),
                title=(
                    f"Cross-tenant IDOR vulnerability on {prof.routes.api_orders}/:id"
                    if leaked
                    else f"Unexpected HTTP status on cross-tenant IDOR probe at {prof.routes.api_orders}/:id"
                ),
                description=(
                    f"Cross-tenant boundary probe on {prof.routes.api_orders}/{idor_id} returned "
                    f"GET={idor_get.status_code}, PATCH={idor_patch.status_code} (expected 403 or 404)."
                ),
                endpoint=f"{prof.routes.api_orders}/:id",
                stack_trace=f"IDORCheck: GET={idor_get.status_code} PATCH={idor_patch.status_code}",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                repro_curl=build_curl_repro(
                    "GET", f"{target_url}{prof.routes.api_orders}/{idor_id}", headers=headers
                ),
                evidence={
                    "targetOrderId": idor_id,
                    "getStatus": idor_get.status_code,
                    "patchStatus": idor_patch.status_code,
                    "expected": [403, 404],
                },
            )
        )

    # 3. Pagination & filter boundary safety
    t2 = time.monotonic()
    boundary_cases = [
        ("limit=-1", {"limit": "-1"}, 400),
        ("limit=999999", {"limit": "999999"}, 400),
        ("offset=-5", {"offset": "-5"}, 400),
        ("status=INVALID", {"status": "INVALID"}, 400),
        ("q_sqli", {"q": "' OR '1'='1"}, 200),
    ]
    boundary_resps = await asyncio.gather(
        *[
            client.get(f"{target_url}{prof.routes.api_orders}", params=params, headers=headers)
            for _, params, _ in boundary_cases
        ]
    )
    boundary_failures: list[str] = []
    sqli_leaked = False
    for (label, _, expected), resp in zip(boundary_cases, boundary_resps, strict=True):
        bad_400 = expected == 400 and resp.status_code != 400
        bad_200 = expected == 200 and resp.status_code != 200
        if resp.status_code >= 500 or bad_400 or bad_200:
            boundary_failures.append(f"{label}->{resp.status_code}")
        elif label == "q_sqli" and resp.status_code == 200:
            try:
                sqli_data = resp.json()
            except ValueError:
                sqli_data = None
            items = (
                sqli_data
                if isinstance(sqli_data, list)
                else (sqli_data.get("items", []) if isinstance(sqli_data, dict) else [])
            )
            if isinstance(items, list) and any(
                isinstance(item, dict) and item.get("id") == idor_id for item in items
            ):
                sqli_leaked = True
                boundary_failures.append("q_sqli->leaked_cross_tenant")

    steps.append(
        StepResult(
            persona="api-fuzzer",
            step_name="pagination_filter_boundaries",
            status="failed" if boundary_failures else "passed",
            duration_ms=int((time.monotonic() - t2) * 1000),
            endpoint=prof.routes.api_orders,
            trace_id=trace_ctx.trace_id,
            traceparent=trace_ctx.traceparent,
            detail="all boundaries validated" if not boundary_failures else ", ".join(boundary_failures),
        )
    )
    if boundary_failures:
        defects.append(
            DefectFinding(
                persona="api-fuzzer",
                category="security" if sqli_leaked else "functional",
                severity="critical" if sqli_leaked else "medium",
                code="SECURITY_SQLI_CROSS_TENANT_LEAK" if sqli_leaked else "FUNCTIONAL_BOUNDARY_VALIDATION",
                title=(
                    f"SQL injection filter exposed cross-tenant records on GET {prof.routes.api_orders}"
                    if sqli_leaked
                    else f"Pagination/filter boundary validation failure on GET {prof.routes.api_orders}"
                ),
                description=f"Boundary checks failed: {', '.join(boundary_failures)}",
                endpoint=prof.routes.api_orders,
                stack_trace=f"BoundaryCheckError: {', '.join(boundary_failures)}",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                repro_curl=build_curl_repro(
                    "GET", f"{target_url}{prof.routes.api_orders}?limit=-1", headers=headers
                ),
                evidence={"failures": boundary_failures, "sqliLeaked": sqli_leaked},
            )
        )

    # 4. Rate limit 429 behavior using isolated X-RateLimit-Client probe header
    t3 = time.monotonic()
    rl_headers = {**headers, "X-RateLimit-Client": f"ghostuser-rl-{trace_ctx.span_id}"}
    saw_429 = False
    retry_after = ""
    for _ in range(16):
        resp = await client.get(f"{target_url}{prof.routes.api_orders}", headers=rl_headers)
        if resp.status_code == 429:
            saw_429 = True
            retry_after = resp.headers.get("retry-after", "")
            break

    steps.append(
        StepResult(
            persona="api-fuzzer",
            step_name="rate_limit_429_enforcement",
            status="passed" if saw_429 else "failed",
            duration_ms=int((time.monotonic() - t3) * 1000),
            endpoint=prof.routes.api_orders,
            trace_id=trace_ctx.trace_id,
            traceparent=trace_ctx.traceparent,
            detail=f"429 observed (Retry-After={retry_after})" if saw_429 else "429 not triggered",
        )
    )
    if not saw_429:
        defects.append(
            DefectFinding(
                persona="api-fuzzer",
                category="security",
                severity="high",
                code="SECURITY_RATE_LIMIT_MISSING_429",
                title="Rate limit 429 not enforced on burst requests",
                description="Sent 16 rapid requests with X-RateLimit-Client header and did not receive HTTP 429.",
                endpoint=prof.routes.api_orders,
                stack_trace="RateLimitMissing: expected HTTP 429 within 16 requests",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                repro_curl=build_curl_repro("GET", f"{target_url}{prof.routes.api_orders}", headers=rl_headers),
                evidence={"attempts": 16, "retryAfter": retry_after},
            )
        )

    return steps, defects
