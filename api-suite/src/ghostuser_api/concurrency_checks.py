from __future__ import annotations

import asyncio
import time
import uuid

import httpx

from .models import DefectFinding, StepResult
from .profile import TargetProfile, load_target_profile
from .repro import build_curl_repro
from .tracing import TraceContext


async def run_concurrency_checks(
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

    # 1. Parallel Idempotency-Key replay safety
    t0 = time.monotonic()
    bal_before_resp = await client.get(f"{target_url}{prof.routes.api_transfers}", headers=headers)
    bal_before = int(bal_before_resp.json()["balance_cents"])

    idem_key = f"api-idem-{uuid.uuid4().hex[:12]}"
    tx_payload = {
        "recipient": "Parallel Idempotency Check",
        "amount_cents": 1500,
        "currency": prof.locale.currency,
        "memo": "Concurrent replay verification",
    }
    idem_headers = {**headers, "Idempotency-Key": idem_key}

    replay_resps = await asyncio.gather(
        *[
            client.post(f"{target_url}{prof.routes.api_transfers}", json=tx_payload, headers=idem_headers)
            for _ in range(4)
        ]
    )
    bal_after_resp = await client.get(f"{target_url}{prof.routes.api_transfers}", headers=headers)
    bal_after = int(bal_after_resp.json()["balance_cents"])

    tx_ids = {r.json().get("id") for r in replay_resps if r.status_code in (200, 201) and isinstance(r.json(), dict)}
    has_500 = any(r.status_code >= 500 for r in replay_resps)
    deducted = bal_before - bal_after

    if has_500 or len(tx_ids) > 1 or deducted > 1500:
        steps.append(
            StepResult(
                persona="api-fuzzer",
                step_name="idempotency_key_parallel_replay",
                status="failed",
                duration_ms=int((time.monotonic() - t0) * 1000),
                endpoint="/api/transfers",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                detail=f"tx_ids={len(tx_ids)} deducted={deducted}c has_500={has_500}",
            )
        )
        defects.append(
            DefectFinding(
                persona="api-fuzzer",
                category="reliability" if has_500 else "idempotency",
                severity="critical",
                title=(
                    "HTTP 500 during parallel Idempotency-Key transfer replay"
                    if has_500
                    else "Idempotency-Key replay created duplicate transfers under parallel requests"
                ),
                description=(
                    f"4 parallel POST /api/transfers with identical Idempotency-Key produced "
                    f"{len(tx_ids)} unique transfer IDs and deducted {deducted}c (expected 1 ID, 1500c)."
                ),
                endpoint="/api/transfers",
                stack_trace=f"IdempotencyReplayFailure: unique_ids={len(tx_ids)} deducted={deducted}c",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                repro_curl=build_curl_repro(
                    "POST", f"{target_url}/api/transfers", headers=idem_headers, body=tx_payload
                ),
            )
        )
    else:
        steps.append(
            StepResult(
                persona="api-fuzzer",
                step_name="idempotency_key_parallel_replay",
                status="passed",
                duration_ms=int((time.monotonic() - t0) * 1000),
                endpoint="/api/transfers",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                detail=f"4 parallel replays mapped to single transfer ({deducted}c)",
            )
        )

    # 2. Parallel non-idempotent transfer race condition check (double-spend / lost update)
    t1 = time.monotonic()
    bal_race_before = int(
        (await client.get(f"{target_url}{prof.routes.api_transfers}", headers=headers)).json()["balance_cents"]
    )
    race_resps = await asyncio.gather(
        client.post(
            f"{target_url}{prof.routes.api_transfers}",
            json={"recipient": "Race Check A", "amount_cents": 1200, "currency": prof.locale.currency},
            headers=headers,
        ),
        client.post(
            f"{target_url}{prof.routes.api_transfers}",
            json={"recipient": "Race Check B", "amount_cents": 1200, "currency": prof.locale.currency},
            headers=headers,
        ),
    )
    bal_race_after = int(
        (await client.get(f"{target_url}{prof.routes.api_transfers}", headers=headers)).json()["balance_cents"]
    )
    succeeded_count = sum(1 for r in race_resps if r.status_code == 201)
    expected_race_deduction = succeeded_count * 1200
    actual_race_deduction = bal_race_before - bal_race_after

    if succeeded_count < 2:
        statuses = [r.status_code for r in race_resps]
        steps.append(
            StepResult(
                persona="api-fuzzer",
                step_name="parallel_transfer_balance_atomicity",
                status="failed",
                duration_ms=int((time.monotonic() - t1) * 1000),
                endpoint=prof.routes.api_transfers,
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                detail=f"expected 2 parallel transfers to succeed (201), got statuses={statuses}",
            )
        )
        defects.append(
            DefectFinding(
                persona="api-fuzzer",
                category="reliability",
                severity="critical",
                title="Parallel POST /api/transfers requests unexpectedly rejected",
                description=(
                    f"Expected 2 simultaneous transfers to return 201, but got HTTP statuses={statuses}."
                ),
                endpoint=prof.routes.api_transfers,
                stack_trace=f"ParallelTransferFailure: statuses={statuses}",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                repro_curl=build_curl_repro(
                    "POST",
                    f"{target_url}{prof.routes.api_transfers}",
                    headers=headers,
                    body={"recipient": "Race Check", "amount_cents": 1200, "currency": prof.locale.currency},
                ),
            )
        )
    elif actual_race_deduction != expected_race_deduction:
        steps.append(
            StepResult(
                persona="api-fuzzer",
                step_name="parallel_transfer_balance_atomicity",
                status="failed",
                duration_ms=int((time.monotonic() - t1) * 1000),
                endpoint=prof.routes.api_transfers,
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                detail=f"expected_deduction={expected_race_deduction}c actual={actual_race_deduction}c",
            )
        )
        defects.append(
            DefectFinding(
                persona="api-fuzzer",
                category="concurrency",
                severity="critical",
                title="Parallel POST /api/transfers race condition causes lost balance update",
                description=(
                    f"{succeeded_count} parallel transfers succeeded (201) totaling {expected_race_deduction}c, "
                    f"but account balance dropped by {actual_race_deduction}c."
                ),
                endpoint=prof.routes.api_transfers,
                stack_trace=f"BalanceRaceError: expected=-{expected_race_deduction}c actual=-{actual_race_deduction}c",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                repro_curl=build_curl_repro(
                    "POST",
                    f"{target_url}{prof.routes.api_transfers}",
                    headers=headers,
                    body={"recipient": "Race Check", "amount_cents": 1200, "currency": prof.locale.currency},
                ),
            )
        )
    else:
        steps.append(
            StepResult(
                persona="api-fuzzer",
                step_name="parallel_transfer_balance_atomicity",
                status="passed",
                duration_ms=int((time.monotonic() - t1) * 1000),
                endpoint=prof.routes.api_transfers,
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                detail=f"exact deduction {actual_race_deduction}c across {succeeded_count} parallel transfers",
            )
        )

    # 3. Parallel conflicting PATCH /api/orders/:id optimistic concurrency lock
    t2 = time.monotonic()
    probe_order_resp = await client.post(
        f"{target_url}{prof.routes.api_orders}",
        json={"title": "API Concurrency Lock Order", "amount_cents": 3000, "currency": prof.locale.currency},
        headers=headers,
    )
    if probe_order_resp.status_code == 201:
        order_id = probe_order_resp.json()["id"]
        version = probe_order_resp.json().get("version", 1)
        p_resps = await asyncio.gather(
            client.patch(
                f"{target_url}{prof.routes.api_orders}/{order_id}",
                json={"status": "APPROVED", "version": version},
                headers=headers,
            ),
            client.patch(
                f"{target_url}{prof.routes.api_orders}/{order_id}",
                json={"status": "CANCELLED", "version": version},
                headers=headers,
            ),
        )
        await client.delete(f"{target_url}{prof.routes.api_orders}/{order_id}", headers=headers)
        statuses = sorted(r.status_code for r in p_resps)
        if statuses == [200, 200]:
            steps.append(
                StepResult(
                    persona="api-fuzzer",
                    step_name="optimistic_lock_parallel_patch",
                    status="failed",
                    duration_ms=int((time.monotonic() - t2) * 1000),
                    endpoint=f"{prof.routes.api_orders}/:id",
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    detail="both parallel PATCHes returned 200 without 409",
                )
            )
            defects.append(
                DefectFinding(
                    persona="api-fuzzer",
                    category="concurrency",
                    severity="high",
                    title="Optimistic locking bypassed on concurrent PATCH /api/orders/:id",
                    description=f"Two simultaneous PATCHes with version={version} both returned 200 instead of 409.",
                    endpoint=f"{prof.routes.api_orders}/:id",
                    stack_trace=f"OptimisticLockBypass: statuses={statuses}",
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    repro_curl=build_curl_repro(
                        "PATCH",
                        f"{target_url}{prof.routes.api_orders}/{prof.idor.own_order_id}",
                        headers=headers,
                        body={"status": "APPROVED", "version": 1},
                    ),
                )
            )
        else:
            steps.append(
                StepResult(
                    persona="api-fuzzer",
                    step_name="optimistic_lock_parallel_patch",
                    status="passed",
                    duration_ms=int((time.monotonic() - t2) * 1000),
                    endpoint=f"{prof.routes.api_orders}/:id",
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    detail=f"statuses={statuses}",
                )
            )

    return steps, defects
