from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any

import httpx

from .models import DefectFinding, StepResult
from .profile import TargetProfile, load_target_profile
from .repro import build_curl_repro
from .tracing import TraceContext


def _safe_json_dict(resp: httpx.Response) -> dict[str, Any] | None:
    try:
        data = resp.json()
        return data if isinstance(data, dict) else None
    except ValueError:
        return None


def _read_balance(resp: httpx.Response) -> int | None:
    if resp.status_code != 200:
        return None
    data = _safe_json_dict(resp)
    if not data or isinstance(data.get("balance_cents"), bool):
        return None
    val = data.get("balance_cents")
    return val if isinstance(val, int) else None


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
    bal_before = _read_balance(bal_before_resp)

    idem_key = f"api-idem-{uuid.uuid4().hex[:12]}"
    tx_payload = {
        "recipient": "Parallel Idempotency Check",
        "amount_cents": 1500,
        "currency": prof.locale.currency,
        "memo": "Concurrent replay verification",
    }
    idem_headers = {**headers, "Idempotency-Key": idem_key}

    if bal_before is None:
        steps.append(
            StepResult(
                persona="api-fuzzer",
                step_name="idempotency_key_parallel_replay",
                status="failed",
                duration_ms=int((time.monotonic() - t0) * 1000),
                endpoint=prof.routes.api_transfers,
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                detail=f"GET {prof.routes.api_transfers} returned {bal_before_resp.status_code} (invalid balance)",
            )
        )
        defects.append(
            DefectFinding(
                persona="api-fuzzer",
                category="reliability",
                severity="critical",
                code="RELIABILITY_BALANCE_READ_FAILED",
                title=f"Unable to read transfer balance from GET {prof.routes.api_transfers}",
                description=f"Expected HTTP 200 JSON with balance_cents, got HTTP {bal_before_resp.status_code}.",
                endpoint=prof.routes.api_transfers,
                stack_trace=f"BalanceReadFailure: GET {prof.routes.api_transfers} -> {bal_before_resp.status_code}",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                repro_curl=build_curl_repro("GET", f"{target_url}{prof.routes.api_transfers}", headers=headers),
                evidence={"phase": "idempotency_pre_read", "status": bal_before_resp.status_code},
            )
        )
    else:
        replay_resps = await asyncio.gather(
            *[
                client.post(f"{target_url}{prof.routes.api_transfers}", json=tx_payload, headers=idem_headers)
                for _ in range(4)
            ]
        )
        bal_after_resp = await client.get(f"{target_url}{prof.routes.api_transfers}", headers=headers)
        bal_after = _read_balance(bal_after_resp)

        tx_ids: set[str] = set()
        success_count = 0
        for r in replay_resps:
            if r.status_code in (200, 201):
                success_count += 1
                data = _safe_json_dict(r)
                if data and data.get("id") is not None:
                    tx_ids.add(str(data["id"]))

        has_500 = any(r.status_code >= 500 for r in replay_resps)
        deducted = (bal_before - bal_after) if bal_after is not None else -1

        if (
            bal_after is None
            or has_500
            or len(tx_ids) > 1
            or deducted > 1500
            or success_count == 0
            or deducted != 1500
        ):
            statuses = [r.status_code for r in replay_resps]
            dup_violation = len(tx_ids) > 1 or deducted > 1500
            steps.append(
                StepResult(
                    persona="api-fuzzer",
                    step_name="idempotency_key_parallel_replay",
                    status="failed",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    endpoint=prof.routes.api_transfers,
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    detail=f"tx_ids={len(tx_ids)} deducted={deducted}c statuses={statuses}",
                )
            )
            defects.append(
                DefectFinding(
                    persona="api-fuzzer",
                    category="idempotency" if dup_violation and not has_500 else "reliability",
                    severity="critical",
                    code=(
                        "IDEMPOTENCY_PARALLEL_DUPLICATE"
                        if dup_violation
                        else ("RELIABILITY_IDEMPOTENCY_500" if has_500 else "RELIABILITY_IDEMPOTENCY_UNSETTLED")
                    ),
                    title=(
                        "Idempotency-Key replay created duplicate transfers under parallel requests"
                        if dup_violation
                        else (
                            f"HTTP 500 during parallel Idempotency-Key transfer replay on {prof.routes.api_transfers}"
                            if has_500
                            else "Parallel Idempotency-Key transfer replay did not settle cleanly"
                        )
                    ),
                    description=(
                        f"4 parallel POST {prof.routes.api_transfers} with identical Idempotency-Key returned "
                        f"statuses={statuses}, {len(tx_ids)} unique transfer IDs, and deducted {deducted}c "
                        f"(expected 1 ID, 1500c)."
                    ),
                    endpoint=prof.routes.api_transfers,
                    stack_trace=(
                        f"IdempotencyReplayFailure: unique_ids={len(tx_ids)} "
                        f"deducted={deducted}c statuses={statuses}"
                    ),
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    repro_curl=build_curl_repro(
                        "POST", f"{target_url}{prof.routes.api_transfers}", headers=idem_headers, body=tx_payload
                    ),
                    evidence={
                        "statuses": statuses,
                        "uniqueTxIds": len(tx_ids),
                        "deductedCents": deducted,
                        "expectedDeductedCents": 1500,
                        "successCount": success_count,
                    },
                )
            )
        else:
            steps.append(
                StepResult(
                    persona="api-fuzzer",
                    step_name="idempotency_key_parallel_replay",
                    status="passed",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    endpoint=prof.routes.api_transfers,
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    detail=f"4 parallel replays mapped to single transfer ({deducted}c)",
                )
            )
            t_conflict = time.monotonic()
            conflict_payload = {**tx_payload, "amount_cents": tx_payload["amount_cents"] + 499}
            conflict_resp = await client.post(
                f"{target_url}{prof.routes.api_transfers}", json=conflict_payload, headers=idem_headers
            )
            ok_conflict = conflict_resp.status_code == 409
            steps.append(
                StepResult(
                    persona="api-fuzzer",
                    step_name="idempotency_key_conflict_409",
                    status="passed" if ok_conflict else "failed",
                    duration_ms=int((time.monotonic() - t_conflict) * 1000),
                    endpoint=prof.routes.api_transfers,
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    detail=f"mismatched payload status={conflict_resp.status_code}",
                )
            )
            if not ok_conflict:
                defects.append(
                    DefectFinding(
                        persona="api-fuzzer",
                        category="idempotency",
                        severity="high",
                        code="IDEMPOTENCY_CONFLICT_NOT_ENFORCED",
                        title=(
                            f"Reusing Idempotency-Key with mismatched payload did not return 409 "
                            f"on {prof.routes.api_transfers}"
                        ),
                        description=(
                            f"Expected HTTP 409 Conflict when reusing Idempotency-Key '{idem_key}' with "
                            f"amount_cents={conflict_payload['amount_cents']}, got HTTP {conflict_resp.status_code}."
                        ),
                        endpoint=prof.routes.api_transfers,
                        stack_trace=f"IdempotencyConflictViolation: expected 409, got {conflict_resp.status_code}",
                        trace_id=trace_ctx.trace_id,
                        traceparent=trace_ctx.traceparent,
                        repro_curl=build_curl_repro(
                            "POST",
                            f"{target_url}{prof.routes.api_transfers}",
                            headers=idem_headers,
                            body=conflict_payload,
                        ),
                        evidence={
                            "expectedStatus": 409,
                            "actualStatus": conflict_resp.status_code,
                            "originalAmountCents": tx_payload["amount_cents"],
                            "conflictAmountCents": conflict_payload["amount_cents"],
                        },
                    )
                )

    # 2. Parallel non-idempotent transfer race condition check (double-spend / lost update)
    t1 = time.monotonic()
    bal_race_before_resp = await client.get(f"{target_url}{prof.routes.api_transfers}", headers=headers)
    bal_race_before = _read_balance(bal_race_before_resp)
    if bal_race_before is None:
        steps.append(
            StepResult(
                persona="api-fuzzer",
                step_name="parallel_transfer_balance_atomicity",
                status="failed",
                duration_ms=int((time.monotonic() - t1) * 1000),
                endpoint=prof.routes.api_transfers,
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                detail=f"GET {prof.routes.api_transfers} returned {bal_race_before_resp.status_code}",
            )
        )
        defects.append(
            DefectFinding(
                persona="api-fuzzer",
                category="reliability",
                severity="critical",
                code="RELIABILITY_BALANCE_READ_FAILED",
                title=f"Unable to read transfer balance before race check on {prof.routes.api_transfers}",
                description=f"GET {prof.routes.api_transfers} returned {bal_race_before_resp.status_code}.",
                endpoint=prof.routes.api_transfers,
                stack_trace=f"BalanceReadFailure: {bal_race_before_resp.status_code}",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                repro_curl=build_curl_repro("GET", f"{target_url}{prof.routes.api_transfers}", headers=headers),
                evidence={"phase": "race_pre_read", "status": bal_race_before_resp.status_code},
            )
        )
    else:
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
        bal_race_after_resp = await client.get(f"{target_url}{prof.routes.api_transfers}", headers=headers)
        bal_race_after = _read_balance(bal_race_after_resp)
        succeeded_count = sum(1 for r in race_resps if r.status_code == 201)
        expected_race_deduction = succeeded_count * 1200
        actual_race_deduction = (bal_race_before - bal_race_after) if bal_race_after is not None else -1

        if bal_race_after is None or succeeded_count < 2:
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
                    code="RELIABILITY_PARALLEL_TRANSFER_REJECTED",
                    title=f"Parallel POST {prof.routes.api_transfers} requests unexpectedly rejected",
                    description=f"Expected 2 simultaneous transfers to return 201, got HTTP statuses={statuses}.",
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
                    evidence={
                        "statuses": statuses,
                        "succeededCount": succeeded_count,
                        "expectedSucceededCount": 2,
                    },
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
                    code="CONCURRENCY_TRANSFER_BALANCE_RACE",
                    title=f"Parallel POST {prof.routes.api_transfers} race condition causes lost balance update",
                    description=(
                        f"{succeeded_count} parallel transfers succeeded (201) totaling {expected_race_deduction}c, "
                        f"but account balance dropped by {actual_race_deduction}c."
                    ),
                    endpoint=prof.routes.api_transfers,
                    stack_trace=(
                        f"BalanceRaceError: expected=-{expected_race_deduction}c "
                        f"actual=-{actual_race_deduction}c"
                    ),
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    repro_curl=build_curl_repro(
                        "POST",
                        f"{target_url}{prof.routes.api_transfers}",
                        headers=headers,
                        body={"recipient": "Race Check", "amount_cents": 1200, "currency": prof.locale.currency},
                    ),
                    evidence={
                        "succeededCount": succeeded_count,
                        "expectedDeductionCents": expected_race_deduction,
                        "actualDeductionCents": actual_race_deduction,
                        "balanceBeforeCents": bal_race_before,
                        "balanceAfterCents": bal_race_after,
                    },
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

    # 3. Parallel conflicting PATCH orders/:id optimistic concurrency lock
    t2 = time.monotonic()
    probe_order_resp = await client.post(
        f"{target_url}{prof.routes.api_orders}",
        json={"title": "API Concurrency Lock Order", "amount_cents": 3000, "currency": prof.locale.currency},
        headers=headers,
    )
    order_data = _safe_json_dict(probe_order_resp) if probe_order_resp.status_code == 201 else None
    order_id = order_data.get("id") if order_data else None
    if probe_order_resp.status_code == 201 and order_id:
        version = order_data.get("version", 1)
        try:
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
        finally:
            try:
                await client.delete(f"{target_url}{prof.routes.api_orders}/{order_id}", headers=headers)
            except httpx.HTTPError:
                pass
        statuses = sorted(r.status_code for r in p_resps)
        if statuses != [200, 409]:
            both_200 = statuses == [200, 200]
            steps.append(
                StepResult(
                    persona="api-fuzzer",
                    step_name="optimistic_lock_parallel_patch",
                    status="failed",
                    duration_ms=int((time.monotonic() - t2) * 1000),
                    endpoint=f"{prof.routes.api_orders}/:id",
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    detail=f"expected [200, 409] on parallel PATCH version={version}, got {statuses}",
                )
            )
            defects.append(
                DefectFinding(
                    persona="api-fuzzer",
                    category="concurrency" if both_200 else "reliability",
                    severity="high",
                    code="CONCURRENCY_OPTIMISTIC_LOCK_BYPASS" if both_200 else "RELIABILITY_OPTIMISTIC_LOCK_ERROR",
                    title=(
                        f"Optimistic locking bypassed on concurrent PATCH {prof.routes.api_orders}/:id"
                        if both_200
                        else f"Unexpected parallel PATCH statuses on {prof.routes.api_orders}/:id"
                    ),
                    description=(
                        f"Two simultaneous PATCHes with version={version} returned "
                        f"{statuses} instead of [200, 409]."
                    ),
                    endpoint=f"{prof.routes.api_orders}/:id",
                    stack_trace=f"OptimisticLockCheckFailure: statuses={statuses}",
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    repro_curl=build_curl_repro(
                        "PATCH",
                        f"{target_url}{prof.routes.api_orders}/{prof.idor.own_order_id}",
                        headers=headers,
                        body={"status": "APPROVED", "version": 1},
                    ),
                    evidence={"statuses": statuses, "expected": [200, 409], "version": version},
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
    else:
        steps.append(
            StepResult(
                persona="api-fuzzer",
                step_name="optimistic_lock_parallel_patch",
                status="failed",
                duration_ms=int((time.monotonic() - t2) * 1000),
                endpoint=prof.routes.api_orders,
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                detail=f"setup POST {prof.routes.api_orders} returned {probe_order_resp.status_code}",
            )
        )
        defects.append(
            DefectFinding(
                persona="api-fuzzer",
                category="reliability",
                severity="high",
                code="RELIABILITY_OPTIMISTIC_LOCK_SETUP_FAILED",
                title="Unable to create probe order for optimistic lock check",
                description=(
                    f"POST {prof.routes.api_orders} returned HTTP "
                    f"{probe_order_resp.status_code} instead of 201."
                ),
                endpoint=prof.routes.api_orders,
                stack_trace=(
                    f"OptimisticLockSetupFailure: POST {prof.routes.api_orders} -> "
                    f"{probe_order_resp.status_code}"
                ),
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                repro_curl=build_curl_repro(
                    "POST",
                    f"{target_url}{prof.routes.api_orders}",
                    headers=headers,
                    body={
                        "title": "API Concurrency Lock Order",
                        "amount_cents": 3000,
                        "currency": prof.locale.currency,
                    },
                ),
                evidence={"status": probe_order_resp.status_code},
            )
        )

    return steps, defects
