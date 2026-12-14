from __future__ import annotations

import asyncio
import re
import time
from typing import Any

import httpx
import jsonschema
import schemathesis
from schemathesis.engine import events

from .models import DefectFinding, StepResult
from .profile import TargetProfile, load_target_profile
from .repro import build_curl_repro
from .tracing import TraceContext


async def login_as_alice(
    client: httpx.AsyncClient,
    target_url: str,
    trace_ctx: TraceContext,
    profile: TargetProfile | None = None,
) -> str:
    prof = profile or load_target_profile()
    resp = await client.post(
        f"{target_url}{prof.routes.api_login}",
        json={"email": prof.auth.email, "password": prof.auth.password},
        headers={"traceparent": trace_ctx.traceparent},
    )
    resp.raise_for_status()
    return str(resp.json()["token"])


def _build_schemathesis_config(
    token: str,
    traceparent: str,
    max_examples: int = 5,
    seed: int | None = None,
) -> Any:
    cfg_dict: dict[str, Any] = {
        "max-time": 5,
        "headers": {
            "Authorization": f"Bearer {token}",
            "traceparent": traceparent,
        },
        "generation": {
            "max-examples": max_examples,
            "mode": "positive",
            "no-shrink": True,
        },
        "phases": {
            "examples": {"enabled": False},
            "coverage": {"enabled": False},
            "fuzzing": {"enabled": True},
            "stateful": {"enabled": True, "max-steps": 3, "generation": {"max-examples": 8}},
        },
    }
    if seed is not None:
        cfg_dict["seed"] = seed
    return schemathesis.Config.from_dict(cfg_dict)


def _run_schemathesis_sync(
    target_url: str,
    token: str,
    trace_ctx: TraceContext,
    max_examples: int = 5,
    profile: TargetProfile | None = None,
    seed: int | None = None,
) -> tuple[int, list[dict[str, Any]]]:
    prof = profile or load_target_profile()
    cfg = _build_schemathesis_config(
        token=token,
        traceparent=trace_ctx.traceparent,
        max_examples=max_examples,
        seed=seed,
    )
    schema = schemathesis.openapi.from_url(
        f"{target_url}{prof.routes.openapi}",
        config=cfg,
        wait_for_schema=5.0,
    )
    # Exclude login & transfers from unbounded fuzz generation so auth/balance checks stay deterministic
    filtered = schema.exclude(path=prof.routes.api_login).exclude(path=prof.routes.api_transfers)
    engine = schemathesis.engine.from_schema(filtered)

    cases_executed = 0
    failures: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    for event in engine.execute():
        if isinstance(event, events.ScenarioFinished):
            cases_executed += len(event.recorder.cases)
            for case_id, check_nodes in event.recorder.checks.items():
                case_node = event.recorder.cases.get(case_id)
                case = case_node.value if case_node else None
                for node in check_nodes:
                    if node.failure_info is None:
                        continue
                    failure = node.failure_info.failure
                    op = failure.operation or (f"{case.method} {case.path}" if case else "UNKNOWN")
                    dedup_key = (op, failure.title)
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)
                    endpoint = case.path if case else op.split(" ")[-1]
                    failures.append(
                        {
                            "operation": op,
                            "endpoint": endpoint,
                            "title": failure.title,
                            "message": failure.message,
                            "code": failure.code,
                            "check_name": node.name,
                            "curl": node.failure_info.code_sample or "",
                        }
                    )
        elif isinstance(event, events.FatalError):
            op = "SCHEMA_ENGINE"
            title = f"Schemathesis fatal error: {type(event.exception).__name__}"
            dedup_key = (op, title)
            if dedup_key not in seen_keys:
                seen_keys.add(dedup_key)
                failures.append(
                    {
                        "operation": op,
                        "endpoint": prof.routes.openapi,
                        "title": title,
                        "message": str(event.exception),
                        "code": "fatal_error",
                        "check_name": "engine_fatal_error",
                        "curl": "",
                    }
                )
        elif isinstance(event, events.NonFatalError):
            err_obj = getattr(event, "value", None) or getattr(event, "error", None)
            label = getattr(event, "label", "") or "ENGINE"
            title = f"Schemathesis non-fatal error: {type(err_obj).__name__ if err_obj else label}"
            dedup_key = (label, title)
            if dedup_key not in seen_keys:
                seen_keys.add(dedup_key)
                failures.append(
                    {
                        "operation": label,
                        "endpoint": prof.routes.openapi,
                        "title": title,
                        "message": str(err_obj or label),
                        "code": "non_fatal_error",
                        "check_name": "engine_non_fatal_error",
                        "curl": getattr(event, "code_sample", None) or "",
                    }
                )
    return cases_executed, failures


def _validate_order_against_openapi(order_obj: Any, spec: dict[str, Any]) -> str | None:
    order_schema = spec.get("components", {}).get("schemas", {}).get("Order")
    if not order_schema:
        return "Missing Order schema in OpenAPI spec"
    resolver_spec = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "components": spec.get("components", {}),
        **order_schema,
    }
    try:
        jsonschema.validate(instance=order_obj, schema=resolver_spec)
        return None
    except jsonschema.ValidationError as exc:
        return f"{exc.message} (path={list(exc.path)})"


def _validate_openapi_spec_metadata(spec: dict[str, Any], prof: TargetProfile) -> list[str]:
    issues: list[str] = []
    version = str(spec.get("openapi", ""))
    if not version.startswith("3.0."):
        issues.append(f"openapi version must start with 3.0., got {version!r}")

    paths = spec.get("paths") or {}
    orders_post = (paths.get(prof.routes.api_orders) or {}).get("post") or {}
    links = ((orders_post.get("responses") or {}).get("201") or {}).get("links") or {}
    for link_name in ("GetCreatedOrder", "PatchCreatedOrder", "DeleteCreatedOrder"):
        if link_name not in links:
            issues.append(f"missing 201 OpenAPI link {link_name} on POST {prof.routes.api_orders}")

    schemas = (spec.get("components") or {}).get("schemas") or {}
    order_required = set((schemas.get("Order") or {}).get("required") or [])
    for field in ("id", "amount_cents", "currency", "status"):
        if field not in order_required:
            issues.append(f"Order.required missing {field!r}")

    transfer_props = (schemas.get("Transfer") or {}).get("properties") or {}
    idem_prop = transfer_props.get("idempotency_key")
    if not isinstance(idem_prop, dict) or idem_prop.get("nullable") is not True:
        issues.append("Transfer.properties.idempotency_key must have nullable: true")

    return issues


async def run_schema_and_stateful_checks(
    client: httpx.AsyncClient,
    target_url: str,
    token: str,
    trace_ctx: TraceContext,
    profile: TargetProfile | None = None,
    seed: int | None = None,
) -> tuple[list[StepResult], list[DefectFinding], int]:
    prof = profile or load_target_profile()
    steps: list[StepResult] = []
    defects: list[DefectFinding] = []
    schema_drift_count = 0

    headers = {
        "Authorization": f"Bearer {token}",
        "traceparent": trace_ctx.traceparent,
    }

    # 1. Deterministic OpenAPI contract & stateful CRUD lifecycle verification (POST -> GET -> PATCH -> DELETE)
    t0 = time.monotonic()
    spec_resp = await client.get(
        f"{target_url}{prof.routes.openapi}", headers={"traceparent": trace_ctx.traceparent}
    )
    spec_resp.raise_for_status()
    spec = spec_resp.json()

    metadata_issues = _validate_openapi_spec_metadata(spec, prof)
    steps.append(
        StepResult(
            persona="api-fuzzer",
            step_name="openapi_spec_metadata_contract",
            status="failed" if metadata_issues else "passed",
            duration_ms=int((time.monotonic() - t0) * 1000),
            endpoint=prof.routes.openapi,
            trace_id=trace_ctx.trace_id,
            traceparent=trace_ctx.traceparent,
            detail="OpenAPI 3.0.3 metadata valid" if not metadata_issues else "; ".join(metadata_issues),
        )
    )
    if metadata_issues:
        schema_drift_count += 1
        defects.append(
            DefectFinding(
                persona="api-fuzzer",
                category="schema_drift",
                severity="high",
                code="SCHEMA_OPENAPI_METADATA_CONTRACT",
                title="OpenAPI specification metadata contract violated",
                description="; ".join(metadata_issues),
                endpoint=prof.routes.openapi,
                stack_trace=f"OpenApiMetadataContractError: {'; '.join(metadata_issues)}",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                repro_curl=build_curl_repro("GET", f"{target_url}{prof.routes.openapi}"),
                evidence={"issues": metadata_issues},
            )
        )

    created_id: str | None = None
    initial_version: int | None = None
    lifecycle_errors: list[str] = []

    create_payload = {
        "title": "GhostUser OpenAPI Contract Order",
        "amount_cents": 4200,
        "currency": prof.locale.currency,
        "notes": "Stateful schema conformance probe",
    }
    create_resp = await client.post(f"{target_url}{prof.routes.api_orders}", json=create_payload, headers=headers)
    if create_resp.status_code >= 500:
        lifecycle_errors.append(f"POST {prof.routes.api_orders} returned HTTP {create_resp.status_code}")
    elif create_resp.status_code != 201:
        lifecycle_errors.append(f"POST {prof.routes.api_orders} expected 201, got {create_resp.status_code}")
    else:
        body = create_resp.json()
        created_id = body.get("id")
        if isinstance(body.get("version"), int):
            initial_version = body["version"]
        drift_err = _validate_order_against_openapi(body, spec)
        if drift_err:
            schema_drift_count += 1
            defects.append(
                DefectFinding(
                    persona="api-fuzzer",
                    category="schema_drift",
                    severity="critical",
                    code="SCHEMA_DRIFT_POST_ORDER",
                    title=f"OpenAPI schema drift on POST {prof.routes.api_orders} response",
                    description=f"Response violated components.schemas.Order: {drift_err}",
                    endpoint=prof.routes.api_orders,
                    stack_trace=f"SchemaDriftError: {drift_err}",
                    trace_id=trace_ctx.trace_id,
                    traceparent=trace_ctx.traceparent,
                    repro_curl=build_curl_repro(
                        "POST", f"{target_url}{prof.routes.api_orders}", headers=headers, body=create_payload
                    ),
                    evidence={"operation": "POST", "driftError": drift_err},
                )
            )

    if created_id:
        try:
            get_resp = await client.get(f"{target_url}{prof.routes.api_orders}/{created_id}", headers=headers)
            if get_resp.status_code == 200:
                drift_err = _validate_order_against_openapi(get_resp.json(), spec)
                if drift_err:
                    schema_drift_count += 1
                    defects.append(
                        DefectFinding(
                            persona="api-fuzzer",
                            category="schema_drift",
                            severity="critical",
                            code="SCHEMA_DRIFT_GET_ORDER",
                            title=f"OpenAPI schema drift on GET {prof.routes.api_orders}/:id response",
                            description=f"Response violated Order schema: {drift_err}",
                            endpoint=f"{prof.routes.api_orders}/:id",
                            stack_trace=f"SchemaDriftError: {drift_err}",
                            trace_id=trace_ctx.trace_id,
                            traceparent=trace_ctx.traceparent,
                            repro_curl=build_curl_repro(
                                "GET", f"{target_url}{prof.routes.api_orders}/{created_id}", headers=headers
                            ),
                            evidence={"operation": "GET", "orderId": created_id, "driftError": drift_err},
                        )
                    )
            else:
                lifecycle_errors.append(
                    f"GET {prof.routes.api_orders}/{created_id} expected 200, got HTTP {get_resp.status_code}"
                )

            patch_version = initial_version if initial_version is not None else 1
            patch_resp = await client.patch(
                f"{target_url}{prof.routes.api_orders}/{created_id}",
                json={"status": "APPROVED", "version": patch_version},
                headers=headers,
            )
            if patch_resp.status_code == 200:
                patch_body = patch_resp.json()
                drift_err = _validate_order_against_openapi(patch_body, spec)
                if drift_err:
                    schema_drift_count += 1
                    defects.append(
                        DefectFinding(
                            persona="api-fuzzer",
                            category="schema_drift",
                            severity="critical",
                            code="SCHEMA_DRIFT_PATCH_ORDER",
                            title=f"OpenAPI schema drift on PATCH {prof.routes.api_orders}/:id response",
                            description=f"Response violated Order schema: {drift_err}",
                            endpoint=f"{prof.routes.api_orders}/:id",
                            stack_trace=f"SchemaDriftError: {drift_err}",
                            trace_id=trace_ctx.trace_id,
                            traceparent=trace_ctx.traceparent,
                            repro_curl=build_curl_repro(
                                "PATCH",
                                f"{target_url}{prof.routes.api_orders}/{created_id}",
                                headers=headers,
                                body={"status": "APPROVED", "version": patch_version},
                            ),
                            evidence={"operation": "PATCH", "orderId": created_id, "driftError": drift_err},
                        )
                    )
                if initial_version is not None and patch_body.get("version") != initial_version + 1:
                    lifecycle_errors.append(
                        f"PATCH {prof.routes.api_orders}/{created_id} did not increment version "
                        f"({initial_version} -> {patch_body.get('version')})"
                    )
            else:
                lifecycle_errors.append(
                    f"PATCH {prof.routes.api_orders}/{created_id} expected 200, got HTTP {patch_resp.status_code}"
                )
        finally:
            del_resp = await client.delete(f"{target_url}{prof.routes.api_orders}/{created_id}", headers=headers)
            if del_resp.status_code not in (200, 204):
                lifecycle_errors.append(
                    f"DELETE {prof.routes.api_orders}/{created_id} returned HTTP {del_resp.status_code}"
                )

    # Also check GET orders list contract
    list_resp = await client.get(f"{target_url}{prof.routes.api_orders}", headers=headers)
    if list_resp.status_code != 200:
        lifecycle_errors.append(
            f"GET {prof.routes.api_orders} expected 200, got HTTP {list_resp.status_code}"
        )
    else:
        items = list_resp.json().get("items", [])
        if items:
            drift_err = _validate_order_against_openapi(items[0], spec)
            if drift_err and schema_drift_count == 0:
                schema_drift_count += 1
                defects.append(
                    DefectFinding(
                        persona="api-fuzzer",
                        category="schema_drift",
                        severity="critical",
                        code="SCHEMA_DRIFT_LIST_ORDERS",
                        title=f"OpenAPI schema drift on GET {prof.routes.api_orders} items",
                        description=f"List item violated Order schema: {drift_err}",
                        endpoint=prof.routes.api_orders,
                        stack_trace=f"SchemaDriftError: {drift_err}",
                        trace_id=trace_ctx.trace_id,
                        traceparent=trace_ctx.traceparent,
                        repro_curl=build_curl_repro("GET", f"{target_url}{prof.routes.api_orders}", headers=headers),
                        evidence={"operation": "LIST", "driftError": drift_err},
                    )
                )

    for err in lifecycle_errors:
        defects.append(
            DefectFinding(
                persona="api-fuzzer",
                category="reliability",
                severity="critical",
                code="RELIABILITY_STATEFUL_LIFECYCLE_FAILURE",
                title="Stateful API CRUD lifecycle check failed",
                description=err,
                endpoint=prof.routes.api_orders,
                stack_trace=f"StatefulLifecycleError: {err}",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                repro_curl=build_curl_repro(
                    "POST", f"{target_url}{prof.routes.api_orders}", headers=headers, body=create_payload
                ),
                evidence={"error": err},
            )
        )

    steps.append(
        StepResult(
            persona="api-fuzzer",
            step_name="openapi_crud_contract_lifecycle",
            status="failed" if (lifecycle_errors or schema_drift_count > 0) else "passed",
            duration_ms=int((time.monotonic() - t0) * 1000),
            endpoint=prof.routes.api_orders,
            trace_id=trace_ctx.trace_id,
            traceparent=trace_ctx.traceparent,
            detail=f"schema_drift={schema_drift_count} errors={len(lifecycle_errors)}",
        )
    )

    # 2. Run Schemathesis property-based & OpenAPI-link stateful fuzzer off the event loop
    t1 = time.monotonic()
    cases_executed, fuzz_failures = await asyncio.to_thread(
        _run_schemathesis_sync, target_url, token, trace_ctx, 5, prof, seed
    )
    for f in fuzz_failures:
        is_schema = "schema" in f["check_name"] or "response_schema" in f["title"].lower()
        is_5xx = "server error" in f["title"].lower() or "500" in f["message"]
        if is_schema:
            schema_drift_count += 1
        norm_check = re.sub(r"[^A-Z0-9]+", "_", f["check_name"].upper()).strip("_") or "UNKNOWN"
        defects.append(
            DefectFinding(
                persona="api-fuzzer",
                category="schema_drift" if is_schema else ("reliability" if is_5xx else "functional"),
                severity="critical" if (is_schema or is_5xx) else "high",
                code=f"SCHEMATHESIS_{norm_check}",
                title=f"Schemathesis [{f['operation']}]: {f['title']}",
                description=f["message"][:600],
                endpoint=f["endpoint"],
                stack_trace=f"Schemathesis({f['code']}/{f['check_name']}): {f['message'][:300]}",
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
                repro_curl=f["curl"] or build_curl_repro("GET", f"{target_url}{f['endpoint']}", headers=headers),
                evidence={"operation": f["operation"], "code": f["code"], "check_name": f["check_name"]},
            )
        )

    steps.append(
        StepResult(
            persona="api-fuzzer",
            step_name="schemathesis_stateful_fuzz",
            status="failed" if fuzz_failures else "passed",
            duration_ms=int((time.monotonic() - t1) * 1000),
            endpoint=prof.routes.openapi,
            trace_id=trace_ctx.trace_id,
            traceparent=trace_ctx.traceparent,
            detail=f"cases={cases_executed} failures={len(fuzz_failures)}",
        )
    )

    return steps, defects, schema_drift_count
