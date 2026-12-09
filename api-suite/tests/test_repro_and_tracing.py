from __future__ import annotations

from ghostuser_api.models import ApiSuiteResponse
from ghostuser_api.repro import build_curl_repro
from ghostuser_api.tracing import parse_or_create_trace_context


def test_traceparent_generation_and_propagation() -> None:
    root = parse_or_create_trace_context()
    assert len(root.trace_id) == 32
    assert len(root.span_id) == 16
    assert root.traceparent == f"00-{root.trace_id}-{root.span_id}-01"

    child = parse_or_create_trace_context(root.traceparent)
    assert child.trace_id == root.trace_id
    assert child.span_id != root.span_id


def test_curl_repro_redacts_long_bearer_token() -> None:
    cmd = build_curl_repro(
        "POST",
        "http://localhost:3000/api/orders",
        headers={"Authorization": "Bearer ns_super_secret_token_1234567890", "Idempotency-Key": "k1"},
        body={"title": "Order", "amount_cents": 100},
    )
    assert "Bearer <TOKEN>" in cmd
    assert "ns_super_secret" not in cmd
    assert "Idempotency-Key: k1" in cmd
    assert '"amount_cents": 100' in cmd


def test_api_suite_response_model_serialization() -> None:
    resp = ApiSuiteResponse(
        run_id="r1",
        target_url="http://localhost:3000",
        status="passed",
        duration_ms=45,
        trace_id="a" * 32,
        traceparent=f"00-{'a' * 32}-{'b' * 16}-01",
    )
    data = resp.model_dump()
    assert data["schema_drift_count"] == 0
    assert data["status"] == "passed"


def test_load_target_profile_overrides(tmp_path) -> None:
    from ghostuser_api.profile import load_target_profile

    default_prof = load_target_profile()
    assert default_prof.routes.api_orders == "/api/orders"
    assert default_prof.idor.cross_tenant_order_id == "ord-globex-1"

    cfg_file = tmp_path / "profile.json"
    cfg_file.write_text(
        '{"routes": {"apiOrders": "/v2/orders"}, '
        '"auth": {"email": "qa@other.test"}, '
        '"idor": {"crossTenantOrderId": "ord-999"}}',
        encoding="utf-8",
    )
    custom = load_target_profile(str(cfg_file))
    assert custom.routes.api_orders == "/v2/orders"
    assert custom.routes.api_transfers == "/api/transfers"
    assert custom.auth.email == "qa@other.test"
    assert custom.idor.cross_tenant_order_id == "ord-999"
