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

    zero_parent = parse_or_create_trace_context(f"00-{'a' * 32}-{'0' * 16}-01")
    assert zero_parent.trace_id != "a" * 32


def test_curl_repro_redacts_and_shell_quotes() -> None:
    cmd = build_curl_repro(
        "POST",
        "http://localhost:3000/api/orders?note=it's",
        headers={
            "Authorization": "Bearer ns_super_secret_token_1234567890",
            "X-API-Key": "short",
            "X-CSRF-Token": "csrf123",
            "Cookie": "ns_session=abc",
            "Idempotency-Key": "k1",
        },
        body={"title": "O'Connor Order", "amount_cents": 100},
    )
    assert "Bearer <TOKEN>" in cmd
    assert "ns_super_secret" not in cmd
    assert "X-API-Key: <REDACTED>" in cmd
    assert "X-CSRF-Token: <REDACTED>" in cmd
    assert "Cookie: <COOKIE>" in cmd
    assert "csrf123" not in cmd
    assert "ns_session=abc" not in cmd
    assert "Idempotency-Key: k1" in cmd
    assert '"amount_cents": 100' in cmd
    assert "it'\"'\"'s" in cmd
    assert "O'\"'\"'Connor" in cmd

    short_bearer = build_curl_repro(
        "GET",
        "http://localhost:3000/api/orders",
        headers={"Authorization": "Bearer tiny"},
    )
    assert "Bearer <TOKEN>" in short_bearer
    assert "tiny" not in short_bearer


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


def test_load_target_profile_overrides_and_validation(tmp_path) -> None:
    import pytest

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

    cfg_file.write_text('["not-an-object"]', encoding="utf-8")
    with pytest.raises(ValueError, match="root must be a JSON object"):
        load_target_profile(str(cfg_file))

    cfg_file.write_text('{"routes": null}', encoding="utf-8")
    with pytest.raises(ValueError, match="TargetProfile.routes"):
        load_target_profile(str(cfg_file))

    cfg_file.write_text('{"testData": {"transferAmountCents": 0}}', encoding="utf-8")
    with pytest.raises(ValueError, match="transferAmountCents"):
        load_target_profile(str(cfg_file))


def test_schemathesis_seed_config_and_resolution(monkeypatch) -> None:
    import pytest

    from ghostuser_api.cli import _resolve_seed
    from ghostuser_api.schema_fuzzer import _build_schemathesis_config

    cfg_seeded = _build_schemathesis_config("tok", "00-" + "a" * 32 + "-" + "b" * 16 + "-01", seed=20261208)
    assert cfg_seeded.seed == 20261208

    cfg_default = _build_schemathesis_config("tok", "00-" + "a" * 32 + "-" + "b" * 16 + "-01")
    assert cfg_default.seed is not None and cfg_default.seed != 20261208

    monkeypatch.setenv("GHOSTUSER_SEED", "4242")
    assert _resolve_seed(None) == 4242
    assert _resolve_seed(77) == 77

    monkeypatch.setenv("GHOSTUSER_SEED", "not-an-int")
    with pytest.raises(ValueError, match="Invalid GHOSTUSER_SEED"):
        _resolve_seed(None)

    monkeypatch.delenv("GHOSTUSER_SEED", raising=False)
    with pytest.raises(ValueError, match="non-negative"):
        _resolve_seed(-1)
    with pytest.raises(ValueError, match="integer"):
        _resolve_seed(True)


def test_cookie_redaction_rejects_mixed_real_cookies() -> None:
    mixed_placeholder = build_curl_repro(
        "GET",
        "http://localhost:3000/api/orders",
        headers={"Cookie": "ns_session=real_secret_value; foo=<bar>"},
    )
    assert "Cookie: <COOKIE>" in mixed_placeholder
    assert "real_secret_value" not in mixed_placeholder

    mixed_expired = build_curl_repro(
        "GET",
        "http://localhost:3000/api/orders",
        headers={"Cookie": "ns_session=real_secret_value; x=expired_invalid_token"},
    )
    assert "Cookie: <COOKIE>" in mixed_expired
    assert "real_secret_value" not in mixed_expired

    safe_placeholder = build_curl_repro(
        "GET",
        "http://localhost:3000/api/orders",
        headers={"Cookie": "ns_session=<COOKIE>"},
    )
    assert "Cookie: ns_session=<COOKIE>" in safe_placeholder

    safe_expired = build_curl_repro(
        "GET",
        "http://localhost:3000/api/orders",
        headers={"Cookie": "ns_session=expired_invalid_token_000"},
    )
    assert "Cookie: ns_session=expired_invalid_token_000" in safe_expired


def test_worker_auth_and_target_origin_allowlist(monkeypatch) -> None:
    from ghostuser_api.cli import _is_allowed_target_origin, _is_authorized_worker_request

    monkeypatch.delenv("ALLOWED_TARGET_ORIGINS", raising=False)
    monkeypatch.setenv("TARGET_URL", "http://demo-target:3000")
    assert _is_allowed_target_origin("http://demo-target:3000/api/health") is True
    assert _is_allowed_target_origin("http://169.254.169.254/latest/meta-data") is False

    monkeypatch.setenv("ALLOWED_TARGET_ORIGINS", "http://127.0.0.1:3000, https://staging.example.com")
    assert _is_allowed_target_origin("http://127.0.0.1:3000") is True
    assert _is_allowed_target_origin("https://staging.example.com:443/app") is True
    assert _is_allowed_target_origin("http://demo-target:3000") is False

    monkeypatch.setenv("ALLOWED_TARGET_ORIGINS", "*")
    assert _is_allowed_target_origin("http://any.example:8080") is True
    assert _is_allowed_target_origin("file:///etc/passwd") is False

    monkeypatch.delenv("RUNNER_API_KEY", raising=False)
    monkeypatch.delenv("CONTROL_PLANE_API_KEY", raising=False)
    assert _is_authorized_worker_request({}) is True

    monkeypatch.setenv("RUNNER_API_KEY", "worker-secret")
    assert _is_authorized_worker_request({}) is False
    assert _is_authorized_worker_request({"X-API-Key": "wrong"}) is False
    assert _is_authorized_worker_request({"X-API-Key": "worker-secret"}) is True
    assert _is_authorized_worker_request({"Authorization": "Bearer worker-secret"}) is True
