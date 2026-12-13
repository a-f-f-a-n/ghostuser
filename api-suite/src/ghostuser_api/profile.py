from __future__ import annotations

import json
import os
from dataclasses import dataclass, field


@dataclass
class TargetRoutes:
    login: str = "/login"
    dashboard: str = "/dashboard"
    orders: str = "/orders"
    transfers: str = "/transfers"
    profile: str = "/profile"
    api_login: str = "/api/auth/login"
    api_orders: str = "/api/orders"
    api_transfers: str = "/api/transfers"
    openapi: str = "/openapi.json"


@dataclass
class TargetAuth:
    email: str = "alice@acme.test"
    password: str = "Password123!"


@dataclass
class TargetIdor:
    cross_tenant_order_id: str = "ord-globex-1"
    own_order_id: str = "ord-acme-1"


@dataclass
class TargetLocale:
    currency: str = "CAD"
    timezone: str = "America/Toronto"


@dataclass
class TargetTestData:
    transfer_recipient: str = "Metro Clearing Ltd"
    transfer_amount_cents: int = 1000


@dataclass
class TargetProfile:
    routes: TargetRoutes = field(default_factory=TargetRoutes)
    auth: TargetAuth = field(default_factory=TargetAuth)
    idor: TargetIdor = field(default_factory=TargetIdor)
    locale: TargetLocale = field(default_factory=TargetLocale)
    test_data: TargetTestData = field(default_factory=TargetTestData)


def _require_section(raw: dict[str, object], key: str) -> dict[str, object]:
    if key not in raw:
        return {}
    val = raw[key]
    if not isinstance(val, dict):
        raise ValueError(f"Invalid TargetProfile.{key}: expected JSON object")
    return val


def _get_str(section: dict[str, object], keys: tuple[str, ...], default: str, path: str) -> str:
    for k in keys:
        if k in section:
            val = section[k]
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"Invalid TargetProfile.{path}: expected non-empty string")
            return val
    return default


def load_target_profile(profile_path: str | None = None) -> TargetProfile:
    path = profile_path or os.environ.get("GHOSTUSER_TARGET_PROFILE", "").strip()
    if not path:
        return TargetProfile()
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise ValueError("Invalid TargetProfile: root must be a JSON object")

    routes_raw = _require_section(raw, "routes")
    auth_raw = _require_section(raw, "auth")
    idor_raw = _require_section(raw, "idor")
    locale_raw = _require_section(raw, "locale")
    test_data_raw = _require_section(raw, "testData")

    routes = TargetRoutes(
        login=_get_str(routes_raw, ("login",), TargetRoutes.login, "routes.login"),
        dashboard=_get_str(routes_raw, ("dashboard",), TargetRoutes.dashboard, "routes.dashboard"),
        orders=_get_str(routes_raw, ("orders",), TargetRoutes.orders, "routes.orders"),
        transfers=_get_str(routes_raw, ("transfers",), TargetRoutes.transfers, "routes.transfers"),
        profile=_get_str(routes_raw, ("profile",), TargetRoutes.profile, "routes.profile"),
        api_login=_get_str(routes_raw, ("apiLogin", "api_login"), TargetRoutes.api_login, "routes.apiLogin"),
        api_orders=_get_str(routes_raw, ("apiOrders", "api_orders"), TargetRoutes.api_orders, "routes.apiOrders"),
        api_transfers=_get_str(
            routes_raw, ("apiTransfers", "api_transfers"), TargetRoutes.api_transfers, "routes.apiTransfers"
        ),
        openapi=_get_str(routes_raw, ("openapi",), TargetRoutes.openapi, "routes.openapi"),
    )
    auth = TargetAuth(
        email=_get_str(auth_raw, ("email",), TargetAuth.email, "auth.email"),
        password=_get_str(auth_raw, ("password",), TargetAuth.password, "auth.password"),
    )
    idor = TargetIdor(
        cross_tenant_order_id=_get_str(
            idor_raw,
            ("crossTenantOrderId", "cross_tenant_order_id"),
            TargetIdor.cross_tenant_order_id,
            "idor.crossTenantOrderId",
        ),
        own_order_id=_get_str(
            idor_raw, ("ownOrderId", "own_order_id"), TargetIdor.own_order_id, "idor.ownOrderId"
        ),
    )
    locale = TargetLocale(
        currency=_get_str(locale_raw, ("currency",), TargetLocale.currency, "locale.currency"),
        timezone=_get_str(locale_raw, ("timezone",), TargetLocale.timezone, "locale.timezone"),
    )
    recipient = _get_str(
        test_data_raw,
        ("transferRecipient", "transfer_recipient"),
        TargetTestData.transfer_recipient,
        "testData.transferRecipient",
    )
    amt = TargetTestData.transfer_amount_cents
    for k in ("transferAmountCents", "transfer_amount_cents"):
        if k in test_data_raw:
            raw_amt = test_data_raw[k]
            if isinstance(raw_amt, bool) or not isinstance(raw_amt, int) or raw_amt <= 0:
                raise ValueError("Invalid TargetProfile.testData.transferAmountCents: expected positive integer")
            amt = raw_amt
            break
    test_data = TargetTestData(transfer_recipient=recipient, transfer_amount_cents=amt)
    return TargetProfile(routes=routes, auth=auth, idor=idor, locale=locale, test_data=test_data)
