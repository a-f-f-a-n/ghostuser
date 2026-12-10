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
class TargetProfile:
    routes: TargetRoutes = field(default_factory=TargetRoutes)
    auth: TargetAuth = field(default_factory=TargetAuth)
    idor: TargetIdor = field(default_factory=TargetIdor)
    locale: TargetLocale = field(default_factory=TargetLocale)


def load_target_profile(profile_path: str | None = None) -> TargetProfile:
    path = profile_path or os.environ.get("GHOSTUSER_TARGET_PROFILE", "").strip()
    if not path:
        return TargetProfile()
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)

    routes_raw = raw.get("routes", {})
    auth_raw = raw.get("auth", {})
    idor_raw = raw.get("idor", {})
    locale_raw = raw.get("locale", {})

    routes = TargetRoutes(
        login=routes_raw.get("login", TargetRoutes.login),
        dashboard=routes_raw.get("dashboard", TargetRoutes.dashboard),
        orders=routes_raw.get("orders", TargetRoutes.orders),
        transfers=routes_raw.get("transfers", TargetRoutes.transfers),
        profile=routes_raw.get("profile", TargetRoutes.profile),
        api_login=routes_raw.get("apiLogin", routes_raw.get("api_login", TargetRoutes.api_login)),
        api_orders=routes_raw.get("apiOrders", routes_raw.get("api_orders", TargetRoutes.api_orders)),
        api_transfers=routes_raw.get("apiTransfers", routes_raw.get("api_transfers", TargetRoutes.api_transfers)),
        openapi=routes_raw.get("openapi", TargetRoutes.openapi),
    )
    auth = TargetAuth(
        email=auth_raw.get("email", TargetAuth.email),
        password=auth_raw.get("password", TargetAuth.password),
    )
    idor = TargetIdor(
        cross_tenant_order_id=idor_raw.get(
            "crossTenantOrderId", idor_raw.get("cross_tenant_order_id", TargetIdor.cross_tenant_order_id)
        ),
        own_order_id=idor_raw.get("ownOrderId", idor_raw.get("own_order_id", TargetIdor.own_order_id)),
    )
    locale = TargetLocale(
        currency=locale_raw.get("currency", TargetLocale.currency),
        timezone=locale_raw.get("timezone", TargetLocale.timezone),
    )
    return TargetProfile(routes=routes, auth=auth, idor=idor, locale=locale)
