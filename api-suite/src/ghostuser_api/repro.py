from __future__ import annotations

import json
import re
import shlex
from typing import Any


def _redact_header_value(key: str, value: str) -> str:
    lower = key.lower()
    clean_val = value.replace("\r", "").replace("\n", "")
    if lower == "authorization":
        if re.match(r"^Bearer\s+<[^>]+>$", clean_val.strip(), re.IGNORECASE):
            return clean_val.strip()
        return "Bearer <TOKEN>"
    if lower == "cookie":
        if re.search(r"<[^>]+>", clean_val) or "expired_invalid_token" in clean_val.lower():
            return clean_val
        return "<COOKIE>"
    if lower in ("set-cookie", "x-api-key", "x-auth-token", "x-csrf-token", "proxy-authorization"):
        if re.match(r"^<[^>]+>$", clean_val.strip()):
            return clean_val.strip()
        return "<REDACTED>"
    return clean_val


def build_curl_repro(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: Any = None,
) -> str:
    clean_method = re.sub(r"[^A-Z]", "", method.upper()) or "GET"
    parts = [f"curl -i -X {clean_method} {shlex.quote(url)}"]
    for k, v in (headers or {}).items():
        clean_key = k.replace("\r", "").replace("\n", "").replace(":", "")
        redacted = _redact_header_value(clean_key, str(v))
        parts.append(f"-H {shlex.quote(f'{clean_key}: {redacted}')}")
    if body is not None:
        parts.append("-H 'Content-Type: application/json'")
        parts.append(f"-d {shlex.quote(json.dumps(body))}")
    return " \\\n  ".join(parts)
