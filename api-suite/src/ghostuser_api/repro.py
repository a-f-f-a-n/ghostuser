from __future__ import annotations

import json
import re
import shlex
from typing import Any


def _is_safe_cookie_header(value: str) -> bool:
    segments = [seg.strip() for seg in value.split(";") if seg.strip()]
    if not segments:
        return False
    return all(
        re.fullmatch(r"<[^>]+>", seg)
        or re.fullmatch(r"[^=;\s]+=(<[^>]+>|expired_invalid_token[a-zA-Z0-9_-]*)", seg, re.IGNORECASE)
        for seg in segments
    )


def _redact_header_value(key: str, value: str) -> str:
    lower = key.lower()
    clean_val = value.replace("\r", "").replace("\n", "")
    if lower == "authorization":
        if re.match(r"^Bearer\s+<[^>]+>$", clean_val.strip(), re.IGNORECASE):
            return clean_val.strip()
        return "Bearer <TOKEN>"
    if lower == "cookie":
        if _is_safe_cookie_header(clean_val):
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
