from __future__ import annotations

import json
from typing import Any


def build_curl_repro(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: Any = None,
) -> str:
    parts = [f"curl -i -X {method.upper()} '{url}'"]
    for k, v in (headers or {}).items():
        if k.lower() == "authorization" and len(v) > 20:
            v = "Bearer <TOKEN>"
        parts.append(f"-H '{k}: {v}'")
    if body is not None:
        parts.append("-H 'Content-Type: application/json'")
        parts.append(f"-d '{json.dumps(body)}'")
    return " \\\n  ".join(parts)
