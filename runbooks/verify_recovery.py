#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any


def trigger_canary_probe(control_plane_url: str, timeout: float = 240.0) -> dict[str, Any]:
    url = f"{control_plane_url.rstrip('/')}/api/v1/canary/probe"
    headers = {"Content-Type": "application/json"}
    api_key = os.environ.get("CONTROL_PLANE_API_KEY", "").strip()
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(url, data=b"{}", method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def verify_recovery(
    control_plane_url: str,
    max_attempts: int = 3,
    delay_seconds: float = 2.0,
    timeout: float = 240.0,
) -> tuple[bool, dict[str, Any]]:
    last_payload: dict[str, Any] = {}
    for attempt in range(1, max_attempts + 1):
        try:
            payload = trigger_canary_probe(control_plane_url, timeout=timeout)
            last_payload = payload
            run = payload.get("run", payload)
            status = run.get("status")
            canary = payload.get("canary", {})
            healthy = (
                status == "passed"
                and run.get("gate_passed", True) is True
                and canary.get("healthy", True) is True
            )
            if healthy:
                return True, payload
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError) as exc:
            last_payload = {"error": str(exc), "attempt": attempt}
        if attempt < max_attempts:
            time.sleep(delay_seconds)
    return False, last_payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify service recovery via GhostUser canary probe")
    parser.add_argument("--control-plane", default=os.environ.get("CONTROL_PLANE_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--attempts", type=int, default=3)
    parser.add_argument("--delay", type=float, default=2.0)
    parser.add_argument("--timeout", type=float, default=240.0)
    args = parser.parse_args()

    ok, detail = verify_recovery(
        args.control_plane,
        max_attempts=args.attempts,
        delay_seconds=args.delay,
        timeout=args.timeout,
    )
    print(json.dumps({"recovered": ok, "detail": detail}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
