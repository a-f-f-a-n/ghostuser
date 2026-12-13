#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime
from typing import Any


def sign_payload(body_bytes: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(body_bytes: bytes, secret: str, signature_header: str) -> bool:
    expected = sign_payload(body_bytes, secret)
    return hmac.compare_digest(expected, signature_header)


def build_alert_payload(
    event: str,
    severity: str,
    summary: str,
    trace_id: str = "",
    consecutive_failures: int = 0,
    bundle_path: str = "",
) -> dict[str, Any]:
    return {
        "event": event,
        "severity": severity,
        "summary": summary,
        "trace_id": trace_id,
        "consecutive_failures": consecutive_failures,
        "diagnostics_bundle": bundle_path,
        "timestamp": datetime.now(UTC).isoformat(),
    }


def send_signed_webhook(
    webhook_url: str,
    secret: str,
    payload: dict[str, Any],
    timeout: float = 5.0,
) -> tuple[int, str]:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = sign_payload(raw, secret)
    req = urllib.request.Request(
        webhook_url,
        data=raw,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-GhostUser-Signature": sig,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, str(exc)


def main() -> int:
    parser = argparse.ArgumentParser(description="Send HMAC-SHA256 signed GhostUser SRE webhook alert")
    parser.add_argument("--url", default=os.environ.get("WEBHOOK_URL", "http://127.0.0.1:8080/api/v1/webhook/test-receiver"))
    parser.add_argument("--secret", default=os.environ.get("WEBHOOK_SECRET", "ghostuser-sre-webhook-secret-2026"))
    parser.add_argument("--event", required=True)
    parser.add_argument("--severity", default="critical")
    parser.add_argument("--summary", required=True)
    parser.add_argument("--trace-id", default="")
    parser.add_argument("--failures", type=int, default=0)
    parser.add_argument("--bundle", default="")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    payload = build_alert_payload(
        event=args.event,
        severity=args.severity,
        summary=args.summary,
        trace_id=args.trace_id,
        consecutive_failures=args.failures,
        bundle_path=args.bundle,
    )
    if args.dry_run:
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        print(json.dumps({"dry_run": True, "signature": sign_payload(raw, args.secret), "payload": payload}))
        return 0

    status, body = send_signed_webhook(args.url, args.secret, payload)
    print(json.dumps({"status": status, "response": body}))
    return 0 if 200 <= status < 300 else 1


if __name__ == "__main__":
    sys.exit(main())
