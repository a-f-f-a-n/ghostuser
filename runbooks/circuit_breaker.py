#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

DEFAULT_STATE_FILE = os.environ.get("CIRCUIT_BREAKER_STATE_FILE", "/tmp/ghostuser-incidents/circuit_breaker.json")
DEFAULT_MAX_FAILURES = int(os.environ.get("CIRCUIT_BREAKER_MAX_FAILURES", "3"))
DEFAULT_WINDOW_SECONDS = float(os.environ.get("CIRCUIT_BREAKER_WINDOW_SECONDS", "900"))
DEFAULT_COOLDOWN_SECONDS = float(os.environ.get("CIRCUIT_BREAKER_COOLDOWN_SECONDS", "300"))
EXIT_OPEN = 3


def validate_policy(max_failures: int, window_seconds: float, cooldown_seconds: float) -> None:
    if max_failures < 1:
        raise ValueError(f"max_failures must be >= 1, got {max_failures}")
    if window_seconds <= 0:
        raise ValueError(f"window_seconds must be > 0, got {window_seconds}")
    if cooldown_seconds < 0:
        raise ValueError(f"cooldown_seconds must be >= 0, got {cooldown_seconds}")


def default_state(now: float) -> dict[str, Any]:
    return {
        "state": "closed",
        "failure_timestamps": [],
        "consecutive_failures": 0,
        "total_remediations": 0,
        "total_blocked": 0,
        "opened_at": None,
        "half_open_since": None,
        "last_outcome": None,
        "last_updated_at": now,
    }


def load_state(state_file: Path, now: float) -> dict[str, Any]:
    if not state_file.exists():
        return default_state(now)
    try:
        raw = state_file.read_text(encoding="utf-8")
        loaded = json.loads(raw)
        if not isinstance(loaded, dict):
            raise TypeError("circuit breaker state JSON is not an object")
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        print(f"[circuit_breaker] warning: resetting corrupt state file {state_file}: {exc}", file=sys.stderr)
        return default_state(now)

    base = default_state(now)
    base.update(loaded)
    if base.get("state") not in {"closed", "open", "half_open"}:
        base["state"] = "closed"
    if not isinstance(base.get("failure_timestamps"), list):
        base["failure_timestamps"] = []
    return base


def save_state(state_file: Path, data: dict[str, Any]) -> None:
    parent = state_file.parent
    parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".cb_", suffix=".json", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, state_file)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def prune_timestamps(timestamps: list[Any], now: float, window_seconds: float) -> list[float]:
    return [float(ts) for ts in timestamps if isinstance(ts, (int, float)) and (now - float(ts)) <= window_seconds]


def _format_view(
    data: dict[str, Any],
    *,
    allowed: bool,
    retry_after_seconds: float,
    max_failures: int,
    window_seconds: float,
    cooldown_seconds: float,
) -> dict[str, Any]:
    return {
        "state": data["state"],
        "allowed": allowed,
        "retry_after_seconds": round(max(0.0, retry_after_seconds), 2),
        "failures_in_window": len(data["failure_timestamps"]),
        "consecutive_failures": int(data.get("consecutive_failures", 0)),
        "total_remediations": int(data.get("total_remediations", 0)),
        "total_blocked": int(data.get("total_blocked", 0)),
        "opened_at": data.get("opened_at"),
        "half_open_since": data.get("half_open_since"),
        "last_outcome": data.get("last_outcome"),
        "last_updated_at": data.get("last_updated_at"),
        "policy": {
            "max_failures": max_failures,
            "window_seconds": window_seconds,
            "cooldown_seconds": cooldown_seconds,
        },
    }


def check_circuit(
    state_file: Path,
    *,
    max_failures: int = DEFAULT_MAX_FAILURES,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
    now: float | None = None,
) -> tuple[bool, dict[str, Any]]:
    validate_policy(max_failures, window_seconds, cooldown_seconds)
    ts = time.time() if now is None else float(now)
    data = load_state(state_file, ts)
    data["failure_timestamps"] = prune_timestamps(data["failure_timestamps"], ts, window_seconds)

    state = data["state"]
    if state == "closed":
        return True, _format_view(
            data,
            allowed=True,
            retry_after_seconds=0.0,
            max_failures=max_failures,
            window_seconds=window_seconds,
            cooldown_seconds=cooldown_seconds,
        )

    if state == "open":
        opened_at = data.get("opened_at")
        elapsed = (ts - float(opened_at)) if isinstance(opened_at, (int, float)) else 0.0
        if isinstance(opened_at, (int, float)) and elapsed >= cooldown_seconds:
            data["state"] = "half_open"
            data["half_open_since"] = ts
            data["last_updated_at"] = ts
            save_state(state_file, data)
            return True, _format_view(
                data,
                allowed=True,
                retry_after_seconds=0.0,
                max_failures=max_failures,
                window_seconds=window_seconds,
                cooldown_seconds=cooldown_seconds,
            )

        data["total_blocked"] = int(data.get("total_blocked", 0)) + 1
        data["last_updated_at"] = ts
        save_state(state_file, data)
        remaining = cooldown_seconds - elapsed if isinstance(opened_at, (int, float)) else cooldown_seconds
        return False, _format_view(
            data,
            allowed=False,
            retry_after_seconds=max(0.0, remaining),
            max_failures=max_failures,
            window_seconds=window_seconds,
            cooldown_seconds=cooldown_seconds,
        )

    # state == "half_open"
    half_open_since = data.get("half_open_since")
    if isinstance(half_open_since, (int, float)) and (ts - float(half_open_since)) < cooldown_seconds:
        remaining = cooldown_seconds - (ts - float(half_open_since))
        data["total_blocked"] = int(data.get("total_blocked", 0)) + 1
        data["last_updated_at"] = ts
        save_state(state_file, data)
        return False, _format_view(
            data,
            allowed=False,
            retry_after_seconds=max(0.0, remaining),
            max_failures=max_failures,
            window_seconds=window_seconds,
            cooldown_seconds=cooldown_seconds,
        )

    data["half_open_since"] = ts
    data["last_updated_at"] = ts
    save_state(state_file, data)
    return True, _format_view(
        data,
        allowed=True,
        retry_after_seconds=0.0,
        max_failures=max_failures,
        window_seconds=window_seconds,
        cooldown_seconds=cooldown_seconds,
    )


def record_outcome(
    state_file: Path,
    outcome: str,
    *,
    max_failures: int = DEFAULT_MAX_FAILURES,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
    now: float | None = None,
) -> dict[str, Any]:
    validate_policy(max_failures, window_seconds, cooldown_seconds)
    if outcome not in {"success", "failure"}:
        raise ValueError(f"outcome must be 'success' or 'failure', got {outcome!r}")
    ts = time.time() if now is None else float(now)
    data = load_state(state_file, ts)
    prior_state = data["state"]
    data["total_remediations"] = int(data.get("total_remediations", 0)) + 1
    data["last_outcome"] = outcome
    data["last_updated_at"] = ts

    if outcome == "success":
        data["state"] = "closed"
        data["failure_timestamps"] = []
        data["consecutive_failures"] = 0
        data["opened_at"] = None
        data["half_open_since"] = None
    else:
        failures = prune_timestamps(data["failure_timestamps"], ts, window_seconds)
        failures.append(ts)
        data["failure_timestamps"] = failures
        data["consecutive_failures"] = int(data.get("consecutive_failures", 0)) + 1
        if prior_state == "half_open" or len(failures) >= max_failures:
            data["state"] = "open"
            data["opened_at"] = ts
            data["half_open_since"] = None
        else:
            data["state"] = "closed"

    save_state(state_file, data)
    allowed = data["state"] == "closed"
    retry_after = cooldown_seconds if data["state"] == "open" else 0.0
    return _format_view(
        data,
        allowed=allowed,
        retry_after_seconds=retry_after,
        max_failures=max_failures,
        window_seconds=window_seconds,
        cooldown_seconds=cooldown_seconds,
    )


def get_status(
    state_file: Path,
    *,
    max_failures: int = DEFAULT_MAX_FAILURES,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
    now: float | None = None,
) -> dict[str, Any]:
    validate_policy(max_failures, window_seconds, cooldown_seconds)
    ts = time.time() if now is None else float(now)
    data = load_state(state_file, ts)
    data["failure_timestamps"] = prune_timestamps(data["failure_timestamps"], ts, window_seconds)

    state = data["state"]
    allowed = True
    retry_after = 0.0
    if state == "open":
        opened_at = data.get("opened_at")
        if isinstance(opened_at, (int, float)):
            elapsed = ts - float(opened_at)
            if elapsed < cooldown_seconds:
                allowed = False
                retry_after = cooldown_seconds - elapsed
        else:
            allowed = False
            retry_after = cooldown_seconds
    elif state == "half_open":
        half_open_since = data.get("half_open_since")
        if isinstance(half_open_since, (int, float)) and (ts - float(half_open_since)) < cooldown_seconds:
            allowed = False
            retry_after = cooldown_seconds - (ts - float(half_open_since))

    return _format_view(
        data,
        allowed=allowed,
        retry_after_seconds=retry_after,
        max_failures=max_failures,
        window_seconds=window_seconds,
        cooldown_seconds=cooldown_seconds,
    )


def reset_circuit(state_file: Path, *, now: float | None = None) -> dict[str, Any]:
    ts = time.time() if now is None else float(now)
    data = default_state(ts)
    save_state(state_file, data)
    return _format_view(
        data,
        allowed=True,
        retry_after_seconds=0.0,
        max_failures=DEFAULT_MAX_FAILURES,
        window_seconds=DEFAULT_WINDOW_SECONDS,
        cooldown_seconds=DEFAULT_COOLDOWN_SECONDS,
    )


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--state-file", default=DEFAULT_STATE_FILE)
    common.add_argument("--max-failures", type=int, default=DEFAULT_MAX_FAILURES)
    common.add_argument("--window-seconds", type=float, default=DEFAULT_WINDOW_SECONDS)
    common.add_argument("--cooldown-seconds", type=float, default=DEFAULT_COOLDOWN_SECONDS)
    common.add_argument("--now", type=float, default=None)

    parser = argparse.ArgumentParser(description="GhostUser SRE remediation circuit breaker")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", parents=[common], help="Check whether auto-remediation is allowed (exit 3 when open)")
    rec = sub.add_parser("record", parents=[common], help="Record outcome of a remediation attempt")
    rec.add_argument("--outcome", required=True, choices=["success", "failure"])
    sub.add_parser("status", parents=[common], help="Inspect circuit breaker status without mutating state")
    sub.add_parser("reset", parents=[common], help="Reset circuit breaker state back to closed")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    state_file = Path(args.state_file)

    try:
        validate_policy(args.max_failures, args.window_seconds, args.cooldown_seconds)
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.command == "check":
        allowed, view = check_circuit(
            state_file,
            max_failures=args.max_failures,
            window_seconds=args.window_seconds,
            cooldown_seconds=args.cooldown_seconds,
            now=args.now,
        )
        print(json.dumps(view))
        return 0 if allowed else EXIT_OPEN

    if args.command == "record":
        view = record_outcome(
            state_file,
            args.outcome,
            max_failures=args.max_failures,
            window_seconds=args.window_seconds,
            cooldown_seconds=args.cooldown_seconds,
            now=args.now,
        )
        print(json.dumps(view))
        return 0

    if args.command == "status":
        view = get_status(
            state_file,
            max_failures=args.max_failures,
            window_seconds=args.window_seconds,
            cooldown_seconds=args.cooldown_seconds,
            now=args.now,
        )
        print(json.dumps(view))
        return 0

    if args.command == "reset":
        view = reset_circuit(state_file, now=args.now)
        print(json.dumps(view))
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
