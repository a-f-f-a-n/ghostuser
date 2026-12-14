#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.evaluator import (
    TrialResult,
    aggregate_results,
    evaluate_trial,
    load_scenarios,
)
from benchmarks.report import render_json, render_markdown


def _request_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    api_key: str = "",
    timeout: float = 30.0,
) -> Any:
    headers: dict[str, str] = {}
    body: bytes | None = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if api_key:
        headers["X-API-Key"] = api_key

    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{method} {url} failed (HTTP {exc.code}): {detail}") from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"{method} {url} error: {exc}") from exc


def _current_git_commit() -> str:
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
            text=True,
        )
        return res.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def _reset_target_state(
    cp_url: str,
    target_url: str,
    *,
    api_key: str,
    timeout: float,
    allow_target_reset_data: bool = False,
) -> None:
    _request_json(f"{cp_url}/api/v1/chaos/reset", method="POST", api_key=api_key, timeout=timeout)
    if allow_target_reset_data:
        _request_json(f"{target_url}/api/reset-data", method="POST", timeout=timeout)


def _best_effort_reset(
    cp_url: str,
    target_url: str,
    *,
    api_key: str,
    allow_target_reset_data: bool = False,
) -> None:
    try:
        _reset_target_state(
            cp_url,
            target_url,
            api_key=api_key,
            timeout=15.0,
            allow_target_reset_data=allow_target_reset_data,
        )
    except RuntimeError as exc:
        print(f"[benchmark] warning: cleanup reset failed: {exc}", file=sys.stderr)


def run_benchmark(
    *,
    control_plane_url: str,
    target_url: str,
    scenarios_dir: Path,
    scenario_names: list[str] | None = None,
    iterations: int = 1,
    skip_baseline_bootstrap: bool = False,
    timeout: float = 300.0,
    api_key: str = "",
    allow_target_reset_data: bool = False,
) -> tuple[dict[str, Any], str, str, bool]:
    if iterations < 1:
        raise ValueError(f"iterations must be >= 1, got {iterations}")

    cp_url = control_plane_url.rstrip("/")
    tgt_url = target_url.rstrip("/")
    scenarios = load_scenarios(scenarios_dir, names=scenario_names)
    if not scenarios:
        raise ValueError(f"No scenario files found in {scenarios_dir}")

    trials: list[TrialResult] = []
    baseline_run_id = ""

    try:
        if not skip_baseline_bootstrap:
            print("[benchmark] Bootstrapping clean main baseline...", flush=True)
            _reset_target_state(
                cp_url,
                tgt_url,
                api_key=api_key,
                timeout=30.0,
                allow_target_reset_data=allow_target_reset_data,
            )
            baseline_run = _request_json(
                f"{cp_url}/api/v1/runs/trigger",
                method="POST",
                payload={"branch": "main", "mode": "full"},
                api_key=api_key,
                timeout=timeout,
            )
            baseline_run_id = str(baseline_run.get("id", ""))
            defects = baseline_run.get("defects") or []
            if baseline_run.get("status") != "passed" or len(defects) > 0:
                raise RuntimeError(
                    f"Clean baseline run {baseline_run_id} failed "
                    f"(status={baseline_run.get('status')}, defects={len(defects)})"
                )
            _request_json(
                f"{cp_url}/api/v1/baselines/promote",
                method="POST",
                payload={"run_id": baseline_run_id, "branch": "main"},
                api_key=api_key,
                timeout=30.0,
            )
            print(f"[benchmark] Promoted clean main baseline: {baseline_run_id}", flush=True)

        for spec in scenarios:
            for iteration in range(1, iterations + 1):
                _reset_target_state(
                    cp_url,
                    tgt_url,
                    api_key=api_key,
                    timeout=30.0,
                    allow_target_reset_data=allow_target_reset_data,
                )
                if spec.chaos_flags:
                    _request_json(
                        f"{cp_url}/api/v1/chaos/flags",
                        method="PUT",
                        payload=spec.chaos_flags,
                        api_key=api_key,
                        timeout=30.0,
                    )

                run_record = _request_json(
                    f"{cp_url}/api/v1/runs/trigger",
                    method="POST",
                    payload={"branch": "benchmark", "mode": "full"},
                    api_key=api_key,
                    timeout=timeout,
                )
                trial = evaluate_trial(spec, run_record, iteration)
                trials.append(trial)
                verdict = "PASS" if trial.passed_expectation else "FAIL"
                print(
                    f"[benchmark] [{verdict}] {spec.name} (iter {iteration}/{iterations}): "
                    f"run={trial.run_id} gate_passed={trial.gate_passed} "
                    f"categories={trial.observed_categories} duration={trial.duration_ms}ms",
                    flush=True,
                )
    finally:
        _best_effort_reset(
            cp_url,
            tgt_url,
            api_key=api_key,
            allow_target_reset_data=allow_target_reset_data,
        )

    summary = aggregate_results(trials)
    metadata = {
        "generated_at": datetime.now(UTC).isoformat(),
        "commit": _current_git_commit(),
        "control_plane_url": cp_url,
        "target_url": tgt_url,
        "baseline_run_id": baseline_run_id,
        "iterations_per_scenario": iterations,
    }
    md_text = render_markdown(summary, metadata=metadata)
    json_text = render_json(summary, metadata=metadata)
    return summary.to_dict(), md_text, json_text, len(summary.trials) > 0


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run GhostUser chaos fault-detection benchmarks")
    parser.add_argument("--control-plane", default=os.environ.get("CONTROL_PLANE_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--target", default=os.environ.get("TARGET_URL", "http://127.0.0.1:3000"))
    parser.add_argument("--scenarios-dir", default=str(REPO_ROOT / "benchmarks" / "scenarios"))
    parser.add_argument("--scenarios", default="", help="Optional comma-separated list of scenario names")
    parser.add_argument("--iterations", type=int, default=1)
    parser.add_argument("--skip-baseline-bootstrap", action="store_true")
    parser.add_argument(
        "--allow-target-reset-data",
        action="store_true",
        default=_env_flag("ALLOW_TARGET_RESET_DATA"),
        help="Opt in to calling POST <target>/api/reset-data between benchmark scenarios (for demo-target fixtures)",
    )
    parser.add_argument("--timeout", type=float, default=300.0)
    parser.add_argument("--out-json", default="")
    parser.add_argument("--out-md", default="")
    parser.add_argument("--min-recall", type=float, default=1.0)
    parser.add_argument("--max-fpr", type=float, default=0.0)
    args = parser.parse_args(argv)

    if args.iterations < 1:
        print("--iterations must be >= 1", file=sys.stderr)
        return 2

    selected = [s.strip() for s in args.scenarios.split(",") if s.strip()] or None
    api_key = os.environ.get("CONTROL_PLANE_API_KEY", "").strip()

    summary_dict, md_text, json_text, has_trials = run_benchmark(
        control_plane_url=args.control_plane,
        target_url=args.target,
        scenarios_dir=Path(args.scenarios_dir),
        scenario_names=selected,
        iterations=args.iterations,
        skip_baseline_bootstrap=args.skip_baseline_bootstrap,
        timeout=args.timeout,
        api_key=api_key,
        allow_target_reset_data=args.allow_target_reset_data,
    )

    if args.out_md:
        out_md = Path(args.out_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(md_text, encoding="utf-8")
    if args.out_json:
        out_json = Path(args.out_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json_text, encoding="utf-8")

    print("\n" + md_text)

    if not has_trials:
        return 1
    recall = summary_dict.get("detection_recall")
    fpr = summary_dict.get("false_positive_rate")
    if recall is not None and recall < args.min_recall:
        return 1
    if fpr is not None and fpr > args.max_fpr:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
