from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.evaluator import (
    KNOWN_CHAOS_FLAGS,
    ExpectedOutcome,
    ScenarioSpec,
    aggregate_results,
    evaluate_trial,
    load_scenarios,
)
from benchmarks.report import render_json, render_markdown
from benchmarks.runner import main as runner_main


def test_all_benchmark_scenarios_load_and_cover_all_chaos_flags() -> None:
    scenarios_dir = REPO_ROOT / "benchmarks" / "scenarios"
    specs = load_scenarios(scenarios_dir)
    names = {s.name for s in specs}
    assert "healthy" in names
    covered_flags: set[str] = set()
    for spec in specs:
        if spec.expected.gate == "fail" and spec.expected.categories:
            assert spec.expected.codes, f"scenario {spec.name} missing expected.codes"
        for flag, enabled in spec.chaos_flags.items():
            if enabled:
                covered_flags.add(flag)
    assert covered_flags == KNOWN_CHAOS_FLAGS


def test_evaluate_trial_healthy_and_fault_verdicts() -> None:
    healthy_spec = ScenarioSpec(
        name="healthy",
        description="clean",
        chaos_flags={},
        expected=ExpectedOutcome(gate="pass"),
    )
    ok_res = evaluate_trial(
        healthy_spec,
        {"id": "r1", "gate_passed": True, "defects": [], "gate_report": {"passed": True, "reasons": []}, "duration_ms": 1200},
        1,
    )
    assert ok_res.passed_expectation is True
    assert ok_res.false_positive is False

    fp_res = evaluate_trial(
        healthy_spec,
        {
            "id": "r2",
            "gate_passed": False,
            "defects": [{"category": "reliability", "severity": "high"}],
            "gate_report": {"passed": False, "reasons": ["flake"]},
            "duration_ms": 1400,
        },
        1,
    )
    assert fp_res.passed_expectation is False
    assert fp_res.false_positive is True

    idem_spec = ScenarioSpec(
        name="idempotency",
        description="dup debit",
        chaos_flags={"idempotency_broken": True},
        expected=ExpectedOutcome(
            gate="fail",
            categories=["idempotency"],
            codes=["IDEMPOTENCY_DUPLICATE_DEBIT"],
            severities=["critical"],
        ),
    )
    tp_res = evaluate_trial(
        idem_spec,
        {
            "id": "r3",
            "gate_passed": False,
            "defects": [{"code": "IDEMPOTENCY_DUPLICATE_DEBIT", "category": "idempotency", "severity": "critical"}],
            "gate_report": {"passed": False, "reasons": ["1 new regression defect(s)"]},
            "duration_ms": 2000,
        },
        1,
    )
    assert tp_res.detected is True
    assert tp_res.code_matched is True
    assert tp_res.false_negative is False

    wrong_cat = evaluate_trial(
        idem_spec,
        {
            "id": "r4",
            "gate_passed": False,
            "defects": [{"code": "A11Y_KEYBOARD_FOCUS_TRAP", "category": "accessibility", "severity": "critical"}],
            "gate_report": {"passed": False, "reasons": ["wrong category"]},
            "duration_ms": 1900,
        },
        1,
    )
    assert wrong_cat.detected is False
    assert wrong_cat.false_negative is True
    assert wrong_cat.category_matched is False
    assert wrong_cat.code_matched is False

    idor_spec = ScenarioSpec(
        name="idor",
        description="idor bypass",
        chaos_flags={"idor_bypass": True},
        expected=ExpectedOutcome(
            gate="fail",
            categories=["security"],
            codes=["SECURITY_CROSS_TENANT_IDOR"],
            severities=["critical"],
        ),
    )
    wrong_code_same_cat = evaluate_trial(
        idor_spec,
        {
            "id": "r4b",
            "gate_passed": False,
            "defects": [{"code": "SECURITY_REFLECTED_XSS", "category": "security", "severity": "critical"}],
            "gate_report": {"passed": False, "reasons": ["wrong defect code in same category"]},
            "duration_ms": 1800,
        },
        1,
    )
    assert wrong_code_same_cat.category_matched is True
    assert wrong_code_same_cat.severity_matched is True
    assert wrong_code_same_cat.code_matched is False
    assert wrong_code_same_cat.detected is False

    a11y_glob_spec = ScenarioSpec(
        name="accessibility",
        description="wcag glob",
        chaos_flags={"a11y_breaks": True},
        expected=ExpectedOutcome(
            gate="fail",
            categories=["accessibility"],
            codes=["A11Y_WCAG_*"],
            severities=["high"],
        ),
    )
    glob_hit = evaluate_trial(
        a11y_glob_spec,
        {
            "id": "r4c",
            "gate_passed": False,
            "defects": [{"code": "A11Y_WCAG_COLOR_CONTRAST", "category": "accessibility", "severity": "high"}],
            "gate_report": {"passed": False, "reasons": ["wcag violation"]},
            "duration_ms": 1700,
        },
        1,
    )
    assert glob_hit.code_matched is True
    assert glob_hit.detected is True

    wrong_sev = evaluate_trial(
        idem_spec,
        {
            "id": "r5",
            "gate_passed": False,
            "defects": [{"code": "IDEMPOTENCY_DUPLICATE_DEBIT", "category": "idempotency", "severity": "low"}],
            "gate_report": {"passed": False, "reasons": ["severity mismatch"]},
            "duration_ms": 1800,
        },
        1,
    )
    assert wrong_sev.detected is False
    assert wrong_sev.severity_matched is False

    fn_gate_pass = evaluate_trial(
        idem_spec,
        {
            "id": "r6",
            "gate_passed": True,
            "defects": [{"code": "IDEMPOTENCY_DUPLICATE_DEBIT", "category": "idempotency", "severity": "critical"}],
            "gate_report": {"passed": True, "reasons": []},
            "duration_ms": 1500,
        },
        1,
    )
    assert fn_gate_pass.detected is False
    assert fn_gate_pass.false_negative is True

    slow_spec = ScenarioSpec(
        name="slow-queries",
        description="p95 latency regression",
        chaos_flags={"slow_queries": True},
        expected=ExpectedOutcome(gate="fail", gate_reason_contains=["p95 latency"]),
    )
    slow_tp = evaluate_trial(
        slow_spec,
        {
            "id": "r7",
            "gate_passed": False,
            "defects": [],
            "gate_report": {"passed": False, "reasons": ["api-fuzzer p95 latency regressed 420.0% (20ms -> 104ms)"]},
            "duration_ms": 3000,
        },
        1,
    )
    assert slow_tp.detected is True
    assert slow_tp.reason_matched is True


def test_aggregate_results_and_reporting() -> None:
    healthy_spec = ScenarioSpec(name="healthy", description="", chaos_flags={}, expected=ExpectedOutcome(gate="pass"))
    fault_spec = ScenarioSpec(
        name="idor",
        description="",
        chaos_flags={"idor_bypass": True},
        expected=ExpectedOutcome(gate="fail", categories=["security"], severities=["critical"]),
    )
    t_h1 = evaluate_trial(healthy_spec, {"id": "h1", "gate_passed": True, "defects": [], "duration_ms": 1000}, 1)
    t_h2 = evaluate_trial(
        healthy_spec,
        {"id": "h2", "gate_passed": False, "defects": [{"category": "reliability", "severity": "high"}], "duration_ms": 1200},
        2,
    )
    t_f1 = evaluate_trial(
        fault_spec,
        {"id": "f1", "gate_passed": False, "defects": [{"category": "security", "severity": "critical"}], "duration_ms": 2000},
        1,
    )
    t_f2 = evaluate_trial(fault_spec, {"id": "f2", "gate_passed": True, "defects": [], "duration_ms": 1800}, 2)

    summary = aggregate_results([t_h1, t_h2, t_f1, t_f2])
    assert summary.true_positives == 1
    assert summary.false_negatives == 1
    assert summary.true_negatives == 1
    assert summary.false_positives == 1
    assert summary.detection_recall == 0.5
    assert summary.precision == 0.5
    assert summary.false_positive_rate == 0.5
    assert summary.false_negative_rate == 0.5
    assert summary.mean_time_to_detect_ms == 2000.0
    assert summary.mean_healthy_duration_ms == 1100.0

    md = render_markdown(summary, metadata={"commit": "abc1234", "baseline_run_id": "base-1"})
    assert "Detection Recall | 50.0%" in md
    assert "`idor`" in md
    assert "Mismatched Trials" in md

    parsed_json = json.loads(render_json(summary, metadata={"commit": "abc1234"}))
    assert parsed_json["summary"]["true_positives"] == 1
    assert parsed_json["metadata"]["commit"] == "abc1234"


def test_runner_end_to_end_with_mock_stack_and_cleanup_reset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ALLOW_TARGET_RESET_DATA", raising=False)
    state: dict[str, Any] = {
        "flags": dict.fromkeys(KNOWN_CHAOS_FLAGS, False),
        "promoted_run_id": "",
        "reset_calls": 0,
        "target_reset_calls": 0,
        "seen_keys": [],
        "fail_next_run": False,
    }

    class MockServer(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            body = json.loads(raw.decode("utf-8")) if raw.strip() else {}
            state["seen_keys"].append(self.headers.get("X-API-Key", ""))

            if self.path == "/api/v1/chaos/reset":
                state["flags"] = dict.fromkeys(KNOWN_CHAOS_FLAGS, False)
                state["reset_calls"] += 1
                self._send(200, state["flags"])
                return
            if self.path == "/api/reset-data":
                state["target_reset_calls"] += 1
                self._send(200, {"status": "reset"})
                return
            if self.path == "/api/v1/baselines/promote":
                state["promoted_run_id"] = body.get("run_id", "")
                self._send(200, [{"key": "persona:subway-tunnel"}])
                return
            if self.path == "/api/v1/runs/trigger":
                if state["fail_next_run"]:
                    self._send(500, {"error": "injected runner failure"})
                    return
                if state["flags"].get("idempotency_broken"):
                    self._send(
                        200,
                        {
                            "id": "run-idem-1",
                            "status": "failed",
                            "gate_passed": False,
                            "duration_ms": 2100,
                            "defects": [{"code": "IDEMPOTENCY_DUPLICATE_DEBIT", "category": "idempotency", "severity": "critical"}],
                            "gate_report": {"passed": False, "reasons": ["1 new regression defect(s)"]},
                        },
                    )
                    return
                self._send(
                    200,
                    {
                        "id": "run-clean-1",
                        "status": "passed",
                        "gate_passed": True,
                        "duration_ms": 1100,
                        "defects": [],
                        "gate_report": {"passed": True, "reasons": []},
                    },
                )
                return
            self._send(404, {"error": "not found"})

        def do_PUT(self) -> None:
            if self.path == "/api/v1/chaos/flags":
                length = int(self.headers.get("Content-Length", "0"))
                patch = json.loads(self.rfile.read(length).decode("utf-8"))
                for k, v in patch.items():
                    if k in state["flags"]:
                        state["flags"][k] = bool(v)
                self._send(200, state["flags"])
                return
            self._send(404, {"error": "not found"})

        def _send(self, status: int, payload: Any) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockServer)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base_url = f"http://127.0.0.1:{srv.server_address[1]}"
        out_json = tmp_path / "bench.json"
        out_md = tmp_path / "bench.md"
        rc = runner_main(
            [
                "--control-plane",
                base_url,
                "--target",
                base_url,
                "--scenarios",
                "healthy,idempotency",
                "--iterations",
                "1",
                "--out-json",
                str(out_json),
                "--out-md",
                str(out_md),
            ]
        )
        assert rc == 0
        assert state["target_reset_calls"] == 0
        assert state["promoted_run_id"] == "run-clean-1"
        assert all(not v for v in state["flags"].values())
        assert state["reset_calls"] >= 4
        report = json.loads(out_json.read_text(encoding="utf-8"))
        assert report["summary"]["detection_recall"] == 1.0
        assert report["summary"]["false_positive_rate"] == 0.0
        assert "GhostUser Fault-Detection Benchmark Report" in out_md.read_text(encoding="utf-8")

        # Explicit --allow-target-reset-data opts into calling POST /api/reset-data
        rc_reset = runner_main(
            [
                "--control-plane",
                base_url,
                "--target",
                base_url,
                "--scenarios",
                "healthy,idempotency",
                "--iterations",
                "1",
                "--allow-target-reset-data",
            ]
        )
        assert rc_reset == 0
        assert state["target_reset_calls"] >= 4

        # Verify chaos reset still executes in finally when a run fails mid-benchmark
        state["fail_next_run"] = True
        with pytest.raises(RuntimeError, match="injected runner failure"):
            runner_main(
                [
                    "--control-plane",
                    base_url,
                    "--target",
                    base_url,
                    "--scenarios",
                    "idempotency",
                    "--skip-baseline-bootstrap",
                ]
            )
        assert all(not v for v in state["flags"].values())
    finally:
        srv.shutdown()
