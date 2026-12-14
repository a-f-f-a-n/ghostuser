from __future__ import annotations

import json
from typing import Any

from benchmarks.evaluator import BenchmarkSummary


def _fmt_pct(value: float | None) -> str:
    if value is None:
        return "N/A"
    return f"{value * 100:.1f}%"


def _fmt_ms(value: float | None) -> str:
    if value is None:
        return "N/A"
    return f"{value:.0f} ms"


def render_markdown(summary: BenchmarkSummary, metadata: dict[str, Any] | None = None) -> str:
    meta = metadata or {}
    lines = [
        "# GhostUser Fault-Detection Benchmark Report",
        "",
    ]
    if meta:
        meta_parts = []
        if meta.get("commit"):
            meta_parts.append(f"**Commit:** `{meta['commit']}`")
        if meta.get("control_plane_url"):
            meta_parts.append(f"**Control Plane:** `{meta['control_plane_url']}`")
        if meta.get("baseline_run_id"):
            meta_parts.append(f"**Main Baseline Run:** `{meta['baseline_run_id']}`")
        if meta.get("generated_at"):
            meta_parts.append(f"**Generated At:** `{meta['generated_at']}`")
        if meta_parts:
            lines.append(" | ".join(meta_parts))
            lines.append("")

    fault_total = summary.true_positives + summary.false_negatives
    healthy_total = summary.true_negatives + summary.false_positives
    lines.extend(
        [
            "## Summary Metrics",
            "",
            "| Metric | Value | Detail |",
            "| --- | ---: | --- |",
            f"| Detection Recall | {_fmt_pct(summary.detection_recall)} | "
            + f"{summary.true_positives}/{fault_total} fault scenarios detected |",
            f"| Precision | {_fmt_pct(summary.precision)} | "
            + f"{summary.true_positives} TP / {summary.false_positives} FP |",
            f"| False-Positive Rate | {_fmt_pct(summary.false_positive_rate)} | "
            + f"{summary.false_positives}/{healthy_total} healthy runs flagged |",
            f"| False-Negative Rate | {_fmt_pct(summary.false_negative_rate)} | "
            + f"{summary.false_negatives}/{fault_total} injected faults missed |",
            f"| Mean Time to Detect | {_fmt_ms(summary.mean_time_to_detect_ms)} | "
            + "Average duration across detected fault runs |",
            f"| Mean Healthy Run Duration | {_fmt_ms(summary.mean_healthy_duration_ms)} | "
            + "Average duration across clean baseline runs |",
            "",
            "## Per-Scenario Results",
            "",
            "| Scenario | Chaos Flag(s) | Expected Gate | Attempts | Matched | Match Rate | Mean Duration |",
            "| --- | --- | --- | ---: | ---: | ---: | ---: |",
        ]
    )

    for row in summary.per_scenario:
        flags_str = ", ".join(f"`{k}`" for k, v in sorted(row.chaos_flags.items()) if v) or "`none`"
        lines.append(
            f"| `{row.scenario}` | {flags_str} | `{row.expected_gate}` | {row.attempts} | "
            f"{row.passed_expectation} | {_fmt_pct(row.pass_rate)} | {_fmt_ms(row.mean_duration_ms)} |"
        )

    failures = [t for t in summary.trials if not t.passed_expectation]
    if failures:
        lines.extend(["", "## Mismatched Trials", ""])
        for item in failures:
            lines.append(
                f"- **`{item.scenario}` (iter {item.iteration}, run `{item.run_id}`)**: "
                f"expected_gate=`{item.expected_gate}`, gate_passed=`{item.gate_passed}`, "
                f"categories={item.observed_categories}, codes={item.observed_codes}, "
                f"severities={item.observed_severities}, reasons={item.gate_reasons}"
            )

    return "\n".join(lines) + "\n"


def render_json(summary: BenchmarkSummary, metadata: dict[str, Any] | None = None) -> str:
    payload = {
        "metadata": metadata or {},
        "summary": summary.to_dict(),
    }
    return json.dumps(payload, indent=2) + "\n"
