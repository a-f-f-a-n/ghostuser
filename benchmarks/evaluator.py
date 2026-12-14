from __future__ import annotations

import fnmatch
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

KNOWN_CHAOS_FLAGS = frozenset(
    {
        "idempotency_broken",
        "race_condition",
        "idor_bypass",
        "a11y_breaks",
        "layout_shift_and_broken_assets",
        "slow_queries",
        "schema_drift",
        "intermittent_500",
        "xss_and_csrf_bypass",
    }
)


@dataclass(frozen=True)
class ExpectedOutcome:
    gate: str  # "pass" | "fail"
    categories: list[str] = field(default_factory=list)
    codes: list[str] = field(default_factory=list)
    severities: list[str] = field(default_factory=list)
    gate_reason_contains: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ScenarioSpec:
    name: str
    description: str
    chaos_flags: dict[str, bool]
    expected: ExpectedOutcome
    source_file: str = ""


@dataclass
class TrialResult:
    scenario: str
    iteration: int
    run_id: str
    expected_gate: str
    gate_passed: bool
    detected: bool
    passed_expectation: bool
    false_positive: bool
    false_negative: bool
    category_matched: bool
    severity_matched: bool
    reason_matched: bool
    duration_ms: int
    defect_count: int
    observed_categories: list[str]
    observed_severities: list[str]
    gate_reasons: list[str]
    chaos_flags: dict[str, bool]
    code_matched: bool = True
    observed_codes: list[str] = field(default_factory=list)


@dataclass
class ScenarioAggregate:
    scenario: str
    expected_gate: str
    attempts: int
    passed_expectation: int
    detected: int
    false_positives: int
    false_negatives: int
    pass_rate: float
    mean_duration_ms: float
    chaos_flags: dict[str, bool]


@dataclass
class BenchmarkSummary:
    total_trials: int
    total_scenarios: int
    true_positives: int
    false_negatives: int
    true_negatives: int
    false_positives: int
    detection_recall: float | None
    precision: float | None
    false_positive_rate: float | None
    false_negative_rate: float | None
    mean_time_to_detect_ms: float | None
    mean_healthy_duration_ms: float | None
    per_scenario: list[ScenarioAggregate]
    trials: list[TrialResult]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _validate_str_list(val: Any, field_name: str) -> list[str]:
    if val is None:
        return []
    if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
        raise TypeError(f"{field_name} must be a list of strings")
    return [item.strip() for item in val if item.strip()]


def load_scenarios(scenarios_dir: Path, names: list[str] | None = None) -> list[ScenarioSpec]:
    if not scenarios_dir.is_dir():
        raise FileNotFoundError(f"Scenarios directory not found: {scenarios_dir}")

    specs_by_name: dict[str, ScenarioSpec] = {}
    for path in sorted(scenarios_dir.glob("*.json")):
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise TypeError(f"{path.name}: scenario root must be a JSON object")

        name = raw.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"{path.name}: scenario 'name' must be a non-empty string")
        name = name.strip()
        if name in specs_by_name:
            raise ValueError(f"{path.name}: duplicate scenario name {name!r}")

        description = raw.get("description", "")
        if not isinstance(description, str):
            raise TypeError(f"{path.name}: 'description' must be a string")

        chaos_raw = raw.get("chaos_flags", {})
        if not isinstance(chaos_raw, dict):
            raise TypeError(f"{path.name}: 'chaos_flags' must be a JSON object")
        chaos_flags: dict[str, bool] = {}
        for k, v in chaos_raw.items():
            if k not in KNOWN_CHAOS_FLAGS:
                raise ValueError(f"{path.name}: unknown chaos flag {k!r}")
            if not isinstance(v, bool):
                raise TypeError(f"{path.name}: chaos flag {k!r} value must be boolean")
            chaos_flags[k] = v

        exp_raw = raw.get("expected")
        if not isinstance(exp_raw, dict):
            raise TypeError(f"{path.name}: 'expected' must be a JSON object")
        gate = exp_raw.get("gate")
        if gate not in {"pass", "fail"}:
            raise ValueError(f"{path.name}: expected.gate must be 'pass' or 'fail', got {gate!r}")

        expected = ExpectedOutcome(
            gate=gate,
            categories=_validate_str_list(exp_raw.get("categories"), f"{path.name}.expected.categories"),
            codes=_validate_str_list(exp_raw.get("codes"), f"{path.name}.expected.codes"),
            severities=_validate_str_list(exp_raw.get("severities"), f"{path.name}.expected.severities"),
            gate_reason_contains=_validate_str_list(
                exp_raw.get("gate_reason_contains"),
                f"{path.name}.expected.gate_reason_contains",
            ),
        )
        specs_by_name[name] = ScenarioSpec(
            name=name,
            description=description,
            chaos_flags=chaos_flags,
            expected=expected,
            source_file=path.name,
        )

    if names:
        missing = [n for n in names if n not in specs_by_name]
        if missing:
            raise ValueError(f"Unknown scenario name(s): {', '.join(missing)}")
        return [specs_by_name[n] for n in names]

    return [specs_by_name[k] for k in sorted(specs_by_name)]


def evaluate_trial(scenario: ScenarioSpec, run_record: dict[str, Any], iteration: int) -> TrialResult:
    run_id = str(run_record.get("id", ""))
    gate_report = run_record.get("gate_report")
    if not isinstance(gate_report, dict):
        gate_report = {}

    if isinstance(run_record.get("gate_passed"), bool):
        gate_passed = bool(run_record["gate_passed"])
    else:
        gate_passed = bool(gate_report.get("passed", False))

    raw_defects = run_record.get("defects")
    defects = raw_defects if isinstance(raw_defects, list) else []

    raw_reasons = gate_report.get("reasons")
    reasons = [str(r) for r in raw_reasons] if isinstance(raw_reasons, list) else []

    duration_ms = int(run_record.get("duration_ms") or 0)
    observed_categories = sorted(
        {str(d.get("category", "")).strip().lower() for d in defects if isinstance(d, dict) and d.get("category")}
    )
    observed_codes = sorted(
        {str(d.get("code", "")).strip() for d in defects if isinstance(d, dict) and str(d.get("code", "")).strip()}
    )
    observed_severities = sorted(
        {str(d.get("severity", "")).strip().lower() for d in defects if isinstance(d, dict) and d.get("severity")}
    )

    if scenario.expected.gate == "pass":
        passed_expectation = gate_passed and len(defects) == 0
        detected = False
        false_positive = not passed_expectation
        false_negative = False
        category_matched = len(defects) == 0
        code_matched = len(defects) == 0
        severity_matched = len(defects) == 0
        reason_matched = gate_passed
    else:
        gate_matched = not gate_passed
        exp_cats = {c.lower() for c in scenario.expected.categories}
        exp_codes = scenario.expected.codes
        exp_sevs = {s.lower() for s in scenario.expected.severities}

        if not exp_cats:
            category_matched = True
        else:
            category_matched = any(
                isinstance(d, dict) and str(d.get("category", "")).strip().lower() in exp_cats for d in defects
            )

        if not exp_codes:
            code_matched = True
        else:
            code_matched = any(
                fnmatch.fnmatchcase(obs, pat) for obs in observed_codes for pat in exp_codes
            )

        if not exp_sevs:
            severity_matched = True
        elif exp_cats:
            severity_matched = any(
                isinstance(d, dict)
                and str(d.get("category", "")).strip().lower() in exp_cats
                and str(d.get("severity", "")).strip().lower() in exp_sevs
                for d in defects
            )
        else:
            severity_matched = any(
                isinstance(d, dict) and str(d.get("severity", "")).strip().lower() in exp_sevs for d in defects
            )

        needles = [n.lower() for n in scenario.expected.gate_reason_contains]
        reason_matched = (
            True if not needles else all(any(needle in r.lower() for r in reasons) for needle in needles)
        )

        detected = gate_matched and category_matched and code_matched and severity_matched and reason_matched
        passed_expectation = detected
        false_negative = not detected
        false_positive = False

    return TrialResult(
        scenario=scenario.name,
        iteration=iteration,
        run_id=run_id,
        expected_gate=scenario.expected.gate,
        gate_passed=gate_passed,
        detected=detected,
        passed_expectation=passed_expectation,
        false_positive=false_positive,
        false_negative=false_negative,
        category_matched=category_matched,
        severity_matched=severity_matched,
        reason_matched=reason_matched,
        duration_ms=duration_ms,
        defect_count=len(defects),
        observed_categories=observed_categories,
        observed_severities=observed_severities,
        gate_reasons=reasons,
        chaos_flags=dict(scenario.chaos_flags),
        code_matched=code_matched,
        observed_codes=observed_codes,
    )


def aggregate_results(trials: list[TrialResult]) -> BenchmarkSummary:
    fault_trials = [t for t in trials if t.expected_gate == "fail"]
    healthy_trials = [t for t in trials if t.expected_gate == "pass"]

    tp = sum(1 for t in fault_trials if t.detected)
    fn = sum(1 for t in fault_trials if t.false_negative)
    tn = sum(1 for t in healthy_trials if not t.false_positive)
    fp = sum(1 for t in healthy_trials if t.false_positive)

    recall = round(tp / len(fault_trials), 4) if fault_trials else None
    precision_denom = tp + fp
    precision = round(tp / precision_denom, 4) if precision_denom > 0 else None
    fpr = round(fp / len(healthy_trials), 4) if healthy_trials else None
    fnr = round(fn / len(fault_trials), 4) if fault_trials else None

    detected_durations = [t.duration_ms for t in fault_trials if t.detected]
    mttd_ms = round(sum(detected_durations) / len(detected_durations), 2) if detected_durations else None

    healthy_durations = [t.duration_ms for t in healthy_trials]
    mean_healthy_ms = round(sum(healthy_durations) / len(healthy_durations), 2) if healthy_durations else None

    grouped: dict[str, list[TrialResult]] = {}
    for trial in trials:
        grouped.setdefault(trial.scenario, []).append(trial)

    per_scenario: list[ScenarioAggregate] = []
    for scenario_name, group in grouped.items():
        attempts = len(group)
        passed = sum(1 for t in group if t.passed_expectation)
        det = sum(1 for t in group if t.detected)
        fps = sum(1 for t in group if t.false_positive)
        fns = sum(1 for t in group if t.false_negative)
        mean_dur = round(sum(t.duration_ms for t in group) / attempts, 2)
        per_scenario.append(
            ScenarioAggregate(
                scenario=scenario_name,
                expected_gate=group[0].expected_gate,
                attempts=attempts,
                passed_expectation=passed,
                detected=det,
                false_positives=fps,
                false_negatives=fns,
                pass_rate=round(passed / attempts, 4),
                mean_duration_ms=mean_dur,
                chaos_flags=dict(group[0].chaos_flags),
            )
        )

    return BenchmarkSummary(
        total_trials=len(trials),
        total_scenarios=len(per_scenario),
        true_positives=tp,
        false_negatives=fn,
        true_negatives=tn,
        false_positives=fp,
        detection_recall=recall,
        precision=precision,
        false_positive_rate=fpr,
        false_negative_rate=fnr,
        mean_time_to_detect_ms=mttd_ms,
        mean_healthy_duration_ms=mean_healthy_ms,
        per_scenario=per_scenario,
        trials=trials,
    )
