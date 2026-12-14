from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low"]
Category = Literal[
    "functional",
    "idempotency",
    "accessibility",
    "security",
    "concurrency",
    "visual_stability",
    "performance",
    "reliability",
    "schema_drift",
]


class StepResult(BaseModel):
    persona: str = "api-fuzzer"
    step_name: str
    status: Literal["passed", "failed"]
    duration_ms: int
    endpoint: str = ""
    selector: str = ""
    trace_id: str = ""
    traceparent: str = ""
    detail: str = ""


class DefectFinding(BaseModel):
    persona: str = "api-fuzzer"
    category: Category
    severity: Severity
    code: str = ""
    title: str
    description: str
    endpoint: str
    selector: str = ""
    stack_trace: str
    trace_id: str
    traceparent: str
    repro_curl: str = ""
    repro_playwright: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)


class ApiSuiteResponse(BaseModel):
    run_id: str
    target_url: str
    status: Literal["passed", "failed"]
    duration_ms: int
    trace_id: str
    traceparent: str
    schema_drift_count: int = 0
    steps: list[StepResult] = Field(default_factory=list)
    defects: list[DefectFinding] = Field(default_factory=list)
