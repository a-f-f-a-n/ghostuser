package triage

import (
	"strings"
	"testing"

	"github.com/ghostuser/control-plane/internal/models"
)

func TestFingerprintNormalizationAndDeduplication(t *testing.T) {
	d1 := models.DefectFinding{
		Persona:    "race-auth",
		Category:   "security",
		Severity:   "critical",
		Title:      "IDOR Leak",
		Endpoint:   "/api/orders/ord-globex-123",
		Selector:   "#order-card  .title",
		StackTrace: "IDOR at /api/orders/ord-globex-123:42:9 trace 4bf92f3577b34da6a3ce929d0e0e4736 at 2026-12-08T10:00:00Z",
		ReproCurl:  "curl -i http://target/api/orders/ord-globex-1",
	}
	d2 := models.DefectFinding{
		Persona:    "race-auth",
		Category:   "security",
		Severity:   "critical",
		Title:      "IDOR Leak",
		Endpoint:   "/api/orders/ord-globex-999?foo=bar",
		Selector:   "#order-card .title",
		StackTrace: "IDOR at /api/orders/ord-globex-999:88:12 trace aaaa2f3577b34da6a3ce929d0e0e4999 at 2026-12-09T11:22:33Z",
	}

	fp1 := ComputeFingerprint(d1)
	fp2 := ComputeFingerprint(d2)
	if fp1 != fp2 {
		t.Fatalf("expected normalized fingerprints to match, got %s vs %s", fp1, fp2)
	}

	deduped := DeduplicateFindings([]models.DefectFinding{d1, d2})
	if len(deduped) != 1 {
		t.Fatalf("expected 1 deduplicated finding, got %d", len(deduped))
	}
	if deduped[0].Occurrences != 2 {
		t.Fatalf("expected 2 occurrences, got %d", deduped[0].Occurrences)
	}
}

func TestEvaluateGateDetectsRegressionsAndCleanPasses(t *testing.T) {
	cleanBaselineRun := models.RunRecord{
		ID:     "base-1",
		Branch: "main",
		Status: "passed",
		PersonaResults: []models.PersonaRunResult{
			{
				Persona: "visual-stability",
				Status:  "passed",
				Steps:   []models.StepResult{{StepName: "load", Status: "passed", DurationMs: 100}},
				Vitals:  models.WebVitals{LCPMs: 200, CLS: 0.01, INPMs: 20},
			},
		},
		APIResult: &models.APISuiteResponse{
			Status: "passed",
			Steps:  []models.StepResult{{StepName: "fuzz", Status: "passed", DurationMs: 120}},
		},
	}
	baselines := BuildBaselinesFromRun(cleanBaselineRun, "main")

	// Clean PR run should pass
	cleanPR := cleanBaselineRun
	cleanPR.ID = "pr-clean"
	cleanGate := EvaluateGate(&cleanPR, baselines)
	if !cleanGate.Passed {
		t.Fatalf("expected clean gate to pass, got reasons: %v", cleanGate.Reasons)
	}

	// Latency >25% regression + CLS breach + schema drift should fail
	regressedPR := models.RunRecord{
		ID:          "pr-bad",
		Branch:      "feat/bug",
		Mode:        models.ModePRGate,
		SchemaDrift: 1,
		TraceID:     "4bf92f3577b34da6a3ce929d0e0e4736",
		PersonaResults: []models.PersonaRunResult{
			{
				Persona: "visual-stability",
				Status:  "failed",
				Steps:   []models.StepResult{{StepName: "load", Status: "passed", DurationMs: 850}},
				Vitals:  models.WebVitals{LCPMs: 2800, CLS: 0.22, INPMs: 50},
			},
		},
		Defects: []models.DefectFinding{
			{
				Persona:     "api-fuzzer",
				Category:    "schema_drift",
				Severity:    "critical",
				Title:       "Order amount_cents drifted to string",
				Endpoint:    "/api/orders",
				StackTrace:  "SchemaDrift: amount_cents expected integer",
				TraceID:     "4bf92f3577b34da6a3ce929d0e0e4736",
				Traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-1111222233334444-01",
				ReproCurl:   "curl -i http://localhost:3000/api/orders",
			},
		},
	}
	regressedPR.Defects = DeduplicateFindings(regressedPR.Defects)
	regressedPR.GateReport = EvaluateGate(&regressedPR, baselines)
	if regressedPR.GateReport.Passed {
		t.Fatalf("expected regressed gate to fail")
	}
	if len(regressedPR.GateReport.Reasons) < 3 {
		t.Fatalf("expected multiple gate failure reasons, got %v", regressedPR.GateReport.Reasons)
	}

	md := RenderMarkdownReport(regressedPR, "http://localhost:16686")
	if !strings.Contains(md, "<!-- ghostuser-pr-gate -->") ||
		!strings.Contains(md, "Order amount_cents drifted to string") ||
		!strings.Contains(md, "Generated QA Test Plan") {
		t.Fatalf("markdown report missing expected sections:\n%s", md)
	}
}

func TestEvaluateGateToleratesMicroJitterAndExcludesFuzzLoop(t *testing.T) {
	baseRun := models.RunRecord{
		ID:     "base-jitter",
		Branch: "main",
		Status: "passed",
		PersonaResults: []models.PersonaRunResult{
			{
				Persona: "race-auth",
				Status:  "passed",
				Steps:   []models.StepResult{{StepName: "parallel_tab_transfer_race", Status: "passed", DurationMs: 48}},
				Vitals:  models.WebVitals{LCPMs: 22, CLS: 0, INPMs: 0},
			},
			{
				Persona: "visual-stability",
				Status:  "passed",
				Steps:   []models.StepResult{{StepName: "audit_viewport_desktop_1440", Status: "passed", DurationMs: 504}},
				Vitals:  models.WebVitals{LCPMs: 80, CLS: 0, INPMs: 0},
			},
		},
		APIResult: &models.APISuiteResponse{
			Status: "passed",
			Steps: []models.StepResult{
				{StepName: "openapi_crud_contract_lifecycle", Status: "passed", DurationMs: 55},
				{StepName: "schemathesis_stateful_fuzz", Status: "passed", DurationMs: 622},
			},
		},
	}
	baselines := BuildBaselinesFromRun(baseRun, "main")

	// Realistic container scheduling jitter + full 10s schemathesis budget should still pass clean gate
	cleanPR := baseRun
	cleanPR.ID = "pr-clean-jitter"
	cleanPR.PersonaResults = []models.PersonaRunResult{
		{
			Persona: "race-auth",
			Status:  "passed",
			Steps:   []models.StepResult{{StepName: "parallel_tab_transfer_race", Status: "passed", DurationMs: 79}},
			Vitals:  models.WebVitals{LCPMs: 46, CLS: 0, INPMs: 0},
		},
		{
			Persona: "visual-stability",
			Status:  "passed",
			Steps:   []models.StepResult{{StepName: "audit_viewport_desktop_1440", Status: "passed", DurationMs: 641}},
			Vitals:  models.WebVitals{LCPMs: 128, CLS: 0, INPMs: 0},
		},
	}
	cleanPR.APIResult = &models.APISuiteResponse{
		Status: "passed",
		Steps: []models.StepResult{
			{StepName: "openapi_crud_contract_lifecycle", Status: "passed", DurationMs: 68},
			{StepName: "schemathesis_stateful_fuzz", Status: "passed", DurationMs: 10036},
		},
	}
	cleanGate := EvaluateGate(&cleanPR, baselines)
	if !cleanGate.Passed {
		t.Fatalf("expected clean jitter run to pass gate, got reasons: %v", cleanGate.Reasons)
	}

	// Real slow_queries regression (>25% and >200ms delta) must fail gate
	slowPR := cleanPR
	slowPR.ID = "pr-slow"
	slowPR.APIResult = &models.APISuiteResponse{
		Status: "passed",
		Steps: []models.StepResult{
			{StepName: "openapi_crud_contract_lifecycle", Status: "passed", DurationMs: 360},
			{StepName: "schemathesis_stateful_fuzz", Status: "passed", DurationMs: 10036},
		},
	}
	slowGate := EvaluateGate(&slowPR, baselines)
	if slowGate.Passed {
		t.Fatalf("expected real slow endpoint regression to fail gate")
	}
}

func TestComputeP95MsAccuracy(t *testing.T) {
	// 200 shuffled durations 1..200 ms -> ceil(0.95*200)-1 = 189 -> 190ms
	steps := make([]models.StepResult, 200)
	for i := 0; i < 200; i++ {
		val := ((i*73 + 17) % 200) + 1 // permutation of 1..200 (gcd(73,200)=1)
		steps[i] = models.StepResult{StepName: "step", DurationMs: int64(val)}
	}
	got := ComputeP95Ms(steps)
	if got != 190 {
		t.Fatalf("expected p95=190, got %.2f", got)
	}
}

func TestEvaluateGateZeroCLSInpConsoleAndMarkdownEscaping(t *testing.T) {
	base := []models.BaselineMetric{
		{
			Key:           "persona:visual-stability",
			Branch:        "main",
			P95LatencyMs:  400,
			LCPMs:         100,
			CLS:           0,
			INPMs:         40,
			ConsoleErrors: 0,
		},
	}

	// Minor sub-0.05 CLS jitter from 0 should pass
	minor := models.RunRecord{
		ID: "pr-minor",
		PersonaResults: []models.PersonaRunResult{
			{
				Persona: "visual-stability",
				Status:  "passed",
				Steps:   []models.StepResult{{StepName: "load", Status: "passed", DurationMs: 420}},
				Vitals:  models.WebVitals{LCPMs: 110, CLS: 0.02, INPMs: 50},
			},
		},
	}
	if g := EvaluateGate(&minor, base); !g.Passed {
		t.Fatalf("expected sub-0.05 CLS jitter from 0 to pass, got %v", g.Reasons)
	}

	// Zero-baseline CLS -> 0.08 + INP > 200 + console errors should fail
	clsInp := models.RunRecord{
		ID: "pr-cls-inp",
		PersonaResults: []models.PersonaRunResult{
			{
				Persona:       "visual-stability",
				Status:        "passed",
				ConsoleErrors: 2,
				Steps:         []models.StepResult{{StepName: "load", Status: "passed", DurationMs: 410}},
				Vitals:        models.WebVitals{LCPMs: 110, CLS: 0.08, INPMs: 240},
			},
		},
	}
	g2 := EvaluateGate(&clsInp, base)
	if g2.Passed || len(g2.Reasons) < 3 {
		t.Fatalf("expected CLS, INP, and console error regressions to fail, got passed=%v reasons=%v", g2.Passed, g2.Reasons)
	}

	// Failed step/status without defects should still fail gate
	noDefectFail := models.RunRecord{
		ID: "pr-step-fail",
		APIResult: &models.APISuiteResponse{
			Status: "failed",
			Steps:  []models.StepResult{{StepName: "probe", Status: "failed", DurationMs: 10}},
		},
	}
	if g3 := EvaluateGate(&noDefectFail, nil); g3.Passed {
		t.Fatal("expected failed step/status without DefectFinding to fail gate")
	}

	// DeduplicateFindings preserves highest severity and merges repros
	deduped := DeduplicateFindings([]models.DefectFinding{
		{Category: "security", Severity: "medium", Endpoint: "/x", Title: "T", StackTrace: "S"},
		{Category: "security", Severity: "critical", Endpoint: "/x", Title: "T", StackTrace: "S", ReproCurl: "curl | tr ```"},
	})
	if deduped[0].Severity != "critical" || deduped[0].ReproCurl == "" {
		t.Fatalf("expected merged severity & repro, got %+v", deduped[0])
	}

	// Markdown escapes pipe in table cells and uses dynamic fence for triple backticks
	noDefectFail.Defects = deduped
	md := RenderMarkdownReport(noDefectFail, "http://localhost:16686/")
	if !strings.Contains(md, "````bash") || strings.Contains(md, "16686//trace") {
		t.Fatalf("unexpected markdown output:\n%s", md)
	}
}
