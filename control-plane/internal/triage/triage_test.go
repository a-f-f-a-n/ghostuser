package triage

import (
	"math"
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

func TestStableFingerprintSeparatesIdentityFromMeasurements(t *testing.T) {
	// Horizontal overflow measurements (14px vs 17px vs 21px) with same stable Code collapse cleanly
	overflows := []models.DefectFinding{
		{
			Code:       "VISUAL_HORIZONTAL_OVERFLOW",
			Persona:    "visual-stability",
			Category:   "visual_stability",
			Severity:   "high",
			Title:      "Horizontal overflow detected: 14px",
			Endpoint:   "/dashboard",
			Selector:   "main",
			StackTrace: "LayoutOverflow(360px): overflowPx=14",
			Evidence:   map[string]any{"overflow_px": 14, "viewport_width": 360},
		},
		{
			Code:       "VISUAL_HORIZONTAL_OVERFLOW",
			Persona:    "visual-stability",
			Category:   "visual_stability",
			Severity:   "high",
			Title:      "Horizontal overflow detected: 17px",
			Endpoint:   "/dashboard",
			Selector:   "main",
			StackTrace: "LayoutOverflow(360px): overflowPx=17",
			Evidence:   map[string]any{"overflow_px": 17, "viewport_width": 360},
		},
		{
			Code:       "VISUAL_HORIZONTAL_OVERFLOW",
			Persona:    "visual-stability",
			Category:   "visual_stability",
			Severity:   "high",
			Title:      "Horizontal overflow detected: 21px",
			Endpoint:   "/dashboard",
			Selector:   "main",
			StackTrace: "LayoutOverflow(1440px): overflowPx=21",
			Evidence:   map[string]any{"overflow_px": 21, "viewport_width": 1440},
		},
	}
	deduped := DeduplicateFindings(overflows)
	if len(deduped) != 1 {
		t.Fatalf("expected 3 overflow measurements with same Code to deduplicate into 1, got %d", len(deduped))
	}
	if deduped[0].Occurrences != 3 || deduped[0].Code != "VISUAL_HORIZONTAL_OVERFLOW" {
		t.Fatalf("unexpected deduplicated finding: %+v", deduped[0])
	}

	// Fluctuating CLS measurements (0.1872 vs 0.1945) yield the exact same fingerprint
	clsA := ComputeFingerprint(models.DefectFinding{
		Code:       "VISUAL_CLS_BUDGET_EXCEEDED",
		Category:   "visual_stability",
		Title:      "Cumulative Layout Shift exceeds 0.10 budget",
		Endpoint:   "/dashboard",
		Selector:   "#chaos-cls-banner",
		StackTrace: "WebVitalsCLSExceeded: cls=0.1872 > 0.10",
		Evidence:   map[string]any{"cls": 0.1872},
	})
	clsB := ComputeFingerprint(models.DefectFinding{
		Code:       "VISUAL_CLS_BUDGET_EXCEEDED",
		Category:   "visual_stability",
		Title:      "Cumulative Layout Shift exceeds 0.10 budget",
		Endpoint:   "/dashboard",
		Selector:   "#chaos-cls-banner",
		StackTrace: "WebVitalsCLSExceeded: cls=0.1945 > 0.10",
		Evidence:   map[string]any{"cls": 0.1945},
	})
	if clsA != clsB {
		t.Fatalf("expected fluctuating CLS measurements with same Code to share fingerprint: %s vs %s", clsA, clsB)
	}

	// Distinct rule codes on the same endpoint and selector must remain distinct
	btnName := ComputeFingerprint(models.DefectFinding{
		Code:     "A11Y_WCAG_BUTTON_NAME",
		Category: "accessibility",
		Endpoint: "/dashboard",
		Selector: "button.submit",
	})
	contrast := ComputeFingerprint(models.DefectFinding{
		Code:     "A11Y_WCAG_COLOR_CONTRAST",
		Category: "accessibility",
		Endpoint: "/dashboard",
		Selector: "button.submit",
	})
	if btnName == contrast {
		t.Fatalf("distinct WCAG rule codes collided on fingerprint %s", btnName)
	}

	// Legacy defects without Code still keep distinct status codes (401 vs 500) separate
	legacy401 := ComputeFingerprint(models.DefectFinding{
		Category:   "security",
		Title:      "Expected HTTP 401 on /api/orders",
		Endpoint:   "/api/orders",
		StackTrace: "status=401",
	})
	legacy500 := ComputeFingerprint(models.DefectFinding{
		Category:   "security",
		Title:      "Expected HTTP 500 on /api/orders",
		Endpoint:   "/api/orders",
		StackTrace: "status=500",
	})
	if legacy401 == legacy500 {
		t.Fatalf("legacy fingerprints should preserve distinct meaningful HTTP status codes")
	}
}

func TestValidateRunForBaseline(t *testing.T) {
	personaResults := make([]models.PersonaRunResult, 0, len(DefaultExpectedPersonas))
	for _, pName := range DefaultExpectedPersonas {
		personaResults = append(personaResults, models.PersonaRunResult{
			Persona: pName,
			Status:  "passed",
			Steps:   []models.StepResult{{Persona: pName, StepName: "load", Status: "passed", DurationMs: 50}},
		})
	}
	validRun := models.RunRecord{
		ID:             "r-valid",
		Mode:           models.ModeFull,
		Status:         "passed",
		GatePassed:     true,
		PersonaResults: personaResults,
		APIResult: &models.APISuiteResponse{
			Status: "passed",
			Steps:  []models.StepResult{{StepName: "contract", Status: "passed", DurationMs: 25}},
		},
	}
	if err := ValidateRunForBaseline(validRun); err != nil {
		t.Fatalf("expected full healthy run to be eligible, got %v", err)
	}
	if !IsEligibleForFullBaseline(validRun) {
		t.Fatal("expected IsEligibleForFullBaseline to return true for full healthy run")
	}

	// Partial persona run is rejected by full replacement guard, but allowed by partial baseline upsert
	partialRun := validRun
	partialRun.PersonaResults = validRun.PersonaResults[:1]
	if err := ValidateRunForBaseline(partialRun); err == nil {
		t.Fatal("expected ValidateRunForBaseline to reject partial persona run")
	}
	if IsEligibleForFullBaseline(partialRun) {
		t.Fatal("expected IsEligibleForFullBaseline to return false for partial run")
	}
	if err := ValidateRunForPartialBaseline(partialRun); err != nil {
		t.Fatalf("expected ValidateRunForPartialBaseline to accept healthy partial run, got %v", err)
	}

	// Missing APIResult is rejected by full replacement guard, but allowed by partial upsert
	missingAPI := validRun
	missingAPI.APIResult = nil
	if err := ValidateRunForBaseline(missingAPI); err == nil {
		t.Fatal("expected ValidateRunForBaseline to reject run missing APIResult")
	}
	if err := ValidateRunForPartialBaseline(missingAPI); err != nil {
		t.Fatalf("expected ValidateRunForPartialBaseline to accept personas-only healthy run, got %v", err)
	}

	// Canary mode is rejected by full replacement guard, even with results present
	canaryRun := validRun
	canaryRun.Mode = models.ModeCanary
	if err := ValidateRunForBaseline(canaryRun); err == nil {
		t.Fatal("expected ValidateRunForBaseline to reject canary mode run")
	}
	if err := ValidateRunForPartialBaseline(canaryRun); err != nil {
		t.Fatalf("expected ValidateRunForPartialBaseline to accept canary run, got %v", err)
	}

	failedStatus := validRun
	failedStatus.Status = "failed"
	if err := ValidateRunForBaseline(failedStatus); err == nil {
		t.Fatal("expected failed status run to be rejected")
	}

	failedGate := validRun
	failedGate.GatePassed = false
	if err := ValidateRunForBaseline(failedGate); err == nil {
		t.Fatal("expected GatePassed=false run to be rejected")
	}

	withDefect := validRun
	withDefect.Defects = []models.DefectFinding{{Title: "IDOR"}}
	if err := ValidateRunForBaseline(withDefect); err == nil {
		t.Fatal("expected run with defects to be rejected")
	}

	emptyResults := models.RunRecord{ID: "r-empty", Mode: models.ModeFull, Status: "passed", GatePassed: true}
	if err := ValidateRunForBaseline(emptyResults); err == nil {
		t.Fatal("expected empty run with no results to be rejected")
	}

	failedStep := validRun
	failedStepPersonas := append([]models.PersonaRunResult(nil), validRun.PersonaResults...)
	failedStepPersonas[0].Steps = []models.StepResult{{StepName: "load", Status: "failed", DurationMs: 50}}
	failedStep.PersonaResults = failedStepPersonas
	if err := ValidateRunForBaseline(failedStep); err == nil {
		t.Fatal("expected run with failed step to be rejected")
	}
}

func TestEvaluateGateCriticalSeverityFloor(t *testing.T) {
	knownCritical := models.DefectFinding{
		Code:       "SECURITY_CROSS_TENANT_IDOR",
		Persona:    "race-auth",
		Category:   "security",
		Severity:   "critical",
		Title:      "Cross-tenant IDOR vulnerability",
		Endpoint:   "/api/orders/:id",
		StackTrace: "idor",
	}
	critFP := ComputeFingerprint(knownCritical)

	knownLow := models.DefectFinding{
		Code:       "FUNCTIONAL_MINOR_WARNING",
		Persona:    "boundary-safety",
		Category:   "functional",
		Severity:   "low",
		Title:      "Minor validation quirk",
		Endpoint:   "/api/orders",
		StackTrace: "minor",
	}
	lowFP := ComputeFingerprint(knownLow)

	baselines := []models.BaselineMetric{
		{
			Key:               "persona:race-auth",
			Branch:            "main",
			KnownFingerprints: []string{critFP, lowFP},
		},
	}

	runWithKnownCrit := models.RunRecord{
		ID:      "pr-known-crit",
		Defects: []models.DefectFinding{knownCritical},
		PersonaResults: []models.PersonaRunResult{
			{Persona: "race-auth", Status: "passed", Steps: []models.StepResult{{StepName: "idor", Status: "passed", DurationMs: 20}}},
		},
	}
	critReport := EvaluateGate(&runWithKnownCrit, baselines)
	if critReport.Passed {
		t.Fatal("expected baselined critical defect to fail gate due to severity floor")
	}
	foundFloorReason := false
	for _, r := range critReport.Reasons {
		if strings.Contains(r, "critical defect(s) present") {
			foundFloorReason = true
			break
		}
	}
	if !foundFloorReason {
		t.Fatalf("expected severity floor reason in %v", critReport.Reasons)
	}

	runWithKnownLow := models.RunRecord{
		ID:      "pr-known-low",
		Defects: []models.DefectFinding{knownLow},
		PersonaResults: []models.PersonaRunResult{
			{Persona: "boundary-safety", Status: "passed", Steps: []models.StepResult{{StepName: "boundary", Status: "passed", DurationMs: 20}}},
		},
	}
	lowReport := EvaluateGate(&runWithKnownLow, baselines)
	if !lowReport.Passed {
		t.Fatalf("expected baselined low defect with passing steps to pass gate, got reasons: %v", lowReport.Reasons)
	}
}

func TestValidateRunnerReportsAndIncompleteEvaluateGate(t *testing.T) {
	if err := ValidatePersonasReport(models.PersonasRunnerResponse{}); err == nil {
		t.Fatal("expected empty PersonasRunnerResponse to be rejected")
	}
	if err := ValidatePersonasReport(models.PersonasRunnerResponse{
		RunID:     "r1",
		TargetURL: "http://localhost:3000",
		Status:    "passed",
		Results:   []models.PersonaRunResult{},
	}); err == nil {
		t.Fatal("expected PersonasRunnerResponse with empty Results to be rejected")
	}
	if err := ValidatePersonasReport(models.PersonasRunnerResponse{
		RunID:     "r1",
		TargetURL: "http://localhost:3000",
		Status:    "passed",
		Results: []models.PersonaRunResult{
			{Persona: "subway-tunnel", Status: "passed", Steps: []models.StepResult{}},
		},
	}); err == nil {
		t.Fatal("expected PersonaRunResult with zero steps to be rejected")
	}
	if err := ValidatePersonasReport(models.PersonasRunnerResponse{
		RunID:     "r1",
		TargetURL: "http://localhost:3000",
		Status:    "passed",
		Results: []models.PersonaRunResult{
			{Persona: "subway-tunnel", Status: "passed", Steps: []models.StepResult{{StepName: "load", Status: "passed", DurationMs: 10}}},
		},
	}); err != nil {
		t.Fatalf("expected valid PersonasRunnerResponse to pass validation, got %v", err)
	}

	if err := ValidateAPISuiteReport(models.APISuiteResponse{}); err == nil {
		t.Fatal("expected empty APISuiteResponse to be rejected")
	}
	if err := ValidateAPISuiteReport(models.APISuiteResponse{
		RunID:     "r1",
		TargetURL: "http://localhost:3000",
		Status:    "unknown",
		Steps:     []models.StepResult{{StepName: "fuzz", Status: "passed", DurationMs: 10}},
	}); err == nil {
		t.Fatal("expected invalid APISuiteResponse status to be rejected")
	}
	if err := ValidateAPISuiteReport(models.APISuiteResponse{
		RunID:     "r1",
		TargetURL: "http://localhost:3000",
		Status:    "passed",
		Steps:     []models.StepResult{},
	}); err == nil {
		t.Fatal("expected APISuiteResponse with empty Steps to be rejected")
	}
	if err := ValidateAPISuiteReport(models.APISuiteResponse{
		RunID:     "r1",
		TargetURL: "http://localhost:3000",
		Status:    "passed",
		Steps:     []models.StepResult{{StepName: "fuzz", Status: "passed", DurationMs: 10}},
	}); err != nil {
		t.Fatalf("expected valid APISuiteResponse to pass validation, got %v", err)
	}

	// EvaluateGate must fail closed if a persona or API suite has zero executed steps or unrecognized status
	zeroStepRun := models.RunRecord{
		ID: "pr-zero-steps",
		PersonaResults: []models.PersonaRunResult{
			{Persona: "visual-stability", Status: "passed", Steps: nil},
		},
		APIResult: &models.APISuiteResponse{Status: "passed", Steps: nil},
	}
	g := EvaluateGate(&zeroStepRun, nil)
	if g.Passed {
		t.Fatal("expected EvaluateGate to fail closed on zero executed steps")
	}
	badStatusRun := models.RunRecord{
		ID: "pr-bad-status",
		PersonaResults: []models.PersonaRunResult{
			{Persona: "race-auth", Status: "cancelled", Steps: []models.StepResult{{StepName: "s1", Status: "passed", DurationMs: 10}}},
		},
	}
	if g2 := EvaluateGate(&badStatusRun, nil); g2.Passed {
		t.Fatal("expected EvaluateGate to fail closed on unrecognized persona status")
	}
}

func TestEvaluateGateFailedStepNotMaskedByKnownDefect(t *testing.T) {
	knownLow := models.DefectFinding{
		Code:       "FUNCTIONAL_MINOR_WARNING",
		Persona:    "api-fuzzer",
		Category:   "functional",
		Severity:   "low",
		Title:      "Minor quirk",
		Endpoint:   "/api/orders",
		StackTrace: "minor",
	}
	lowFP := ComputeFingerprint(knownLow)
	baselines := []models.BaselineMetric{
		{
			Key:               "suite:api-fuzzer",
			Branch:            "main",
			KnownFingerprints: []string{lowFP},
		},
	}

	// API result has a failed step AND attaches a baselined known low defect — failed step must NOT be concealed.
	apiFailedRun := models.RunRecord{
		ID:      "pr-masked-api-fail",
		Defects: []models.DefectFinding{knownLow},
		APIResult: &models.APISuiteResponse{
			RunID:     "pr-masked-api-fail",
			TargetURL: "http://localhost:3000",
			Status:    "failed",
			Steps: []models.StepResult{
				{Persona: "api-fuzzer", StepName: "openapi_crud", Status: "failed", DurationMs: 25},
			},
			Defects: []models.DefectFinding{knownLow},
		},
	}
	if rep := EvaluateGate(&apiFailedRun, baselines); rep.Passed {
		t.Fatal("expected failed API step/status not to be masked by attached baselined low defect")
	}

	// Persona result with failed step and attached known low defect must also fail closed.
	personaFailedRun := models.RunRecord{
		ID:      "pr-masked-persona-fail",
		Defects: []models.DefectFinding{knownLow},
		PersonaResults: []models.PersonaRunResult{
			{
				Persona: "boundary-safety",
				Status:  "failed",
				Steps:   []models.StepResult{{Persona: "boundary-safety", StepName: "xss", Status: "failed", DurationMs: 30}},
				Defects: []models.DefectFinding{knownLow},
			},
		},
	}
	if rep := EvaluateGate(&personaFailedRun, baselines); rep.Passed {
		t.Fatal("expected failed persona step/status not to be masked by attached baselined low defect")
	}
}

func TestEvaluateGateLCPNoiseFloor(t *testing.T) {
	makeRun := func(id string, lcp float64) models.RunRecord {
		return models.RunRecord{
			ID:     id,
			Status: "passed",
			PersonaResults: []models.PersonaRunResult{
				{
					Persona: "boundary-safety",
					Status:  "passed",
					Steps:   []models.StepResult{{StepName: "load", Status: "passed", DurationMs: 50}},
					Vitals:  models.WebVitals{LCPMs: lcp, LCPObserved: true},
				},
			},
		}
	}

	// Sub-500ms jitter (164ms -> 336ms) stays well within good range and must pass
	lowBase := []models.BaselineMetric{{Key: "persona:boundary-safety", Branch: "main", LCPMs: 164}}
	jitterRun := makeRun("pr-lcp-jitter", 336)
	if rep := EvaluateGate(&jitterRun, lowBase); !rep.Passed {
		t.Fatalf("expected sub-500ms LCP jitter (164ms -> 336ms) to pass, got %v", rep.Reasons)
	}

	// Regression above 500ms noise floor (400ms -> 600ms, +50% and +200ms > 150ms) must fail
	midBase := []models.BaselineMetric{{Key: "persona:boundary-safety", Branch: "main", LCPMs: 400}}
	regRun := makeRun("pr-lcp-regressed", 600)
	if rep := EvaluateGate(&regRun, midBase); rep.Passed {
		t.Fatal("expected LCP regression 400ms -> 600ms (>500ms floor) to fail gate")
	}

	// Hard >2500ms absolute budget must fail regardless of baseline
	hardFailRun := makeRun("pr-lcp-budget", 2600)
	if rep := EvaluateGate(&hardFailRun, nil); rep.Passed {
		t.Fatal("expected LCP > 2500ms to fail absolute budget even without baseline")
	}
}

func TestValidateReportStatusConsistencyAndDuplicates(t *testing.T) {
	// Duplicate persona rejected
	dupResp := models.PersonasRunnerResponse{
		RunID:     "r1",
		TargetURL: "http://127.0.0.1:3000",
		Status:    "passed",
		Results: []models.PersonaRunResult{
			{Persona: "subway-tunnel", Status: "passed", Steps: []models.StepResult{{StepName: "s1", Status: "passed"}}},
			{Persona: "subway-tunnel", Status: "passed", Steps: []models.StepResult{{StepName: "s2", Status: "passed"}}},
		},
	}
	if err := ValidatePersonasReport(dupResp); err == nil {
		t.Fatal("expected ValidatePersonasReport to reject duplicate persona")
	}

	// Aggregate status "passed" with failed persona rejected
	inconsistentPersona := models.PersonasRunnerResponse{
		RunID:     "r1",
		TargetURL: "http://127.0.0.1:3000",
		Status:    "passed",
		Results: []models.PersonaRunResult{
			{Persona: "subway-tunnel", Status: "failed", Steps: []models.StepResult{{StepName: "s1", Status: "failed"}}},
		},
	}
	if err := ValidatePersonasReport(inconsistentPersona); err == nil {
		t.Fatal("expected ValidatePersonasReport to reject passed aggregate with failed persona")
	}

	// Persona status "passed" with failed step rejected
	inconsistentStep := models.PersonasRunnerResponse{
		RunID:     "r1",
		TargetURL: "http://127.0.0.1:3000",
		Status:    "passed",
		Results: []models.PersonaRunResult{
			{Persona: "subway-tunnel", Status: "passed", Steps: []models.StepResult{{StepName: "s1", Status: "failed"}}},
		},
	}
	if err := ValidatePersonasReport(inconsistentStep); err == nil {
		t.Fatal("expected ValidatePersonasReport to reject passed persona with failed step")
	}

	// API report status "passed" with failed step rejected
	inconsistentAPI := models.APISuiteResponse{
		RunID:     "r1",
		TargetURL: "http://127.0.0.1:3000",
		Status:    "passed",
		Steps:     []models.StepResult{{StepName: "contract", Status: "failed"}},
	}
	if err := ValidateAPISuiteReport(inconsistentAPI); err == nil {
		t.Fatal("expected ValidateAPISuiteReport to reject passed aggregate with failed step")
	}
}

func TestValidateBaselinesAndEvaluateGateDuplicateInvalidRejection(t *testing.T) {
	validSet := []models.BaselineMetric{
		{Key: "persona:subway-tunnel", Branch: "main", P95LatencyMs: 100},
		{Key: "suite:api-fuzzer", Branch: "main", P95LatencyMs: 30},
	}
	if err := ValidateBaselines(validSet, []string{"persona:subway-tunnel", "suite:api-fuzzer"}, "main"); err != nil {
		t.Fatalf("expected valid baseline set to pass, got %v", err)
	}

	// Empty slice rejected
	if err := ValidateBaselines(nil, []string{"persona:subway-tunnel"}, "main"); err == nil {
		t.Fatal("expected ValidateBaselines to reject empty baseline collection")
	}

	// Empty key rejected
	if err := ValidateBaselines([]models.BaselineMetric{{Key: " ", Branch: "main"}}, nil, "main"); err == nil {
		t.Fatal("expected ValidateBaselines to reject empty baseline key")
	}

	// Duplicate key rejected
	dup := []models.BaselineMetric{
		{Key: "persona:subway-tunnel", Branch: "main", P95LatencyMs: 100},
		{Key: "persona:subway-tunnel", Branch: "main", P95LatencyMs: 200},
	}
	if err := ValidateBaselines(dup, []string{"persona:subway-tunnel"}, "main"); err == nil {
		t.Fatal("expected ValidateBaselines to reject duplicate baseline key")
	}

	// Wrong or missing branch rejected
	if err := ValidateBaselines([]models.BaselineMetric{{Key: "persona:subway-tunnel", Branch: "", P95LatencyMs: 100}}, nil, "main"); err == nil {
		t.Fatal("expected ValidateBaselines to reject missing branch")
	}
	if err := ValidateBaselines([]models.BaselineMetric{{Key: "persona:subway-tunnel", Branch: "staging", P95LatencyMs: 100}}, nil, "main"); err == nil {
		t.Fatal("expected ValidateBaselines to reject mismatched branch")
	}

	// Missing required subject rejected
	if err := ValidateBaselines([]models.BaselineMetric{{Key: "persona:subway-tunnel", Branch: "main"}}, []string{"persona:subway-tunnel", "suite:api-fuzzer"}, "main"); err == nil {
		t.Fatal("expected ValidateBaselines to reject missing suite:api-fuzzer subject")
	}

	// Invalid negative or NaN metric rejected
	if err := ValidateBaselines([]models.BaselineMetric{{Key: "persona:subway-tunnel", Branch: "main", P95LatencyMs: math.NaN()}}, nil, "main"); err == nil {
		t.Fatal("expected ValidateBaselines to reject NaN p95_latency_ms")
	}

	// EvaluateGate must fail closed on duplicate baseline keys or unused invalid baseline entries
	cleanRun := models.RunRecord{
		ID: "pr-clean",
		PersonaResults: []models.PersonaRunResult{
			{Persona: "subway-tunnel", Status: "passed", Steps: []models.StepResult{{StepName: "load", Status: "passed", DurationMs: 50}}},
		},
	}
	if rep := EvaluateGate(&cleanRun, dup); rep.Passed {
		t.Fatal("expected EvaluateGate to fail closed on duplicate baseline keys")
	}
	unusedInvalid := []models.BaselineMetric{
		{Key: "persona:subway-tunnel", Branch: "main", P95LatencyMs: 100},
		{Key: "persona:other", Branch: "main", P95LatencyMs: -5},
	}
	if rep := EvaluateGate(&cleanRun, unusedInvalid); rep.Passed {
		t.Fatal("expected EvaluateGate to fail closed when any baseline entry has invalid negative metric")
	}
}

func TestPhase2GateIntegrityInvariants(t *testing.T) {
	// 1. ValidatePersonasReport rejects untrimmed persona names
	if err := ValidatePersonasReport(models.PersonasRunnerResponse{
		RunID:     "r1",
		TargetURL: "http://127.0.0.1:3000",
		Status:    "passed",
		Results: []models.PersonaRunResult{
			{Persona: " subway-tunnel ", Status: "passed", Steps: []models.StepResult{{StepName: "s", Status: "passed", DurationMs: 10}}},
		},
	}); err == nil {
		t.Fatal("expected untrimmed persona name to be rejected")
	}

	// 2. ValidateRunCoversBaselines enforces run >= baselines
	fullBase := []models.BaselineMetric{
		{Key: "persona:subway-tunnel", Branch: "main", P95LatencyMs: 100},
		{Key: "suite:api-fuzzer", Branch: "main", P95LatencyMs: 40},
	}
	if err := ValidateRunCoversBaselines(fullBase, []string{"persona:subway-tunnel"}); err == nil {
		t.Fatal("expected ValidateRunCoversBaselines to reject run missing suite:api-fuzzer")
	}
	if err := ValidateRunCoversBaselines(fullBase, []string{" persona:subway-tunnel ", "suite:api-fuzzer"}); err != nil {
		t.Fatalf("expected trimmed matching keys to pass, got %v", err)
	}

	// 3. base.P95LatencyMs == 0 still checks >200ms threshold for both persona and api-fuzzer
	zeroPersonaRun := models.RunRecord{
		ID: "r-zero-p95",
		PersonaResults: []models.PersonaRunResult{
			{Persona: "subway-tunnel", Status: "passed", Steps: []models.StepResult{{StepName: "load", Status: "passed", DurationMs: 500}}},
		},
	}
	zeroPersonaBase := []models.BaselineMetric{
		{Key: "persona:subway-tunnel", Branch: "main", P95LatencyMs: 0},
	}
	if rep := EvaluateGate(&zeroPersonaRun, zeroPersonaBase); rep.Passed {
		t.Fatal("expected 500ms persona P95 against 0ms baseline to fail gate")
	}
	zeroAPIRun := models.RunRecord{
		ID: "r-zero-api",
		APIResult: &models.APISuiteResponse{
			RunID:     "r-zero-api",
			TargetURL: "http://127.0.0.1:3000",
			Status:    "passed",
			Steps:     []models.StepResult{{Persona: "api-fuzzer", StepName: "contract", Status: "passed", DurationMs: 500}},
		},
	}
	zeroAPIBase := []models.BaselineMetric{
		{Key: "suite:api-fuzzer", Branch: "main", P95LatencyMs: 0},
	}
	if rep := EvaluateGate(&zeroAPIRun, zeroAPIBase); rep.Passed {
		t.Fatal("expected 500ms api-fuzzer P95 against 0ms baseline to fail gate")
	}
	fastAPIRun := zeroAPIRun
	fastAPIRun.APIResult = &models.APISuiteResponse{
		RunID:     "r-zero-api",
		TargetURL: "http://127.0.0.1:3000",
		Status:    "passed",
		Steps:     []models.StepResult{{Persona: "api-fuzzer", StepName: "contract", Status: "passed", DurationMs: 100}},
	}
	if rep := EvaluateGate(&fastAPIRun, zeroAPIBase); !rep.Passed {
		t.Fatalf("expected 100ms api-fuzzer P95 against 0ms baseline to pass gate, got %v", rep.Reasons)
	}

	// 4. Case-insensitive severity & category floor (CRITICAL, SCHEMA_DRIFT)
	upperCrit := models.DefectFinding{
		Code:       "SECURITY_IDOR",
		Persona:    "race-auth",
		Category:   "SECURITY",
		Severity:   " CRITICAL ",
		Title:      "IDOR",
		Endpoint:   "/api/orders/:id",
		StackTrace: "idor",
	}
	upperSchema := models.DefectFinding{
		Code:       "OPENAPI_DRIFT",
		Persona:    "api-fuzzer",
		Category:   " SCHEMA_DRIFT ",
		Severity:   "MEDIUM",
		Title:      "Drift",
		Endpoint:   "/api/orders",
		StackTrace: "drift",
	}
	knownBase := []models.BaselineMetric{
		{
			Key:               "persona:race-auth",
			Branch:            "main",
			KnownFingerprints: []string{ComputeFingerprint(upperCrit), ComputeFingerprint(upperSchema)},
		},
	}
	critRun := models.RunRecord{
		ID:      "r-upper-crit",
		Defects: []models.DefectFinding{upperCrit},
		PersonaResults: []models.PersonaRunResult{
			{Persona: "race-auth", Status: "passed", Steps: []models.StepResult{{StepName: "idor", Status: "passed", DurationMs: 10}}},
		},
	}
	if rep := EvaluateGate(&critRun, knownBase); rep.Passed {
		t.Fatal("expected uppercase CRITICAL baselined defect to fail gate")
	}
	schemaRun := models.RunRecord{
		ID:      "r-upper-schema",
		Defects: []models.DefectFinding{upperSchema},
		PersonaResults: []models.PersonaRunResult{
			{Persona: "race-auth", Status: "passed", Steps: []models.StepResult{{StepName: "idor", Status: "passed", DurationMs: 10}}},
		},
	}
	if rep := EvaluateGate(&schemaRun, knownBase); rep.Passed {
		t.Fatal("expected uppercase SCHEMA_DRIFT baselined defect to fail gate")
	}
	if !HasBlockingDefect([]models.DefectFinding{{Severity: "CRITICAL"}}) {
		t.Fatal("expected HasBlockingDefect true for CRITICAL")
	}
	if !HasBlockingDefect([]models.DefectFinding{{Category: "SCHEMA_DRIFT"}}) {
		t.Fatal("expected HasBlockingDefect true for SCHEMA_DRIFT")
	}
	if !HasBlockingDefect([]models.DefectFinding{{IsNewRegression: true, Severity: "low"}}) {
		t.Fatal("expected HasBlockingDefect true for new regression")
	}
	if HasBlockingDefect([]models.DefectFinding{{IsNewRegression: false, Severity: "low", Category: "functional"}}) {
		t.Fatal("expected HasBlockingDefect false for known baselined low functional defect")
	}
}
