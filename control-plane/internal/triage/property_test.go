package triage

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"reflect"
	"sort"
	"testing"

	"github.com/ghostuser/control-plane/internal/models"
)

var (
	allTestPersonas = []string{
		"subway-tunnel",
		"keyboard-a11y",
		"boundary-safety",
		"race-auth",
		"visual-stability",
	}
	allTestCategories = []string{
		"functional",
		"idempotency",
		"accessibility",
		"security",
		"concurrency",
		"visual_stability",
		"performance",
		"reliability",
	}
	allTestSeverities = []string{"low", "medium", "high", "critical"}
)

func genValidBaselineMetric(rng *rand.Rand, key string) models.BaselineMetric {
	return models.BaselineMetric{
		Key:              key,
		Branch:           "main",
		SourceRunID:      "baseline-run",
		P95LatencyMs:     float64(100 + rng.Intn(800)),
		LCPMs:            float64(200 + rng.Intn(1800)),
		CLS:              math.Round(rng.Float64()*0.08*1000) / 1000,
		INPMs:            float64(20 + rng.Intn(140)),
		ConsoleErrors:    rng.Intn(2),
		A11yCriticalHigh: 0,
		SchemaDriftCount: 0,
	}
}

func genCleanRunAndBaselines(rng *rand.Rand) (models.RunRecord, []models.BaselineMetric) {
	numPersonas := 1 + rng.Intn(len(allTestPersonas))
	perm := rng.Perm(len(allTestPersonas))
	run := models.RunRecord{
		ID:     fmt.Sprintf("prop-run-%d", rng.Intn(100000)),
		Branch: "pr",
		Mode:   models.ModeFull,
	}
	baselines := make([]models.BaselineMetric, 0, numPersonas+1)

	for i := 0; i < numPersonas; i++ {
		pName := allTestPersonas[perm[i]]
		base := genValidBaselineMetric(rng, "persona:"+pName)
		baselines = append(baselines, base)

		numSteps := 1 + rng.Intn(5)
		steps := make([]models.StepResult, 0, numSteps)
		for s := 0; s < numSteps; s++ {
			steps = append(steps, models.StepResult{
				Persona:    pName,
				StepName:   fmt.Sprintf("step_%d", s),
				Status:     "passed",
				DurationMs: int64(50 + rng.Intn(int(base.P95LatencyMs))),
			})
		}
		lcp := math.Min(2400, math.Round(base.LCPMs*(0.8+rng.Float64()*0.3)))
		cls := math.Min(0.04, base.CLS)
		inp := float64(20 + rng.Intn(150))

		run.PersonaResults = append(run.PersonaResults, models.PersonaRunResult{
			Persona:       pName,
			Status:        "passed",
			Steps:         steps,
			Vitals:        models.WebVitals{LCPMs: lcp, CLS: cls, INPMs: inp},
			ConsoleErrors: base.ConsoleErrors,
		})
	}

	if rng.Intn(2) == 0 {
		apiBase := genValidBaselineMetric(rng, "suite:api-fuzzer")
		baselines = append(baselines, apiBase)
		apiSteps := []models.StepResult{
			{
				Persona:    "api-fuzzer",
				StepName:   "openapi_contract",
				Status:     "passed",
				DurationMs: int64(20 + rng.Intn(int(apiBase.P95LatencyMs))),
			},
			{
				Persona:    "api-fuzzer",
				StepName:   "schemathesis_stateful_fuzz",
				Status:     "passed",
				DurationMs: int64(1500 + rng.Intn(3000)),
			},
		}
		run.APIResult = &models.APISuiteResponse{
			RunID:  run.ID,
			Status: "passed",
			Steps:  apiSteps,
		}
	}

	return run, baselines
}

func genRandomRunAndBaselines(rng *rand.Rand) (models.RunRecord, []models.BaselineMetric) {
	run, baselines := genCleanRunAndBaselines(rng)

	if rng.Intn(3) == 0 && len(run.PersonaResults) > 0 {
		idx := rng.Intn(len(run.PersonaResults))
		run.PersonaResults[idx].Vitals.LCPMs = float64(2600 + rng.Intn(1500))
	}
	if rng.Intn(4) == 0 && len(run.PersonaResults) > 0 {
		idx := rng.Intn(len(run.PersonaResults))
		run.PersonaResults[idx].Vitals.CLS = 0.12 + rng.Float64()*0.2
	}
	if rng.Intn(4) == 0 && len(run.PersonaResults) > 0 {
		idx := rng.Intn(len(run.PersonaResults))
		run.PersonaResults[idx].Vitals.INPMs = float64(220 + rng.Intn(200))
	}
	if rng.Intn(4) == 0 && len(run.PersonaResults) > 0 {
		idx := rng.Intn(len(run.PersonaResults))
		run.PersonaResults[idx].ConsoleErrors += 1 + rng.Intn(3)
	}

	numDefects := rng.Intn(5)
	for i := 0; i < numDefects; i++ {
		d := models.DefectFinding{
			Persona:    allTestPersonas[rng.Intn(len(allTestPersonas))],
			Category:   allTestCategories[rng.Intn(len(allTestCategories))],
			Severity:   allTestSeverities[rng.Intn(len(allTestSeverities))],
			Title:      fmt.Sprintf("Defect_%d_%d", i, rng.Intn(8)),
			Endpoint:   fmt.Sprintf("/api/resource-%d", rng.Intn(4)),
			Selector:   fmt.Sprintf("#el-%d", rng.Intn(4)),
			StackTrace: fmt.Sprintf("trace line %d", rng.Intn(5)),
		}
		d.Fingerprint = ComputeFingerprint(d)
		if rng.Intn(2) == 0 && len(baselines) > 0 {
			bIdx := rng.Intn(len(baselines))
			baselines[bIdx].KnownFingerprints = append(baselines[bIdx].KnownFingerprints, d.Fingerprint)
		}
		run.Defects = append(run.Defects, d)
	}
	return run, baselines
}

func cloneRunRecord(r models.RunRecord) models.RunRecord {
	out := r
	if r.PersonaResults != nil {
		out.PersonaResults = make([]models.PersonaRunResult, len(r.PersonaResults))
		for i, pr := range r.PersonaResults {
			prCopy := pr
			prCopy.Steps = append([]models.StepResult(nil), pr.Steps...)
			prCopy.Defects = append([]models.DefectFinding(nil), pr.Defects...)
			out.PersonaResults[i] = prCopy
		}
	}
	if r.APIResult != nil {
		apiCopy := *r.APIResult
		apiCopy.Steps = append([]models.StepResult(nil), r.APIResult.Steps...)
		apiCopy.Defects = append([]models.DefectFinding(nil), r.APIResult.Defects...)
		out.APIResult = &apiCopy
	}
	out.Defects = append([]models.DefectFinding(nil), r.Defects...)
	return out
}

func cloneBaselines(in []models.BaselineMetric) []models.BaselineMetric {
	out := make([]models.BaselineMetric, len(in))
	for i, b := range in {
		bCopy := b
		bCopy.KnownFingerprints = append([]string(nil), b.KnownFingerprints...)
		out[i] = bCopy
	}
	return out
}

func shuffleSlice[T any](rng *rand.Rand, s []T) {
	rng.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
}

func TestPropertyGateMonotonicityOnNewCriticalDefect(t *testing.T) {
	rng := rand.New(rand.NewSource(20261214))
	for trial := 0; trial < 500; trial++ {
		run, baselines := genRandomRunAndBaselines(rng)
		rBefore := cloneRunRecord(run)
		bBefore := cloneBaselines(baselines)
		before := EvaluateGate(&rBefore, bBefore)

		newDefect := models.DefectFinding{
			Persona:    "race-auth",
			Category:   "security",
			Severity:   "critical",
			Title:      fmt.Sprintf("UniqueCriticalDefect-%d", trial),
			Endpoint:   fmt.Sprintf("/api/unique-critical/%d", trial),
			Selector:   "#submit",
			StackTrace: "unique stack",
		}
		rAfter := cloneRunRecord(run)
		bAfter := cloneBaselines(baselines)
		rAfter.Defects = append(rAfter.Defects, newDefect)
		after := EvaluateGate(&rAfter, bAfter)

		if after.Passed {
			t.Fatalf("trial %d: adding new critical defect must never produce Passed=true (reasons=%v)", trial, after.Reasons)
		}
		if !before.Passed && after.Passed {
			t.Fatalf("trial %d: adding new critical defect flipped FAIL->PASS", trial)
		}
		if after.NewDefectsCount != before.NewDefectsCount+1 {
			t.Fatalf("trial %d: expected NewDefectsCount=%d, got %d", trial, before.NewDefectsCount+1, after.NewDefectsCount)
		}
	}
}

func TestPropertyGateOrderInvariance(t *testing.T) {
	rng := rand.New(rand.NewSource(20261215))
	for trial := 0; trial < 500; trial++ {
		run, baselines := genRandomRunAndBaselines(rng)
		r1 := cloneRunRecord(run)
		b1 := cloneBaselines(baselines)
		g1 := EvaluateGate(&r1, b1)

		r2 := cloneRunRecord(run)
		b2 := cloneBaselines(baselines)
		shuffleSlice(rng, r2.Defects)
		shuffleSlice(rng, r2.PersonaResults)
		for i := range r2.PersonaResults {
			shuffleSlice(rng, r2.PersonaResults[i].Steps)
		}
		if r2.APIResult != nil {
			shuffleSlice(rng, r2.APIResult.Steps)
		}
		shuffleSlice(rng, b2)
		g2 := EvaluateGate(&r2, b2)

		if g1.Passed != g2.Passed {
			t.Fatalf("trial %d: order changed Passed (%v vs %v); r1=%v r2=%v", trial, g1.Passed, g2.Passed, g1.Reasons, g2.Reasons)
		}
		if g1.NewDefectsCount != g2.NewDefectsCount || g1.SchemaDriftCount != g2.SchemaDriftCount || g1.NewA11yCritical != g2.NewA11yCritical {
			t.Fatalf("trial %d: order changed defect/drift/a11y counts (%+v vs %+v)", trial, g1, g2)
		}
		if r1.APIResult != nil && r2.APIResult != nil {
			if ComputeEndpointP95Ms(r1.APIResult.Steps) != ComputeEndpointP95Ms(r2.APIResult.Steps) {
				t.Fatalf("trial %d: ComputeEndpointP95Ms not order invariant", trial)
			}
		}
	}
}

func TestPropertyGateDeterminism(t *testing.T) {
	rng := rand.New(rand.NewSource(20261216))
	for trial := 0; trial < 500; trial++ {
		run, baselines := genRandomRunAndBaselines(rng)
		r1 := cloneRunRecord(run)
		b1 := cloneBaselines(baselines)
		r2 := cloneRunRecord(run)
		b2 := cloneBaselines(baselines)

		g1 := EvaluateGate(&r1, b1)
		g2 := EvaluateGate(&r2, b2)

		if !reflect.DeepEqual(g1, g2) {
			t.Fatalf("trial %d: identical inputs produced different GateReports:\ng1=%+v\ng2=%+v", trial, g1, g2)
		}
	}
}

func TestPropertyGateSchemaDriftAlwaysFailsClosed(t *testing.T) {
	rng := rand.New(rand.NewSource(20261217))
	for trial := 0; trial < 500; trial++ {
		run, baselines := genRandomRunAndBaselines(rng)
		if trial%2 == 0 {
			run.SchemaDrift = 1 + rng.Intn(5)
		} else {
			drift := models.DefectFinding{
				Persona:    "api-fuzzer",
				Category:   "schema_drift",
				Severity:   "medium",
				Title:      fmt.Sprintf("Drift-%d", trial),
				Endpoint:   "/api/orders",
				StackTrace: "schema mismatch",
			}
			drift.Fingerprint = ComputeFingerprint(drift)
			// Even if already present in baseline KnownFingerprints, schema drift must fail closed.
			if len(baselines) > 0 {
				baselines[0].KnownFingerprints = append(baselines[0].KnownFingerprints, drift.Fingerprint)
			}
			run.Defects = append(run.Defects, drift)
		}

		g := EvaluateGate(&run, baselines)
		if g.Passed {
			t.Fatalf("trial %d: schema drift passed gate unexpectedly", trial)
		}
		if g.SchemaDriftCount < 1 {
			t.Fatalf("trial %d: expected SchemaDriftCount >= 1, got %d", trial, g.SchemaDriftCount)
		}
	}
}

func TestPropertyGateInvalidNumericMetricsAlwaysFailClosed(t *testing.T) {
	rng := rand.New(rand.NewSource(20261218))
	badFloats := []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.01, -100}

	for trial := 0; trial < 500; trial++ {
		run, baselines := genCleanRunAndBaselines(rng)
		bad := badFloats[rng.Intn(len(badFloats))]
		prIdx := rng.Intn(len(run.PersonaResults))

		mutationKind := rng.Intn(10)
		switch mutationKind {
		case 0:
			run.PersonaResults[prIdx].Vitals.LCPMs = bad
		case 1:
			run.PersonaResults[prIdx].Vitals.CLS = bad
		case 2:
			run.PersonaResults[prIdx].Vitals.INPMs = bad
		case 3:
			run.PersonaResults[prIdx].ConsoleErrors = -(1 + rng.Intn(10))
		case 4:
			stepIdx := rng.Intn(len(run.PersonaResults[prIdx].Steps))
			run.PersonaResults[prIdx].Steps[stepIdx].DurationMs = -int64(1 + rng.Intn(500))
		case 5:
			run.SchemaDrift = -(1 + rng.Intn(5))
		case 6:
			if run.APIResult != nil {
				run.APIResult.SchemaDriftCount = -(1 + rng.Intn(5))
			} else {
				run.PersonaResults[prIdx].Vitals.CLS = bad
			}
		case 7:
			if run.APIResult != nil && len(run.APIResult.Steps) > 0 {
				sIdx := rng.Intn(len(run.APIResult.Steps))
				run.APIResult.Steps[sIdx].DurationMs = -int64(1 + rng.Intn(500))
			} else {
				run.PersonaResults[prIdx].Vitals.INPMs = bad
			}
		case 8:
			bIdx := rng.Intn(len(baselines))
			switch rng.Intn(4) {
			case 0:
				baselines[bIdx].P95LatencyMs = bad
			case 1:
				baselines[bIdx].LCPMs = bad
			case 2:
				baselines[bIdx].CLS = bad
			default:
				baselines[bIdx].INPMs = bad
			}
		case 9:
			bIdx := rng.Intn(len(baselines))
			baselines[bIdx].ConsoleErrors = -(1 + rng.Intn(5))
		}

		g := EvaluateGate(&run, baselines)
		if g.Passed {
			t.Fatalf("trial %d (kind=%d): invalid numeric metric passed gate", trial, mutationKind)
		}
		if _, err := json.Marshal(g); err != nil {
			t.Fatalf("trial %d (kind=%d): GateReport contains non-JSON-serializable value (e.g. NaN/Inf): %v", trial, mutationKind, err)
		}
	}
}

func TestPropertyGateEmptyOrNilRunFailsClosed(t *testing.T) {
	if g := EvaluateGate(nil, nil); g.Passed {
		t.Fatal("expected nil run record to fail closed")
	}
	rng := rand.New(rand.NewSource(20261219))
	for trial := 0; trial < 100; trial++ {
		_, baselines := genCleanRunAndBaselines(rng)
		emptyRun := models.RunRecord{ID: fmt.Sprintf("empty-%d", trial)}
		if g := EvaluateGate(&emptyRun, baselines); g.Passed {
			t.Fatalf("trial %d: empty run passed gate with %d baselines", trial, len(baselines))
		}
	}
}

func TestPropertyDeduplicateFindingsInvariants(t *testing.T) {
	rng := rand.New(rand.NewSource(20261220))
	pool := []models.DefectFinding{
		{Category: "security", Endpoint: "/api/orders/ord-1", Selector: "#btn", StackTrace: "err 2026-12-14T00:00:00Z", Title: "IDOR"},
		{Category: "idempotency", Endpoint: "/api/transfers", Selector: "#tx", StackTrace: "dup 12345", Title: "Double Charge"},
		{Category: "accessibility", Endpoint: "/dashboard", Selector: "button.x", StackTrace: "axe violation", Title: "Missing Label"},
		{Category: "concurrency", Endpoint: "/api/orders", Selector: "", StackTrace: "409 missed", Title: "Lost Update"},
		{Category: "visual_stability", Endpoint: "/dashboard", Selector: "img", StackTrace: "CLS spike", Title: "Layout Shift"},
		{Category: "reliability", Endpoint: "/api/orders", Selector: "", StackTrace: "500 err", Title: "Intermittent 500"},
	}

	for trial := 0; trial < 500; trial++ {
		n := 1 + rng.Intn(30)
		in := make([]models.DefectFinding, 0, n)
		expectedOcc := make(map[string]int)
		expectedMaxSev := make(map[string]int)
		totalExpectedOcc := 0

		for i := 0; i < n; i++ {
			f := pool[rng.Intn(len(pool))]
			f.Severity = allTestSeverities[rng.Intn(len(allTestSeverities))]
			f.Occurrences = rng.Intn(5)
			if rng.Intn(3) == 0 {
				f.ReproCurl = "curl -X POST http://example"
			}
			fp := ComputeFingerprint(f)
			occ := f.Occurrences
			if occ <= 0 {
				occ = 1
			}
			expectedOcc[fp] += occ
			totalExpectedOcc += occ
			if r := severityRank(f.Severity); r > expectedMaxSev[fp] {
				expectedMaxSev[fp] = r
			}
			in = append(in, f)
		}

		once := DeduplicateFindings(in)
		twice := DeduplicateFindings(once)
		if !reflect.DeepEqual(once, twice) {
			t.Fatalf("trial %d: DeduplicateFindings is not idempotent", trial)
		}

		actualTotalOcc := 0
		for _, d := range once {
			actualTotalOcc += d.Occurrences
			if d.Occurrences != expectedOcc[d.Fingerprint] {
				t.Fatalf("trial %d: fp %s occurrences=%d, expected %d", trial, d.Fingerprint, d.Occurrences, expectedOcc[d.Fingerprint])
			}
			if severityRank(d.Severity) != expectedMaxSev[d.Fingerprint] {
				t.Fatalf("trial %d: fp %s severity=%s rank=%d, expected %d", trial, d.Fingerprint, d.Severity, severityRank(d.Severity), expectedMaxSev[d.Fingerprint])
			}
		}
		if actualTotalOcc != totalExpectedOcc {
			t.Fatalf("trial %d: total occurrences=%d, expected %d", trial, actualTotalOcc, totalExpectedOcc)
		}

		// Permutation invariance on per-fingerprint summary
		shuffled := append([]models.DefectFinding(nil), in...)
		shuffleSlice(rng, shuffled)
		dedupShuffled := DeduplicateFindings(shuffled)
		sort.Slice(once, func(i, j int) bool { return once[i].Fingerprint < once[j].Fingerprint })
		sort.Slice(dedupShuffled, func(i, j int) bool { return dedupShuffled[i].Fingerprint < dedupShuffled[j].Fingerprint })
		if len(once) != len(dedupShuffled) {
			t.Fatalf("trial %d: shuffled dedup len=%d vs %d", trial, len(dedupShuffled), len(once))
		}
		for i := range once {
			if once[i].Fingerprint != dedupShuffled[i].Fingerprint ||
				once[i].Occurrences != dedupShuffled[i].Occurrences ||
				once[i].Severity != dedupShuffled[i].Severity {
				t.Fatalf("trial %d: permutation changed summary (%+v vs %+v)", trial, once[i], dedupShuffled[i])
			}
		}
	}
}

func TestPropertyStableCodeFingerprintInvariant(t *testing.T) {
	rng := rand.New(rand.NewSource(20261221))
	for trial := 0; trial < 200; trial++ {
		d1 := models.DefectFinding{
			Code:       "VISUAL_HORIZONTAL_OVERFLOW",
			Category:   "visual_stability",
			Endpoint:   "/dashboard",
			Selector:   "#chaos-overflow-box",
			Title:      fmt.Sprintf("Horizontal overflow detected: %dpx", 1+rng.Intn(500)),
			StackTrace: fmt.Sprintf("LayoutOverflow(%dpx): overflowPx=%d", 360+rng.Intn(1080), 1+rng.Intn(500)),
			Evidence:   map[string]any{"overflow_px": 1 + rng.Intn(500)},
		}
		d2 := models.DefectFinding{
			Code:       "visual_horizontal_overflow", // lower-case normalized to same code
			Category:   "visual_stability",
			Endpoint:   "/dashboard",
			Selector:   "#chaos-overflow-box",
			Title:      fmt.Sprintf("Horizontal overflow detected: %dpx", 1+rng.Intn(500)),
			StackTrace: fmt.Sprintf("LayoutOverflow(%dpx): overflowPx=%d", 360+rng.Intn(1080), 1+rng.Intn(500)),
			Evidence:   map[string]any{"overflow_px": 501 + rng.Intn(500)},
		}
		if fp1, fp2 := ComputeFingerprint(d1), ComputeFingerprint(d2); fp1 != fp2 {
			t.Fatalf("trial %d: volatile measurements altered stable Code fingerprint (%s vs %s)", trial, fp1, fp2)
		}
	}
}

