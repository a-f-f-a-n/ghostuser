package triage

import (
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/ghostuser/control-plane/internal/models"
)

func p95FromDurations(durs []float64) float64 {
	if len(durs) == 0 {
		return 0
	}
	sort.Float64s(durs)
	idx := int(math.Ceil(0.95*float64(len(durs)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(durs) {
		idx = len(durs) - 1
	}
	return math.Round(durs[idx]*100) / 100
}

func ComputeP95Ms(steps []models.StepResult) float64 {
	if len(steps) == 0 {
		return 0
	}
	durs := make([]float64, 0, len(steps))
	for _, s := range steps {
		durs = append(durs, float64(s.DurationMs))
	}
	return p95FromDurations(durs)
}

// ComputeEndpointP95Ms computes p95 step latency while excluding aggregate
// fuzzing budget loops (schemathesis_stateful_fuzz) whose wall-clock duration
// reflects max-time/fuzz depth rather than per-endpoint response time.
func ComputeEndpointP95Ms(steps []models.StepResult) float64 {
	if len(steps) == 0 {
		return 0
	}
	durs := make([]float64, 0, len(steps))
	for _, s := range steps {
		if s.StepName == "schemathesis_stateful_fuzz" {
			continue
		}
		durs = append(durs, float64(s.DurationMs))
	}
	if len(durs) == 0 {
		return ComputeP95Ms(steps)
	}
	return p95FromDurations(durs)
}

func BuildBaselinesFromRun(run models.RunRecord, branch string) []models.BaselineMetric {
	if branch == "" {
		branch = "main"
	}
	now := time.Now().UTC()
	baselines := make([]models.BaselineMetric, 0, len(run.PersonaResults)+1)

	for _, pr := range run.PersonaResults {
		fps := make([]string, 0, len(pr.Defects))
		a11yCrit := 0
		for _, d := range pr.Defects {
			fp := d.Fingerprint
			if fp == "" {
				fp = ComputeFingerprint(d)
			}
			fps = append(fps, fp)
			if d.Category == "accessibility" && (d.Severity == "critical" || d.Severity == "high") {
				a11yCrit++
			}
		}
		baselines = append(baselines, models.BaselineMetric{
			Key:               "persona:" + pr.Persona,
			Branch:            branch,
			SourceRunID:       run.ID,
			P95LatencyMs:      ComputeP95Ms(pr.Steps),
			LCPMs:             pr.Vitals.LCPMs,
			CLS:               pr.Vitals.CLS,
			INPMs:             pr.Vitals.INPMs,
			ConsoleErrors:     pr.ConsoleErrors,
			A11yCriticalHigh:  a11yCrit,
			KnownFingerprints: fps,
			UpdatedAt:         now,
		})
	}

	if run.APIResult != nil {
		fps := make([]string, 0, len(run.APIResult.Defects))
		for _, d := range run.APIResult.Defects {
			fp := d.Fingerprint
			if fp == "" {
				fp = ComputeFingerprint(d)
			}
			fps = append(fps, fp)
		}
		baselines = append(baselines, models.BaselineMetric{
			Key:               "suite:api-fuzzer",
			Branch:            branch,
			SourceRunID:       run.ID,
			P95LatencyMs:      ComputeEndpointP95Ms(run.APIResult.Steps),
			SchemaDriftCount:  run.APIResult.SchemaDriftCount,
			KnownFingerprints: fps,
			UpdatedAt:         now,
		})
	}
	return baselines
}

func EvaluateGate(run *models.RunRecord, baselines []models.BaselineMetric) models.GateReport {
	baseByKey := make(map[string]models.BaselineMetric, len(baselines))
	knownFPs := make(map[string]bool)
	for _, b := range baselines {
		baseByKey[b.Key] = b
		for _, fp := range b.KnownFingerprints {
			knownFPs[fp] = true
		}
	}

	report := models.GateReport{
		Passed:  true,
		Reasons: make([]string, 0),
	}
	diffs := make([]models.MetricDiff, 0, len(run.PersonaResults)*3+1)

	// 1. Evaluate defects (new functional/API/security/a11y/schema drift)
	for i := range run.Defects {
		d := &run.Defects[i]
		if d.Fingerprint == "" {
			d.Fingerprint = ComputeFingerprint(*d)
		}
		isNew := !knownFPs[d.Fingerprint]
		d.IsNewRegression = isNew
		if d.Category == "schema_drift" {
			report.SchemaDriftCount++
		}
		if isNew {
			report.NewDefectsCount++
			if d.Category == "accessibility" && (d.Severity == "critical" || d.Severity == "high") {
				report.NewA11yCritical++
			}
		}
	}

	if run.SchemaDrift > report.SchemaDriftCount {
		report.SchemaDriftCount = run.SchemaDrift
	}
	if report.SchemaDriftCount > 0 {
		report.Passed = false
		report.Reasons = append(report.Reasons, fmt.Sprintf("OpenAPI schema drift detected (%d violations)", report.SchemaDriftCount))
	}
	if report.NewA11yCritical > 0 {
		report.Passed = false
		report.Reasons = append(report.Reasons, fmt.Sprintf("%d new critical/high accessibility violation(s)", report.NewA11yCritical))
	}
	if report.NewDefectsCount > 0 {
		report.Passed = false
		report.Reasons = append(report.Reasons, fmt.Sprintf("%d new regression defect(s) vs main baseline", report.NewDefectsCount))
	}

	// 1b. Catch failed persona/API steps or statuses even if no DefectFinding was attached
	for _, pr := range run.PersonaResults {
		hasFailedStep := false
		for _, st := range pr.Steps {
			if st.Status == "failed" {
				hasFailedStep = true
				break
			}
		}
		if (pr.Status == "failed" || hasFailedStep) && len(pr.Defects) == 0 {
			report.Passed = false
			report.Reasons = append(report.Reasons, fmt.Sprintf("%s reported failure status without defect record", pr.Persona))
		}
	}
	if run.APIResult != nil {
		hasFailedStep := false
		for _, st := range run.APIResult.Steps {
			if st.Status == "failed" {
				hasFailedStep = true
				break
			}
		}
		if (run.APIResult.Status == "failed" || hasFailedStep) && len(run.APIResult.Defects) == 0 {
			report.Passed = false
			report.Reasons = append(report.Reasons, "api-fuzzer reported failure status without defect record")
		}
	}

	// 2. Compare per-persona p95 latency and Core Web Vitals against baseline (>25% regression)
	for _, pr := range run.PersonaResults {
		subject := "persona:" + pr.Persona
		curP95 := ComputeP95Ms(pr.Steps)
		base, hasBase := baseByKey[subject]

		if hasBase && base.P95LatencyMs > 0 {
			deltaPct := ((curP95 - base.P95LatencyMs) / base.P95LatencyMs) * 100
			regressed := curP95 > base.P95LatencyMs*1.25 && (curP95-base.P95LatencyMs) > 200
			diffs = append(diffs, models.MetricDiff{
				Subject:       subject,
				Metric:        "p95_latency_ms",
				BaselineValue: base.P95LatencyMs,
				CurrentValue:  curP95,
				DeltaPercent:  math.Round(deltaPct*10) / 10,
				ThresholdRule: "<= +25% (and >200ms delta)",
				Regressed:     regressed,
			})
			if regressed {
				report.Passed = false
				report.Reasons = append(report.Reasons,
					fmt.Sprintf("%s p95 latency regressed %.1f%% (%.0fms -> %.0fms)", pr.Persona, deltaPct, base.P95LatencyMs, curP95))
			}
		}

		if pr.Vitals.LCPMs > 0 || (hasBase && base.LCPMs > 0) {
			deltaPct := 0.0
			regressed := pr.Vitals.LCPMs > 2500
			if hasBase && base.LCPMs > 0 {
				deltaPct = ((pr.Vitals.LCPMs - base.LCPMs) / base.LCPMs) * 100
				if pr.Vitals.LCPMs > base.LCPMs*1.25 && (pr.Vitals.LCPMs-base.LCPMs) > 150 {
					regressed = true
				}
			}
			diffs = append(diffs, models.MetricDiff{
				Subject:       subject,
				Metric:        "lcp_ms",
				BaselineValue: base.LCPMs,
				CurrentValue:  pr.Vitals.LCPMs,
				DeltaPercent:  math.Round(deltaPct*10) / 10,
				ThresholdRule: "<= +25% (and >150ms delta) & <= 2500ms",
				Regressed:     regressed,
			})
			if regressed {
				report.Passed = false
				report.Reasons = append(report.Reasons,
					fmt.Sprintf("%s LCP regressed (baseline=%.0fms current=%.0fms)", pr.Persona, base.LCPMs, pr.Vitals.LCPMs))
			}
		}

		if pr.Vitals.CLS > 0 || (hasBase && base.CLS > 0) {
			deltaPct := 0.0
			regressed := pr.Vitals.CLS > 0.10
			if hasBase {
				if base.CLS == 0 {
					if pr.Vitals.CLS > 0 {
						deltaPct = 100.0
					}
					if pr.Vitals.CLS > 0.05 {
						regressed = true
					}
				} else {
					deltaPct = ((pr.Vitals.CLS - base.CLS) / base.CLS) * 100
					if pr.Vitals.CLS > base.CLS*1.25 && (pr.Vitals.CLS-base.CLS) > 0.02 && pr.Vitals.CLS > 0.05 {
						regressed = true
					}
				}
			}
			diffs = append(diffs, models.MetricDiff{
				Subject:       subject,
				Metric:        "cls",
				BaselineValue: base.CLS,
				CurrentValue:  pr.Vitals.CLS,
				DeltaPercent:  math.Round(deltaPct*10) / 10,
				ThresholdRule: "<= +25% (or <= 0.05 from 0) & <= 0.10",
				Regressed:     regressed,
			})
			if regressed {
				report.Passed = false
				report.Reasons = append(report.Reasons,
					fmt.Sprintf("%s CLS regressed (baseline=%.4f current=%.4f)", pr.Persona, base.CLS, pr.Vitals.CLS))
			}
		}

		if pr.Vitals.INPMs > 200 {
			deltaPct := 100.0
			if hasBase && base.INPMs > 0 {
				deltaPct = ((pr.Vitals.INPMs - base.INPMs) / base.INPMs) * 100
			}
			diffs = append(diffs, models.MetricDiff{
				Subject:       subject,
				Metric:        "inp_ms",
				BaselineValue: base.INPMs,
				CurrentValue:  pr.Vitals.INPMs,
				DeltaPercent:  math.Round(deltaPct*10) / 10,
				ThresholdRule: "<= 200ms CWV budget",
				Regressed:     true,
			})
			report.Passed = false
			report.Reasons = append(report.Reasons,
				fmt.Sprintf("%s INP regressed (baseline=%.0fms current=%.0fms)", pr.Persona, base.INPMs, pr.Vitals.INPMs))
		}

		if (hasBase && pr.ConsoleErrors > base.ConsoleErrors) || (!hasBase && pr.ConsoleErrors > 0) {
			deltaPct := 100.0
			if hasBase && base.ConsoleErrors > 0 {
				deltaPct = ((float64(pr.ConsoleErrors) - float64(base.ConsoleErrors)) / float64(base.ConsoleErrors)) * 100
			}
			diffs = append(diffs, models.MetricDiff{
				Subject:       subject,
				Metric:        "console_errors",
				BaselineValue: float64(base.ConsoleErrors),
				CurrentValue:  float64(pr.ConsoleErrors),
				DeltaPercent:  math.Round(deltaPct*10) / 10,
				ThresholdRule: "<= baseline console errors",
				Regressed:     true,
			})
			report.Passed = false
			report.Reasons = append(report.Reasons,
				fmt.Sprintf("%s console errors regressed (%d -> %d)", pr.Persona, base.ConsoleErrors, pr.ConsoleErrors))
		}
	}

	if run.APIResult != nil {
		subject := "suite:api-fuzzer"
		curP95 := ComputeEndpointP95Ms(run.APIResult.Steps)
		if base, hasBase := baseByKey[subject]; hasBase && base.P95LatencyMs > 0 {
			deltaPct := ((curP95 - base.P95LatencyMs) / base.P95LatencyMs) * 100
			regressed := curP95 > base.P95LatencyMs*1.25 && (curP95-base.P95LatencyMs) > 200
			diffs = append(diffs, models.MetricDiff{
				Subject:       subject,
				Metric:        "p95_latency_ms",
				BaselineValue: base.P95LatencyMs,
				CurrentValue:  curP95,
				DeltaPercent:  math.Round(deltaPct*10) / 10,
				ThresholdRule: "<= +25% (and >200ms delta)",
				Regressed:     regressed,
			})
			if regressed {
				report.Passed = false
				report.Reasons = append(report.Reasons,
					fmt.Sprintf("api-fuzzer p95 latency regressed %.1f%% (%.0fms -> %.0fms)", deltaPct, base.P95LatencyMs, curP95))
			}
		}
	}

	report.Diffs = diffs
	report.TestPlan = BuildQATestPlan(run.Defects)
	return report
}

func BuildQATestPlan(defects []models.DefectFinding) []models.QATestPlanItem {
	plan := []models.QATestPlanItem{
		{
			Area:         "Mobile Resilience & Idempotency",
			Priority:     "P0",
			Scenario:     "Double-click transfer under 15% packet loss & mid-flight offline/online drop",
			Endpoint:     "/api/transfers",
			Verification: "Verify single debit matching Idempotency-Key and zero 5xx responses",
		},
		{
			Area:         "Keyboard & WCAG 2.1 AA Accessibility",
			Priority:     "P0",
			Scenario:     "Tab/Shift+Tab/Enter/Escape navigation without keyboard focus traps + Axe audit",
			Endpoint:     "/dashboard, /orders",
			Verification: "Verify 0 critical/serious Axe violations and continuous focus movement",
		},
		{
			Area:         "Multi-Tenant Security, CSRF & Boundaries",
			Priority:     "P0",
			Scenario:     "Cross-tenant IDOR, stale CSRF, expired cookie, Unicode/RTL, Canadian DST & XSS/SQLi probes",
			Endpoint:     "/api/orders/:id, /profile",
			Verification: "Verify 403 IDOR rejection, 403 CSRF rejection, escaped HTML, and clean 400 DST handling",
		},
		{
			Area:         "Concurrency & OpenAPI Contract",
			Priority:     "P1",
			Scenario:     "Parallel multi-context writes + Schemathesis stateful POST->GET->PATCH->DELETE fuzzing",
			Endpoint:     "/openapi.json, /api/orders",
			Verification: "Verify 409 optimistic lock conflict, atomic balance math, and zero schema drift",
		},
		{
			Area:         "Visual Stability & Asset Health",
			Priority:     "P1",
			Scenario:     "Core Web Vitals (LCP/CLS/INP), 360px/1440px overflow, 404 assets, and console/promise errors",
			Endpoint:     "/dashboard",
			Verification: "Verify CLS <= 0.10, LCP <= 2500ms, 0px overflow, 0 broken images, 0 console errors",
		},
	}

	for _, d := range defects {
		if d.Severity == "critical" || d.IsNewRegression {
			plan = append(plan, models.QATestPlanItem{
				Area:         "Regression Guard [" + d.Category + "]",
				Priority:     "P0",
				Scenario:     d.Title,
				Endpoint:     d.Endpoint,
				Verification: fmt.Sprintf("Repro & verify fix for fingerprint %s (trace_id=%s)", d.Fingerprint, d.TraceID),
			})
		}
	}
	return plan
}
