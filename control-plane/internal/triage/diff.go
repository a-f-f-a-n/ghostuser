package triage

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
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

func validateRunCoreHealth(run models.RunRecord) error {
	if run.Status != "passed" {
		return fmt.Errorf("run %q has status %q (expected \"passed\")", run.ID, run.Status)
	}
	if !run.GatePassed {
		return fmt.Errorf("run %q did not pass regression gate", run.ID)
	}
	if len(run.Defects) > 0 {
		return fmt.Errorf("run %q contains %d defect(s)", run.ID, len(run.Defects))
	}
	if len(run.PersonaResults) == 0 && run.APIResult == nil {
		return fmt.Errorf("run %q has no persona or API suite results", run.ID)
	}
	seenPersonas := make(map[string]bool, len(run.PersonaResults))
	for _, pr := range run.PersonaResults {
		name := strings.TrimSpace(pr.Persona)
		if name == "" {
			return fmt.Errorf("run %q contains persona result with empty name", run.ID)
		}
		if seenPersonas[name] {
			return fmt.Errorf("run %q contains duplicate persona %q", run.ID, name)
		}
		seenPersonas[name] = true
		if pr.Status != "passed" {
			return fmt.Errorf("persona %q status is %q (expected \"passed\")", pr.Persona, pr.Status)
		}
		if len(pr.Steps) == 0 {
			return fmt.Errorf("persona %q has zero executed steps", pr.Persona)
		}
		for _, st := range pr.Steps {
			if st.Status != "passed" {
				return fmt.Errorf("persona %q step %q status is %q", pr.Persona, st.StepName, st.Status)
			}
		}
	}
	if run.APIResult != nil {
		if run.APIResult.Status != "passed" {
			return fmt.Errorf("api-fuzzer status is %q (expected \"passed\")", run.APIResult.Status)
		}
		if len(run.APIResult.Steps) == 0 {
			return fmt.Errorf("api-fuzzer has zero executed steps")
		}
		for _, st := range run.APIResult.Steps {
			if st.Status != "passed" {
				return fmt.Errorf("api-fuzzer step %q status is %q", st.StepName, st.Status)
			}
		}
	}
	return nil
}

func ValidateRunForPartialBaseline(run models.RunRecord) error {
	return validateRunCoreHealth(run)
}

func ValidateRunForFullBaseline(run models.RunRecord, expectedPersonas []string) error {
	if err := validateRunCoreHealth(run); err != nil {
		return err
	}
	if run.Mode != models.ModeFull && run.Mode != models.ModePRGate {
		return fmt.Errorf("run %q has mode %q (full baseline promotion requires \"full\" or \"pr_gate\")", run.ID, run.Mode)
	}
	if run.APIResult == nil {
		return fmt.Errorf("run %q is missing api-fuzzer results required for full baseline promotion", run.ID)
	}
	if len(expectedPersonas) == 0 {
		expectedPersonas = DefaultExpectedPersonas
	}
	seen := make(map[string]bool, len(run.PersonaResults))
	for _, pr := range run.PersonaResults {
		seen[strings.TrimSpace(pr.Persona)] = true
	}
	for _, exp := range expectedPersonas {
		name := strings.TrimSpace(exp)
		if name == "" {
			continue
		}
		if !seen[name] {
			return fmt.Errorf("run %q is missing persona %q required for full baseline promotion", run.ID, name)
		}
	}
	return nil
}

func ValidateRunForBaseline(run models.RunRecord) error {
	return ValidateRunForFullBaseline(run, DefaultExpectedPersonas)
}

func IsEligibleForFullBaseline(run models.RunRecord) bool {
	return ValidateRunForBaseline(run) == nil
}

var DefaultExpectedPersonas = []string{
	"subway-tunnel",
	"keyboard-a11y",
	"boundary-safety",
	"race-auth",
	"visual-stability",
}

func NormalizeTargetURL(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func ValidatePersonasReport(resp models.PersonasRunnerResponse) error {
	if resp.Status != "passed" && resp.Status != "failed" {
		return fmt.Errorf("personas report has invalid status %q (expected \"passed\" or \"failed\")", resp.Status)
	}
	if strings.TrimSpace(resp.RunID) == "" {
		return fmt.Errorf("personas report missing run_id")
	}
	if strings.TrimSpace(resp.TargetURL) == "" {
		return fmt.Errorf("personas report missing target_url")
	}
	if len(resp.Results) == 0 {
		return fmt.Errorf("personas report contains zero persona results")
	}
	seen := make(map[string]bool, len(resp.Results))
	for i, pr := range resp.Results {
		name := strings.TrimSpace(pr.Persona)
		if name == "" {
			return fmt.Errorf("personas report entry %d missing persona name", i)
		}
		if pr.Persona != name {
			return fmt.Errorf("personas report entry %d has untrimmed persona name %q", i, pr.Persona)
		}
		if seen[name] {
			return fmt.Errorf("personas report contains duplicate persona %q", name)
		}
		seen[name] = true
		if pr.Status != "passed" && pr.Status != "failed" {
			return fmt.Errorf("persona %q has invalid status %q (expected \"passed\" or \"failed\")", pr.Persona, pr.Status)
		}
		if resp.Status == "passed" && pr.Status == "failed" {
			return fmt.Errorf("personas report reported status \"passed\" despite failed persona %q", pr.Persona)
		}
		if len(pr.Steps) == 0 {
			return fmt.Errorf("persona %q reported zero executed steps", pr.Persona)
		}
		for j, st := range pr.Steps {
			if st.Status != "passed" && st.Status != "failed" {
				return fmt.Errorf("persona %q step %d (%q) has invalid status %q", pr.Persona, j, st.StepName, st.Status)
			}
			if pr.Status == "passed" && st.Status == "failed" {
				return fmt.Errorf("persona %q reported status \"passed\" despite failed step %q", pr.Persona, st.StepName)
			}
		}
	}
	return nil
}

func ValidatePersonasReportForRun(resp models.PersonasRunnerResponse, expectedRunID, expectedTargetURL string, expectedPersonas []string) error {
	if err := ValidatePersonasReport(resp); err != nil {
		return err
	}
	if expectedRunID != "" && strings.TrimSpace(resp.RunID) != expectedRunID {
		return fmt.Errorf("personas report run_id %q does not match expected %q", resp.RunID, expectedRunID)
	}
	if expectedTargetURL != "" && NormalizeTargetURL(resp.TargetURL) != NormalizeTargetURL(expectedTargetURL) {
		return fmt.Errorf("personas report target_url %q does not match expected %q", resp.TargetURL, expectedTargetURL)
	}
	seen := make(map[string]bool, len(resp.Results))
	for _, pr := range resp.Results {
		seen[strings.TrimSpace(pr.Persona)] = true
	}
	for _, exp := range expectedPersonas {
		name := strings.TrimSpace(exp)
		if name == "" {
			continue
		}
		if !seen[name] {
			return fmt.Errorf("personas report missing expected persona %q", name)
		}
	}
	return nil
}

func ValidateAPISuiteReport(resp models.APISuiteResponse) error {
	if resp.Status != "passed" && resp.Status != "failed" {
		return fmt.Errorf("api-fuzzer report has invalid status %q (expected \"passed\" or \"failed\")", resp.Status)
	}
	if strings.TrimSpace(resp.RunID) == "" {
		return fmt.Errorf("api-fuzzer report missing run_id")
	}
	if strings.TrimSpace(resp.TargetURL) == "" {
		return fmt.Errorf("api-fuzzer report missing target_url")
	}
	if len(resp.Steps) == 0 {
		return fmt.Errorf("api-fuzzer report contains zero executed steps")
	}
	for i, st := range resp.Steps {
		if st.Status != "passed" && st.Status != "failed" {
			return fmt.Errorf("api-fuzzer step %d (%q) has invalid status %q", i, st.StepName, st.Status)
		}
		if resp.Status == "passed" && st.Status == "failed" {
			return fmt.Errorf("api-fuzzer report reported status \"passed\" despite failed step %q", st.StepName)
		}
	}
	return nil
}

func ValidateAPISuiteReportForRun(resp models.APISuiteResponse, expectedRunID, expectedTargetURL string) error {
	if err := ValidateAPISuiteReport(resp); err != nil {
		return err
	}
	if expectedRunID != "" && strings.TrimSpace(resp.RunID) != expectedRunID {
		return fmt.Errorf("api-fuzzer report run_id %q does not match expected %q", resp.RunID, expectedRunID)
	}
	if expectedTargetURL != "" && NormalizeTargetURL(resp.TargetURL) != NormalizeTargetURL(expectedTargetURL) {
		return fmt.Errorf("api-fuzzer report target_url %q does not match expected %q", resp.TargetURL, expectedTargetURL)
	}
	return nil
}

func BuildBaselinesFromRun(run models.RunRecord, branch string) []models.BaselineMetric {
	if branch == "" {
		branch = "main"
	}
	now := time.Now().UTC()
	baselines := make([]models.BaselineMetric, 0, len(run.PersonaResults)+1)

	for _, pr := range run.PersonaResults {
		pName := strings.TrimSpace(pr.Persona)
		fps := make([]string, 0, len(pr.Defects))
		a11yCrit := 0
		for _, d := range pr.Defects {
			fp := d.Fingerprint
			if fp == "" {
				fp = ComputeFingerprint(d)
			}
			fps = append(fps, fp)
			cat := strings.ToLower(strings.TrimSpace(d.Category))
			sev := strings.ToLower(strings.TrimSpace(d.Severity))
			if cat == "accessibility" && (sev == "critical" || sev == "high") {
				a11yCrit++
			}
		}
		baselines = append(baselines, models.BaselineMetric{
			Key:               "persona:" + pName,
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

func isValidNonNegativeFloat(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

func validateBaselineMetric(b models.BaselineMetric) (bool, string) {
	if !isValidNonNegativeFloat(b.P95LatencyMs) {
		return false, fmt.Sprintf("invalid p95_latency_ms (%v)", b.P95LatencyMs)
	}
	if !isValidNonNegativeFloat(b.LCPMs) {
		return false, fmt.Sprintf("invalid lcp_ms (%v)", b.LCPMs)
	}
	if !isValidNonNegativeFloat(b.CLS) {
		return false, fmt.Sprintf("invalid cls (%v)", b.CLS)
	}
	if !isValidNonNegativeFloat(b.INPMs) {
		return false, fmt.Sprintf("invalid inp_ms (%v)", b.INPMs)
	}
	if b.ConsoleErrors < 0 {
		return false, fmt.Sprintf("invalid negative console_errors (%d)", b.ConsoleErrors)
	}
	if b.A11yCriticalHigh < 0 {
		return false, fmt.Sprintf("invalid negative a11y_critical_high (%d)", b.A11yCriticalHigh)
	}
	if b.SchemaDriftCount < 0 {
		return false, fmt.Sprintf("invalid negative schema_drift_count (%d)", b.SchemaDriftCount)
	}
	return true, ""
}

func ValidateBaselines(baselines []models.BaselineMetric, expectedKeys []string, expectedBranch string) error {
	if len(baselines) == 0 {
		return errors.New("baseline collection is empty")
	}
	seen := make(map[string]bool, len(baselines))
	for i, b := range baselines {
		key := strings.TrimSpace(b.Key)
		if key == "" {
			return fmt.Errorf("baseline entry %d missing key", i)
		}
		if seen[key] {
			return fmt.Errorf("baseline collection contains duplicate key %q", key)
		}
		seen[key] = true
		if expectedBranch != "" {
			branch := strings.TrimSpace(b.Branch)
			if branch == "" {
				return fmt.Errorf("baseline %q missing branch (expected %q)", key, expectedBranch)
			}
			if branch != expectedBranch {
				return fmt.Errorf("baseline %q belongs to branch %q (expected %q)", key, branch, expectedBranch)
			}
		}
		if ok, reason := validateBaselineMetric(b); !ok {
			return fmt.Errorf("baseline %q has invalid metric: %s", key, reason)
		}
	}
	for _, exp := range expectedKeys {
		key := strings.TrimSpace(exp)
		if key == "" {
			continue
		}
		if !seen[key] {
			return fmt.Errorf("baseline missing required subject %q", key)
		}
	}
	return nil
}

func ValidateRunCoversBaselines(baselines []models.BaselineMetric, runKeys []string) error {
	covered := make(map[string]bool, len(runKeys))
	for _, rk := range runKeys {
		if key := strings.TrimSpace(rk); key != "" {
			covered[key] = true
		}
	}
	for _, b := range baselines {
		key := strings.TrimSpace(b.Key)
		if key == "" {
			continue
		}
		if !covered[key] {
			return fmt.Errorf("run missing required coverage for baseline subject %q", key)
		}
	}
	return nil
}

func HasBlockingDefect(defects []models.DefectFinding) bool {
	for _, d := range defects {
		if d.IsNewRegression {
			return true
		}
		if strings.EqualFold(strings.TrimSpace(d.Severity), "critical") {
			return true
		}
		if strings.EqualFold(strings.TrimSpace(d.Category), "schema_drift") {
			return true
		}
	}
	return false
}

func EvaluateGate(run *models.RunRecord, baselines []models.BaselineMetric) models.GateReport {
	if run == nil {
		return models.GateReport{
			Passed:  false,
			Reasons: []string{"run record is nil"},
		}
	}

	report := models.GateReport{
		Passed:  true,
		Reasons: make([]string, 0),
	}

	baseByKey := make(map[string]models.BaselineMetric, len(baselines))
	invalidBaseKeys := make(map[string]bool)
	knownFPs := make(map[string]bool)
	for i, b := range baselines {
		key := strings.TrimSpace(b.Key)
		if key == "" {
			report.Passed = false
			report.Reasons = append(report.Reasons, fmt.Sprintf("baseline entry %d missing key", i))
			continue
		}
		if _, dup := baseByKey[key]; dup {
			report.Passed = false
			invalidBaseKeys[key] = true
			report.Reasons = append(report.Reasons, fmt.Sprintf("baseline collection contains duplicate key %q", key))
			continue
		}
		baseByKey[key] = b
		if ok, reason := validateBaselineMetric(b); !ok {
			report.Passed = false
			invalidBaseKeys[key] = true
			report.Reasons = append(report.Reasons, fmt.Sprintf("%s has invalid baseline metric: %s", key, reason))
		}
		for _, fp := range b.KnownFingerprints {
			knownFPs[fp] = true
		}
	}

	diffs := make([]models.MetricDiff, 0, len(run.PersonaResults)*3+1)

	if len(run.PersonaResults) == 0 && run.APIResult == nil {
		report.Passed = false
		report.Reasons = append(report.Reasons, "no persona or API suite results present in run")
	}

	if run.SchemaDrift < 0 {
		report.Passed = false
		report.Reasons = append(report.Reasons, fmt.Sprintf("invalid negative schema_drift count (%d)", run.SchemaDrift))
	}

	// 1. Evaluate defects (new functional/API/security/a11y/schema drift)
	criticalDefects := 0
	for i := range run.Defects {
		d := &run.Defects[i]
		if d.Fingerprint == "" {
			d.Fingerprint = ComputeFingerprint(*d)
		}
		sev := strings.ToLower(strings.TrimSpace(d.Severity))
		cat := strings.ToLower(strings.TrimSpace(d.Category))
		isNew := !knownFPs[d.Fingerprint]
		d.IsNewRegression = isNew
		if sev == "critical" {
			criticalDefects++
		}
		if cat == "schema_drift" {
			report.SchemaDriftCount++
		}
		if isNew {
			report.NewDefectsCount++
			if cat == "accessibility" && (sev == "critical" || sev == "high") {
				report.NewA11yCritical++
			}
		}
	}

	if criticalDefects > 0 {
		report.Passed = false
		report.Reasons = append(report.Reasons, fmt.Sprintf("%d critical defect(s) present (severity floor blocks known criticals)", criticalDefects))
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

	// 1b. Catch failed/incomplete persona/API steps or statuses even if no DefectFinding was attached
	for _, pr := range run.PersonaResults {
		if pr.Status != "passed" && pr.Status != "failed" {
			report.Passed = false
			report.Reasons = append(report.Reasons, fmt.Sprintf("%s reported invalid status %q", pr.Persona, pr.Status))
		}
		if len(pr.Steps) == 0 {
			report.Passed = false
			report.Reasons = append(report.Reasons, fmt.Sprintf("%s reported zero executed steps", pr.Persona))
		}
		hasFailedStep := false
		for _, st := range pr.Steps {
			if st.Status != "passed" && st.Status != "failed" {
				report.Passed = false
				report.Reasons = append(report.Reasons, fmt.Sprintf("%s step %q has invalid status %q", pr.Persona, st.StepName, st.Status))
			}
			if st.Status == "failed" {
				hasFailedStep = true
			}
		}
		if pr.Status == "failed" || hasFailedStep {
			report.Passed = false
			report.Reasons = append(report.Reasons, fmt.Sprintf("%s reported failure status or failed step", pr.Persona))
		}
	}
	if run.APIResult != nil {
		if run.APIResult.SchemaDriftCount < 0 {
			report.Passed = false
			report.Reasons = append(report.Reasons, fmt.Sprintf("api-fuzzer reported invalid negative schema_drift_count (%d)", run.APIResult.SchemaDriftCount))
		}
		if run.APIResult.Status != "passed" && run.APIResult.Status != "failed" {
			report.Passed = false
			report.Reasons = append(report.Reasons, fmt.Sprintf("api-fuzzer reported invalid status %q", run.APIResult.Status))
		}
		if len(run.APIResult.Steps) == 0 {
			report.Passed = false
			report.Reasons = append(report.Reasons, "api-fuzzer reported zero executed steps")
		}
		hasFailedStep := false
		for _, st := range run.APIResult.Steps {
			if st.Status != "passed" && st.Status != "failed" {
				report.Passed = false
				report.Reasons = append(report.Reasons, fmt.Sprintf("api-fuzzer step %q has invalid status %q", st.StepName, st.Status))
			}
			if st.Status == "failed" {
				hasFailedStep = true
			}
		}
		if run.APIResult.Status == "failed" || hasFailedStep {
			report.Passed = false
			report.Reasons = append(report.Reasons, "api-fuzzer reported failure status or failed step")
		}
	}

	// 2. Compare per-persona p95 latency and Core Web Vitals against baseline (>25% regression)
	for _, pr := range run.PersonaResults {
		subject := "persona:" + strings.TrimSpace(pr.Persona)
		base, hasBase := baseByKey[subject]
		if hasBase && invalidBaseKeys[subject] {
			hasBase = false
			base = models.BaselineMetric{}
		}

		if pr.ConsoleErrors < 0 {
			report.Passed = false
			report.Reasons = append(report.Reasons, fmt.Sprintf("%s reported invalid negative console_errors (%d)", pr.Persona, pr.ConsoleErrors))
		}

		hasInvalidStepDuration := false
		for _, st := range pr.Steps {
			if st.DurationMs < 0 {
				hasInvalidStepDuration = true
				report.Passed = false
				report.Reasons = append(report.Reasons,
					fmt.Sprintf("%s step %q reported invalid negative duration (%dms)", pr.Persona, st.StepName, st.DurationMs))
			}
		}

		if !hasInvalidStepDuration {
			curP95 := ComputeP95Ms(pr.Steps)
			if hasBase {
				deltaPct := 0.0
				regressed := false
				rule := "<= +25% (and >200ms delta)"
				if base.P95LatencyMs == 0 {
					if curP95 > 0 {
						deltaPct = 100.0
					}
					regressed = curP95 > 200
					rule = "<= 200ms (from 0ms baseline)"
				} else {
					deltaPct = ((curP95 - base.P95LatencyMs) / base.P95LatencyMs) * 100
					regressed = curP95 > base.P95LatencyMs*1.25 && (curP95-base.P95LatencyMs) > 200
				}
				diffs = append(diffs, models.MetricDiff{
					Subject:       subject,
					Metric:        "p95_latency_ms",
					BaselineValue: base.P95LatencyMs,
					CurrentValue:  curP95,
					DeltaPercent:  math.Round(deltaPct*10) / 10,
					ThresholdRule: rule,
					Regressed:     regressed,
				})
				if regressed {
					report.Passed = false
					report.Reasons = append(report.Reasons,
						fmt.Sprintf("%s p95 latency regressed %.1f%% (%.0fms -> %.0fms)", pr.Persona, deltaPct, base.P95LatencyMs, curP95))
				}
			}
		}

		lcpValid := isValidNonNegativeFloat(pr.Vitals.LCPMs)
		if !lcpValid {
			report.Passed = false
			report.Reasons = append(report.Reasons,
				fmt.Sprintf("%s reported invalid non-finite or negative LCP (%v)", pr.Persona, pr.Vitals.LCPMs))
		} else if pr.Vitals.LCPMs > 0 || (hasBase && base.LCPMs > 0) {
			deltaPct := 0.0
			regressed := pr.Vitals.LCPMs > 2500
			if hasBase && base.LCPMs > 0 {
				deltaPct = ((pr.Vitals.LCPMs - base.LCPMs) / base.LCPMs) * 100
				if pr.Vitals.LCPMs > base.LCPMs*1.25 && (pr.Vitals.LCPMs-base.LCPMs) > 150 && pr.Vitals.LCPMs > 500 {
					regressed = true
				}
			}
			diffs = append(diffs, models.MetricDiff{
				Subject:       subject,
				Metric:        "lcp_ms",
				BaselineValue: base.LCPMs,
				CurrentValue:  pr.Vitals.LCPMs,
				DeltaPercent:  math.Round(deltaPct*10) / 10,
				ThresholdRule: "<= +25% (and >150ms delta above 500ms) & <= 2500ms",
				Regressed:     regressed,
			})
			if regressed {
				report.Passed = false
				report.Reasons = append(report.Reasons,
					fmt.Sprintf("%s LCP regressed (baseline=%.0fms current=%.0fms)", pr.Persona, base.LCPMs, pr.Vitals.LCPMs))
			}
		}

		clsValid := isValidNonNegativeFloat(pr.Vitals.CLS)
		if !clsValid {
			report.Passed = false
			report.Reasons = append(report.Reasons,
				fmt.Sprintf("%s reported invalid non-finite or negative CLS (%v)", pr.Persona, pr.Vitals.CLS))
		} else if pr.Vitals.CLS > 0 || (hasBase && base.CLS > 0) {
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

		inpValid := isValidNonNegativeFloat(pr.Vitals.INPMs)
		if !inpValid {
			report.Passed = false
			report.Reasons = append(report.Reasons,
				fmt.Sprintf("%s reported invalid non-finite or negative INP (%v)", pr.Persona, pr.Vitals.INPMs))
		} else if pr.Vitals.INPMs > 200 {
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

		if pr.ConsoleErrors >= 0 && ((hasBase && pr.ConsoleErrors > base.ConsoleErrors) || (!hasBase && pr.ConsoleErrors > 0)) {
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
		base, hasBase := baseByKey[subject]
		if hasBase && invalidBaseKeys[subject] {
			hasBase = false
			base = models.BaselineMetric{}
		}

		hasInvalidAPIStepDuration := false
		for _, st := range run.APIResult.Steps {
			if st.DurationMs < 0 {
				hasInvalidAPIStepDuration = true
				report.Passed = false
				report.Reasons = append(report.Reasons,
					fmt.Sprintf("api-fuzzer step %q reported invalid negative duration (%dms)", st.StepName, st.DurationMs))
			}
		}

		if !hasInvalidAPIStepDuration {
			curP95 := ComputeEndpointP95Ms(run.APIResult.Steps)
			if hasBase {
				deltaPct := 0.0
				regressed := false
				rule := "<= +25% (and >200ms delta)"
				if base.P95LatencyMs == 0 {
					if curP95 > 0 {
						deltaPct = 100.0
					}
					regressed = curP95 > 200
					rule = "<= 200ms (from 0ms baseline)"
				} else {
					deltaPct = ((curP95 - base.P95LatencyMs) / base.P95LatencyMs) * 100
					regressed = curP95 > base.P95LatencyMs*1.25 && (curP95-base.P95LatencyMs) > 200
				}
				diffs = append(diffs, models.MetricDiff{
					Subject:       subject,
					Metric:        "p95_latency_ms",
					BaselineValue: base.P95LatencyMs,
					CurrentValue:  curP95,
					DeltaPercent:  math.Round(deltaPct*10) / 10,
					ThresholdRule: rule,
					Regressed:     regressed,
				})
				if regressed {
					report.Passed = false
					report.Reasons = append(report.Reasons,
						fmt.Sprintf("api-fuzzer p95 latency regressed %.1f%% (%.0fms -> %.0fms)", deltaPct, base.P95LatencyMs, curP95))
				}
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
		if strings.EqualFold(strings.TrimSpace(d.Severity), "critical") || d.IsNewRegression {
			plan = append(plan, models.QATestPlanItem{
				Area:         "Regression Guard [" + strings.ToLower(strings.TrimSpace(d.Category)) + "]",
				Priority:     "P0",
				Scenario:     d.Title,
				Endpoint:     d.Endpoint,
				Verification: fmt.Sprintf("Repro & verify fix for fingerprint %s (trace_id=%s)", d.Fingerprint, d.TraceID),
			})
		}
	}
	return plan
}
