package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ghostuser/control-plane/internal/models"
	"github.com/ghostuser/control-plane/internal/triage"
)

type replayExpectations struct {
	HasExpectedDefectsField bool
	ExpectedFingerprints    []string
	ExpectedCategories      []string
	ExpectedActions         []string
	ExpectedStatus          string
}

func extractReplayExpectations(manifest map[string]any) replayExpectations {
	var exp replayExpectations
	fpSeen := make(map[string]bool)
	catSeen := make(map[string]bool)

	if rawDefects, ok := manifest["expected_defects"]; ok {
		if list, isList := rawDefects.([]any); isList {
			exp.HasExpectedDefectsField = true
			for _, item := range list {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				df := models.DefectFinding{
					Code:       stringField(m, "code"),
					Persona:    stringField(m, "persona"),
					Category:   stringField(m, "category"),
					Severity:   stringField(m, "severity"),
					Title:      stringField(m, "title"),
					Endpoint:   stringField(m, "endpoint"),
					Selector:   stringField(m, "selector"),
					StackTrace: stringField(m, "stack_trace"),
				}
				fp := triage.ComputeFingerprint(df)
				if !fpSeen[fp] {
					fpSeen[fp] = true
					exp.ExpectedFingerprints = append(exp.ExpectedFingerprints, fp)
				}
				cat := strings.ToLower(strings.TrimSpace(df.Category))
				if cat != "" && !catSeen[cat] {
					catSeen[cat] = true
					exp.ExpectedCategories = append(exp.ExpectedCategories, cat)
				}
			}
		}
	}
	sort.Strings(exp.ExpectedFingerprints)
	sort.Strings(exp.ExpectedCategories)

	anyActionFailed := false
	if rawActions, ok := manifest["browser_actions"].([]any); ok {
		for _, item := range rawActions {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if stepName := stringField(m, "step_name"); stepName != "" {
				exp.ExpectedActions = append(exp.ExpectedActions, stepName)
			}
			if strings.EqualFold(stringField(m, "status"), "failed") {
				anyActionFailed = true
			}
		}
	}

	if len(exp.ExpectedFingerprints) > 0 || anyActionFailed {
		exp.ExpectedStatus = "failed"
	} else {
		exp.ExpectedStatus = "passed"
	}
	return exp
}

func getTargetJSON(client *http.Client, endpoint string) (map[string]any, error) {
	resp, err := client.Get(endpoint)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func checkEnvironmentMatch(client *http.Client, targetURL string, manifest map[string]any) bool {
	if appVer, ok := manifest["application_version"].(map[string]any); ok {
		expService := strings.TrimSpace(stringField(appVer, "service"))
		expVersion := strings.TrimSpace(stringField(appVer, "version"))
		needService := expService != "" && expService != "unknown"
		needVersion := expVersion != "" && expVersion != "unknown"
		if needService || needVersion {
			health, err := getTargetJSON(client, targetURL+"/api/health")
			if err != nil {
				return false
			}
			if needService && strings.TrimSpace(stringField(health, "service")) != expService {
				return false
			}
			if needVersion && strings.TrimSpace(stringField(health, "version")) != expVersion {
				return false
			}
		}
	}

	if initState, ok := manifest["initial_test_state"].(map[string]any); ok {
		if chaosFlags, ok := initState["chaos_flags"].(map[string]any); ok && len(chaosFlags) > 0 {
			liveFlags, err := getTargetJSON(client, targetURL+"/api/chaos/flags")
			if err != nil {
				return false
			}
			for k, v := range chaosFlags {
				expBool, okExp := v.(bool)
				liveBool, okLive := liveFlags[k].(bool)
				if !okExp || !okLive || liveBool != expBool {
					return false
				}
			}
		}
	}
	return true
}

func runReplay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	runID := fs.String("run-id", "", "Run ID whose failure should be replayed (e.g., run-123)")
	persona := fs.String("persona", "", "Persona name to replay (e.g., subway-tunnel)")
	artifactsDir := fs.String("artifacts-dir", os.Getenv("ARTIFACTS_DIR"), "Artifacts root directory")
	targetOverride := fs.String("target", "", "Optional target URL override")
	personasURL := fs.String("personas-url", os.Getenv("PERSONAS_URL"), "Personas runner base URL")
	defaultRunnerKey := strings.TrimSpace(os.Getenv("RUNNER_API_KEY"))
	if defaultRunnerKey == "" {
		defaultRunnerKey = strings.TrimSpace(os.Getenv("CONTROL_PLANE_API_KEY"))
	}
	runnerAPIKey := fs.String("runner-api-key", defaultRunnerKey, "Optional API key for authenticating to personas-runner")
	restoreChaos := fs.Bool("restore-chaos", true, "Reset target test data and restore captured chaos flags before replay")
	verify := fs.Bool("verify", false, "Verify replay fidelity against manifest expectations and exit non-zero below --min-success-rate")
	iterations := fs.Int("iterations", 1, "Number of replay iterations to execute")
	minSuccessRate := fs.Float64("min-success-rate", 1.0, "Minimum replay success rate [0.0-1.0] required when --verify is enabled")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if strings.TrimSpace(*runID) == "" || strings.TrimSpace(*persona) == "" {
		return fmt.Errorf("both --run-id and --persona are required")
	}
	if *iterations < 1 {
		return fmt.Errorf("--iterations must be >= 1, got %d", *iterations)
	}
	if math.IsNaN(*minSuccessRate) || *minSuccessRate < 0 || *minSuccessRate > 1 {
		return fmt.Errorf("--min-success-rate must be between 0.0 and 1.0, got %v", *minSuccessRate)
	}
	if strings.TrimSpace(*artifactsDir) == "" {
		*artifactsDir = "/data/artifacts"
	}
	if strings.TrimSpace(*personasURL) == "" {
		*personasURL = "http://127.0.0.1:8091"
	}

	manifestPath := filepath.Join(
		*artifactsDir,
		sanitizeArtifactSegment(*runID),
		sanitizeArtifactSegment(*persona)+"_replay.json",
	)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read replay manifest %s: %w", manifestPath, err)
	}

	var manifest map[string]any
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf("parse replay manifest: %w", err)
	}
	if manifest == nil {
		return fmt.Errorf("invalid replay manifest %s: expected JSON object, got null", manifestPath)
	}

	targetURL := strings.TrimSpace(*targetOverride)
	if targetURL == "" {
		if tu, ok := manifest["target_url"].(string); ok && tu != "" {
			targetURL = tu
		} else {
			targetURL = "http://demo-target:3000"
		}
	}
	targetURL = strings.TrimRight(targetURL, "/")
	parsedTarget, err := url.Parse(targetURL)
	if err != nil || (parsedTarget.Scheme != "http" && parsedTarget.Scheme != "https") || parsedTarget.Host == "" {
		return fmt.Errorf("invalid target URL %q", targetURL)
	}

	exp := extractReplayExpectations(manifest)
	schemaVersion := stringField(manifest, "schema_version")
	if schemaVersion == "" {
		schemaVersion = "1.0"
	}

	client := &http.Client{Timeout: 120 * time.Second}
	endpoint := strings.TrimRight(*personasURL, "/") + "/run"
	baseUnix := time.Now().UTC().Unix()

	var (
		lastParsed      models.PersonasRunnerResponse
		lastReplayRunID string
		perIteration    = make([]map[string]any, 0, *iterations)
		reproducedCount = 0
		exactFPMatches  = 0
		behavioralHits  = 0
		actionHits      = 0
		envHits         = 0
	)

	for i := 1; i <= *iterations; i++ {
		if *restoreChaos {
			// Always reset chaos flags first so partial/clean manifests do not inherit stale flags
			if err := doTargetJSONRequest(client, http.MethodPost, targetURL+"/api/chaos/reset", nil); err != nil {
				return fmt.Errorf("reset target chaos flags: %w", err)
			}
			if err := doTargetJSONRequest(client, http.MethodPost, targetURL+"/api/reset-data", nil); err != nil {
				return fmt.Errorf("reset target test data: %w", err)
			}
			if initState, ok := manifest["initial_test_state"].(map[string]any); ok {
				if chaosFlags, ok := initState["chaos_flags"].(map[string]any); ok && len(chaosFlags) > 0 {
					cBytes, err := json.Marshal(chaosFlags)
					if err != nil {
						return fmt.Errorf("marshal chaos_flags: %w", err)
					}
					if err := doTargetJSONRequest(client, http.MethodPut, targetURL+"/api/chaos/flags", cBytes); err != nil {
						return fmt.Errorf("restore chaos flags: %w", err)
					}
				}
			}
		}

		envMatch := checkEnvironmentMatch(client, targetURL, manifest)

		var iterRunID string
		if *iterations == 1 {
			iterRunID = fmt.Sprintf("replay-%s-%d", sanitizeArtifactSegment(*runID), baseUnix)
		} else {
			iterRunID = fmt.Sprintf("replay-%s-%d-%d", sanitizeArtifactSegment(*runID), baseUnix, i)
		}

		reqBody := map[string]any{
			"run_id":          iterRunID,
			"target_url":      targetURL,
			"personas":        []string{*persona},
			"artifacts_dir":   *artifactsDir,
			"seed":            manifest["random_seed"],
			"record_replay":   true,
			"replay_manifest": manifest,
		}
		if envMap, ok := manifest["environment"].(map[string]any); ok {
			if modeVal, ok := envMap["mode"].(string); ok && modeVal != "" {
				reqBody["mode"] = modeVal
			}
		}
		if tp, ok := manifest["traceparent"].(string); ok && tp != "" {
			reqBody["traceparent"] = tp
		}

		payloadBytes, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}

		runnerReq, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payloadBytes))
		if err != nil {
			return fmt.Errorf("build personas runner request: %w", err)
		}
		runnerReq.Header.Set("Content-Type", "application/json")
		if strings.TrimSpace(*runnerAPIKey) != "" {
			runnerReq.Header.Set("X-API-Key", strings.TrimSpace(*runnerAPIKey))
		}
		resp, err := client.Do(runnerReq)
		if err != nil {
			return fmt.Errorf("call personas runner %s: %w", endpoint, err)
		}
		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if readErr != nil {
			return readErr
		}
		if resp.StatusCode >= 300 {
			return fmt.Errorf("personas runner returned HTTP %d: %s", resp.StatusCode, string(respBytes))
		}

		var parsed models.PersonasRunnerResponse
		if err := json.Unmarshal(respBytes, &parsed); err != nil {
			return fmt.Errorf("parse replay response: %w", err)
		}
		if err := triage.ValidatePersonasReportForRun(parsed, iterRunID, targetURL, []string{*persona}); err != nil {
			return fmt.Errorf("invalid replay response from personas runner: %w", err)
		}

		lastParsed = parsed
		lastReplayRunID = iterRunID

		actualFPSet := make(map[string]bool)
		actualFPs := make([]string, 0)
		actualCatSet := make(map[string]bool)
		var actualActions []string
		for _, res := range parsed.Results {
			if len(actualActions) == 0 && (res.Persona == *persona || len(parsed.Results) == 1) {
				actualActions = make([]string, 0, len(res.Steps))
				for _, st := range res.Steps {
					if st.StepName != "" {
						actualActions = append(actualActions, st.StepName)
					}
				}
			}
			for _, d := range res.Defects {
				fp := d.Fingerprint
				if fp == "" {
					fp = triage.ComputeFingerprint(d)
				}
				if !actualFPSet[fp] {
					actualFPSet[fp] = true
					actualFPs = append(actualFPs, fp)
				}
				if cat := strings.ToLower(strings.TrimSpace(d.Category)); cat != "" {
					actualCatSet[cat] = true
				}
			}
		}
		sort.Strings(actualFPs)

		missingFPs := make([]string, 0)
		for _, efp := range exp.ExpectedFingerprints {
			if !actualFPSet[efp] {
				missingFPs = append(missingFPs, efp)
			}
		}

		exactFPMatch := false
		if len(exp.ExpectedFingerprints) > 0 {
			exactFPMatch = len(missingFPs) == 0
		} else {
			exactFPMatch = len(actualFPSet) == 0 && parsed.Status == exp.ExpectedStatus
		}

		behavioralMatch := true
		if len(exp.ExpectedCategories) > 0 {
			for _, ec := range exp.ExpectedCategories {
				if !actualCatSet[ec] {
					behavioralMatch = false
					break
				}
			}
		} else {
			behavioralMatch = parsed.Status == exp.ExpectedStatus
		}

		actionMatch := true
		if len(exp.ExpectedActions) > 0 {
			actionMatch = slices.Equal(actualActions, exp.ExpectedActions)
		}

		reproduced := behavioralMatch
		if exp.HasExpectedDefectsField {
			reproduced = exactFPMatch
		}

		if reproduced {
			reproducedCount++
		}
		if exactFPMatch {
			exactFPMatches++
		}
		if behavioralMatch {
			behavioralHits++
		}
		if actionMatch {
			actionHits++
		}
		if envMatch {
			envHits++
		}

		perIteration = append(perIteration, map[string]any{
			"iteration":               i,
			"replay_run_id":           iterRunID,
			"status":                  parsed.Status,
			"trace_id":                parsed.TraceID,
			"duration_ms":             parsed.DurationMs,
			"exact_fingerprint_match": exactFPMatch,
			"behavioral_match":        behavioralMatch,
			"action_sequence_match":   actionMatch,
			"environment_match":       envMatch,
			"reproduced":              reproduced,
			"actual_fingerprints":     actualFPs,
			"missing_fingerprints":    missingFPs,
		})
	}

	summary := map[string]any{
		"schema_version":    schemaVersion,
		"original_run_id":   *runID,
		"replay_run_id":     lastReplayRunID,
		"persona":           *persona,
		"manifest_path":     manifestPath,
		"original_trace_id": manifest["trace_id"],
		"random_seed":       manifest["random_seed"],
		"replay_status":     lastParsed.Status,
		"replay_trace_id":   lastParsed.TraceID,
		"results":           lastParsed.Results,
	}

	totalFloat := float64(*iterations)
	replaySuccessRate := math.Round((float64(reproducedCount)/totalFloat)*10000) / 10000
	exactFPRate := math.Round((float64(exactFPMatches)/totalFloat)*10000) / 10000
	behavioralRate := math.Round((float64(behavioralHits)/totalFloat)*10000) / 10000
	actionRate := math.Round((float64(actionHits)/totalFloat)*10000) / 10000
	envRate := math.Round((float64(envHits)/totalFloat)*10000) / 10000

	if *verify || *iterations > 1 {
		summary["verification"] = map[string]any{
			"iterations":                *iterations,
			"has_expected_fingerprints": exp.HasExpectedDefectsField,
			"expected_fingerprints":     exp.ExpectedFingerprints,
			"expected_categories":       exp.ExpectedCategories,
			"reproduced_count":          reproducedCount,
			"exact_fingerprint_matches": exactFPMatches,
			"behavioral_matches":        behavioralHits,
			"action_sequence_matches":   actionHits,
			"environment_matches":       envHits,
			"replay_success_rate":       replaySuccessRate,
			"exact_fingerprint_rate":    exactFPRate,
			"behavioral_match_rate":     behavioralRate,
			"action_sequence_rate":      actionRate,
			"environment_match_rate":    envRate,
			"min_success_rate":          *minSuccessRate,
			"verified":                  replaySuccessRate >= *minSuccessRate,
			"per_iteration":             perIteration,
		}
	}

	out, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Println(string(out))

	if *verify && replaySuccessRate < *minSuccessRate {
		return fmt.Errorf(
			"replay verification failed: replay_success_rate=%.4f < min_success_rate=%.4f (%d/%d reproduced)",
			replaySuccessRate, *minSuccessRate, reproducedCount, *iterations,
		)
	}
	return nil
}
