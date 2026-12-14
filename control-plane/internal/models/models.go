package models

import "time"

type RunMode string

const (
	ModeFull   RunMode = "full"
	ModeCanary RunMode = "canary"
	ModePRGate RunMode = "pr_gate"
)

type StepResult struct {
	Persona     string `json:"persona"`
	StepName    string `json:"step_name"`
	Status      string `json:"status"` // passed | failed
	DurationMs  int64  `json:"duration_ms"`
	Endpoint    string `json:"endpoint,omitempty"`
	Selector    string `json:"selector,omitempty"`
	TraceID     string `json:"trace_id,omitempty"`
	Traceparent string `json:"traceparent,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

type DefectFinding struct {
	ID              string         `json:"id,omitempty"`
	RunID           string         `json:"run_id,omitempty"`
	Fingerprint     string         `json:"fingerprint"`
	Code            string         `json:"code,omitempty"`
	Persona         string         `json:"persona"`
	Category        string         `json:"category"`
	Severity        string         `json:"severity"` // critical | high | medium | low
	Title           string         `json:"title"`
	Description     string         `json:"description"`
	Endpoint        string         `json:"endpoint"`
	Selector        string         `json:"selector"`
	StackTrace      string         `json:"stack_trace"`
	Evidence        map[string]any `json:"evidence,omitempty"`
	TraceID         string         `json:"trace_id"`
	Traceparent     string         `json:"traceparent"`
	ReproCurl       string         `json:"repro_curl"`
	ReproPlaywright string         `json:"repro_playwright"`
	ScreenshotPath  string         `json:"screenshot_path,omitempty"`
	TraceZipPath    string         `json:"trace_zip_path,omitempty"`
	HarPath         string         `json:"har_path,omitempty"`
	ConsoleLogPath  string         `json:"console_log_path,omitempty"`
	Occurrences     int            `json:"occurrences"`
	IsNewRegression bool           `json:"is_new_regression"`
	FirstSeenAt     time.Time      `json:"first_seen_at"`
	LastSeenAt      time.Time      `json:"last_seen_at"`
}

type WebVitals struct {
	LCPMs       float64 `json:"lcp_ms"`
	CLS         float64 `json:"cls"`
	INPMs       float64 `json:"inp_ms"`
	LCPObserved bool    `json:"lcp_observed,omitempty"`
	CLSObserved bool    `json:"cls_observed,omitempty"`
	INPObserved bool    `json:"inp_observed,omitempty"`
}

type PersonaRunResult struct {
	Persona        string          `json:"persona"`
	Status         string          `json:"status"`
	DurationMs     int64           `json:"duration_ms"`
	TraceID        string          `json:"trace_id"`
	Traceparent    string          `json:"traceparent"`
	Steps          []StepResult    `json:"steps"`
	Defects        []DefectFinding `json:"defects"`
	Vitals         WebVitals       `json:"vitals"`
	ConsoleErrors  int             `json:"console_errors"`
	BrokenAssets   int             `json:"broken_assets"`
	TraceZipPath   string          `json:"trace_zip_path,omitempty"`
	HarPath        string          `json:"har_path,omitempty"`
	ScreenshotPath string          `json:"screenshot_path,omitempty"`
	ConsoleLogPath string          `json:"console_log_path,omitempty"`
	ReplayPath     string          `json:"replay_path,omitempty"`
}

type PersonasRunnerResponse struct {
	RunID      string             `json:"run_id"`
	TargetURL  string             `json:"target_url"`
	Status     string             `json:"status"`
	DurationMs int64              `json:"duration_ms"`
	TraceID    string             `json:"trace_id"`
	Results    []PersonaRunResult `json:"results"`
}

type APISuiteResponse struct {
	RunID            string          `json:"run_id"`
	TargetURL        string          `json:"target_url"`
	Status           string          `json:"status"`
	DurationMs       int64           `json:"duration_ms"`
	TraceID          string          `json:"trace_id"`
	Traceparent      string          `json:"traceparent"`
	SchemaDriftCount int             `json:"schema_drift_count"`
	Steps            []StepResult    `json:"steps"`
	Defects          []DefectFinding `json:"defects"`
}

type BaselineMetric struct {
	Key              string    `json:"key"` // e.g., persona:subway-tunnel or suite:api-fuzzer
	Branch           string    `json:"branch"`
	SourceRunID      string    `json:"source_run_id"`
	P95LatencyMs     float64   `json:"p95_latency_ms"`
	LCPMs            float64   `json:"lcp_ms"`
	CLS              float64   `json:"cls"`
	INPMs            float64   `json:"inp_ms"`
	ConsoleErrors    int       `json:"console_errors"`
	A11yCriticalHigh int       `json:"a11y_critical_high"`
	SchemaDriftCount int       `json:"schema_drift_count"`
	KnownFingerprints []string `json:"known_fingerprints"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type MetricDiff struct {
	Subject         string  `json:"subject"`
	Metric          string  `json:"metric"`
	BaselineValue   float64 `json:"baseline_value"`
	CurrentValue    float64 `json:"current_value"`
	DeltaPercent    float64 `json:"delta_percent"`
	ThresholdRule   string  `json:"threshold_rule"`
	Regressed       bool    `json:"regressed"`
}

type QATestPlanItem struct {
	Area        string `json:"area"`
	Priority    string `json:"priority"`
	Scenario    string `json:"scenario"`
	Endpoint    string `json:"endpoint"`
	Verification string `json:"verification"`
}

type GateReport struct {
	Passed             bool             `json:"passed"`
	Reasons            []string         `json:"reasons"`
	NewDefectsCount    int              `json:"new_defects_count"`
	SchemaDriftCount   int              `json:"schema_drift_count"`
	NewA11yCritical    int              `json:"new_a11y_critical"`
	Diffs              []MetricDiff     `json:"diffs"`
	TestPlan           []QATestPlanItem `json:"test_plan"`
}

type RunRecord struct {
	ID              string             `json:"id"`
	Branch          string             `json:"branch"`
	Mode            RunMode            `json:"mode"`
	TargetURL       string             `json:"target_url"`
	Status          string             `json:"status"` // running | passed | failed
	GatePassed      bool               `json:"gate_passed"`
	TraceID         string             `json:"trace_id"`
	Traceparent     string             `json:"traceparent"`
	DurationMs      int64              `json:"duration_ms"`
	P95LatencyMs    float64            `json:"p95_latency_ms"`
	LCPMs           float64            `json:"lcp_ms"`
	CLS             float64            `json:"cls"`
	INPMs           float64            `json:"inp_ms"`
	ConsoleErrors   int                `json:"console_errors"`
	SchemaDrift     int                `json:"schema_drift"`
	PersonaResults  []PersonaRunResult `json:"persona_results"`
	APIResult       *APISuiteResponse  `json:"api_result,omitempty"`
	Defects         []DefectFinding    `json:"defects"`
	GateReport      GateReport         `json:"gate_report"`
	CreatedAt       time.Time          `json:"created_at"`
	CompletedAt     *time.Time         `json:"completed_at,omitempty"`
}

type CanaryStatus struct {
	Enabled             bool       `json:"enabled"`
	IntervalSeconds     int        `json:"interval_seconds"`
	FailureThreshold    int        `json:"failure_threshold"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	Healthy             bool       `json:"healthy"`
	LastRunID           string     `json:"last_run_id,omitempty"`
	LastTraceID         string     `json:"last_trace_id,omitempty"`
	LastMessage         string     `json:"last_message,omitempty"`
	LastProbeAt         *time.Time `json:"last_probe_at,omitempty"`
	TotalProbes         int        `json:"total_probes"`
}

type RemediationEvent struct {
	ID        string    `json:"id"`
	Trigger   string    `json:"trigger"`
	Action    string    `json:"action"`
	Outcome   string    `json:"outcome"`
	Detail    string    `json:"detail"`
	TraceID   string    `json:"trace_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type ChaosFlags struct {
	IdempotencyBroken         bool `json:"idempotency_broken"`
	RaceCondition             bool `json:"race_condition"`
	IDORBypass                bool `json:"idor_bypass"`
	A11yBreaks                bool `json:"a11y_breaks"`
	LayoutShiftAndBrokenAsset bool `json:"layout_shift_and_broken_assets"`
	SlowQueries               bool `json:"slow_queries"`
	SchemaDrift               bool `json:"schema_drift"`
	Intermittent500           bool `json:"intermittent_500"`
	XSSAndCSRFBypass          bool `json:"xss_and_csrf_bypass"`
}

type CircuitBreakerRecord struct {
	Target              string      `json:"target"`
	State               string      `json:"state"` // closed | open | half_open
	FailureTimestamps   []time.Time `json:"failure_timestamps"`
	ConsecutiveFailures int         `json:"consecutive_failures"`
	TotalRemediations   int         `json:"total_remediations"`
	TotalBlocked        int         `json:"total_blocked"`
	OpenedAt            *time.Time  `json:"opened_at,omitempty"`
	HalfOpenSince       *time.Time  `json:"half_open_since,omitempty"`
	LastOutcome         string      `json:"last_outcome,omitempty"`
	LastUpdatedAt       time.Time   `json:"last_updated_at"`
}
