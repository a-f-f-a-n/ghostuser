package remediation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ghostuser/control-plane/internal/canary"
)

var (
	containerNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	imageRefPattern      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/@:-]{0,255}$`)
)

func ValidateContainerName(name string) error {
	if !containerNamePattern.MatchString(name) {
		return fmt.Errorf("invalid docker container or network name %q", name)
	}
	return nil
}

func ValidateImageRef(ref string) error {
	if !imageRefPattern.MatchString(ref) {
		return fmt.Errorf("invalid docker image reference %q", ref)
	}
	return nil
}

type Options struct {
	ControlPlaneURL   string
	TargetURL         string
	Target            string
	TargetContainer   string
	FailureThreshold  int
	WebhookURL        string
	WebhookSecret     string
	APIKey            string
	RollbackImage     string
	BindAddr          string
	OTLPEndpoint      string
	DiagnosticsScript string
	StateFile         string
	Policy            Policy
	DryRun            bool
	Force             bool
	ResetDemoChaos    bool
	VerifyAttempts    int
	VerifyDelay       time.Duration
	HealthTimeout     time.Duration
}

func (o Options) withDefaults() Options {
	if o.ControlPlaneURL == "" {
		o.ControlPlaneURL = "http://127.0.0.1:8080"
	}
	o.ControlPlaneURL = strings.TrimRight(o.ControlPlaneURL, "/")
	if o.TargetURL == "" {
		o.TargetURL = "http://127.0.0.1:3000"
	}
	o.TargetURL = strings.TrimRight(o.TargetURL, "/")
	if o.Target == "" {
		o.Target = "demo-target"
	}
	if o.TargetContainer == "" {
		o.TargetContainer = "ghostuser-demo-target-1"
	}
	if o.FailureThreshold <= 0 {
		o.FailureThreshold = 3
	}
	if o.WebhookURL == "" {
		o.WebhookURL = o.ControlPlaneURL + "/api/v1/webhook/test-receiver"
	}
	if o.BindAddr == "" {
		o.BindAddr = "127.0.0.1"
	}
	if o.OTLPEndpoint == "" {
		o.OTLPEndpoint = "http://otel-collector:4318"
	}
	if o.Policy == (Policy{}) {
		o.Policy = DefaultPolicy()
	}
	if o.VerifyAttempts <= 0 {
		o.VerifyAttempts = 2
	}
	if o.VerifyDelay <= 0 {
		o.VerifyDelay = 2 * time.Second
	}
	if o.HealthTimeout <= 0 {
		o.HealthTimeout = 30 * time.Second
	}
	return o
}

func sameOrigin(a, b string) bool {
	ua, errA := url.Parse(strings.TrimSpace(a))
	ub, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil || ua.Scheme == "" || ub.Scheme == "" || ua.Host == "" || ub.Host == "" {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

func newDefaultHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			if len(via) > 0 && !sameOrigin(req.URL.String(), via[0].URL.String()) {
				req.Header.Del("X-API-Key")
				req.Header.Del("Authorization")
			}
			return nil
		},
	}
}

type Result struct {
	Outcome             string      `json:"outcome"`
	Action              string      `json:"action,omitempty"`
	ConsecutiveFailures int         `json:"consecutive_failures"`
	TraceID             string      `json:"trace_id,omitempty"`
	BundleDir           string      `json:"bundle_dir,omitempty"`
	Breaker             *StatusView `json:"breaker,omitempty"`
}

type ExecFunc func(ctx context.Context, name string, args ...string) ([]byte, error)
type DiagnosticsFunc func(ctx context.Context, opts Options) (string, error)
type SleepFunc func(ctx context.Context, d time.Duration) error

type Remediator struct {
	Opts               Options
	HTTPClient         *http.Client
	ExecCmd            ExecFunc
	CaptureDiagnostics DiagnosticsFunc
	Sleep              SleepFunc
	Out                io.Writer
	ErrOut             io.Writer
}

func NewRemediator(opts Options) *Remediator {
	opts = opts.withDefaults()
	r := &Remediator{
		Opts:       opts,
		HTTPClient: newDefaultHTTPClient(240 * time.Second),
		ExecCmd:    defaultExecCmd,
		Sleep:      defaultSleep,
		Out:        os.Stdout,
		ErrOut:     os.Stderr,
	}
	r.CaptureDiagnostics = r.defaultCaptureDiagnostics
	return r
}

func (r *Remediator) normalize() Options {
	opts := r.Opts.withDefaults()
	if r.HTTPClient == nil {
		r.HTTPClient = newDefaultHTTPClient(240 * time.Second)
	}
	if r.ExecCmd == nil {
		r.ExecCmd = defaultExecCmd
	}
	if r.CaptureDiagnostics == nil {
		r.CaptureDiagnostics = r.defaultCaptureDiagnostics
	}
	if r.Sleep == nil {
		r.Sleep = defaultSleep
	}
	if r.Out == nil {
		r.Out = os.Stdout
	}
	if r.ErrOut == nil {
		r.ErrOut = os.Stderr
	}
	return opts
}

func defaultExecCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (r *Remediator) defaultCaptureDiagnostics(ctx context.Context, opts Options) (string, error) {
	script := opts.DiagnosticsScript
	if script == "" {
		script = "./runbooks/capture_diagnostics.sh"
	}
	if _, err := os.Stat(script); err != nil {
		return "", fmt.Errorf("diagnostics script %q unavailable: %w", script, err)
	}
	cmd := exec.CommandContext(ctx, "bash", script)
	env := append(
		os.Environ(),
		"CONTROL_PLANE_URL="+opts.ControlPlaneURL,
		"TARGET_URL="+opts.TargetURL,
		"TARGET_CONTAINER="+opts.TargetContainer,
	)
	if opts.APIKey != "" {
		env = append(env, "CONTROL_PLANE_API_KEY="+opts.APIKey)
	}
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("capture_diagnostics.sh failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed != "" {
			return trimmed, nil
		}
	}
	return "", nil
}

func (r *Remediator) doJSON(ctx context.Context, method, rawURL string, payload any, out any) (int, []byte, error) {
	opts := r.normalize()
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if opts.APIKey != "" && sameOrigin(rawURL, opts.ControlPlaneURL) {
		req.Header.Set("X-API-Key", opts.APIKey)
	}
	resp, err := r.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if out != nil && len(bytes.TrimSpace(respBody)) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return resp.StatusCode, respBody, fmt.Errorf("decode response from %s: %w", rawURL, err)
		}
	}
	return resp.StatusCode, respBody, nil
}

func policyQueryParams(opts Options) url.Values {
	q := url.Values{}
	q.Set("target", opts.Target)
	q.Set("max_failures", strconv.Itoa(opts.Policy.MaxFailures))
	q.Set("window_seconds", strconv.FormatFloat(opts.Policy.Window.Seconds(), 'f', -1, 64))
	q.Set("cooldown_seconds", strconv.FormatFloat(opts.Policy.Cooldown.Seconds(), 'f', -1, 64))
	return q
}

func (r *Remediator) GetBreakerStatus(ctx context.Context) (StatusView, error) {
	opts := r.normalize()
	if err := ValidatePolicy(opts.Policy); err != nil {
		return StatusView{}, err
	}
	if opts.StateFile != "" {
		return NewCircuitBreaker(NewFileBackend(opts.StateFile)).Status(ctx, opts.Target, opts.Policy)
	}
	q := policyQueryParams(opts)
	u := fmt.Sprintf("%s/api/v1/remediations/circuit-breaker?%s", opts.ControlPlaneURL, q.Encode())
	var view StatusView
	status, raw, err := r.doJSON(ctx, http.MethodGet, u, nil, &view)
	if err != nil {
		return StatusView{}, err
	}
	if status < 200 || status >= 300 {
		return StatusView{}, fmt.Errorf("GET %s returned HTTP %d: %s", u, status, strings.TrimSpace(string(raw)))
	}
	return view, nil
}

func (r *Remediator) ResetBreaker(ctx context.Context) (StatusView, error) {
	opts := r.normalize()
	if err := ValidatePolicy(opts.Policy); err != nil {
		return StatusView{}, err
	}
	if opts.StateFile != "" {
		return NewCircuitBreaker(NewFileBackend(opts.StateFile)).Reset(ctx, opts.Target, opts.Policy)
	}
	u := opts.ControlPlaneURL + "/api/v1/remediations/circuit-breaker/reset"
	reqBody := map[string]any{
		"target":           opts.Target,
		"max_failures":     opts.Policy.MaxFailures,
		"window_seconds":   opts.Policy.Window.Seconds(),
		"cooldown_seconds": opts.Policy.Cooldown.Seconds(),
	}
	var view StatusView
	status, raw, err := r.doJSON(ctx, http.MethodPost, u, reqBody, &view)
	if err != nil {
		return StatusView{}, err
	}
	if status < 200 || status >= 300 {
		return StatusView{}, fmt.Errorf("POST %s returned HTTP %d: %s", u, status, strings.TrimSpace(string(raw)))
	}
	return view, nil
}

func (r *Remediator) checkBreaker(ctx context.Context, opts Options) (bool, StatusView, error) {
	if opts.StateFile != "" {
		return NewCircuitBreaker(NewFileBackend(opts.StateFile)).Check(ctx, opts.Target, opts.Policy)
	}
	u := opts.ControlPlaneURL + "/api/v1/remediations/circuit-breaker/check"
	reqBody := map[string]any{
		"target":           opts.Target,
		"max_failures":     opts.Policy.MaxFailures,
		"window_seconds":   opts.Policy.Window.Seconds(),
		"cooldown_seconds": opts.Policy.Cooldown.Seconds(),
	}
	var view StatusView
	status, raw, err := r.doJSON(ctx, http.MethodPost, u, reqBody, &view)
	if err != nil {
		return false, StatusView{}, err
	}
	if status == http.StatusOK {
		return true, view, nil
	}
	if status == http.StatusTooManyRequests {
		return false, view, nil
	}
	return false, StatusView{}, fmt.Errorf("POST %s returned HTTP %d: %s", u, status, strings.TrimSpace(string(raw)))
}

func (r *Remediator) recordBreaker(ctx context.Context, opts Options, outcome string) (StatusView, error) {
	if opts.StateFile != "" {
		return NewCircuitBreaker(NewFileBackend(opts.StateFile)).Record(ctx, opts.Target, outcome, opts.Policy)
	}
	u := opts.ControlPlaneURL + "/api/v1/remediations/circuit-breaker/record"
	reqBody := map[string]any{
		"target":           opts.Target,
		"outcome":          outcome,
		"max_failures":     opts.Policy.MaxFailures,
		"window_seconds":   opts.Policy.Window.Seconds(),
		"cooldown_seconds": opts.Policy.Cooldown.Seconds(),
	}
	var view StatusView
	status, raw, err := r.doJSON(ctx, http.MethodPost, u, reqBody, &view)
	if err != nil {
		return StatusView{}, err
	}
	if status < 200 || status >= 300 {
		return StatusView{}, fmt.Errorf("POST %s returned HTTP %d: %s", u, status, strings.TrimSpace(string(raw)))
	}
	return view, nil
}

func (r *Remediator) sendSignedAlert(ctx context.Context, opts Options, event, severity, summary, traceID string, failures int, bundle string) error {
	payload := map[string]any{
		"event":                event,
		"severity":             severity,
		"summary":              summary,
		"trace_id":             traceID,
		"consecutive_failures": failures,
		"diagnostics_bundle":   bundle,
		"timestamp":            time.Now().UTC().Format(time.RFC3339),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var sig string
	if strings.TrimSpace(opts.WebhookSecret) == "" {
		if !opts.DryRun {
			return fmt.Errorf("WEBHOOK_SECRET is required to send signed webhook alerts")
		}
		sig = "sha256=<unset-webhook-secret-dry-run>"
	} else {
		sig = canary.SignPayload(raw, opts.WebhookSecret)
	}
	if opts.DryRun {
		dryOut, _ := json.Marshal(map[string]any{
			"dry_run":   true,
			"signature": sig,
			"payload":   payload,
		})
		fmt.Fprintln(r.Out, string(dryOut))
		return nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, opts.WebhookURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GhostUser-Signature", sig)
	resp, err := r.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (r *Remediator) postRemediationEvent(ctx context.Context, opts Options, trigger, action, outcome, detail, traceID string) error {
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	body := map[string]any{
		"trigger":  trigger,
		"action":   action,
		"outcome":  outcome,
		"detail":   detail,
		"trace_id": traceID,
	}
	status, raw, err := r.doJSON(reqCtx, http.MethodPost, opts.ControlPlaneURL+"/api/v1/remediations", body, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("POST /api/v1/remediations returned HTTP %d: %s", status, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (r *Remediator) rollbackContainer(ctx context.Context, opts Options) error {
	if err := ValidateContainerName(opts.TargetContainer); err != nil {
		return err
	}
	if err := ValidateImageRef(opts.RollbackImage); err != nil {
		return err
	}
	if opts.BindAddr != "" && net.ParseIP(opts.BindAddr) == nil {
		return fmt.Errorf("invalid bind IP address %q", opts.BindAddr)
	}
	if _, err := r.ExecCmd(ctx, "docker", "image", "inspect", opts.RollbackImage); err != nil {
		if out, pullErr := r.ExecCmd(ctx, "docker", "pull", opts.RollbackImage); pullErr != nil {
			return fmt.Errorf("docker pull %s failed: %w (%s)", opts.RollbackImage, pullErr, strings.TrimSpace(string(out)))
		}
	}

	var firstNet string
	var extraNets []string
	containerExists := false
	if _, inspectErr := r.ExecCmd(ctx, "docker", "container", "inspect", opts.TargetContainer); inspectErr == nil {
		containerExists = true
		if netOut, err := r.ExecCmd(
			ctx,
			"docker", "inspect",
			"-f", `{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{"\n"}}{{end}}`,
			opts.TargetContainer,
		); err == nil {
			for _, line := range strings.Split(string(netOut), "\n") {
				netName := strings.TrimSpace(line)
				if netName == "" {
					continue
				}
				if err := ValidateContainerName(netName); err != nil {
					return err
				}
				if firstNet == "" {
					firstNet = netName
				} else {
					extraNets = append(extraNets, netName)
				}
			}
		}
	}

	backupName := ""
	if containerExists {
		candidateBackup := fmt.Sprintf("%s-rollback-bak-%d", opts.TargetContainer, time.Now().UTC().Unix())
		if out, err := r.ExecCmd(ctx, "docker", "stop", opts.TargetContainer); err != nil {
			return fmt.Errorf("docker stop %s failed: %w (%s)", opts.TargetContainer, err, strings.TrimSpace(string(out)))
		}
		if out, err := r.ExecCmd(ctx, "docker", "rename", opts.TargetContainer, candidateBackup); err != nil {
			_, _ = r.ExecCmd(ctx, "docker", "start", opts.TargetContainer)
			return fmt.Errorf("docker rename %s to backup failed: %w (%s)", opts.TargetContainer, err, strings.TrimSpace(string(out)))
		}
		backupName = candidateBackup
	}

	portSpec := net.JoinHostPort(opts.BindAddr, "3000") + ":3000"
	runArgs := []string{
		"run", "-d",
		"--name", opts.TargetContainer,
		"--restart", "unless-stopped",
		"-p", portSpec,
		"-e", "PORT=3000",
		"-e", "OTEL_SERVICE_NAME=demo-target",
		"-e", "OTEL_EXPORTER_OTLP_ENDPOINT=" + opts.OTLPEndpoint,
	}
	if firstNet != "" {
		runArgs = append(runArgs, "--network", firstNet)
		if firstNet != "bridge" && firstNet != "host" && firstNet != "none" {
			runArgs = append(runArgs, "--network-alias", "demo-target")
		}
	}
	runArgs = append(runArgs, opts.RollbackImage)

	if out, err := r.ExecCmd(ctx, "docker", runArgs...); err != nil {
		if backupName != "" {
			_, _ = r.ExecCmd(ctx, "docker", "rename", backupName, opts.TargetContainer)
			_, _ = r.ExecCmd(ctx, "docker", "start", opts.TargetContainer)
		}
		return fmt.Errorf("docker run rollback failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	for _, netName := range extraNets {
		_, _ = r.ExecCmd(ctx, "docker", "network", "connect", netName, opts.TargetContainer)
	}
	if backupName != "" {
		_, _ = r.ExecCmd(ctx, "docker", "rm", backupName)
	}
	return nil
}

func (r *Remediator) waitTargetHealthy(ctx context.Context, opts Options) {
	maxWait := int(opts.HealthTimeout / time.Second)
	if maxWait < 1 {
		maxWait = 1
	}
	healthURL := opts.TargetURL + "/api/health"
	for i := 0; i < maxWait; i++ {
		reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		status, _, err := r.doJSON(reqCtx, http.MethodGet, healthURL, nil, nil)
		cancel()
		if err == nil && status >= 200 && status < 300 {
			return
		}
		if err := r.Sleep(ctx, time.Second); err != nil {
			return
		}
	}
}

func (r *Remediator) VerifyRecovery(ctx context.Context) (bool, error) {
	opts := r.normalize()
	probeURL := opts.ControlPlaneURL + "/api/v1/canary/probe"
	var lastErr error

	for attempt := 1; attempt <= opts.VerifyAttempts; attempt++ {
		var payload struct {
			Run struct {
				Status     string `json:"status"`
				GatePassed *bool  `json:"gate_passed"`
			} `json:"run"`
			Status     string `json:"status"`
			GatePassed *bool  `json:"gate_passed"`
			Canary     struct {
				Healthy *bool `json:"healthy"`
			} `json:"canary"`
		}
		status, raw, err := r.doJSON(ctx, http.MethodPost, probeURL, map[string]any{}, &payload)
		if err == nil && status >= 200 && status < 300 {
			runStatus := payload.Run.Status
			if runStatus == "" {
				runStatus = payload.Status
			}
			gatePassed := true
			if payload.Run.GatePassed != nil {
				gatePassed = *payload.Run.GatePassed
			} else if payload.GatePassed != nil {
				gatePassed = *payload.GatePassed
			}
			canaryHealthy := true
			if payload.Canary.Healthy != nil {
				canaryHealthy = *payload.Canary.Healthy
			}
			if runStatus == "passed" && gatePassed && canaryHealthy {
				return true, nil
			}
			lastErr = fmt.Errorf("probe attempt %d unhealthy (status=%q gate_passed=%v canary_healthy=%v)", attempt, runStatus, gatePassed, canaryHealthy)
		} else if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("probe returned HTTP %d: %s", status, strings.TrimSpace(string(raw)))
		}

		if attempt < opts.VerifyAttempts {
			if sleepErr := r.Sleep(ctx, opts.VerifyDelay); sleepErr != nil {
				return false, sleepErr
			}
		}
	}
	return false, lastErr
}

func (r *Remediator) Run(ctx context.Context) (Result, error) {
	opts := r.normalize()
	if err := ValidatePolicy(opts.Policy); err != nil {
		return Result{}, err
	}
	if err := ValidateContainerName(opts.TargetContainer); err != nil {
		return Result{}, err
	}
	if opts.RollbackImage != "" {
		if err := ValidateImageRef(opts.RollbackImage); err != nil {
			return Result{}, err
		}
	}
	if opts.BindAddr != "" && net.ParseIP(opts.BindAddr) == nil {
		return Result{}, fmt.Errorf("invalid bind IP address %q", opts.BindAddr)
	}

	fmt.Fprintf(r.Out, "[remediate] Checking canary status at %s/api/v1/canary/status\n", opts.ControlPlaneURL)
	consecutive := opts.FailureThreshold
	traceID := "dry-run-trace-0000"

	if !opts.DryRun {
		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		var canaryStatus struct {
			ConsecutiveFailures int    `json:"consecutive_failures"`
			LastTraceID         string `json:"last_trace_id"`
		}
		status, raw, err := r.doJSON(reqCtx, http.MethodGet, opts.ControlPlaneURL+"/api/v1/canary/status", nil, &canaryStatus)
		cancel()
		if err != nil {
			return Result{}, fmt.Errorf("fetch canary status: %w", err)
		}
		if status < 200 || status >= 300 {
			return Result{}, fmt.Errorf("GET /api/v1/canary/status returned HTTP %d: %s", status, strings.TrimSpace(string(raw)))
		}
		consecutive = canaryStatus.ConsecutiveFailures
		traceID = canaryStatus.LastTraceID
	}

	if consecutive < opts.FailureThreshold {
		fmt.Fprintf(r.Out, "[remediate] Consecutive failures (%d) < threshold (%d); no remediation required.\n", consecutive, opts.FailureThreshold)
		return Result{
			Outcome:             "noop",
			ConsecutiveFailures: consecutive,
			TraceID:             traceID,
		}, nil
	}

	if opts.DryRun {
		view, err := r.GetBreakerStatus(ctx)
		if err != nil {
			if opts.StateFile != "" {
				return Result{}, err
			}
			now := time.Now().UTC()
			view = formatView(defaultRecord(opts.Target, now), true, 0, opts.Policy)
			fmt.Fprintf(r.ErrOut, "[remediate] [DRY-RUN] Note: control-plane breaker unreachable (%v); assuming default closed status\n", err)
		}
		viewJSON, _ := json.Marshal(view)
		fmt.Fprintf(r.Out, "[remediate] [DRY-RUN] Circuit breaker status: %s\n", string(viewJSON))
	} else if !opts.Force {
		allowed, view, err := r.checkBreaker(ctx, opts)
		if err != nil {
			return Result{}, fmt.Errorf("circuit breaker check failed: %w", err)
		}
		if !allowed {
			viewJSON, _ := json.Marshal(view)
			fmt.Fprintf(r.Out, "[remediate] Circuit breaker is OPEN; suppressing automatic remediation to prevent restart loops: %s\n", string(viewJSON))
			if err := r.sendSignedAlert(
				ctx, opts,
				"sre_remediation_circuit_open", "critical",
				fmt.Sprintf("Auto-remediation suppressed by open circuit breaker (consecutive=%d)", consecutive),
				traceID, consecutive, "",
			); err != nil {
				fmt.Fprintf(r.ErrOut, "[remediate] Warning: webhook alert delivery failed: %v\n", err)
			}
			_ = r.postRemediationEvent(
				ctx, opts,
				fmt.Sprintf("canary_consecutive_failures_%d", consecutive),
				"suppressed_by_circuit_breaker",
				"circuit_open",
				string(viewJSON),
				traceID,
			)
			return Result{
				Outcome:             "circuit_open",
				Action:              "suppressed_by_circuit_breaker",
				ConsecutiveFailures: consecutive,
				TraceID:             traceID,
				Breaker:             &view,
			}, ErrCircuitOpen
		}
	}

	fmt.Fprintf(r.Out, "[remediate] Threshold reached (%d >= %d). Capturing diagnostics...\n", consecutive, opts.FailureThreshold)
	bundleDir := "/tmp/ghostuser-dryrun-bundle"
	if !opts.DryRun {
		var err error
		bundleDir, err = r.CaptureDiagnostics(ctx, opts)
		if err != nil {
			fmt.Fprintf(r.ErrOut, "[remediate] Warning: diagnostics capture failed: %v\n", err)
		}
	}
	fmt.Fprintf(r.Out, "[remediate] Diagnostics bundle saved: %s\n", bundleDir)

	fmt.Fprintln(r.Out, "[remediate] Sending signed incident webhook alert...")
	if err := r.sendSignedAlert(
		ctx, opts,
		"sre_remediation_triggered", "critical",
		fmt.Sprintf("Canary threshold breached (%d consecutive failures); executing remediation", consecutive),
		traceID, consecutive, bundleDir,
	); err != nil {
		fmt.Fprintf(r.ErrOut, "[remediate] Warning: webhook alert delivery failed: %v\n", err)
	}

	action := "container_restart"
	if opts.RollbackImage != "" {
		action = "container_rollback:" + opts.RollbackImage
	}

	if opts.DryRun {
		fmt.Fprintf(r.Out, "[remediate] [DRY-RUN] Would restart/rollback container %s\n", opts.TargetContainer)
		return Result{
			Outcome:             "dry_run",
			Action:              action,
			ConsecutiveFailures: consecutive,
			TraceID:             traceID,
			BundleDir:           bundleDir,
		}, nil
	}

	var actionErr error
	if opts.RollbackImage != "" {
		fmt.Fprintf(r.Out, "[remediate] Rolling back %s to %s...\n", opts.TargetContainer, opts.RollbackImage)
		actionErr = r.rollbackContainer(ctx, opts)
	} else {
		fmt.Fprintf(r.Out, "[remediate] Restarting container %s...\n", opts.TargetContainer)
		if out, err := r.ExecCmd(ctx, "docker", "restart", opts.TargetContainer); err != nil {
			actionErr = fmt.Errorf("docker restart %s failed: %w (%s)", opts.TargetContainer, err, strings.TrimSpace(string(out)))
		}
	}
	if actionErr != nil {
		view, cbErr := r.recordBreaker(ctx, opts, "failure")
		var viewPtr *StatusView
		if cbErr == nil {
			viewPtr = &view
		} else {
			fmt.Fprintf(r.ErrOut, "[remediate] Warning: failed updating circuit breaker outcome: %v\n", cbErr)
		}
		_ = r.postRemediationEvent(
			ctx, opts,
			fmt.Sprintf("canary_consecutive_failures_%d", consecutive),
			action,
			"escalated",
			actionErr.Error(),
			traceID,
		)
		if alertErr := r.sendSignedAlert(
			ctx, opts,
			"sre_remediation_escalated", "critical",
			fmt.Sprintf("Remediation action %s failed for %s: %v", action, opts.TargetContainer, actionErr),
			traceID, consecutive, bundleDir,
		); alertErr != nil {
			fmt.Fprintf(r.ErrOut, "[remediate] Warning: webhook alert delivery failed: %v\n", alertErr)
		}
		return Result{
			Outcome:             "escalated",
			Action:              action,
			ConsecutiveFailures: consecutive,
			TraceID:             traceID,
			BundleDir:           bundleDir,
			Breaker:             viewPtr,
		}, actionErr
	}

	r.waitTargetHealthy(ctx, opts)

	if opts.ResetDemoChaos {
		fmt.Fprintln(r.Out, "[remediate] Resetting demo-target chaos flags for verified recovery demo...")
		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, _, _ = r.doJSON(reqCtx, http.MethodPost, opts.ControlPlaneURL+"/api/v1/chaos/reset", map[string]any{}, nil)
		cancel()
	}

	fmt.Fprintln(r.Out, "[remediate] Verifying recovery via Control Plane canary probe...")
	recovered, probeErr := r.VerifyRecovery(ctx)

	outcome := "escalated"
	cbOutcome := "failure"
	if recovered {
		outcome = "recovered"
		cbOutcome = "success"
	}

	view, cbErr := r.recordBreaker(ctx, opts, cbOutcome)
	if cbErr != nil {
		fmt.Fprintf(r.ErrOut, "[remediate] Warning: failed updating circuit breaker outcome: %v\n", cbErr)
	}

	_ = r.postRemediationEvent(
		ctx, opts,
		fmt.Sprintf("canary_consecutive_failures_%d", consecutive),
		action,
		outcome,
		"Diagnostics="+bundleDir,
		traceID,
	)

	if recovered {
		if err := r.sendSignedAlert(
			ctx, opts,
			"sre_remediation_recovered", "info",
			fmt.Sprintf("Target %s restarted and verified healthy via canary probe", opts.TargetContainer),
			traceID, 0, bundleDir,
		); err != nil {
			fmt.Fprintf(r.ErrOut, "[remediate] Warning: webhook alert delivery failed: %v\n", err)
		}
		fmt.Fprintln(r.Out, "[remediate] Remediation succeeded and verified healthy.")
		return Result{
			Outcome:             "recovered",
			Action:              action,
			ConsecutiveFailures: consecutive,
			TraceID:             traceID,
			BundleDir:           bundleDir,
			Breaker:             &view,
		}, nil
	}

	if err := r.sendSignedAlert(
		ctx, opts,
		"sre_remediation_escalated", "critical",
		fmt.Sprintf("Target %s still failing canary probe after %s; escalating to on-call", opts.TargetContainer, action),
		traceID, consecutive, bundleDir,
	); err != nil {
		fmt.Fprintf(r.ErrOut, "[remediate] Warning: webhook alert delivery failed: %v\n", err)
	}
	fmt.Fprintln(r.Out, "[remediate] Remediation did not restore canary health; escalated.")
	if probeErr == nil {
		probeErr = fmt.Errorf("recovery verification failed")
	}
	return Result{
		Outcome:             "escalated",
		Action:              action,
		ConsecutiveFailures: consecutive,
		TraceID:             traceID,
		BundleDir:           bundleDir,
		Breaker:             &view,
	}, probeErr
}
