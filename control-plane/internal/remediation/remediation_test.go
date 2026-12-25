package remediation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghostuser/control-plane/internal/canary"
	"github.com/ghostuser/control-plane/internal/db"
)

func TestCircuitBreakerStateTransitionsAndWindowPruning(t *testing.T) {
	ctx := context.Background()
	st := db.NewMemoryStore()
	defer st.Close()

	var now time.Time
	setNow := func(unixSec int64) {
		now = time.Unix(unixSec, 0).UTC()
	}

	cb := NewCircuitBreaker(NewStoreBackend(st)).WithClock(func() time.Time { return now })
	policy := Policy{MaxFailures: 3, Window: 900 * time.Second, Cooldown: 300 * time.Second}

	setNow(1000)
	allowed, view, err := cb.Check(ctx, "demo-target", policy)
	if err != nil || !allowed || view.State != "closed" {
		t.Fatalf("expected closed allowed=true, got allowed=%v view=%+v err=%v", allowed, view, err)
	}

	// Failures below max_failures keep breaker closed.
	setNow(1010)
	v1, err := cb.Record(ctx, "demo-target", "failure", policy)
	if err != nil || v1.State != "closed" || v1.FailuresInWindow != 1 || v1.ConsecutiveFailures != 1 {
		t.Fatalf("unexpected v1: %+v err=%v", v1, err)
	}
	setNow(1020)
	v2, _ := cb.Record(ctx, "demo-target", "failure", policy)
	if v2.State != "closed" || v2.FailuresInWindow != 2 {
		t.Fatalf("unexpected v2: %+v", v2)
	}

	// 3rd failure trips circuit to open.
	setNow(1030)
	v3, _ := cb.Record(ctx, "demo-target", "failure", policy)
	if v3.State != "open" || v3.Allowed {
		t.Fatalf("expected open after 3rd failure, got %+v", v3)
	}

	// Blocked during cooldown and increments total_blocked.
	setNow(1200)
	allowedBlock, vBlock, _ := cb.Check(ctx, "demo-target", policy)
	if allowedBlock || vBlock.State != "open" || vBlock.TotalBlocked != 1 || vBlock.RetryAfterSeconds != 130 {
		t.Fatalf("expected blocked with 130s retry, got allowed=%v view=%+v", allowedBlock, vBlock)
	}

	// Cooldown elapsed -> transitions to half_open and permits one probe.
	setNow(1330)
	allowedHalf, vHalf, _ := cb.Check(ctx, "demo-target", policy)
	if !allowedHalf || vHalf.State != "half_open" {
		t.Fatalf("expected half_open probe allowed, got allowed=%v view=%+v", allowedHalf, vHalf)
	}

	// Concurrent second caller during half_open cooldown is blocked (single-probe guard).
	setNow(1340)
	allowedDup, vDup, _ := cb.Check(ctx, "demo-target", policy)
	if allowedDup || vDup.State != "half_open" || vDup.TotalBlocked != 2 {
		t.Fatalf("expected half_open duplicate caller blocked, got allowed=%v view=%+v", allowedDup, vDup)
	}

	// Failure in half_open immediately re-opens circuit.
	setNow(1350)
	vReopen, _ := cb.Record(ctx, "demo-target", "failure", policy)
	if vReopen.State != "open" {
		t.Fatalf("expected immediate re-open on half_open failure, got %+v", vReopen)
	}

	// Another cooldown elapses -> half_open -> success resets back to closed.
	setNow(1650)
	allowedHalf2, vHalf2, _ := cb.Check(ctx, "demo-target", policy)
	if !allowedHalf2 || vHalf2.State != "half_open" {
		t.Fatalf("expected second half_open allowed, got allowed=%v view=%+v", allowedHalf2, vHalf2)
	}
	setNow(1660)
	vClosed, _ := cb.Record(ctx, "demo-target", "success", policy)
	if vClosed.State != "closed" || vClosed.FailuresInWindow != 0 || vClosed.ConsecutiveFailures != 0 {
		t.Fatalf("expected closed reset on success, got %+v", vClosed)
	}

	// Sliding window pruning drops old failures outside Window.
	winPolicy := Policy{MaxFailures: 2, Window: 60 * time.Second, Cooldown: 30 * time.Second}
	setNow(2000)
	_, _ = cb.Record(ctx, "win-target", "failure", winPolicy)
	setNow(2090) // 90s > 60s window
	vPruned, _ := cb.Record(ctx, "win-target", "failure", winPolicy)
	if vPruned.State != "closed" || vPruned.FailuresInWindow != 1 {
		t.Fatalf("expected stale timestamp pruned keeping closed (failures=1), got %+v", vPruned)
	}

	if err := ValidatePolicy(Policy{MaxFailures: 0, Window: time.Minute, Cooldown: time.Second}); err == nil {
		t.Fatal("expected ValidatePolicy to reject MaxFailures=0")
	}
}

func TestFileBackendAtomicWriteAndCorruptRecovery(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "nested", "cb.json")
	cb := NewCircuitBreaker(NewFileBackend(path))
	p := DefaultPolicy()

	// Write corrupt JSON first -> Status/Check gracefully resets without error.
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}

	view, err := cb.Status(ctx, "demo-target", p)
	if err != nil || view.State != "closed" {
		t.Fatalf("expected corrupt file recovery to closed, got view=%+v err=%v", view, err)
	}
	if _, err := cb.Record(ctx, "demo-target", "failure", Policy{MaxFailures: 1, Window: time.Minute, Cooldown: time.Minute}); err != nil {
		t.Fatalf("Record failed: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat cb file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %v", info.Mode().Perm())
	}
}

func TestRemediatorFlows(t *testing.T) {
	ctx := context.Background()
	secret := "remed-secret-key"

	var mu sync.Mutex
	var webhooks []map[string]any
	var webhookSigs []string
	var webhookRaw [][]byte
	var remediations []map[string]any
	var consecutive atomic.Int64
	var probeCalls atomic.Int64
	var probePassAfter atomic.Int64
	var gateFailProbe atomic.Bool
	var apiKeySeen string

	st := db.NewMemoryStore()
	defer st.Close()
	cb := NewCircuitBreaker(NewStoreBackend(st))

	cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/canary/status":
			if k := r.Header.Get("X-API-Key"); k != "" {
				mu.Lock()
				apiKeySeen = k
				mu.Unlock()
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"consecutive_failures": consecutive.Load(),
				"last_trace_id":        "trace-remed-123",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/canary/probe":
			if k := r.Header.Get("X-API-Key"); k != "" {
				mu.Lock()
				apiKeySeen = k
				mu.Unlock()
			}
			n := probeCalls.Add(1)
			healthy := n >= probePassAfter.Load()
			gatePassed := !gateFailProbe.Load()
			status := "failed"
			if healthy {
				status = "passed"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"run": map[string]any{
					"id":          "probe-run",
					"status":      status,
					"gate_passed": gatePassed,
				},
				"canary": map[string]any{
					"healthy": healthy,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/chaos/reset":
			_ = json.NewEncoder(w).Encode(map[string]any{"reset": true})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/remediations":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			remediations = append(remediations, body)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/webhook/test-receiver":
			raw, _ := io.ReadAll(r.Body)
			var payload map[string]any
			_ = json.Unmarshal(raw, &payload)
			mu.Lock()
			webhooks = append(webhooks, payload)
			webhookRaw = append(webhookRaw, raw)
			webhookSigs = append(webhookSigs, r.Header.Get("X-GhostUser-Signature"))
			mu.Unlock()
			_, _ = w.Write([]byte(`{"accepted":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/remediations/circuit-breaker":
			v, _ := cb.Status(r.Context(), "demo-target", Policy{MaxFailures: 1, Window: time.Minute, Cooldown: time.Hour})
			_ = json.NewEncoder(w).Encode(v)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/remediations/circuit-breaker/check":
			allowed, v, _ := cb.Check(r.Context(), "demo-target", Policy{MaxFailures: 1, Window: time.Minute, Cooldown: time.Hour})
			if !allowed {
				w.WriteHeader(http.StatusTooManyRequests)
			}
			_ = json.NewEncoder(w).Encode(v)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/remediations/circuit-breaker/record":
			var body struct {
				Outcome string `json:"outcome"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			v, _ := cb.Record(r.Context(), "demo-target", body.Outcome, Policy{MaxFailures: 1, Window: time.Minute, Cooldown: time.Hour})
			_ = json.NewEncoder(w).Encode(v)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cpSrv.Close()

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer targetSrv.Close()

	var dockerCmds []string
	resetCaptured := func() {
		mu.Lock()
		webhooks = nil
		webhookSigs = nil
		webhookRaw = nil
		remediations = nil
		dockerCmds = nil
		apiKeySeen = ""
		mu.Unlock()
		probeCalls.Store(0)
	}

	makeRem := func(dryRun bool) (*Remediator, *bytes.Buffer) {
		var out, errOut bytes.Buffer
		rem := NewRemediator(Options{
			ControlPlaneURL:  cpSrv.URL,
			TargetURL:        targetSrv.URL,
			Target:           "demo-target",
			TargetContainer:  "demo-container",
			FailureThreshold: 3,
			WebhookURL:       cpSrv.URL + "/api/v1/webhook/test-receiver",
			WebhookSecret:    secret,
			APIKey:           "cp-secret",
			Policy:           Policy{MaxFailures: 1, Window: time.Minute, Cooldown: time.Hour},
			DryRun:           dryRun,
			VerifyAttempts:   2,
			VerifyDelay:      time.Millisecond,
			HealthTimeout:    2 * time.Second,
		})
		rem.Out = &out
		rem.ErrOut = &errOut
		rem.Sleep = func(context.Context, time.Duration) error { return nil }
		rem.CaptureDiagnostics = func(context.Context, Options) (string, error) { return "/tmp/bundle-1", nil }
		rem.ExecCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			dockerCmds = append(dockerCmds, name+" "+strings.Join(args, " "))
			mu.Unlock()
			return []byte("ok"), nil
		}
		return rem, &out
	}

	// 1. Below threshold -> noop
	consecutive.Store(1)
	rem, _ := makeRem(false)
	res, err := rem.Run(ctx)
	if err != nil || res.Outcome != "noop" {
		t.Fatalf("expected noop below threshold, got res=%+v err=%v", res, err)
	}

	// 2. Dry-run prints DRY-RUN and valid sha256= without calling docker
	resetCaptured()
	remDry, dryOut := makeRem(true)
	res, err = remDry.Run(ctx)
	if err != nil || res.Outcome != "dry_run" {
		t.Fatalf("expected dry_run outcome, got res=%+v err=%v", res, err)
	}
	if !strings.Contains(dryOut.String(), "DRY-RUN") || !strings.Contains(dryOut.String(), "sha256=") {
		t.Fatalf("dry-run output missing DRY-RUN or sha256=: %s", dryOut.String())
	}
	if len(dockerCmds) != 0 {
		t.Fatalf("dry-run should not invoke docker: %v", dockerCmds)
	}

	// 3. Recovery fails (gate_passed=false rejects probe) -> escalates and trips circuit breaker (MaxFailures=1)
	resetCaptured()
	consecutive.Store(4)
	gateFailProbe.Store(true)
	probePassAfter.Store(1)
	remFail, _ := makeRem(false)
	res, err = remFail.Run(ctx)
	if err == nil || res.Outcome != "escalated" {
		t.Fatalf("expected escalation error, got res=%+v err=%v", res, err)
	}
	if apiKeySeen != "cp-secret" {
		t.Fatalf("expected X-API-Key forwarded, got %q", apiKeySeen)
	}
	if len(dockerCmds) != 1 || dockerCmds[0] != "docker restart demo-container" {
		t.Fatalf("expected docker restart, got %v", dockerCmds)
	}
	if len(remediations) != 1 || remediations[0]["outcome"] != "escalated" {
		t.Fatalf("expected escalated remediation recorded, got %+v", remediations)
	}
	if len(webhooks) != 2 || webhooks[1]["event"] != "sre_remediation_escalated" {
		t.Fatalf("expected triggered+escalated webhooks, got %+v", webhooks)
	}

	// 4. Subsequent attempt suppressed by open circuit breaker -> ErrCircuitOpen, signed alert, no docker
	resetCaptured()
	remOpen, openOut := makeRem(false)
	res, err = remOpen.Run(ctx)
	if !errors.Is(err, ErrCircuitOpen) || res.Outcome != "circuit_open" {
		t.Fatalf("expected ErrCircuitOpen, got res=%+v err=%v", res, err)
	}
	if !strings.Contains(openOut.String(), "Circuit breaker is OPEN") || len(dockerCmds) != 0 {
		t.Fatalf("expected circuit open suppression without docker, out=%s cmds=%v", openOut.String(), dockerCmds)
	}
	if len(remediations) != 1 || remediations[0]["action"] != "suppressed_by_circuit_breaker" {
		t.Fatalf("expected suppression logged, got %+v", remediations)
	}
	if len(webhooks) != 1 || webhooks[0]["event"] != "sre_remediation_circuit_open" ||
		!canary.VerifySignature(webhookRaw[0], secret, webhookSigs[0]) {
		t.Fatalf("expected valid signed sre_remediation_circuit_open webhook, got %+v", webhooks)
	}

	// 5. Force bypass + retry probe (1st fails, 2nd succeeds) -> recovers and closes breaker
	resetCaptured()
	gateFailProbe.Store(false)
	probePassAfter.Store(2)
	remForce, _ := makeRem(false)
	remForce.Opts.Force = true
	res, err = remForce.Run(ctx)
	if err != nil || res.Outcome != "recovered" {
		t.Fatalf("expected forced recovery to succeed on 2nd probe, got res=%+v err=%v", res, err)
	}
	if probeCalls.Load() != 2 || len(remediations) != 1 || remediations[0]["outcome"] != "recovered" {
		t.Fatalf("expected 2 probes & recovered record, probes=%d rems=%+v", probeCalls.Load(), remediations)
	}
}

func TestValidateContainerAndImageArgs(t *testing.T) {
	if err := ValidateContainerName("ghostuser-demo-target-1"); err != nil {
		t.Fatalf("expected valid container name, got %v", err)
	}
	if err := ValidateImageRef("ghcr.io/a-f-f-a-n/demo-target:v1.0.0"); err != nil {
		t.Fatalf("expected valid image ref, got %v", err)
	}
	if err := ValidateImageRef("registry:5000/org/img@sha256:abcdef0123456789"); err != nil {
		t.Fatalf("expected valid digest image ref, got %v", err)
	}

	for _, bad := range []string{"", "-f", "--privileged", "../etc", "bad name", "-leading"} {
		if err := ValidateContainerName(bad); err == nil {
			t.Fatalf("expected ValidateContainerName(%q) to fail", bad)
		}
	}
	for _, bad := range []string{"", "-v", "--rm", "bad image", "img;rm -rf /", "/abs"} {
		if err := ValidateImageRef(bad); err == nil {
			t.Fatalf("expected ValidateImageRef(%q) to fail", bad)
		}
	}

	execCalled := false
	rem := NewRemediator(Options{
		TargetContainer: "--privileged",
		RollbackImage:   "demo:v1",
	})
	rem.ExecCmd = func(context.Context, string, ...string) ([]byte, error) {
		execCalled = true
		return nil, nil
	}
	if _, err := rem.Run(context.Background()); err == nil {
		t.Fatal("expected Remediator.Run to reject flag-like TargetContainer")
	}
	if execCalled {
		t.Fatal("expected ExecCmd not to run on invalid container name")
	}

	remImg := NewRemediator(Options{
		TargetContainer: "demo-target",
		RollbackImage:   "-v=/etc:/etc",
	})
	remImg.ExecCmd = func(context.Context, string, ...string) ([]byte, error) {
		execCalled = true
		return nil, nil
	}
	if _, err := remImg.Run(context.Background()); err == nil {
		t.Fatal("expected Remediator.Run to reject flag-like RollbackImage")
	}
	if execCalled {
		t.Fatal("expected ExecCmd not to run on invalid rollback image")
	}
}

func TestCircuitBreakerMultiInstanceConcurrency(t *testing.T) {
	ctx := context.Background()
	policy := Policy{MaxFailures: 1, Window: time.Minute, Cooldown: 30 * time.Second}

	runRace := func(name string, makePair func() (*CircuitBreaker, *CircuitBreaker, time.Time, func(time.Time))) {
		t.Run(name, func(t *testing.T) {
			cbA, cbB, t0, setClock := makePair()

			// 1. Open circuit on instance A, then advance clock past cooldown and race 20 Checks across A and B.
			if _, err := cbA.Record(ctx, "demo-target", "failure", policy); err != nil {
				t.Fatalf("seed failure: %v", err)
			}
			setClock(t0.Add(31 * time.Second))

			const callers = 20
			var allowedCount atomic.Int32
			var errCount atomic.Int32
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := 0; i < callers; i++ {
				wg.Add(1)
				inst := cbA
				if i%2 == 1 {
					inst = cbB
				}
				go func(cb *CircuitBreaker) {
					defer wg.Done()
					<-start
					allowed, _, err := cb.Check(ctx, "demo-target", policy)
					if err != nil {
						errCount.Add(1)
						return
					}
					if allowed {
						allowedCount.Add(1)
					}
				}(inst)
			}
			close(start)
			wg.Wait()

			if errCount.Load() != 0 {
				t.Fatalf("expected 0 errors across concurrent Checks, got %d", errCount.Load())
			}
			if allowedCount.Load() != 1 {
				t.Fatalf("expected exactly 1 half_open probe winner across two instances, got %d", allowedCount.Load())
			}
			stView, err := cbA.Status(ctx, "demo-target", policy)
			if err != nil || stView.State != "half_open" || stView.TotalBlocked != callers-1 {
				t.Fatalf("expected state=half_open total_blocked=%d, got %+v err=%v", callers-1, stView, err)
			}

			// 2. Concurrent Record calls on a brand-new target across A and B must lose zero updates.
			const records = 20
			startRec := make(chan struct{})
			var recErrs atomic.Int32
			for i := 0; i < records; i++ {
				wg.Add(1)
				inst := cbA
				if i%2 == 1 {
					inst = cbB
				}
				go func(cb *CircuitBreaker) {
					defer wg.Done()
					<-startRec
					if _, err := cb.Record(ctx, "brand-new-target", "failure", Policy{MaxFailures: 10, Window: time.Minute, Cooldown: 30 * time.Second}); err != nil {
						recErrs.Add(1)
					}
				}(inst)
			}
			close(startRec)
			wg.Wait()

			if recErrs.Load() != 0 {
				t.Fatalf("expected 0 Record errors, got %d", recErrs.Load())
			}
			finalView, err := cbB.Status(ctx, "brand-new-target", policy)
			if err != nil {
				t.Fatalf("Status: %v", err)
			}
			if finalView.TotalRemediations != records || finalView.ConsecutiveFailures != records {
				t.Fatalf("expected %d total_remediations and consecutive_failures (zero lost updates), got %+v", records, finalView)
			}
		})
	}

	runRace("MemoryStore_TwoInstances", func() (*CircuitBreaker, *CircuitBreaker, time.Time, func(time.Time)) {
		st := db.NewMemoryStore()
		t.Cleanup(st.Close)
		var mu sync.RWMutex
		now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time {
			mu.RLock()
			defer mu.RUnlock()
			return now
		}
		setClock := func(next time.Time) {
			mu.Lock()
			now = next
			mu.Unlock()
		}
		return NewCircuitBreaker(NewStoreBackend(st)).WithClock(clock),
			NewCircuitBreaker(NewStoreBackend(st)).WithClock(clock),
			now,
			setClock
	})

	runRace("FileBackend_TwoInstances_Flock", func() (*CircuitBreaker, *CircuitBreaker, time.Time, func(time.Time)) {
		path := filepath.Join(t.TempDir(), "cb.json")
		var mu sync.RWMutex
		now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time {
			mu.RLock()
			defer mu.RUnlock()
			return now
		}
		setClock := func(next time.Time) {
			mu.Lock()
			now = next
			mu.Unlock()
		}
		return NewCircuitBreaker(NewFileBackend(path)).WithClock(clock),
			NewCircuitBreaker(NewFileBackend(path)).WithClock(clock),
			now,
			setClock
	})
}

func TestCircuitBreakerTransitionMatrix(t *testing.T) {
	ctx := context.Background()
	policy := Policy{MaxFailures: 3, Window: 60 * time.Second, Cooldown: 120 * time.Second}

	states := []string{"closed", "open", "half_open"}
	outcomes := []string{"success", "failure"}
	windows := []struct {
		name    string
		elapsed time.Duration
	}{
		{name: "within_window", elapsed: 10 * time.Second},
		{name: "window_expired", elapsed: 90 * time.Second},
	}

	for _, stName := range states {
		for _, outcome := range outcomes {
			for _, win := range windows {
				t.Run(stName+"_"+outcome+"_"+win.name, func(t *testing.T) {
					st := db.NewMemoryStore()
					defer st.Close()
					t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
					now := t0
					cb := NewCircuitBreaker(NewStoreBackend(st)).WithClock(func() time.Time { return now })

					// Seed initial state explicitly.
					switch stName {
					case "closed":
						_, err := cb.Record(ctx, "svc", "failure", policy)
						if err != nil {
							t.Fatal(err)
						}
					case "open":
						for i := 0; i < policy.MaxFailures; i++ {
							if _, err := cb.Record(ctx, "svc", "failure", policy); err != nil {
								t.Fatal(err)
							}
						}
					case "half_open":
						for i := 0; i < policy.MaxFailures; i++ {
							if _, err := cb.Record(ctx, "svc", "failure", policy); err != nil {
								t.Fatal(err)
							}
						}
						now = t0.Add(policy.Cooldown)
						allowed, view, err := cb.Check(ctx, "svc", policy)
						if err != nil || !allowed || view.State != "half_open" {
							t.Fatalf("failed to enter half_open: allowed=%v view=%+v err=%v", allowed, view, err)
						}
						t0 = now
					}

					now = t0.Add(win.elapsed)
					got, err := cb.Record(ctx, "svc", outcome, policy)
					if err != nil {
						t.Fatalf("Record failed: %v", err)
					}

					if outcome == "success" {
						if got.State != "closed" || got.ConsecutiveFailures != 0 || got.FailuresInWindow != 0 || got.OpenedAt != nil {
							t.Fatalf("expected clean closed state on success, got %+v", got)
						}
						return
					}

					// outcome == "failure"
					if stName == "closed" {
						if got.State != "closed" {
							t.Fatalf("expected closed with 2 < MaxFailures(3), got %+v", got)
						}
						wantWin := 2
						if win.name == "window_expired" {
							wantWin = 1
						}
						if got.FailuresInWindow != wantWin {
							t.Fatalf("expected failures_in_window=%d, got %d", wantWin, got.FailuresInWindow)
						}
						return
					}

					// open or half_open + failure MUST stay/re-open and refresh OpenedAt (never flip to closed).
					if got.State != "open" {
						t.Fatalf("expected %s + failure (%s) to stay open, got %+v", stName, win.name, got)
					}
					if got.OpenedAt == nil || !got.OpenedAt.Equal(now) {
						t.Fatalf("expected OpenedAt refreshed to %v, got %v", now, got.OpenedAt)
					}
					if got.HalfOpenSince != nil {
						t.Fatalf("expected HalfOpenSince cleared, got %v", got.HalfOpenSince)
					}
				})
			}
		}
	}
}

func TestRemediatorDoesNotLeakAPIKeyToTargetOrRedirect(t *testing.T) {
	var targetAPIKey atomic.Value
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetAPIKey.Store(r.Header.Get("X-API-Key"))
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer targetSrv.Close()

	var redirectAPIKey atomic.Value
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectAPIKey.Store(r.Header.Get("X-API-Key"))
		_, _ = w.Write([]byte(`{"status":"redirected"}`))
	}))
	defer otherSrv.Close()

	cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, otherSrv.URL+"/sink", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer cpSrv.Close()

	rem := NewRemediator(Options{
		ControlPlaneURL: cpSrv.URL,
		TargetURL:       targetSrv.URL,
		APIKey:          "super-secret-cp-key",
		HealthTimeout:   time.Second,
	})
	rem.waitTargetHealthy(context.Background(), rem.Opts)
	if got, _ := targetAPIKey.Load().(string); got != "" {
		t.Fatalf("expected no X-API-Key leaked to target /api/health, got %q", got)
	}

	status, _, err := rem.doJSON(context.Background(), http.MethodGet, cpSrv.URL+"/redirect", nil, nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("redirect request failed: status=%d err=%v", status, err)
	}
	if got, _ := redirectAPIKey.Load().(string); got != "" {
		t.Fatalf("expected X-API-Key stripped on cross-origin redirect, got %q", got)
	}
}

func TestRollbackContainerNonDestructiveIPv6BridgeAndEscalation(t *testing.T) {
	ctx := context.Background()

	// 1. IPv6 bind address formats as [::1]:3000:3000, bridge omits --network-alias, and failed docker run restores backup
	var cmds []string
	rem := NewRemediator(Options{
		TargetContainer: "demo-app",
		RollbackImage:   "demo-app:v1",
		BindAddr:        "::1",
		OTLPEndpoint:    "http://otel:4318",
	})
	rem.ExecCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		cmds = append(cmds, line)
		if strings.HasPrefix(line, "docker inspect -f ") {
			return []byte("bridge\n"), nil
		}
		if strings.HasPrefix(line, "docker run ") {
			return []byte("port already allocated"), errors.New("exit 125")
		}
		return []byte("ok"), nil
	}
	if err := rem.rollbackContainer(ctx, rem.Opts); err == nil {
		t.Fatal("expected rollbackContainer to return error when docker run fails")
	}
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "-p [::1]:3000:3000") {
		t.Fatalf("expected IPv6 hostport [::1]:3000:3000, got:\n%s", joined)
	}
	if strings.Contains(joined, "--network-alias") {
		t.Fatalf("expected --network-alias omitted on default bridge network, got:\n%s", joined)
	}
	if !strings.Contains(joined, "docker rename demo-app demo-app-rollback-bak-") ||
		!strings.Contains(joined, "docker rename demo-app-rollback-bak-") ||
		!strings.Contains(joined, "docker start demo-app") {
		t.Fatalf("expected rename-to-backup and restore-on-failure sequence, got:\n%s", joined)
	}
	if strings.Contains(joined, "docker rm ") {
		t.Fatalf("expected backup container not deleted when docker run failed, got:\n%s", joined)
	}

	// 2. User-defined network includes --network-alias and removes backup on success
	cmds = nil
	remNet := NewRemediator(Options{
		TargetContainer: "demo-app",
		RollbackImage:   "demo-app:v1",
		BindAddr:        "127.0.0.1",
		OTLPEndpoint:    "http://otel:4318",
	})
	remNet.ExecCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		cmds = append(cmds, line)
		if strings.HasPrefix(line, "docker inspect -f ") {
			return []byte("ghostuser_ghostuser\n"), nil
		}
		return []byte("ok"), nil
	}
	if err := remNet.rollbackContainer(ctx, remNet.Opts); err != nil {
		t.Fatalf("expected rollback success on user-defined network, got %v", err)
	}
	joinedNet := strings.Join(cmds, "\n")
	if !strings.Contains(joinedNet, "--network ghostuser_ghostuser --network-alias demo-target") ||
		!strings.Contains(joinedNet, "docker rm demo-app-rollback-bak-") {
		t.Fatalf("expected --network-alias and backup cleanup on success, got:\n%s", joinedNet)
	}

	// 3. Remediator.Run emits escalated audit event and signed alert when docker restart fails
	var mu sync.Mutex
	var events []string
	var auditOutcomes []string
	cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/canary/status":
			_, _ = w.Write([]byte(`{"consecutive_failures":3,"last_trace_id":"t-esc"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/remediations/circuit-breaker/check":
			_, _ = w.Write([]byte(`{"state":"closed","allowed":true}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/remediations/circuit-breaker/record":
			_, _ = w.Write([]byte(`{"state":"open","allowed":false}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/remediations":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			auditOutcomes = append(auditOutcomes, body["outcome"].(string))
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/webhook/test-receiver":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			events = append(events, body["event"].(string))
			mu.Unlock()
			_, _ = w.Write([]byte(`{"accepted":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cpSrv.Close()

	var out, errOut bytes.Buffer
	remFail := NewRemediator(Options{
		ControlPlaneURL:  cpSrv.URL,
		TargetContainer:  "demo-app",
		FailureThreshold: 3,
		WebhookURL:       cpSrv.URL + "/api/v1/webhook/test-receiver",
		WebhookSecret:    "esc-secret",
	})
	remFail.Out = &out
	remFail.ErrOut = &errOut
	remFail.CaptureDiagnostics = func(context.Context, Options) (string, error) { return "/tmp/b", nil }
	remFail.ExecCmd = func(context.Context, string, ...string) ([]byte, error) {
		return []byte("docker daemon down"), errors.New("exit 1")
	}
	res, err := remFail.Run(ctx)
	if err == nil || res.Outcome != "escalated" {
		t.Fatalf("expected escalated error on docker restart failure, got res=%+v err=%v", res, err)
	}
	if len(auditOutcomes) != 1 || auditOutcomes[0] != "escalated" {
		t.Fatalf("expected escalated audit event recorded, got %v", auditOutcomes)
	}
	if len(events) != 2 || events[1] != "sre_remediation_escalated" {
		t.Fatalf("expected sre_remediation_escalated webhook, got %v", events)
	}
}


