package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ghostuser/control-plane/internal/db"
	"github.com/ghostuser/control-plane/internal/models"
)

var ErrCircuitOpen = errors.New("remediation circuit breaker is open")

type Policy struct {
	MaxFailures int
	Window      time.Duration
	Cooldown    time.Duration
}

func DefaultPolicy() Policy {
	return Policy{
		MaxFailures: 3,
		Window:      900 * time.Second,
		Cooldown:    300 * time.Second,
	}
}

func ValidatePolicy(p Policy) error {
	if p.MaxFailures < 1 {
		return fmt.Errorf("max_failures must be >= 1, got %d", p.MaxFailures)
	}
	if p.Window <= 0 {
		return fmt.Errorf("window must be > 0, got %v", p.Window)
	}
	if p.Cooldown < 0 {
		return fmt.Errorf("cooldown must be >= 0, got %v", p.Cooldown)
	}
	return nil
}

type PolicyView struct {
	MaxFailures     int     `json:"max_failures"`
	WindowSeconds   float64 `json:"window_seconds"`
	CooldownSeconds float64 `json:"cooldown_seconds"`
}

type StatusView struct {
	Target              string     `json:"target"`
	State               string     `json:"state"`
	Allowed             bool       `json:"allowed"`
	RetryAfterSeconds   float64    `json:"retry_after_seconds"`
	FailuresInWindow    int        `json:"failures_in_window"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	TotalRemediations   int        `json:"total_remediations"`
	TotalBlocked        int        `json:"total_blocked"`
	OpenedAt            *time.Time `json:"opened_at,omitempty"`
	HalfOpenSince       *time.Time `json:"half_open_since,omitempty"`
	LastOutcome         string     `json:"last_outcome,omitempty"`
	LastUpdatedAt       time.Time  `json:"last_updated_at"`
	Policy              PolicyView `json:"policy"`
}

type Backend interface {
	Get(ctx context.Context, target string) (models.CircuitBreakerRecord, error)
	Save(ctx context.Context, rec models.CircuitBreakerRecord) error
}

type StoreBackend struct {
	store db.Store
}

func NewStoreBackend(store db.Store) *StoreBackend {
	return &StoreBackend{store: store}
}

func (b *StoreBackend) Get(ctx context.Context, target string) (models.CircuitBreakerRecord, error) {
	return b.store.GetCircuitBreaker(ctx, target)
}

func (b *StoreBackend) Save(ctx context.Context, rec models.CircuitBreakerRecord) error {
	return b.store.SaveCircuitBreaker(ctx, rec)
}

type FileBackend struct {
	path string
}

func NewFileBackend(path string) *FileBackend {
	return &FileBackend{path: path}
}

func (b *FileBackend) loadMap() (map[string]models.CircuitBreakerRecord, error) {
	raw, err := os.ReadFile(b.path)
	if err != nil {
		if os.IsNotExist(err) {
			return make(map[string]models.CircuitBreakerRecord), nil
		}
		return nil, err
	}
	var records map[string]models.CircuitBreakerRecord
	if err := json.Unmarshal(raw, &records); err != nil || records == nil {
		return make(map[string]models.CircuitBreakerRecord), nil
	}
	// If someone saved a single record JSON object directly, support gracefully by ignoring/resetting if not a map.
	return records, nil
}

func (b *FileBackend) Get(_ context.Context, target string) (models.CircuitBreakerRecord, error) {
	records, err := b.loadMap()
	if err != nil {
		return models.CircuitBreakerRecord{}, err
	}
	rec, ok := records[target]
	if !ok {
		return models.CircuitBreakerRecord{}, db.ErrNotFound
	}
	if rec.Target == "" {
		rec.Target = target
	}
	if rec.FailureTimestamps == nil {
		rec.FailureTimestamps = make([]time.Time, 0)
	}
	return rec, nil
}

func (b *FileBackend) Save(_ context.Context, rec models.CircuitBreakerRecord) error {
	records, err := b.loadMap()
	if err != nil {
		return err
	}
	if rec.FailureTimestamps == nil {
		rec.FailureTimestamps = make([]time.Time, 0)
	}
	records[rec.Target] = rec

	dir := filepath.Dir(b.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".cb_*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, b.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

type CircuitBreaker struct {
	mu      sync.Mutex
	backend Backend
	nowFn   func() time.Time
}

func NewCircuitBreaker(backend Backend) *CircuitBreaker {
	return &CircuitBreaker{
		backend: backend,
		nowFn:   func() time.Time { return time.Now().UTC() },
	}
}

func (cb *CircuitBreaker) WithClock(nowFn func() time.Time) *CircuitBreaker {
	if nowFn != nil {
		cb.nowFn = nowFn
	}
	return cb
}

func defaultRecord(target string, now time.Time) models.CircuitBreakerRecord {
	return models.CircuitBreakerRecord{
		Target:            target,
		State:             "closed",
		FailureTimestamps: make([]time.Time, 0),
		LastUpdatedAt:     now,
	}
}

func normalizeTarget(target string) string {
	if target == "" {
		return "demo-target"
	}
	return target
}

func normalizeRecord(rec models.CircuitBreakerRecord, target string, now time.Time) models.CircuitBreakerRecord {
	rec.Target = normalizeTarget(target)
	switch rec.State {
	case "closed", "open", "half_open":
	default:
		rec.State = "closed"
	}
	if rec.FailureTimestamps == nil {
		rec.FailureTimestamps = make([]time.Time, 0)
	}
	if rec.LastUpdatedAt.IsZero() {
		rec.LastUpdatedAt = now
	}
	return rec
}

func pruneTimestamps(timestamps []time.Time, now time.Time, window time.Duration) []time.Time {
	out := make([]time.Time, 0, len(timestamps))
	for _, ts := range timestamps {
		if now.Sub(ts) <= window {
			out = append(out, ts)
		}
	}
	return out
}

func roundSeconds(d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return math.Round(d.Seconds()*100) / 100
}

func formatView(rec models.CircuitBreakerRecord, allowed bool, retryAfter time.Duration, policy Policy) StatusView {
	return StatusView{
		Target:              rec.Target,
		State:               rec.State,
		Allowed:             allowed,
		RetryAfterSeconds:   roundSeconds(retryAfter),
		FailuresInWindow:    len(rec.FailureTimestamps),
		ConsecutiveFailures: rec.ConsecutiveFailures,
		TotalRemediations:   rec.TotalRemediations,
		TotalBlocked:        rec.TotalBlocked,
		OpenedAt:            rec.OpenedAt,
		HalfOpenSince:       rec.HalfOpenSince,
		LastOutcome:         rec.LastOutcome,
		LastUpdatedAt:       rec.LastUpdatedAt,
		Policy: PolicyView{
			MaxFailures:     policy.MaxFailures,
			WindowSeconds:   policy.Window.Seconds(),
			CooldownSeconds: policy.Cooldown.Seconds(),
		},
	}
}

func (cb *CircuitBreaker) loadOrDefault(ctx context.Context, target string, now time.Time) (models.CircuitBreakerRecord, error) {
	target = normalizeTarget(target)
	rec, err := cb.backend.Get(ctx, target)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return defaultRecord(target, now), nil
		}
		return models.CircuitBreakerRecord{}, err
	}
	return normalizeRecord(rec, target, now), nil
}

func (cb *CircuitBreaker) Check(ctx context.Context, target string, policy Policy) (bool, StatusView, error) {
	if err := ValidatePolicy(policy); err != nil {
		return false, StatusView{}, err
	}
	target = normalizeTarget(target)

	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := cb.nowFn().UTC()
	rec, err := cb.loadOrDefault(ctx, target, now)
	if err != nil {
		return false, StatusView{}, err
	}
	rec.FailureTimestamps = pruneTimestamps(rec.FailureTimestamps, now, policy.Window)

	switch rec.State {
	case "closed":
		return true, formatView(rec, true, 0, policy), nil
	case "open":
		var elapsed time.Duration
		if rec.OpenedAt != nil {
			elapsed = now.Sub(*rec.OpenedAt)
			if elapsed >= policy.Cooldown {
				rec.State = "half_open"
				t := now
				rec.HalfOpenSince = &t
				rec.LastUpdatedAt = now
				if err := cb.backend.Save(ctx, rec); err != nil {
					return false, StatusView{}, err
				}
				return true, formatView(rec, true, 0, policy), nil
			}
		}
		rec.TotalBlocked++
		rec.LastUpdatedAt = now
		if err := cb.backend.Save(ctx, rec); err != nil {
			return false, StatusView{}, err
		}
		remaining := policy.Cooldown
		if rec.OpenedAt != nil {
			remaining = policy.Cooldown - elapsed
		}
		return false, formatView(rec, false, remaining, policy), nil
	default: // half_open single-probe guard
		if rec.HalfOpenSince != nil && now.Sub(*rec.HalfOpenSince) < policy.Cooldown {
			remaining := policy.Cooldown - now.Sub(*rec.HalfOpenSince)
			rec.TotalBlocked++
			rec.LastUpdatedAt = now
			if err := cb.backend.Save(ctx, rec); err != nil {
				return false, StatusView{}, err
			}
			return false, formatView(rec, false, remaining, policy), nil
		}
		t := now
		rec.HalfOpenSince = &t
		rec.LastUpdatedAt = now
		if err := cb.backend.Save(ctx, rec); err != nil {
			return false, StatusView{}, err
		}
		return true, formatView(rec, true, 0, policy), nil
	}
}

func (cb *CircuitBreaker) Record(ctx context.Context, target, outcome string, policy Policy) (StatusView, error) {
	if err := ValidatePolicy(policy); err != nil {
		return StatusView{}, err
	}
	if outcome != "success" && outcome != "failure" {
		return StatusView{}, fmt.Errorf("outcome must be 'success' or 'failure', got %q", outcome)
	}
	target = normalizeTarget(target)

	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := cb.nowFn().UTC()
	rec, err := cb.loadOrDefault(ctx, target, now)
	if err != nil {
		return StatusView{}, err
	}
	priorState := rec.State
	rec.TotalRemediations++
	rec.LastOutcome = outcome
	rec.LastUpdatedAt = now

	if outcome == "success" {
		rec.State = "closed"
		rec.FailureTimestamps = make([]time.Time, 0)
		rec.ConsecutiveFailures = 0
		rec.OpenedAt = nil
		rec.HalfOpenSince = nil
	} else {
		failures := pruneTimestamps(rec.FailureTimestamps, now, policy.Window)
		failures = append(failures, now)
		rec.FailureTimestamps = failures
		rec.ConsecutiveFailures++
		if priorState == "half_open" || len(failures) >= policy.MaxFailures {
			rec.State = "open"
			t := now
			rec.OpenedAt = &t
			rec.HalfOpenSince = nil
		} else {
			rec.State = "closed"
		}
	}

	if err := cb.backend.Save(ctx, rec); err != nil {
		return StatusView{}, err
	}
	allowed := rec.State == "closed"
	var retryAfter time.Duration
	if rec.State == "open" {
		retryAfter = policy.Cooldown
	}
	return formatView(rec, allowed, retryAfter, policy), nil
}

func (cb *CircuitBreaker) Status(ctx context.Context, target string, policy Policy) (StatusView, error) {
	if err := ValidatePolicy(policy); err != nil {
		return StatusView{}, err
	}
	target = normalizeTarget(target)

	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := cb.nowFn().UTC()
	rec, err := cb.loadOrDefault(ctx, target, now)
	if err != nil {
		return StatusView{}, err
	}
	rec.FailureTimestamps = pruneTimestamps(rec.FailureTimestamps, now, policy.Window)

	allowed := true
	var retryAfter time.Duration
	switch rec.State {
	case "open":
		if rec.OpenedAt != nil {
			elapsed := now.Sub(*rec.OpenedAt)
			if elapsed < policy.Cooldown {
				allowed = false
				retryAfter = policy.Cooldown - elapsed
			}
		} else {
			allowed = false
			retryAfter = policy.Cooldown
		}
	case "half_open":
		if rec.HalfOpenSince != nil && now.Sub(*rec.HalfOpenSince) < policy.Cooldown {
			allowed = false
			retryAfter = policy.Cooldown - now.Sub(*rec.HalfOpenSince)
		}
	}
	return formatView(rec, allowed, retryAfter, policy), nil
}

func (cb *CircuitBreaker) Reset(ctx context.Context, target string, policy Policy) (StatusView, error) {
	if err := ValidatePolicy(policy); err != nil {
		return StatusView{}, err
	}
	target = normalizeTarget(target)

	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := cb.nowFn().UTC()
	rec := defaultRecord(target, now)
	if err := cb.backend.Save(ctx, rec); err != nil {
		return StatusView{}, err
	}
	return formatView(rec, true, 0, policy), nil
}
