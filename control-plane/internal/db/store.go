package db

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/ghostuser/control-plane/internal/models"
)

var ErrNotFound = errors.New("not found")

const (
	maxMemoryRuns         = 500
	maxMemoryDefects      = 2000
	maxMemoryRemediations = 1000
)

type Store interface {
	SaveRun(ctx context.Context, run models.RunRecord) error
	GetRun(ctx context.Context, id string) (models.RunRecord, error)
	ListRuns(ctx context.Context, limit int) ([]models.RunRecord, error)
	CountRuns(ctx context.Context) (int, error)
	ReapStaleRuns(ctx context.Context, olderThan time.Duration, reason string) (int, error)

	UpsertDefect(ctx context.Context, defect models.DefectFinding) (models.DefectFinding, error)
	ListDefects(ctx context.Context, limit int) ([]models.DefectFinding, error)
	CountDefects(ctx context.Context) (int, error)

	SaveBaseline(ctx context.Context, baseline models.BaselineMetric) error
	ReplaceBaselines(ctx context.Context, branch string, baselines []models.BaselineMetric) error
	UpsertBaselines(ctx context.Context, branch string, baselines []models.BaselineMetric) error
	ListBaselines(ctx context.Context, branch string) ([]models.BaselineMetric, error)

	SaveRemediation(ctx context.Context, event models.RemediationEvent) error
	ListRemediations(ctx context.Context, limit int) ([]models.RemediationEvent, error)

	GetCircuitBreaker(ctx context.Context, target string) (models.CircuitBreakerRecord, error)
	SaveCircuitBreaker(ctx context.Context, rec models.CircuitBreakerRecord) error
	UpdateCircuitBreaker(ctx context.Context, target string, fn func(rec models.CircuitBreakerRecord, exists bool) (next models.CircuitBreakerRecord, save bool, err error)) (models.CircuitBreakerRecord, error)
	Close()
}

type MemoryStore struct {
	mu           sync.RWMutex
	runs         map[string]models.RunRecord
	defects      map[string]models.DefectFinding
	baselines    map[string]models.BaselineMetric
	remediations []models.RemediationEvent
	breakers     map[string]models.CircuitBreakerRecord
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		runs:      make(map[string]models.RunRecord),
		defects:   make(map[string]models.DefectFinding),
		baselines: make(map[string]models.BaselineMetric),
		breakers:  make(map[string]models.CircuitBreakerRecord),
	}
}

func (m *MemoryStore) SaveRun(_ context.Context, run models.RunRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.runs[run.ID]; !exists && len(m.runs) >= maxMemoryRuns {
		var oldestID string
		var oldestAt time.Time
		first := true
		for id, existing := range m.runs {
			if first || existing.CreatedAt.Before(oldestAt) {
				oldestID = id
				oldestAt = existing.CreatedAt
				first = false
			}
		}
		if oldestID != "" {
			delete(m.runs, oldestID)
		}
	}
	m.runs[run.ID] = run
	return nil
}

func (m *MemoryStore) GetRun(_ context.Context, id string) (models.RunRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.runs[id]
	if !ok {
		return models.RunRecord{}, ErrNotFound
	}
	return r, nil
}

func (m *MemoryStore) ListRuns(_ context.Context, limit int) ([]models.RunRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := len(m.runs)
	if n == 0 {
		return make([]models.RunRecord, 0), nil
	}
	if limit == 1 {
		var best models.RunRecord
		first := true
		for _, r := range m.runs {
			if first || r.CreatedAt.After(best.CreatedAt) {
				best = r
				first = false
			}
		}
		return []models.RunRecord{best}, nil
	}
	out := make([]models.RunRecord, 0, n)
	for _, r := range m.runs {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) CountRuns(_ context.Context) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.runs), nil
}

func (m *MemoryStore) ReapStaleRuns(_ context.Context, olderThan time.Duration, reason string) (int, error) {
	if reason == "" {
		reason = "interrupted by control-plane restart"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	var cutoff time.Time
	if olderThan > 0 {
		cutoff = now.Add(-olderThan)
	}
	reaped := 0
	for id, r := range m.runs {
		if r.Status != "running" {
			continue
		}
		if olderThan > 0 && r.CreatedAt.After(cutoff) {
			continue
		}
		r.Status = "failed"
		r.GatePassed = false
		t := now
		r.CompletedAt = &t
		r.GateReport.Passed = false
		reasons := append([]string(nil), r.GateReport.Reasons...)
		r.GateReport.Reasons = append(reasons, reason)
		m.runs[id] = r
		reaped++
	}
	return reaped, nil
}

func (m *MemoryStore) UpsertDefect(_ context.Context, defect models.DefectFinding) (models.DefectFinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	inc := defect.Occurrences
	if inc <= 0 {
		inc = 1
	}
	if existing, ok := m.defects[defect.Fingerprint]; ok {
		existing.Occurrences += inc
		existing.LastSeenAt = now
		existing.RunID = defect.RunID
		existing.Title = defect.Title
		existing.Description = defect.Description
		existing.Severity = defect.Severity
		existing.TraceID = defect.TraceID
		existing.Traceparent = defect.Traceparent
		if defect.Code != "" {
			existing.Code = defect.Code
		}
		if len(defect.Evidence) > 0 {
			existing.Evidence = defect.Evidence
		}
		if defect.ReproCurl != "" {
			existing.ReproCurl = defect.ReproCurl
		}
		if defect.ReproPlaywright != "" {
			existing.ReproPlaywright = defect.ReproPlaywright
		}
		if defect.ScreenshotPath != "" {
			existing.ScreenshotPath = defect.ScreenshotPath
		}
		if defect.TraceZipPath != "" {
			existing.TraceZipPath = defect.TraceZipPath
		}
		if defect.HarPath != "" {
			existing.HarPath = defect.HarPath
		}
		if defect.ConsoleLogPath != "" {
			existing.ConsoleLogPath = defect.ConsoleLogPath
		}
		m.defects[defect.Fingerprint] = existing
		return existing, nil
	}
	if len(m.defects) >= maxMemoryDefects {
		var oldestFP string
		var oldestAt time.Time
		first := true
		for fp, existing := range m.defects {
			if first || existing.LastSeenAt.Before(oldestAt) {
				oldestFP = fp
				oldestAt = existing.LastSeenAt
				first = false
			}
		}
		if oldestFP != "" {
			delete(m.defects, oldestFP)
		}
	}
	defect.Occurrences = inc
	if defect.FirstSeenAt.IsZero() {
		defect.FirstSeenAt = now
	}
	defect.LastSeenAt = now
	m.defects[defect.Fingerprint] = defect
	return defect, nil
}

func (m *MemoryStore) ListDefects(_ context.Context, limit int) ([]models.DefectFinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := len(m.defects)
	if n == 0 {
		return make([]models.DefectFinding, 0), nil
	}
	out := make([]models.DefectFinding, 0, n)
	for _, d := range m.defects {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LastSeenAt.After(out[j].LastSeenAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) CountDefects(_ context.Context) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.defects), nil
}

func (m *MemoryStore) SaveBaseline(_ context.Context, baseline models.BaselineMetric) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if baseline.UpdatedAt.IsZero() {
		baseline.UpdatedAt = time.Now().UTC()
	}
	m.baselines[baseline.Branch+":"+baseline.Key] = baseline
	return nil
}

func (m *MemoryStore) ReplaceBaselines(_ context.Context, branch string, baselines []models.BaselineMetric) error {
	if len(baselines) == 0 {
		return errors.New("replace baselines requires at least one metric")
	}
	if branch == "" {
		branch = "main"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, existing := range m.baselines {
		if existing.Branch == branch {
			delete(m.baselines, k)
		}
	}
	now := time.Now().UTC()
	for _, b := range baselines {
		b.Branch = branch
		if b.UpdatedAt.IsZero() {
			b.UpdatedAt = now
		}
		if b.KnownFingerprints != nil {
			b.KnownFingerprints = append([]string(nil), b.KnownFingerprints...)
		} else {
			b.KnownFingerprints = make([]string, 0)
		}
		m.baselines[branch+":"+b.Key] = b
	}
	return nil
}

func (m *MemoryStore) UpsertBaselines(_ context.Context, branch string, baselines []models.BaselineMetric) error {
	if len(baselines) == 0 {
		return errors.New("upsert baselines requires at least one metric")
	}
	if branch == "" {
		branch = "main"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for _, b := range baselines {
		b.Branch = branch
		if b.UpdatedAt.IsZero() {
			b.UpdatedAt = now
		}
		if b.KnownFingerprints != nil {
			b.KnownFingerprints = append([]string(nil), b.KnownFingerprints...)
		} else {
			b.KnownFingerprints = make([]string, 0)
		}
		m.baselines[branch+":"+b.Key] = b
	}
	return nil
}

func (m *MemoryStore) ListBaselines(_ context.Context, branch string) ([]models.BaselineMetric, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]models.BaselineMetric, 0, len(m.baselines))
	for _, b := range m.baselines {
		if branch == "" || b.Branch == branch {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Key < out[j].Key
	})
	return out, nil
}

func (m *MemoryStore) SaveRemediation(_ context.Context, event models.RemediationEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	}
	m.remediations = append(m.remediations, event)
	if len(m.remediations) > maxMemoryRemediations {
		m.remediations = m.remediations[len(m.remediations)-maxMemoryRemediations:]
	}
	return nil
}

func (m *MemoryStore) ListRemediations(_ context.Context, limit int) ([]models.RemediationEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := len(m.remediations)
	if n == 0 {
		return make([]models.RemediationEvent, 0), nil
	}
	out := make([]models.RemediationEvent, 0, n)
	for i := n - 1; i >= 0; i-- {
		out = append(out, m.remediations[i])
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func cloneBreakerRecord(rec models.CircuitBreakerRecord) models.CircuitBreakerRecord {
	cp := rec
	cp.FailureTimestamps = make([]time.Time, len(rec.FailureTimestamps))
	copy(cp.FailureTimestamps, rec.FailureTimestamps)
	if rec.OpenedAt != nil {
		t := *rec.OpenedAt
		cp.OpenedAt = &t
	}
	if rec.HalfOpenSince != nil {
		t := *rec.HalfOpenSince
		cp.HalfOpenSince = &t
	}
	return cp
}

func (m *MemoryStore) GetCircuitBreaker(_ context.Context, target string) (models.CircuitBreakerRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.breakers[target]
	if !ok {
		return models.CircuitBreakerRecord{}, ErrNotFound
	}
	return cloneBreakerRecord(rec), nil
}

func (m *MemoryStore) SaveCircuitBreaker(_ context.Context, rec models.CircuitBreakerRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec.LastUpdatedAt.IsZero() {
		rec.LastUpdatedAt = time.Now().UTC()
	}
	m.breakers[rec.Target] = cloneBreakerRecord(rec)
	return nil
}

func (m *MemoryStore) UpdateCircuitBreaker(
	_ context.Context,
	target string,
	fn func(rec models.CircuitBreakerRecord, exists bool) (next models.CircuitBreakerRecord, save bool, err error),
) (models.CircuitBreakerRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, exists := m.breakers[target]
	if exists {
		rec = cloneBreakerRecord(rec)
	}
	next, save, err := fn(rec, exists)
	if err != nil {
		return models.CircuitBreakerRecord{}, err
	}
	if save {
		next.Target = target
		if next.LastUpdatedAt.IsZero() {
			next.LastUpdatedAt = time.Now().UTC()
		}
		m.breakers[target] = cloneBreakerRecord(next)
	}
	return cloneBreakerRecord(next), nil
}

func (m *MemoryStore) Close() {}
