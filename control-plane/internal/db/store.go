package db

import (
	"container/heap"
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/ghostuser/control-plane/internal/models"
)

var ErrNotFound = errors.New("not found")

const maxMemoryRemediations = 1000

type Store interface {
	SaveRun(ctx context.Context, run models.RunRecord) error
	GetRun(ctx context.Context, id string) (models.RunRecord, error)
	ListRuns(ctx context.Context, limit int) ([]models.RunRecord, error)
	CountRuns(ctx context.Context) (int, error)

	UpsertDefect(ctx context.Context, defect models.DefectFinding) (models.DefectFinding, error)
	ListDefects(ctx context.Context, limit int) ([]models.DefectFinding, error)
	CountDefects(ctx context.Context) (int, error)

	SaveBaseline(ctx context.Context, baseline models.BaselineMetric) error
	ListBaselines(ctx context.Context, branch string) ([]models.BaselineMetric, error)

	SaveRemediation(ctx context.Context, event models.RemediationEvent) error
	ListRemediations(ctx context.Context, limit int) ([]models.RemediationEvent, error)
	Close()
}

type MemoryStore struct {
	mu           sync.RWMutex
	runs         map[string]models.RunRecord
	defects      map[string]models.DefectFinding
	baselines    map[string]models.BaselineMetric
	remediations []models.RemediationEvent
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		runs:      make(map[string]models.RunRecord),
		defects:   make(map[string]models.DefectFinding),
		baselines: make(map[string]models.BaselineMetric),
	}
}

func (m *MemoryStore) SaveRun(_ context.Context, run models.RunRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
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

// runMinHeap is a min-heap ordered by oldest CreatedAt at index 0, used to retain
// the top-K newest runs in O(N log K) time and O(K) space.
type runMinHeap []models.RunRecord

func (h runMinHeap) Len() int           { return len(h) }
func (h runMinHeap) Less(i, j int) bool { return h[i].CreatedAt.Before(h[j].CreatedAt) }
func (h runMinHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *runMinHeap) Push(x any)        { *h = append(*h, x.(models.RunRecord)) }
func (h *runMinHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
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
	if limit > 0 && limit < n {
		h := make(runMinHeap, 0, limit)
		for _, r := range m.runs {
			if len(h) < limit {
				heap.Push(&h, r)
			} else if r.CreatedAt.After(h[0].CreatedAt) {
				h[0] = r
				heap.Fix(&h, 0)
			}
		}
		out := make([]models.RunRecord, len(h))
		for i := len(h) - 1; i >= 0; i-- {
			out[i] = heap.Pop(&h).(models.RunRecord)
		}
		return out, nil
	}
	out := make([]models.RunRecord, 0, n)
	for _, r := range m.runs {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (m *MemoryStore) CountRuns(_ context.Context) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.runs), nil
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
	defect.Occurrences = inc
	if defect.FirstSeenAt.IsZero() {
		defect.FirstSeenAt = now
	}
	defect.LastSeenAt = now
	m.defects[defect.Fingerprint] = defect
	return defect, nil
}

type defectMinHeap []models.DefectFinding

func (h defectMinHeap) Len() int           { return len(h) }
func (h defectMinHeap) Less(i, j int) bool { return h[i].LastSeenAt.Before(h[j].LastSeenAt) }
func (h defectMinHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *defectMinHeap) Push(x any)        { *h = append(*h, x.(models.DefectFinding)) }
func (h *defectMinHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

func (m *MemoryStore) ListDefects(_ context.Context, limit int) ([]models.DefectFinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := len(m.defects)
	if n == 0 {
		return make([]models.DefectFinding, 0), nil
	}
	if limit > 0 && limit < n {
		h := make(defectMinHeap, 0, limit)
		for _, d := range m.defects {
			if len(h) < limit {
				heap.Push(&h, d)
			} else if d.LastSeenAt.After(h[0].LastSeenAt) {
				h[0] = d
				heap.Fix(&h, 0)
			}
		}
		out := make([]models.DefectFinding, len(h))
		for i := len(h) - 1; i >= 0; i-- {
			out[i] = heap.Pop(&h).(models.DefectFinding)
		}
		return out, nil
	}
	out := make([]models.DefectFinding, 0, n)
	for _, d := range m.defects {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LastSeenAt.After(out[j].LastSeenAt)
	})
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
	count := n
	if limit > 0 && limit < count {
		count = limit
	}
	out := make([]models.RemediationEvent, 0, count)
	for i := n - 1; i >= n-count; i-- {
		out = append(out, m.remediations[i])
	}
	return out, nil
}

func (m *MemoryStore) Close() {}
