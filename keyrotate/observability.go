package keyrotate

import (
	"log/slog"
	"sync"
	"time"
)

// Event types emitted by the Manager. They form the stable vocabulary consumed
// by metrics dashboards, audit logs and the provided slog observer.
const (
	EventDecryptOK        = "decrypt_ok"
	EventDecryptReject    = "decrypt_reject"
	EventDecryptError     = "decrypt_error"
	EventRotateStart      = "rotate_start"
	EventRotateOK         = "rotate_ok"
	EventRotateSkip       = "rotate_skip_current"
	EventRotateLegacy     = "rotate_legacy_migrated"
	EventRotateFailed     = "rotate_failed"
	EventKeyRegistered    = "key_registered"
	EventKeyActivated     = "key_activated"
	EventRollback         = "key_rollback"
	EventKeyRetired       = "key_retired"
	EventKeyRejected      = "key_rejected"
	EventStateEvicted     = "state_evicted"
	EventStateOversized   = "state_record_oversized"
	EventStateFileCorrupt = "state_file_corrupt"
	EventLockTimeout      = "rotation_lock_timeout"
	EventRotationCanceled = "rotation_canceled"
	EventPanicRecovered   = "panic_recovered"
)

// Event is one observable component occurrence. Never include plaintext key
// material or config contents in an event.
type Event struct {
	Time        time.Time `json:"time"`
	Type        string    `json:"type"`
	Code        Code      `json:"code,omitempty"`
	Path        string    `json:"path,omitempty"`
	KeyVersion  string    `json:"key_version,omitempty"`
	FromVersion string    `json:"from_version,omitempty"`
	ToVersion   string    `json:"to_version,omitempty"`
	Message     string    `json:"message,omitempty"`
}

// Observer receives every event emitted by a Manager. Implementations must be
// safe for concurrent use; the Manager isolates panics from observers.
type Observer interface {
	Observe(event Event)
}

// ObserverFunc adapts a function to an Observer.
type ObserverFunc func(event Event)

// Observe implements Observer.
func (f ObserverFunc) Observe(event Event) { f(event) }

// Metrics is a concurrency-safe in-memory Observer with counters and
// per-rejection-code totals. It is always attached to a Manager.
type Metrics struct {
	mu         sync.Mutex
	counters   map[string]int64
	rejections map[Code]int64
}

// NewMetrics creates an empty Metrics registry.
func NewMetrics() *Metrics {
	return &Metrics{
		counters:   make(map[string]int64),
		rejections: make(map[Code]int64),
	}
}

// Observe implements Observer.
func (m *Metrics) Observe(event Event) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.counters[event.Type]++
	if (event.Type == EventDecryptReject || event.Type == EventRotateFailed || event.Type == EventKeyRejected) && event.Code != "" {
		m.rejections[event.Code]++
	}
}

// Counter returns the total number of events of the given type.
func (m *Metrics) Counter(eventType string) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.counters[eventType]
}

// RejectionCount returns the number of rejections with the given code.
func (m *Metrics) RejectionCount(code Code) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rejections[code]
}

// MetricsSnapshot is an immutable point-in-time copy of metrics.
type MetricsSnapshot struct {
	Counters   map[string]int64
	Rejections map[Code]int64
}

// Snapshot returns a copy safe to read without holding any lock.
func (m *Metrics) Snapshot() MetricsSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	counters := make(map[string]int64, len(m.counters))
	for key, value := range m.counters {
		counters[key] = value
	}
	rejections := make(map[Code]int64, len(m.rejections))
	for code, value := range m.rejections {
		rejections[code] = value
	}
	return MetricsSnapshot{Counters: counters, Rejections: rejections}
}

// LogObserver writes events through a slog.Logger. Rejections and operational
// failures are logged at WARN; lifecycle and rotation progress at INFO; the
// remaining high-frequency events at DEBUG.
type LogObserver struct {
	Logger *slog.Logger
}

// Observe implements Observer.
func (o LogObserver) Observe(event Event) {
	if o.Logger == nil {
		return
	}
	args := []any{"event", event.Type}
	if event.Code != "" {
		args = append(args, "code", string(event.Code))
	}
	if event.Path != "" {
		args = append(args, "path", event.Path)
	}
	if event.KeyVersion != "" {
		args = append(args, "key_version", event.KeyVersion)
	}
	if event.FromVersion != "" {
		args = append(args, "from_version", event.FromVersion)
	}
	if event.ToVersion != "" {
		args = append(args, "to_version", event.ToVersion)
	}
	if event.Message != "" {
		args = append(args, "msg", event.Message)
	}
	switch event.Type {
	case EventDecryptReject, EventRotateFailed, EventKeyRejected, EventLockTimeout, EventRotationCanceled, EventStateFileCorrupt, EventPanicRecovered:
		o.Logger.Warn("keyrotate: rejection", args...)
	case EventRotateStart, EventRotateOK, EventRotateLegacy, EventKeyRegistered, EventKeyActivated, EventRollback, EventKeyRetired, EventStateEvicted:
		o.Logger.Info("keyrotate: rotation event", args...)
	default:
		o.Logger.Debug("keyrotate: event", args...)
	}
}
