package keyrotation

import (
	"sort"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

// AttemptOutcome classifies a single decryption attempt.
type AttemptOutcome string

const (
	// AttemptSucceeded means the master key decrypted the data key part.
	AttemptSucceeded AttemptOutcome = "succeeded"
	// AttemptFailed means decryption with this version returned an error.
	AttemptFailed AttemptOutcome = "failed"
)

// AttemptRecord is the trace of one decryption attempt against one version.
type AttemptRecord struct {
	Identity string         `json:"identity"`
	Version  string         `json:"version"`
	Fallback int            `json:"fallback"`
	Routed   bool           `json:"routed"`
	Outcome  AttemptOutcome `json:"outcome"`
	Error    string         `json:"error,omitempty"`
	Duration time.Duration  `json:"duration"`
}

// FileRouteRecord is the canonical "file -> key version -> decryptable
// version set" record required for key-rotation observability.
//
// FileVersion is the version the file was encrypted with (empty for legacy
// files without a marker), RoutedVersion is the version the router selected
// first, and DecryptableVersions is the set of versions that actually
// decrypted the data key. FallbackAttempts counts only non-routed attempts
// and never exceeds the configured budget.
type FileRouteRecord struct {
	File                string          `json:"file"`
	FileVersion         string          `json:"file_version"`
	HasVersionMarker    bool            `json:"has_version_marker"`
	RoutedVersion       string          `json:"routed_version"`
	DecryptableVersions []string        `json:"decryptable_versions"`
	FallbackAttempts    int             `json:"fallback_attempts"`
	FallbackBudget      int             `json:"fallback_budget"`
	BudgetExhausted     bool            `json:"budget_exhausted"`
	Success             bool            `json:"success"`
	Attempts            []AttemptRecord `json:"attempts"`
	StartedAt           time.Time       `json:"started_at"`
	FinishedAt          time.Time       `json:"finished_at"`
}

// Recorder collects FileRouteRecords. It is safe for concurrent use, so the
// same recorder can trace decryption of many files in parallel.
type Recorder struct {
	mu      sync.Mutex
	records []FileRouteRecord
	logger  *logrus.Logger
}

// NewRecorder creates a Recorder that also emits structured log entries.
func NewRecorder() *Recorder {
	return &Recorder{logger: log}
}

// Start opens a record for a file and route. The returned record is mutated
// by the runner and committed through Finish.
func (recorder *Recorder) Start(file string, route Route, budget int) *FileRouteRecord {
	routedVersion := ""
	if len(route.Candidates) > 0 {
		routedVersion = route.Candidates[0].Version
	}
	record := &FileRouteRecord{
		File:             file,
		FileVersion:      route.FileVersion,
		HasVersionMarker: route.HasVersionMarker,
		RoutedVersion:    routedVersion,
		FallbackBudget:   budget,
		StartedAt:        time.Now(),
	}
	recorder.logger.WithFields(logrus.Fields{
		"file":         file,
		"file_version": route.FileVersion,
		"has_marker":   route.HasVersionMarker,
		"candidates":   len(route.Candidates),
		"truncated":    route.Truncated,
	}).Info("Key version routing started")
	return record
}

// LogAttempt appends an attempt trace and emits a structured log line,
// giving live observability of the fallback process instead of only a final
// success or failure.
func (recorder *Recorder) LogAttempt(record *FileRouteRecord, attempt AttemptRecord, decryptable bool) {
	record.Attempts = append(record.Attempts, attempt)
	if attempt.Fallback > 0 {
		record.FallbackAttempts++
	}
	if decryptable {
		record.DecryptableVersions = append(record.DecryptableVersions, attempt.Version)
	}
	entry := recorder.logger.WithFields(logrus.Fields{
		"file":     record.File,
		"identity": attempt.Identity,
		"version":  attempt.Version,
		"fallback": attempt.Fallback,
		"routed":   attempt.Routed,
		"outcome":  attempt.Outcome,
		"duration": attempt.Duration.String(),
	})
	switch attempt.Outcome {
	case AttemptSucceeded:
		entry.Info("Decryption attempt succeeded")
	case AttemptFailed:
		entry.WithField("error", attempt.Error).Warn("Decryption attempt failed; falling back if budget allows")
	}
}

// Finish marks the record complete, normalizes its data and stores it.
func (recorder *Recorder) Finish(record *FileRouteRecord, success, budgetExhausted bool) FileRouteRecord {
	record.Success = success
	record.BudgetExhausted = budgetExhausted
	record.FinishedAt = time.Now()
	sort.Strings(record.DecryptableVersions)
	record.DecryptableVersions = unique(record.DecryptableVersions)

	recorder.mu.Lock()
	recorder.records = append(recorder.records, *record)
	recorder.mu.Unlock()

	recorder.logger.WithFields(logrus.Fields{
		"file":                 record.File,
		"success":              record.Success,
		"fallback_attempts":    record.FallbackAttempts,
		"fallback_budget":      record.FallbackBudget,
		"budget_exhausted":     record.BudgetExhausted,
		"decryptable_versions": record.DecryptableVersions,
		"duration":             record.FinishedAt.Sub(record.StartedAt).String(),
	}).Info("Key version routing finished")
	return *record
}

// Records returns a copy of every committed record.
func (recorder *Recorder) Records() []FileRouteRecord {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	out := make([]FileRouteRecord, len(recorder.records))
	copy(out, recorder.records)
	return out
}

// Lookup returns the committed record for a file, or false when absent.
func (recorder *Recorder) Lookup(file string) (FileRouteRecord, bool) {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	for _, record := range recorder.records {
		if record.File == file {
			return record, true
		}
	}
	return FileRouteRecord{}, false
}

func unique(values []string) []string {
	if len(values) <= 1 {
		return values
	}
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}
