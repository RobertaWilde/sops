package keyrotation

import (
	"fmt"
	"time"

	"github.com/getsops/sops/v3/keys"
)

// FallbackExhaustedError is returned when every candidate within the
// fallback budget failed to decrypt the data key. It lets callers
// distinguish "budget reached, old versions unavailable" from other errors.
type FallbackExhaustedError struct {
	File            string
	Budget          int
	FallbackAttempt int
	LastError       error
}

func (e *FallbackExhaustedError) Error() string {
	return fmt.Sprintf("keyrotation: fallback budget exhausted for %q after %d fallback attempt(s): %v",
		e.File, e.FallbackAttempt, e.LastError)
}

func (e *FallbackExhaustedError) Unwrap() error {
	return e.LastError
}

// Runner executes version-routed decryption plans, enforcing the fallback
// budget and recording an observable trace for every file.
type Runner struct {
	router   *Router
	recorder *Recorder
	config   Config
}

// NewRunner assembles a Runner over the given router and recorder. A nil
// recorder allocates a default one so traces are never silently dropped.
func NewRunner(router *Router, recorder *Recorder, config Config) *Runner {
	if config.MaxFallbacks < 0 {
		config.MaxFallbacks = DefaultMaxFallbacks
	}
	if recorder == nil {
		recorder = NewRecorder()
	}
	return &Runner{
		router:   router,
		recorder: recorder,
		config:   config,
	}
}

// Recorder exposes the trace recorder.
func (runner *Runner) Recorder() *Recorder {
	return runner.recorder
}

// Router exposes the underlying router.
func (runner *Runner) Router() *Router {
	return runner.router
}

// DecryptKeyGroup routes and decrypts one key group, stopping at the first
// version that succeeds. The number of fallback attempts never exceeds
// MaxFallbacks. The returned record is also retained by the recorder.
func (runner *Runner) DecryptKeyGroup(file, fileVersion string, group []keys.MasterKey) ([]byte, FileRouteRecord, error) {
	route := runner.router.Plan(fileVersion, group)
	record := runner.recorder.Start(file, route, runner.config.MaxFallbacks)

	var (
		dataKey   []byte
		lastError error
		success   bool
	)
	for _, candidate := range route.Candidates {
		part, attempt, ok := runner.attempt(candidate)
		runner.recorder.LogAttempt(record, attempt, ok)
		if ok {
			dataKey = part
			success = true
			break
		}
		lastError = fmt.Errorf("version %q: %s", candidate.Version, attempt.Error)
	}

	budgetExhausted := !success && runner.budgetReached(record, route)
	committed := runner.recorder.Finish(record, success, budgetExhausted)
	if !success {
		return nil, committed, &FallbackExhaustedError{
			File:            file,
			Budget:          runner.config.MaxFallbacks,
			FallbackAttempt: record.FallbackAttempts,
			LastError:       lastError,
		}
	}
	return dataKey, committed, nil
}

// ProbeKeyGroup tries every candidate permitted by the fallback budget and
// reports all versions that can decrypt the group. It models the
// "multiple versions can decrypt" case: instead of stopping at the first
// success, it enumerates the decryptable version set for the record.
func (runner *Runner) ProbeKeyGroup(file, fileVersion string, group []keys.MasterKey) (FileRouteRecord, []string, error) {
	route := runner.router.Plan(fileVersion, group)
	record := runner.recorder.Start(file, route, runner.config.MaxFallbacks)

	var (
		lastError error
		success   bool
	)
	for _, candidate := range route.Candidates {
		_, attempt, ok := runner.attempt(candidate)
		runner.recorder.LogAttempt(record, attempt, ok)
		if ok {
			success = true
			continue
		}
		lastError = fmt.Errorf("version %q: %s", candidate.Version, attempt.Error)
	}

	budgetExhausted := !success && runner.budgetReached(record, route)
	committed := runner.recorder.Finish(record, success, budgetExhausted)
	if !success {
		return committed, nil, &FallbackExhaustedError{
			File:            file,
			Budget:          runner.config.MaxFallbacks,
			FallbackAttempt: record.FallbackAttempts,
			LastError:       lastError,
		}
	}
	return committed, append([]string(nil), committed.DecryptableVersions...), nil
}

// attempt performs one bounded decryption attempt and builds its trace.
func (runner *Runner) attempt(candidate Candidate) ([]byte, AttemptRecord, bool) {
	started := time.Now()
	part, err := candidate.Key.Decrypt()
	attempt := AttemptRecord{
		Identity: candidate.Identity,
		Version:  candidate.Version,
		Fallback: candidate.Fallback,
		Routed:   candidate.Routed,
		Duration: time.Since(started),
	}
	if err != nil {
		attempt.Outcome = AttemptFailed
		attempt.Error = err.Error()
		return nil, attempt, false
	}
	attempt.Outcome = AttemptSucceeded
	return part, attempt, true
}

// budgetReached reports whether the fallback budget was the limiting factor
// in the failure: either the route was truncated because of it, or the
// number of fallback attempts hit the cap.
func (runner *Runner) budgetReached(record *FileRouteRecord, route Route) bool {
	if route.Truncated {
		return true
	}
	return record.FallbackAttempts >= runner.config.MaxFallbacks
}
