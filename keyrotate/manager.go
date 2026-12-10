package keyrotate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"sort"
	"time"
)

// Option configures a Manager.
type Option func(*options)

type options struct {
	ring          *KeyRing
	keys          []KeySpec
	active        string
	stateMax      int
	stateFile     string
	observers     []Observer
	logger        *slog.Logger
	locker        Locker
	legacy        LegacyDecryptor
	legacyVersion string
	legacyKey     []byte
}

// WithKey registers a versioned AES key in the default key ring.
func WithKey(version string, key []byte) Option {
	return func(o *options) {
		o.keys = append(o.keys, KeySpec{Version: version, Key: append([]byte(nil), key...)})
	}
}

// WithKeys registers several versioned keys.
func WithKeys(specs ...KeySpec) Option {
	return func(o *options) {
		for _, spec := range specs {
			o.keys = append(o.keys, KeySpec{Version: spec.Version, Key: append([]byte(nil), spec.Key...)})
		}
	}
}

// WithActiveVersion sets the key version used for new writes.
func WithActiveVersion(version string) Option {
	return func(o *options) { o.active = version }
}

// WithKeyRing uses an externally managed KeyRing. This allows the config
// service to share one ring across components or reload it.
func WithKeyRing(ring *KeyRing) Option {
	return func(o *options) { o.ring = ring }
}

// WithStateMaxEntries sets the hard LRU cap for dual-write rotation state.
func WithStateMaxEntries(entries int) Option {
	return func(o *options) { o.stateMax = entries }
}

// WithStateFile enables durable rotation state at path. The file is written
// atomically after each batch and loaded best-effort at construction.
func WithStateFile(path string) Option {
	return func(o *options) { o.stateFile = path }
}

// WithObserver adds an event observer in addition to the built-in Metrics.
func WithObserver(observer Observer) Option {
	return func(o *options) {
		if observer != nil {
			o.observers = append(o.observers, observer)
		}
	}
}

// WithLogger attaches a slog logger that receives lifecycle and rejection
// events.
func WithLogger(logger *slog.Logger) Option {
	return func(o *options) { o.logger = logger }
}

// WithLocker supplies the batch rotation lock. Defaults to an in-process
// MutexLocker; use WithFileLock for multi-node coordination.
func WithLocker(locker Locker) Option {
	return func(o *options) {
		if locker != nil {
			o.locker = locker
		}
	}
}

// WithFileLock uses a flock-based FileLocker at lockPath with the given
// acquisition timeout (defaults to 30s when non-positive).
func WithFileLock(lockPath string, timeout time.Duration) Option {
	return func(o *options) { o.locker = NewFileLocker(lockPath, timeout) }
}

// WithLegacyKey enables the built-in raw nonce||AES-GCM decoder for metadata
// free files produced by the previous implementation. The key is also
// registered in the key ring under version.
func WithLegacyKey(version string, key []byte) Option {
	return func(o *options) {
		o.legacyVersion = version
		o.legacyKey = append([]byte(nil), key...)
	}
}

// WithLegacyDecryptor plugs in a custom decoder for the previous file format
// (for example a SOPS ENC[...] bridge).
func WithLegacyDecryptor(decryptor LegacyDecryptor) Option {
	return func(o *options) {
		if decryptor != nil {
			o.legacy = decryptor
		}
	}
}

// Manager is the directly callable key-rotation dual-write component. All
// methods are safe for concurrent use by multiple goroutines and, with a
// FileLocker and shared filesystem, by multiple service nodes.
type Manager struct {
	ring          *KeyRing
	state         *StateStore
	stateFile     string
	legacyVersion string
	legacy        LegacyDecryptor
	locker        Locker
	metrics       *Metrics
	observers     []Observer
	log           *slog.Logger
}

// NewManager constructs a Manager and validates all configuration up front.
func NewManager(opts ...Option) (*Manager, error) {
	cfg := &options{stateMax: DefaultMaxStateEntries}
	for _, opt := range opts {
		opt(cfg)
	}

	metrics := NewMetrics()
	logger := cfg.logger
	if logger == nil {
		logger = slog.Default()
	}
	manager := &Manager{
		stateFile:     cfg.stateFile,
		legacyVersion: cfg.legacyVersion,
		legacy:        cfg.legacy,
		locker:        cfg.locker,
		metrics:       metrics,
		log:           logger,
	}
	manager.observers = append([]Observer{metrics}, cfg.observers...)
	if cfg.logger != nil {
		manager.observers = append(manager.observers, LogObserver{Logger: cfg.logger})
	}

	if cfg.ring != nil {
		manager.ring = cfg.ring
	} else {
		specs := append([]KeySpec(nil), cfg.keys...)
		if cfg.legacyKey != nil {
			specs = append(specs, KeySpec{Version: cfg.legacyVersion, Key: cfg.legacyKey})
		}
		ring, err := NewKeyRing(cfg.active, specs...)
		if err != nil {
			return nil, err
		}
		manager.ring = ring
	}
	if cfg.active != "" {
		if err := manager.ring.SetActive(cfg.active); err != nil {
			return nil, err
		}
	}

	state, err := NewStateStore(cfg.stateMax)
	if err != nil {
		return nil, err
	}
	manager.state = state
	if cfg.stateFile != "" {
		manager.loadStateFile()
	}

	if manager.legacy == nil && cfg.legacyKey != nil {
		codec, err := NewRawAESGCMCodec(cfg.legacyVersion, cfg.legacyKey)
		if err != nil {
			return nil, err
		}
		manager.legacy = codec
	}
	if manager.locker == nil {
		manager.locker = NewMutexLocker()
	}
	return manager, nil
}

func (m *Manager) loadStateFile() {
	file, err := os.Open(m.stateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		m.emit(Event{Type: EventStateFileCorrupt, Code: CodeFileIO, Message: err.Error()})
		return
	}
	defer func() { _ = file.Close() }()
	store, err := LoadStateStore(file, m.state.MaxEntries())
	if err != nil {
		m.emit(Event{Type: EventStateFileCorrupt, Code: CodeMalformedEnvelope, Message: err.Error()})
		return
	}
	m.state = store
}

func (m *Manager) emit(event Event) {
	if event.Time.IsZero() {
		event.Time = time.Now()
	}
	for _, observer := range m.observers {
		func(observer Observer) {
			defer func() {
				if recovered := recover(); recovered != nil {
					m.log.Error("keyrotate: observer panicked", "panic", fmt.Sprint(recovered))
				}
			}()
			observer.Observe(event)
		}(observer)
	}
}

func (m *Manager) emitRejection(err *Error) {
	m.emit(Event{
		Type:       EventDecryptReject,
		Code:       err.Code,
		Path:       err.Path,
		KeyVersion: err.KeyVersion,
		Message:    err.Message,
	})
}

// Metrics returns a point-in-time copy of component counters.
func (m *Manager) Metrics() MetricsSnapshot { return m.metrics.Snapshot() }

// Ring returns the underlying key ring.
func (m *Manager) Ring() *KeyRing { return m.ring }

// StateLen returns the current bounded state entry count.
func (m *Manager) StateLen() int { return m.state.Len() }

// StateEvictions returns the number of state records evicted by the hard cap.
func (m *Manager) StateEvictions() int64 { return m.state.Evictions() }

// Close persists durable rotation state. It is safe to call multiple times.
func (m *Manager) Close() error {
	if m.stateFile == "" {
		return nil
	}
	return SaveStateFileAtomic(m.stateFile, m.state)
}

// RegisterKey adds a key generation without changing the active write version.
func (m *Manager) RegisterKey(version string, key []byte) error {
	if err := m.ring.Add(KeySpec{Version: version, Key: key}); err != nil {
		var rejection *Error
		if errors.As(err, &rejection) {
			m.emit(Event{Type: EventKeyRejected, Code: rejection.Code, KeyVersion: version, Message: rejection.Message})
		}
		return err
	}
	m.emit(Event{Type: EventKeyRegistered, KeyVersion: version})
	return nil
}

// RotateKey registers newVersion/newKey and makes it the active write key.
// Previous versions stay registered for decryption, establishing the dual-key
// overlap window required while files are only partially migrated.
func (m *Manager) RotateKey(newVersion string, newKey []byte) error {
	if err := m.RegisterKey(newVersion, newKey); err != nil {
		return err
	}
	if err := m.ring.SetActive(newVersion); err != nil {
		return err
	}
	m.emit(Event{Type: EventKeyActivated, ToVersion: newVersion, Message: "forward rotation"})
	return nil
}

// Activate switches the active write version with an explicit reason
// ("rotate", "rollback" or "manual").
func (m *Manager) Activate(version, reason string) error {
	if err := m.ring.SetActive(version); err != nil {
		return err
	}
	eventType := EventKeyActivated
	if reason == "rollback" {
		eventType = EventRollback
	}
	m.emit(Event{Type: eventType, ToVersion: version, Message: reason})
	return nil
}

// RollbackTo restores version as the active write key. Any newer key remains
// available for decrypting files already migrated during the aborted rotation.
func (m *Manager) RollbackTo(version string) error {
	return m.Activate(version, "rollback")
}

// ForgetKey removes a retired key generation from the ring. It refuses to
// remove the active version. This is the hard cutover step after every file
// has converged to the new version.
func (m *Manager) ForgetKey(version string) error {
	if err := m.ring.Remove(version); err != nil {
		return err
	}
	m.emit(Event{Type: EventKeyRetired, KeyVersion: version})
	return nil
}

// DecryptResult is the outcome of decrypting one blob.
type DecryptResult struct {
	Plaintext  []byte
	KeyVersion string
	Legacy     bool
}

// DecryptOption customizes a decryption call.
type DecryptOption func(*decryptOptions)

type decryptOptions struct {
	aad []byte
}

// WithAAD supplies additional authenticated data that was bound at encryption
// time (for example a logical config identifier).
func WithAAD(aad []byte) DecryptOption {
	return func(o *decryptOptions) { o.aad = append([]byte(nil), aad...) }
}

// Decrypt decrypts a versioned envelope, falling back to the legacy decoder
// for metadata-free blobs. Every failure is a typed *Error and an observable
// rejection event; hostile input can never panic the caller.
func (m *Manager) Decrypt(ctx context.Context, blob []byte, opts ...DecryptOption) (result *DecryptResult, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = reject(CodeInternal, "decrypt panicked: %v", recovered)
			result = nil
			m.emit(Event{Type: EventPanicRecovered, Code: CodeInternal, Message: fmt.Sprint(recovered)})
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, &Error{Code: CodeCanceled, Err: err}
	}
	options := &decryptOptions{}
	for _, opt := range opts {
		opt(options)
	}

	plaintext, keyVersion, err := OpenEnvelope(blob, m.ring, options.aad)
	if err == nil {
		m.emit(Event{Type: EventDecryptOK, KeyVersion: keyVersion})
		return &DecryptResult{Plaintext: plaintext, KeyVersion: keyVersion}, nil
	}
	if !errors.Is(err, ErrNotEnvelope) {
		var rejection *Error
		if errors.As(err, &rejection) {
			m.emitRejection(rejection)
		}
		return nil, err
	}

	if m.legacy == nil {
		rejection := reject(CodeMissingMetadata,
			"blob is not a keyrotate envelope and no legacy decoder is configured")
		m.emitRejection(rejection)
		return nil, rejection
	}
	plaintext, legacyVersion, err := m.legacy.DecryptLegacy(blob)
	if err != nil {
		var rejection *Error
		if errors.As(err, &rejection) {
			m.emitRejection(rejection)
			return nil, rejection
		}
		rejection = rejectWrap(CodeLegacyDecrypt, err, "legacy decryption failed")
		m.emitRejection(rejection)
		return nil, rejection
	}
	if legacyVersion == "" {
		legacyVersion = m.legacyVersion
	}
	m.emit(Event{Type: EventDecryptOK, KeyVersion: legacyVersion, Message: "legacy layout"})
	return &DecryptResult{Plaintext: plaintext, KeyVersion: legacyVersion, Legacy: true}, nil
}

// DecryptFile reads path and decrypts it.
func (m *Manager) DecryptFile(ctx context.Context, path string, opts ...DecryptOption) (*DecryptResult, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		rejection := rejectWrap(CodeFileIO, err, "read config file")
		rejection.Path = path
		m.emit(Event{Type: EventDecryptError, Code: CodeFileIO, Path: path, Message: err.Error()})
		return nil, rejection
	}
	result, err := m.Decrypt(ctx, blob, opts...)
	if err != nil {
		var rejection *Error
		if errors.As(err, &rejection) && rejection.Path == "" {
			rejection.Path = path
		}
		return nil, err
	}
	return result, nil
}

// FileResult is the per-file outcome of a batch decrypt.
type FileResult struct {
	Path       string
	Plaintext  []byte
	KeyVersion string
	Legacy     bool
	Err        error
}

// DecryptFiles decrypts every path independently. One corrupt or forged file
// never aborts the rest; results are returned in input order.
func (m *Manager) DecryptFiles(ctx context.Context, paths []string, opts ...DecryptOption) []FileResult {
	results := make([]FileResult, 0, len(paths))
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			results = append(results, FileResult{
				Path: path,
				Err:  &Error{Code: CodeCanceled, Path: path, Err: err},
			})
			continue
		}
		result, err := m.DecryptFile(ctx, path, opts...)
		fileResult := FileResult{Path: path, Err: err}
		if result != nil {
			fileResult.Plaintext = result.Plaintext
			fileResult.KeyVersion = result.KeyVersion
			fileResult.Legacy = result.Legacy
		}
		results = append(results, fileResult)
	}
	return results
}

// DecryptAll decrypts all paths and returns the successful plaintexts keyed by
// path. When any file fails it returns the partial map together with a
// *BatchError listing every failure, so a startup path can log all problems
// at once instead of crashing on the first.
func (m *Manager) DecryptAll(ctx context.Context, paths []string) (map[string][]byte, error) {
	results := m.DecryptFiles(ctx, paths)
	plaintexts := make(map[string][]byte, len(results))
	failures := make([]FileResult, 0)
	for _, result := range results {
		if result.Err != nil {
			failures = append(failures, result)
			continue
		}
		plaintexts[result.Path] = result.Plaintext
	}
	if len(failures) > 0 {
		return plaintexts, &BatchError{Failures: failures}
	}
	return plaintexts, nil
}

// CoverageFile is the preflight result for one path.
type CoverageFile struct {
	Path       string
	Kind       string
	KeyVersion string
	Registered bool
	Err        error
}

// CoverageReport summarizes the key versions referenced by a file set without
// decrypting contents. It is the startup gate that detects a node missing a
// new key generation before the service attempts to load configs.
type CoverageReport struct {
	Files           []CoverageFile
	MissingVersions []string
	EnvelopedCount  int
	LegacyCount     int
	UnreadableCount int
}

// OK reports whether every file is readable and every declared version is
// present in the ring (legacy files count as covered when a legacy decoder
// is configured).
func (r CoverageReport) OK() bool {
	return r.UnreadableCount == 0 && len(r.MissingVersions) == 0
}

// Coverage inspects all paths and aggregates missing key versions.
func (m *Manager) Coverage(ctx context.Context, paths []string) CoverageReport {
	report := CoverageReport{Files: make([]CoverageFile, 0, len(paths))}
	missing := make(map[string]struct{})
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			report.Files = append(report.Files, CoverageFile{Path: path, Kind: "canceled", Err: err})
			report.UnreadableCount++
			continue
		}
		file := CoverageFile{Path: path}
		blob, err := os.ReadFile(path)
		if err != nil {
			file.Err = rejectWrap(CodeFileIO, err, "read config file")
			report.UnreadableCount++
			report.Files = append(report.Files, file)
			continue
		}
		keyVersion, _, err := InspectEnvelope(blob)
		switch {
		case err == nil:
			file.Kind = "envelope"
			file.KeyVersion = keyVersion
			file.Registered = m.ring.Has(keyVersion)
			report.EnvelopedCount++
			if !file.Registered {
				missing[keyVersion] = struct{}{}
			}
		case errors.Is(err, ErrNotEnvelope):
			file.Kind = "legacy"
			file.Registered = m.legacy != nil
			file.KeyVersion = m.legacyVersion
			report.LegacyCount++
			if !file.Registered {
				missing["<legacy>"] = struct{}{}
			}
		default:
			file.Kind = "malformed"
			file.Err = err
			report.UnreadableCount++
		}
		report.Files = append(report.Files, file)
	}
	for version := range missing {
		report.MissingVersions = append(report.MissingVersions, version)
	}
	sort.Strings(report.MissingVersions)
	return report
}

// RotateStatus describes the outcome of rotating one file.
type RotateStatus string

const (
	RotateStatusRotated RotateStatus = "rotated"
	RotateStatusCurrent RotateStatus = "already_current"
	RotateStatusLegacy  RotateStatus = "legacy_migrated"
	RotateStatusFailed  RotateStatus = "failed"
)

// RotateResult is the per-file rotation outcome.
type RotateResult struct {
	Path        string
	Status      RotateStatus
	FromVersion string
	ToVersion   string
	Bytes       int
	Err         error
}

// RotateBlobResult is the in-memory rotation transform result.
type RotateBlobResult struct {
	Blob        []byte
	FromVersion string
	Legacy      bool
	Changed     bool
}

// RotateBlob applies the rotation transform to an in-memory blob: it decrypts
// with whatever generation protects the blob and re-seals with the active
// key. Blobs already using the active envelope version are returned unchanged.
func (m *Manager) RotateBlob(ctx context.Context, blob []byte) (RotateBlobResult, error) {
	decrypted, err := m.Decrypt(ctx, blob)
	if err != nil {
		return RotateBlobResult{}, err
	}
	active := m.ring.Active()
	if !decrypted.Legacy && decrypted.KeyVersion == active {
		return RotateBlobResult{Blob: blob, FromVersion: decrypted.KeyVersion, Changed: false}, nil
	}
	activeKey, ok := m.ring.Key(active)
	if !ok {
		return RotateBlobResult{}, reject(CodeUnknownKeyVersion, "active version %q has no key material", active)
	}
	resealed, err := SealEnvelope(decrypted.Plaintext, active, activeKey, nil)
	if err != nil {
		return RotateBlobResult{}, err
	}
	return RotateBlobResult{
		Blob:        resealed,
		FromVersion: decrypted.KeyVersion,
		Legacy:      decrypted.Legacy,
		Changed:     true,
	}, nil
}

// RotateFile rotates one file under the batch lock.
func (m *Manager) RotateFile(ctx context.Context, path string) (RotateResult, error) {
	unlock, err := m.locker.Lock(ctx)
	if err != nil {
		err = normalizeLockError(err)
		result := RotateResult{Path: path, Status: RotateStatusFailed, ToVersion: m.ring.Active(), Err: err}
		m.emitLockFailure(err, path)
		return result, err
	}
	defer unlock()
	return m.rotateOne(ctx, path)
}

// RotateFiles rotates all paths as one serialized batch. The lock is held for
// the whole batch so concurrent nodes do not interleave file migrations; the
// operation is idempotent and safe to resume after interruption.
func (m *Manager) RotateFiles(ctx context.Context, paths []string) []RotateResult {
	results := make([]RotateResult, 0, len(paths))
	unlock, err := m.locker.Lock(ctx)
	if err != nil {
		err = normalizeLockError(err)
		m.emitLockFailure(err, "")
		for _, path := range paths {
			results = append(results, RotateResult{
				Path: path, Status: RotateStatusFailed, ToVersion: m.ring.Active(), Err: err,
			})
		}
		return results
	}
	defer unlock()

	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			results = append(results, RotateResult{
				Path: path, Status: RotateStatusFailed, ToVersion: m.ring.Active(),
				Err: &Error{Code: CodeCanceled, Path: path, Err: err},
			})
			continue
		}
		result, _ := m.rotateOne(ctx, path)
		results = append(results, result)
	}
	if m.stateFile != "" {
		if err := SaveStateFileAtomic(m.stateFile, m.state); err != nil {
			m.emit(Event{Type: EventStateFileCorrupt, Code: CodeFileIO, Message: err.Error()})
		}
	}
	return results
}

func (m *Manager) emitLockFailure(err error, path string) {
	code := RejectionCode(err)
	if code == "" {
		code = CodeLockTimeout
	}
	eventType := EventLockTimeout
	if code == CodeCanceled {
		eventType = EventRotationCanceled
	}
	m.emit(Event{Type: eventType, Code: code, Path: path, Message: err.Error()})
}

func normalizeLockError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return &Error{Code: CodeCanceled, Err: err, Message: "rotation canceled while waiting for the rotation lock"}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &Error{Code: CodeLockTimeout, Err: err, Message: "timed out while waiting for the rotation lock"}
	}
	return err
}

func (m *Manager) rotateOne(ctx context.Context, path string) (result RotateResult, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = RotateResult{Path: path, Status: RotateStatusFailed, ToVersion: m.ring.Active()}
			err = reject(CodeInternal, "rotate panicked: %v", recovered)
			result.Err = err
			m.emit(Event{Type: EventPanicRecovered, Code: CodeInternal, Path: path, Message: fmt.Sprint(recovered)})
		}
	}()
	result = RotateResult{Path: path, ToVersion: m.ring.Active()}
	m.emit(Event{Type: EventRotateStart, Path: path, ToVersion: result.ToVersion})

	blob, readErr := os.ReadFile(path)
	if readErr != nil {
		return m.rotateFailure(result, rejectWrap(CodeFileIO, readErr, "read config file"))
	}
	rotated, rotateErr := m.RotateBlob(ctx, blob)
	if rotateErr != nil {
		return m.rotateFailure(result, rotateErr)
	}
	result.FromVersion = rotated.FromVersion
	if !rotated.Changed {
		result.Status = RotateStatusCurrent
		m.recordState(StateRecord{
			Path: path, FromVersion: rotated.FromVersion, ToVersion: result.ToVersion,
			Status: StateDone, Attempts: m.nextAttempts(path),
		})
		m.emit(Event{Type: EventRotateSkip, Path: path, KeyVersion: rotated.FromVersion, ToVersion: result.ToVersion})
		return result, nil
	}
	if rotated.Legacy {
		result.Status = RotateStatusLegacy
	} else {
		result.Status = RotateStatusRotated
	}

	m.recordState(StateRecord{
		Path: path, FromVersion: rotated.FromVersion, ToVersion: result.ToVersion,
		Status: StateInProgress, Attempts: m.nextAttempts(path) + 1,
	})
	mode := os.FileMode(0o644)
	if info, statErr := os.Stat(path); statErr == nil {
		mode = info.Mode()
	}
	if writeErr := writeFileAtomic(path, rotated.Blob, mode); writeErr != nil {
		m.recordState(StateRecord{
			Path: path, FromVersion: rotated.FromVersion, ToVersion: result.ToVersion,
			Status: StateFailed, Attempts: m.nextAttempts(path) + 1,
		})
		return m.rotateFailure(result, writeErr)
	}
	result.Bytes = len(rotated.Blob)
	m.recordState(StateRecord{
		Path: path, FromVersion: rotated.FromVersion, ToVersion: result.ToVersion,
		Status: StateDone, Attempts: m.nextAttempts(path) + 1,
	})
	eventType := EventRotateOK
	if rotated.Legacy {
		eventType = EventRotateLegacy
	}
	m.emit(Event{
		Type: eventType, Path: path,
		FromVersion: rotated.FromVersion, ToVersion: result.ToVersion,
	})
	return result, nil
}

func (m *Manager) nextAttempts(path string) int {
	if record, ok := m.state.Get(path); ok {
		return record.Attempts
	}
	return 0
}

func (m *Manager) rotateFailure(result RotateResult, err error) (RotateResult, error) {
	result.Status = RotateStatusFailed
	result.Err = err
	var rejection *Error
	if errors.As(err, &rejection) {
		if rejection.Path == "" {
			rejection.Path = result.Path
		}
		m.emit(Event{
			Type: EventRotateFailed, Code: rejection.Code, Path: result.Path,
			KeyVersion: rejection.KeyVersion, Message: rejection.Message,
		})
	} else {
		m.emit(Event{Type: EventRotateFailed, Code: CodeInternal, Path: result.Path, Message: err.Error()})
	}
	return result, err
}

func (m *Manager) recordState(record StateRecord) {
	evicted, err := m.state.Put(record)
	if err != nil {
		m.emit(Event{Type: EventStateOversized, Code: CodeStateTooLarge, Path: record.Path, Message: err.Error()})
		return
	}
	if evicted != nil {
		m.emit(Event{
			Type: EventStateEvicted, Path: evicted.Path,
			FromVersion: evicted.FromVersion, ToVersion: evicted.ToVersion,
			Message: "LRU eviction enforced the hard state cap",
		})
	}
}
