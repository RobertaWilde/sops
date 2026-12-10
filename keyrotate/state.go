package keyrotate

import (
	"container/list"
	"fmt"
	"sync"
	"time"
)

// Hard bounds for the dual-write rotation state. The entry count cap is
// enforced by LRU eviction inside StateStore; record field lengths are bounded
// by the version/path constants. Memory use of the state set is therefore a
// deterministic function of MaxEntries, never of the number of files ever
// rotated.
const (
	DefaultMaxStateEntries = 10000
	MaxAllowedStateEntries = 1_000_000
)

// StateStatus is the lifecycle of one file's dual-write progress record.
type StateStatus string

const (
	StatePending    StateStatus = "pending"
	StateInProgress StateStatus = "in_progress"
	StateDone       StateStatus = "done"
	StateFailed     StateStatus = "failed"
)

// StateRecord tracks the two key generations involved for one target file.
// The envelope itself is the source of truth for idempotent resume; this
// record is bounded progress/observability state.
type StateRecord struct {
	Path        string      `json:"path"`
	FromVersion string      `json:"from_version,omitempty"`
	ToVersion   string      `json:"to_version,omitempty"`
	Status      StateStatus `json:"status"`
	Attempts    int         `json:"attempts"`
	UpdatedAt   time.Time   `json:"updated_at"`
}

// StateStore is a concurrency-safe bounded LRU map of rotation records.
type StateStore struct {
	mu         sync.Mutex
	maxEntries int
	lru        *list.List
	items      map[string]*list.Element
	evictions  int64
}

// NewStateStore creates a store with a hard entry cap. A non-positive cap
// selects DefaultMaxStateEntries; caps above MaxAllowedStateEntries are
// rejected so configuration cannot request an unbounded-ish state set.
func NewStateStore(maxEntries int) (*StateStore, error) {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxStateEntries
	}
	if maxEntries > MaxAllowedStateEntries {
		return nil, fmt.Errorf("keyrotate: state max entries must be in [1, %d], got %d", MaxAllowedStateEntries, maxEntries)
	}
	return &StateStore{
		maxEntries: maxEntries,
		lru:        list.New(),
		items:      make(map[string]*list.Element),
	}, nil
}

// MaxEntries returns the enforced hard cap.
func (s *StateStore) MaxEntries() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.maxEntries
}

// Len returns the current number of records.
func (s *StateStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lru.Len()
}

// Evictions returns the total number of records evicted to enforce the cap.
func (s *StateStore) Evictions() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.evictions
}

// Put inserts or updates a record. When the cap is exceeded the least recently
// used record is evicted and returned. An oversized path is rejected with
// CodeStateTooLarge and the store is unchanged.
func (s *StateStore) Put(record StateRecord) (*StateRecord, error) {
	if record.Path == "" {
		return nil, reject(CodeMalformedEnvelope, "state record path is empty")
	}
	if len(record.Path) > MaxPathLength {
		return nil, reject(CodeStateTooLarge, "state path is %d bytes, limit %d", len(record.Path), MaxPathLength)
	}
	if record.UpdatedAt.IsZero() {
		record.UpdatedAt = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if element, ok := s.items[record.Path]; ok {
		value := record
		element.Value = &value
		s.lru.MoveToFront(element)
		return nil, nil
	}
	element := s.lru.PushFront(&record)
	s.items[record.Path] = element
	if s.lru.Len() > s.maxEntries {
		oldest := s.lru.Back()
		evicted := oldest.Value.(*StateRecord)
		s.lru.Remove(oldest)
		delete(s.items, evicted.Path)
		s.evictions++
		copy := *evicted
		return &copy, nil
	}
	return nil, nil
}

// Get returns a copy of the record for path.
func (s *StateStore) Get(path string) (StateRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	element, ok := s.items[path]
	if !ok {
		return StateRecord{}, false
	}
	return *element.Value.(*StateRecord), true
}

// Delete removes a record.
func (s *StateStore) Delete(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if element, ok := s.items[path]; ok {
		s.lru.Remove(element)
		delete(s.items, path)
	}
}

// Snapshot returns all records from newest to oldest.
func (s *StateStore) Snapshot() []StateRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	records := make([]StateRecord, 0, s.lru.Len())
	for element := s.lru.Front(); element != nil; element = element.Next() {
		records = append(records, *element.Value.(*StateRecord))
	}
	return records
}
