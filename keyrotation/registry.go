package keyrotation

import (
	"sort"
	"sync"
)

// Registry tracks the key versions that are currently available for
// decryption. It is the runtime source of truth consulted while routing a
// file to the master key versions that may decrypt it.
//
// A Registry is safe for concurrent use. Reads work on an immutable
// snapshot, so a rotation happening in another goroutine can never mutate
// the view of an in-flight route: concurrent rotations are observed as a
// new snapshot on the next call, never as a torn read.
type Registry struct {
	mu sync.RWMutex
	// versions maps a key identity (for example an AWS KMS ARN, a Vault key
	// path or an age recipient) to the ordered list of available versions.
	versions map[string][]string
}

// NewRegistry creates a Registry pre-populated with the given
// identity -> versions mapping. Each version slice is copied.
func NewRegistry(available map[string][]string) *Registry {
	r := &Registry{versions: make(map[string][]string, len(available))}
	for identity, versions := range available {
		cloned := append([]string(nil), versions...)
		sort.Strings(cloned)
		r.versions[identity] = cloned
	}
	return r
}

// Snapshot returns an immutable copy of the currently available versions.
// Routing decisions are taken against the returned snapshot so that a
// concurrent rotation cannot change the set of candidates mid-route.
func (r *Registry) Snapshot() map[string][]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	snapshot := make(map[string][]string, len(r.versions))
	for identity, versions := range r.versions {
		snapshot[identity] = append([]string(nil), versions...)
	}
	return snapshot
}

// Register adds a version to the registry. Re-registering an existing
// version is a no-op. Versions are stored in lexicographic order, which for
// monotonically increasing version identifiers (KMS/AzKV version ids,
// increasing generation numbers) is also chronological order.
func (r *Registry) Register(identity, version string) {
	if version == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.versions[identity] {
		if existing == version {
			return
		}
	}
	r.versions[identity] = append(r.versions[identity], version)
	sort.Strings(r.versions[identity])
}

// Replace atomically swaps the whole version set for an identity. This
// models a key rotation where the backing key material is replaced.
func (r *Registry) Replace(identity string, versions []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cloned := append([]string(nil), versions...)
	sort.Strings(cloned)
	r.versions[identity] = cloned
}

// Retire removes a single version, modeling decommissioning an old key.
func (r *Registry) Retire(identity, version string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	versions := r.versions[identity]
	for i, existing := range versions {
		if existing == version {
			r.versions[identity] = append(versions[:i], versions[i+1:]...)
			return
		}
	}
}

// rank reports the position of a version within the ordered version list of
// an identity on the given snapshot. A higher rank means a newer version.
// Unknown versions (for example a version rotated away concurrently between
// snapshot and decryption) get rank -1 and ok=false.
func rank(snapshot map[string][]string, identity, version string) (int, bool) {
	for rank, candidate := range snapshot[identity] {
		if candidate == version {
			return rank, true
		}
	}
	return -1, false
}
