package keyrotate

import "sync"

// KeySpec is one versioned AES key. Key material is copied on registration and
// never retained from the caller's slice.
type KeySpec struct {
	Version string
	Key     []byte
}

// KeyRing is the concurrency-safe registry of key generations.
//
// The active version is the only key used for new writes. Every registered
// version remains available for decryption, which is what lets a service read
// a file set split across old and new keys during a rotation or after a
// rollback. Keys are removed only by explicit caller action; forgetting a
// still-referenced version produces an observable unknown_key_version
// rejection instead of a crash.
type KeyRing struct {
	mu     sync.RWMutex
	active string
	keys   map[string][]byte
	order  []string
}

// NewKeyRing creates a ring. If active is empty, the last registered spec is
// active. The active version must be registered.
func NewKeyRing(active string, specs ...KeySpec) (*KeyRing, error) {
	ring := &KeyRing{keys: make(map[string][]byte)}
	for _, spec := range specs {
		if err := ring.add(spec); err != nil {
			return nil, err
		}
	}
	if active == "" {
		if len(ring.order) > 0 {
			active = ring.order[len(ring.order)-1]
		}
	}
	if active != "" {
		if _, ok := ring.keys[active]; !ok {
			return nil, reject(CodeUnknownKeyVersion, "active key version %q is not registered", active)
		}
	}
	ring.active = active
	return ring, nil
}

func (r *KeyRing) add(spec KeySpec) error {
	if err := ValidateVersion(spec.Version); err != nil {
		return err
	}
	if err := validateKey(spec.Key); err != nil {
		return err
	}
	copied := append([]byte(nil), spec.Key...)
	if existing, ok := r.keys[spec.Version]; ok {
		if string(existing) == string(copied) {
			return nil
		}
		return reject(CodeInvalidKey, "key version %q is already registered with different key material", spec.Version)
	}
	r.keys[spec.Version] = copied
	r.order = append(r.order, spec.Version)
	return nil
}

// Add registers (or idempotently re-registers) a key version.
func (r *KeyRing) Add(spec KeySpec) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.add(spec)
}

// Key returns a copy of the key for version and true when registered.
func (r *KeyRing) Key(version string) ([]byte, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	key, ok := r.keys[version]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), key...), true
}

// Has reports whether version is registered for decryption.
func (r *KeyRing) Has(version string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.keys[version]
	return ok
}

// Active returns the version used for new encryption.
func (r *KeyRing) Active() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.active
}

// SetActive switches the write key to an already registered version. This is
// the forward-rotation and rollback switch; it never removes decrypt keys.
func (r *KeyRing) SetActive(version string) error {
	if err := ValidateVersion(version); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.keys[version]; !ok {
		return reject(CodeUnknownKeyVersion, "cannot activate unregistered key version %q", version)
	}
	r.active = version
	return nil
}

// Versions returns registered versions in registration order.
func (r *KeyRing) Versions() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string(nil), r.order...)
}

// KeyCount returns the number of registered versions.
func (r *KeyRing) KeyCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.keys)
}

// Remove forgets a key generation. The active write version cannot be removed;
// switch the active version first (forward rotation or rollback). Removing a
// version that files still reference makes those files fail with an
// observable CodeUnknownKeyVersion rejection, which is the intended hard
// cutover after a rotation has fully converged.
func (r *KeyRing) Remove(version string) error {
	if err := ValidateVersion(version); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active == version {
		return reject(CodeInvalidKey, "cannot remove active key version %q; switch active version first", version)
	}
	if _, ok := r.keys[version]; !ok {
		return reject(CodeUnknownKeyVersion, "key version %q is not registered", version)
	}
	delete(r.keys, version)
	for i, candidate := range r.order {
		if candidate == version {
			r.order = append(r.order[:i], r.order[i+1:]...)
			break
		}
	}
	return nil
}
