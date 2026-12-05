package keyrotation

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getsops/sops/v3/keys"
)

// fakeVersionedKey is a test double implementing VersionedMasterKey. The
// decryptable flag decides whether Decrypt succeeds, letting tests model old
// and new key versions without a real KMS.
type fakeVersionedKey struct {
	mu          sync.Mutex
	identity    string
	version     string
	decryptable bool
	decryptErr  error
	calls       int
}

func (k *fakeVersionedKey) Encrypt([]byte) error          { return nil }
func (k *fakeVersionedKey) EncryptIfNeeded([]byte) error  { return nil }
func (k *fakeVersionedKey) EncryptedDataKey() []byte      { return []byte("enc") }
func (k *fakeVersionedKey) SetEncryptedDataKey([]byte)    {}
func (k *fakeVersionedKey) NeedsRotation() bool           { return false }
func (k *fakeVersionedKey) ToString() string              { return k.identity + "#" + k.version }
func (k *fakeVersionedKey) ToMap() map[string]interface{} { return nil }
func (k *fakeVersionedKey) TypeToIdentifier() string      { return "fake" }
func (k *fakeVersionedKey) KeyVersion() string            { return k.version }
func (k *fakeVersionedKey) KeyIdentity() string           { return k.identity }
func (k *fakeVersionedKey) Decrypt() ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls++
	if k.decryptErr != nil {
		return nil, k.decryptErr
	}
	if !k.decryptable {
		return nil, errFakeDecrypt
	}
	return []byte("data-key-part"), nil
}

// legacyKey does not implement VersionedMasterKey, modeling pre-existing
// backends and files without version markers.
type legacyKey struct {
	name        string
	decryptable bool
}

func (k *legacyKey) Encrypt([]byte) error          { return nil }
func (k *legacyKey) EncryptIfNeeded([]byte) error  { return nil }
func (k *legacyKey) EncryptedDataKey() []byte      { return []byte("enc") }
func (k *legacyKey) SetEncryptedDataKey([]byte)    {}
func (k *legacyKey) NeedsRotation() bool           { return false }
func (k *legacyKey) ToString() string              { return k.name }
func (k *legacyKey) ToMap() map[string]interface{} { return nil }
func (k *legacyKey) TypeToIdentifier() string      { return "legacy" }
func (k *legacyKey) Decrypt() ([]byte, error) {
	if !k.decryptable {
		return nil, errFakeDecrypt
	}
	return []byte("data-key-part"), nil
}

var _ keys.MasterKey = (*fakeVersionedKey)(nil)
var _ VersionedMasterKey = (*fakeVersionedKey)(nil)
var _ keys.MasterKey = (*legacyKey)(nil)

func versionsOf(candidates []Candidate) []string {
	out := make([]string, len(candidates))
	for i, candidate := range candidates {
		out[i] = candidate.Version
	}
	return out
}

func TestPlanRoutesFileMarkedVersionFirst(t *testing.T) {
	registry := NewRegistry(map[string][]string{
		"kms/key-a": {"v1", "v2", "v3"},
	})
	router := NewRouter(registry, Config{MaxFallbacks: 2})
	group := []keys.MasterKey{
		&fakeVersionedKey{identity: "kms/key-a", version: "v1"},
		&fakeVersionedKey{identity: "kms/key-a", version: "v2"},
		&fakeVersionedKey{identity: "kms/key-a", version: "v3"},
	}

	route := router.Plan("v2", group)

	require.Len(t, route.Candidates, 3)
	assert.Equal(t, "v2", route.Candidates[0].Version)
	assert.True(t, route.Candidates[0].Routed)
	assert.Equal(t, 0, route.Candidates[0].Fallback)
	assert.Equal(t, []string{"v2", "v3", "v1"}, versionsOf(route.Candidates))
	assert.False(t, route.Truncated)
}

func TestPlanWithoutVersionMarkerUsesNewestFirst(t *testing.T) {
	registry := NewRegistry(map[string][]string{
		"kms/key-a": {"v1", "v2", "v3"},
	})
	router := NewRouter(registry, Config{MaxFallbacks: DefaultMaxFallbacks})
	group := []keys.MasterKey{
		&fakeVersionedKey{identity: "kms/key-a", version: "v1"},
		&fakeVersionedKey{identity: "kms/key-a", version: "v2"},
		&fakeVersionedKey{identity: "kms/key-a", version: "v3"},
	}

	route := router.Plan("", group)

	assert.False(t, route.HasVersionMarker)
	require.Len(t, route.Candidates, 3)
	assert.Equal(t, "v3", route.Candidates[0].Version)
	assert.Equal(t, []string{"v3", "v2", "v1"}, versionsOf(route.Candidates))
}

func TestPlanEnforcesFallbackBudget(t *testing.T) {
	registry := NewRegistry(map[string][]string{
		"kms/key-a": {"v1", "v2", "v3", "v4", "v5"},
	})
	router := NewRouter(registry, Config{MaxFallbacks: 1})
	group := []keys.MasterKey{
		&fakeVersionedKey{identity: "kms/key-a", version: "v1"},
		&fakeVersionedKey{identity: "kms/key-a", version: "v2"},
		&fakeVersionedKey{identity: "kms/key-a", version: "v3"},
		&fakeVersionedKey{identity: "kms/key-a", version: "v4"},
		&fakeVersionedKey{identity: "kms/key-a", version: "v5"},
	}

	route := router.Plan("v5", group)

	// One routed attempt plus exactly MaxFallbacks fallback attempts.
	assert.True(t, route.Truncated)
	require.Len(t, route.Candidates, 2)
	assert.Equal(t, "v5", route.Candidates[0].Version)
	assert.Equal(t, 1, route.Candidates[1].Fallback)
	for _, candidate := range route.Candidates {
		assert.LessOrEqual(t, candidate.Fallback, 1)
	}
}

func TestPlanMarkedVersionRotatedAwayFallsBackToNewest(t *testing.T) {
	registry := NewRegistry(map[string][]string{
		"kms/key-a": {"v3", "v4"},
	})
	router := NewRouter(registry, Config{MaxFallbacks: 2})
	group := []keys.MasterKey{
		&fakeVersionedKey{identity: "kms/key-a", version: "v1"},
		&fakeVersionedKey{identity: "kms/key-a", version: "v3"},
		&fakeVersionedKey{identity: "kms/key-a", version: "v4"},
	}

	// File still says v1, but v1 was retired from the registry. The key is
	// still present in the file's key group, just no longer registered.
	route := router.Plan("v1", group)

	require.Len(t, route.Candidates, 3)
	assert.Equal(t, "v4", route.Candidates[0].Version)
	// The marker no longer matches a registered version, so the first
	// candidate carries fallback semantics rather than a clean route.
	assert.False(t, route.Candidates[0].Routed)
	// Known versions lead in descending rank; the stale v1 key, unknown to
	// the registry, is demoted behind every known version.
	assert.Equal(t, []string{"v4", "v3", "v1"}, versionsOf(route.Candidates))
	assert.False(t, route.Candidates[2].Routed)
}

func TestPlanSupportsLegacyUnversionedKeys(t *testing.T) {
	router := NewRouter(nil, Config{MaxFallbacks: DefaultMaxFallbacks})
	group := []keys.MasterKey{
		&legacyKey{name: "legacy-1"},
		&legacyKey{name: "legacy-2"},
	}

	route := router.Plan("", group)

	require.Len(t, route.Candidates, 2)
	assert.Equal(t, "legacy-1", route.Candidates[0].Identity)
	assert.Equal(t, "", route.Candidates[0].Version)
	// Original ordering is preserved deterministically for unknown keys.
	assert.Equal(t, "legacy-2", route.Candidates[1].Identity)
}

func TestPlanEmptyGroup(t *testing.T) {
	router := NewRouter(nil, Config{MaxFallbacks: DefaultMaxFallbacks})
	route := router.Plan("v1", nil)
	assert.Empty(t, route.Candidates)
}

func TestRegistrySnapshotIsolationUnderRotation(t *testing.T) {
	registry := NewRegistry(map[string][]string{
		"kms/key-a": {"v1", "v2"},
	})
	snapshot := registry.Snapshot()

	// Concurrent-style rotation after the snapshot was taken.
	registry.Replace("kms/key-a", []string{"v3"})

	assert.Equal(t, []string{"v1", "v2"}, snapshot["kms/key-a"])
	assert.Equal(t, []string{"v3"}, registry.Snapshot()["kms/key-a"])
}
