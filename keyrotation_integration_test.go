package sops

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getsops/sops/v3/keyrotation"
)

type routedFakeKey struct {
	identity    string
	version     string
	decryptable bool
}

var _ keyrotation.VersionedMasterKey = (*routedFakeKey)(nil)

func (k *routedFakeKey) Encrypt([]byte) error          { return nil }
func (k *routedFakeKey) EncryptIfNeeded([]byte) error  { return nil }
func (k *routedFakeKey) EncryptedDataKey() []byte      { return []byte("enc") }
func (k *routedFakeKey) SetEncryptedDataKey([]byte)    {}
func (k *routedFakeKey) NeedsRotation() bool           { return false }
func (k *routedFakeKey) ToString() string              { return k.identity + "#" + k.version }
func (k *routedFakeKey) ToMap() map[string]interface{} { return nil }
func (k *routedFakeKey) TypeToIdentifier() string      { return "routed-fake" }
func (k *routedFakeKey) KeyVersion() string            { return k.version }
func (k *routedFakeKey) KeyIdentity() string           { return k.identity }
func (k *routedFakeKey) Decrypt() ([]byte, error) {
	if !k.decryptable {
		return nil, errors.New("routed fake key cannot decrypt")
	}
	return []byte("the-data-key"), nil
}

func newRoutingRunner(registry *keyrotation.Registry, maxFallbacks int) *keyrotation.Runner {
	config := keyrotation.Config{MaxFallbacks: maxFallbacks}
	return keyrotation.NewRunner(keyrotation.NewRouter(registry, config), keyrotation.NewRecorder(), config)
}

func TestGetDataKeyWithVersionRoutingFallback(t *testing.T) {
	registry := keyrotation.NewRegistry(map[string][]string{
		"kms/key-a": {"v1", "v2", "v3"},
	})
	runner := newRoutingRunner(registry, 2)

	metadata := Metadata{
		KeyVersion: "v3",
		KeyGroups: []KeyGroup{
			{
				&routedFakeKey{identity: "kms/key-a", version: "v1", decryptable: true},
				&routedFakeKey{identity: "kms/key-a", version: "v2", decryptable: true},
				&routedFakeKey{identity: "kms/key-a", version: "v3", decryptable: false},
			},
		},
	}

	dataKey, err := metadata.GetDataKeyWithVersionRouting(runner)
	require.NoError(t, err)
	assert.Equal(t, []byte("the-data-key"), dataKey)

	record, ok := runner.Recorder().Lookup("keygroup-0")
	require.True(t, ok)
	assert.Equal(t, "v3", record.FileVersion)
	assert.Equal(t, []string{"v2"}, record.DecryptableVersions)
	assert.Equal(t, 1, record.FallbackAttempts)
	assert.True(t, record.Success)
}

func TestGetDataKeyWithVersionRoutingExhausted(t *testing.T) {
	registry := keyrotation.NewRegistry(map[string][]string{
		"kms/key-a": {"v1", "v2", "v3"},
	})
	runner := newRoutingRunner(registry, 0)

	metadata := Metadata{
		KeyVersion: "v3",
		KeyGroups: []KeyGroup{
			{
				&routedFakeKey{identity: "kms/key-a", version: "v3", decryptable: false},
				&routedFakeKey{identity: "kms/key-a", version: "v2", decryptable: true},
			},
		},
	}

	_, err := metadata.GetDataKeyWithVersionRouting(runner)
	require.Error(t, err)

	record, ok := runner.Recorder().Lookup("keygroup-0")
	require.True(t, ok)
	assert.True(t, record.BudgetExhausted)
	assert.Empty(t, record.DecryptableVersions)
}

func TestVersionRoutingProbeListsAllDecryptable(t *testing.T) {
	registry := keyrotation.NewRegistry(map[string][]string{
		"kms/key-a": {"v1", "v2", "v3"},
	})
	runner := newRoutingRunner(registry, 3)

	metadata := Metadata{
		KeyVersion: "v3",
		KeyGroups: []KeyGroup{
			{
				&routedFakeKey{identity: "kms/key-a", version: "v1", decryptable: true},
				&routedFakeKey{identity: "kms/key-a", version: "v2", decryptable: false},
				&routedFakeKey{identity: "kms/key-a", version: "v3", decryptable: true},
			},
		},
	}

	decryptable, err := metadata.VersionRoutingProbe(runner)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"v1", "v3"}, decryptable[0])
}

func TestVersionRoutingRequiresRunner(t *testing.T) {
	metadata := Metadata{}
	_, err := metadata.GetDataKeyWithVersionRouting(nil)
	require.Error(t, err)
}
