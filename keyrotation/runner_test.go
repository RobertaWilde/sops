package keyrotation

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getsops/sops/v3/keys"
)

var errFakeDecrypt = errors.New("fake decryption failure")

func versionedGroup(decryptable ...string) ([]keys.MasterKey, map[string]*fakeVersionedKey) {
	byVersion := make(map[string]*fakeVersionedKey, len(decryptable))
	group := make([]keys.MasterKey, 0, len(decryptable))
	for _, version := range decryptable {
		key := &fakeVersionedKey{identity: "kms/key-a", version: version, decryptable: true}
		byVersion[version] = key
		group = append(group, key)
	}
	return group, byVersion
}

func TestDecryptKeyGroupFallsBackWithinBudget(t *testing.T) {
	registry := NewRegistry(map[string][]string{"kms/key-a": {"v1", "v2", "v3"}})
	config := Config{MaxFallbacks: 2}
	runner := NewRunner(NewRouter(registry, config), NewRecorder(), config)

	group, byVersion := versionedGroup("v1", "v2", "v3")
	// Routed version v3 is broken; v2 still works.
	byVersion["v3"].decryptable = false

	part, record, err := runner.DecryptKeyGroup("secret.json", "v3", group)
	require.NoError(t, err)
	assert.Equal(t, []byte("data-key-part"), part)

	assert.Equal(t, "v3", record.FileVersion)
	assert.Equal(t, "v3", record.RoutedVersion)
	assert.Equal(t, []string{"v2"}, record.DecryptableVersions)
	assert.Equal(t, 1, record.FallbackAttempts)
	assert.True(t, record.Success)
	assert.False(t, record.BudgetExhausted)
	require.Len(t, record.Attempts, 2)
	assert.Equal(t, AttemptFailed, record.Attempts[0].Outcome)
	assert.Equal(t, AttemptSucceeded, record.Attempts[1].Outcome)
	assert.Equal(t, 1, record.Attempts[1].Fallback)

	stored, ok := runner.Recorder().Lookup("secret.json")
	require.True(t, ok)
	assert.Equal(t, record, stored)
}

func TestDecryptKeyGroupFallbackBudgetExhausted(t *testing.T) {
	registry := NewRegistry(map[string][]string{"kms/key-a": {"v1", "v2", "v3", "v4"}})
	config := Config{MaxFallbacks: 1}
	runner := NewRunner(NewRouter(registry, config), NewRecorder(), config)

	group, byVersion := versionedGroup("v1", "v2", "v3", "v4")
	// Routed v4 and first fallback v3 fail. v2 would work but is outside
	// the budget, so decryption must give up.
	byVersion["v4"].decryptable = false
	byVersion["v3"].decryptable = false

	_, record, err := runner.DecryptKeyGroup("secret.json", "v4", group)
	require.Error(t, err)

	var exhausted *FallbackExhaustedError
	require.ErrorAs(t, err, &exhausted)
	assert.Equal(t, 1, exhausted.FallbackAttempt)
	assert.True(t, record.BudgetExhausted)
	assert.False(t, record.Success)
	assert.Empty(t, record.DecryptableVersions)
	require.Len(t, record.Attempts, 2)
	assert.Equal(t, 0, byVersion["v2"].calls, "v2 must never be tried beyond the budget")
}

func TestProbeKeyGroupEnumeratesAllDecryptableVersions(t *testing.T) {
	registry := NewRegistry(map[string][]string{"kms/key-a": {"v1", "v2", "v3"}})
	config := Config{MaxFallbacks: 3}
	runner := NewRunner(NewRouter(registry, config), NewRecorder(), config)

	group, byVersion := versionedGroup("v1", "v2", "v3")
	byVersion["v2"].decryptable = false

	record, decryptable, err := runner.ProbeKeyGroup("multi.json", "v3", group)
	require.NoError(t, err)

	assert.ElementsMatch(t, []string{"v1", "v3"}, decryptable)
	assert.ElementsMatch(t, []string{"v1", "v3"}, record.DecryptableVersions)
	require.Len(t, record.Attempts, 3)
	assert.Equal(t, AttemptFailed, record.Attempts[1].Outcome)
}

func TestDecryptKeyGroupWithoutVersionMarker(t *testing.T) {
	registry := NewRegistry(map[string][]string{"kms/key-a": {"v1", "v2"}})
	config := Config{MaxFallbacks: DefaultMaxFallbacks}
	runner := NewRunner(NewRouter(registry, config), NewRecorder(), config)

	group, byVersion := versionedGroup("v1", "v2")
	byVersion["v2"].decryptable = false

	_, record, err := runner.DecryptKeyGroup("legacy.json", "", group)
	require.NoError(t, err)

	assert.False(t, record.HasVersionMarker)
	assert.Equal(t, "v2", record.RoutedVersion)
	assert.Equal(t, []string{"v1"}, record.DecryptableVersions)
	assert.Equal(t, 1, record.FallbackAttempts)
}

func TestConcurrentRotationDoesNotCorruptInFlightRoute(t *testing.T) {
	registry := NewRegistry(map[string][]string{"kms/key-a": {"v1", "v2"}})
	config := Config{MaxFallbacks: 5}
	runner := NewRunner(NewRouter(registry, config), NewRecorder(), config)

	group, _ := versionedGroup("v1", "v2")

	var wg sync.WaitGroup
	for round := 0; round < 50; round++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _, err := runner.DecryptKeyGroup("concurrent.json", "v2", group)
			assert.NoError(t, err)
		}()
		go func() {
			defer wg.Done()
			registry.Register("kms/key-a", fmt.Sprintf("v%d", 3+round%3))
			registry.Retire("kms/key-a", "v1")
			registry.Register("kms/key-a", "v1")
		}()
	}
	wg.Wait()

	// Every committed record must remain internally consistent: fallback
	// counts never exceed the budget and attempts are fully traced.
	for _, record := range runner.Recorder().Records() {
		assert.LessOrEqual(t, record.FallbackAttempts, config.MaxFallbacks)
		assert.NotEmpty(t, record.Attempts)
		assert.True(t, record.Success)
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv(EnvMaxFallbacks, "0")
	assert.Equal(t, 0, ConfigFromEnv().MaxFallbacks)

	t.Setenv(EnvMaxFallbacks, "7")
	assert.Equal(t, 7, ConfigFromEnv().MaxFallbacks)

	t.Setenv(EnvMaxFallbacks, "not-a-number")
	assert.Equal(t, DefaultMaxFallbacks, ConfigFromEnv().MaxFallbacks)
}

func TestRouterPlan10kFilesUnder300ms(t *testing.T) {
	registry := NewRegistry(map[string][]string{
		"kms/key-a": {"v1", "v2", "v3", "v4"},
	})
	router := NewRouter(registry, Config{MaxFallbacks: 2})

	files := make([][]keys.MasterKey, 10000)
	markers := make([]string, 10000)
	for i := range files {
		group := make([]keys.MasterKey, 4)
		for j, version := range []string{"v1", "v2", "v3", "v4"} {
			group[j] = &fakeVersionedKey{identity: "kms/key-a", version: version, decryptable: true}
		}
		files[i] = group
		markers[i] = []string{"v1", "v2", "v3", "v4"}[i%4]
	}

	// Warm up allocations so the measurement reflects steady-state routing.
	router.Plan(markers[0], files[0])

	begin := time.Now()
	for i := 0; i < len(files); i++ {
		route := router.Plan(markers[i], files[i])
		if len(route.Candidates) != 3 {
			t.Fatalf("expected 3 bounded candidates, got %d", len(route.Candidates))
		}
	}
	elapsed := time.Since(begin)

	assert.Less(t, elapsed, 300*time.Millisecond, "10k version routes must complete within 300ms, took %s", elapsed)
}

func BenchmarkPlan10kFiles(b *testing.B) {
	registry := NewRegistry(map[string][]string{
		"kms/key-a": {"v1", "v2", "v3", "v4"},
	})
	router := NewRouter(registry, Config{MaxFallbacks: 2})

	const fileCount = 10000
	files := make([][]keys.MasterKey, fileCount)
	markers := make([]string, fileCount)
	for i := range files {
		group := make([]keys.MasterKey, 4)
		for j, version := range []string{"v1", "v2", "v3", "v4"} {
			group[j] = &fakeVersionedKey{identity: "kms/key-a", version: version, decryptable: true}
		}
		files[i] = group
		markers[i] = []string{"v1", "v2", "v3", "v4"}[i%4]
	}

	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		for i := 0; i < fileCount; i++ {
			router.Plan(markers[i], files[i])
		}
	}
}
