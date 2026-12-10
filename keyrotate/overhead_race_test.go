//go:build race

package keyrotate

import (
	"context"
	"testing"
	"time"
)

// Under the race detector instrumentation amplifies bookkeeping and locking
// differently from production, so this variant only guards against a gross
// regression; the strict 1.10x gate runs in the normal (non-race) test build.
func TestRotationOverheadBudgetRaceSmoke(t *testing.T) {
	oldKey, newKey, _, legacyBlob := benchmarkKeys(t)
	manager, err := NewManager(
		WithKey(testOldVersion, oldKey),
		WithKey(testNewVersion, newKey),
		WithActiveVersion(testNewVersion),
		WithLegacyKey(testOldVersion, oldKey),
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	const iterations = 16
	baselineStart := time.Now()
	for i := 0; i < iterations; i++ {
		plaintext, err := openRawAESGCM(oldKey, legacyBlob)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sealRawAESGCM(newKey, plaintext); err != nil {
			t.Fatal(err)
		}
	}
	baselineDuration := time.Since(baselineStart)

	componentStart := time.Now()
	for i := 0; i < iterations; i++ {
		if _, err := manager.RotateBlob(ctx, legacyBlob); err != nil {
			t.Fatal(err)
		}
	}
	componentDuration := time.Since(componentStart)
	ratio := float64(componentDuration) / float64(baselineDuration)
	t.Logf("race build ratio=%.3fx baseline=%v component=%v", ratio, baselineDuration, componentDuration)
	if ratio > 2.0 {
		t.Fatalf("race build overhead %.3fx indicates a regression", ratio)
	}
}
