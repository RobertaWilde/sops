//go:build !race

package keyrotate

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// TestRotationOverheadBudget enforces the acceptance bound that the component
// rotation costs at most 1.10x the existing baseline rotation.
//
// The two transforms execute the same AES-GCM open+seal operations; the
// component only adds envelope framing, one bounded state upsert and event
// accounting. Wall-clock micro-measurements on a shared CI host are noisy, so
// each attempt uses alternating-order paired windows and takes the minimum
// window per side (scheduling stalls only add time), and the test retries a
// few times to sample an uncontended window. The steady-state numbers are also
// available via BenchmarkRotationBaseline and BenchmarkRotationComponent.
func TestRotationOverheadBudget(t *testing.T) {
	const payloadSize = 256 << 10
	oldKey, newKey, _, legacyBlob := benchmarkKeysSized(t, payloadSize)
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

	baselineOnce := func() {
		plaintext, err := openRawAESGCM(oldKey, legacyBlob)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sealRawAESGCM(newKey, plaintext); err != nil {
			t.Fatal(err)
		}
	}
	componentOnce := func() {
		if _, err := manager.RotateBlob(ctx, legacyBlob); err != nil {
			t.Fatal(err)
		}
	}

	verified, err := manager.RotateBlob(ctx, legacyBlob)
	if err != nil {
		t.Fatal(err)
	}
	originalPlaintext, err := openRawAESGCM(oldKey, legacyBlob)
	if err != nil {
		t.Fatal(err)
	}
	openedPlaintext, _, err := OpenEnvelope(verified.Blob, manager.Ring(), nil)
	if err != nil {
		t.Fatalf("component output not readable: %v", err)
	}
	if !bytes.Equal(openedPlaintext, originalPlaintext) {
		t.Fatal("component rotation changed plaintext")
	}

	for i := 0; i < 8; i++ {
		baselineOnce()
		componentOnce()
	}

	measureRatio := func() float64 {
		const windows = 9
		const iterations = 64
		measureWindow := func(operation func()) time.Duration {
			start := time.Now()
			for i := 0; i < iterations; i++ {
				operation()
			}
			return time.Since(start)
		}
		var bestBaseline, bestComponent time.Duration
		for window := 0; window < windows; window++ {
			var baselineWindow, componentWindow time.Duration
			if window%2 == 0 {
				baselineWindow = measureWindow(baselineOnce)
				componentWindow = measureWindow(componentOnce)
			} else {
				componentWindow = measureWindow(componentOnce)
				baselineWindow = measureWindow(baselineOnce)
			}
			if window == 0 || baselineWindow < bestBaseline {
				bestBaseline = baselineWindow
			}
			if window == 0 || componentWindow < bestComponent {
				bestComponent = componentWindow
			}
		}
		return float64(bestComponent) / float64(bestBaseline)
	}

	bestRatio := 1.0e9
	for attempt := 0; attempt < 3; attempt++ {
		ratio := measureRatio()
		t.Logf("rotation overhead attempt %d: ratio=%.3fx (budget 1.10x)", attempt+1, ratio)
		if ratio < bestRatio {
			bestRatio = ratio
		}
	}
	if bestRatio > 1.10 {
		t.Fatalf("component rotation overhead best observed ratio %.3fx exceeds the 1.10x budget", bestRatio)
	}
}
