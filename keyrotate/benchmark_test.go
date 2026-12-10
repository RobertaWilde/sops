package keyrotate

import (
	"bytes"
	"context"
	"testing"
)

const benchmarkPayloadSize = 512 << 10 // 512 KiB, crypto-dominated

func benchmarkKeys(tb testing.TB) (oldKey, newKey, plaintext, legacyBlob []byte) {
	return benchmarkKeysSized(tb, benchmarkPayloadSize)
}

func benchmarkKeysSized(tb testing.TB, payloadSize int) (oldKey, newKey, plaintext, legacyBlob []byte) {
	tb.Helper()
	oldKey = make([]byte, 32)
	newKey = make([]byte, 32)
	for i := range oldKey {
		oldKey[i] = byte(i + 1)
		newKey[i] = byte(i + 129)
	}
	line := []byte("sops-config-entry=rotated-key-rotation-component\n")
	plaintext = bytes.Repeat(line, payloadSize/len(line)+1)
	plaintext = plaintext[:payloadSize]
	legacyBlob, err := sealRawAESGCM(oldKey, plaintext)
	if err != nil {
		tb.Fatal(err)
	}
	return oldKey, newKey, plaintext, legacyBlob
}

// BenchmarkRotationBaseline is the pre-existing implementation cost: decrypt a
// raw nonce||GCM blob with the old key and re-seal with the new key in the
// same layout.
func BenchmarkRotationBaseline(b *testing.B) {
	oldKey, newKey, _, legacyBlob := benchmarkKeys(b)
	b.SetBytes(benchmarkPayloadSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		plaintext, err := openRawAESGCM(oldKey, legacyBlob)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := sealRawAESGCM(newKey, plaintext); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkRotationComponent measures the dual-write component transform:
// legacy detection, typed key resolution, versioned envelope sealing, event
// accounting and bounded state integration are all included.
func BenchmarkRotationComponent(b *testing.B) {
	oldKey, newKey, _, legacyBlob := benchmarkKeys(b)
	manager, err := NewManager(
		WithKey(testOldVersion, oldKey),
		WithKey(testNewVersion, newKey),
		WithActiveVersion(testNewVersion),
		WithLegacyKey(testOldVersion, oldKey),
	)
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.SetBytes(benchmarkPayloadSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := manager.RotateBlob(ctx, legacyBlob); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkDecryptMixed measures the version-aware read path over envelopes.
func BenchmarkDecryptVersionedEnvelope(b *testing.B) {
	oldKey, newKey, plaintext, _ := benchmarkKeys(b)
	blob, err := SealEnvelope(plaintext, testNewVersion, newKey, nil)
	if err != nil {
		b.Fatal(err)
	}
	manager, err := NewManager(
		WithKey(testOldVersion, oldKey),
		WithKey(testNewVersion, newKey),
		WithActiveVersion(testNewVersion),
	)
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.SetBytes(benchmarkPayloadSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := manager.Decrypt(ctx, blob); err != nil {
			b.Fatal(err)
		}
	}
}
