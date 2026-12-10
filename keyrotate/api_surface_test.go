package keyrotate

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestManagerRotateKeyLifecycleAndOptionWiring(t *testing.T) {
	fixture := newOldOnlyFixture(t, 4)
	ctx := context.Background()

	ring, err := NewKeyRing(testOldVersion,
		KeySpec{Version: testOldVersion, Key: fixture.oldKey},
		KeySpec{Version: testNewVersion, Key: fixture.newKey},
	)
	if err != nil {
		t.Fatal(err)
	}
	legacyCodec, err := NewRawAESGCMCodec(testOldVersion, fixture.oldKey)
	if err != nil {
		t.Fatal(err)
	}
	observer := newRecordingObserver()
	manager, err := NewManager(
		WithKeys(
			KeySpec{Version: testOldVersion, Key: fixture.oldKey},
			KeySpec{Version: testNewVersion, Key: fixture.newKey},
		),
		WithKeyRing(ring),
		WithLocker(NewMutexLocker()),
		WithLegacyDecryptor(legacyCodec),
		WithStateMaxEntries(8),
		WithObserver(observer),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })

	if versions := ring.Versions(); len(versions) != 2 || ring.KeyCount() != 2 {
		t.Fatalf("ring versions=%v count=%d", versions, ring.KeyCount())
	}

	// The ring starts active on v1; legacy-seeded files decrypt through the
	// injected LegacyDecryptor.
	legacyPath := fixture.paths[1] // i=1 -> legacy raw layout in newOldOnlyFixture
	result, err := manager.DecryptFile(ctx, legacyPath)
	if err != nil {
		t.Fatalf("legacy via injected decoder: %v", err)
	}
	if !result.Legacy || !bytes.Equal(result.Plaintext, fixture.content[legacyPath]) {
		t.Fatalf("legacy result wrong: %+v", result)
	}

	// RotateKey registers (idempotently) and switches the active write key.
	if err := manager.RotateKey(testNewVersion, fixture.newKey); err != nil {
		t.Fatalf("RotateKey: %v", err)
	}
	if ring.Active() != testNewVersion {
		t.Fatalf("active=%q", ring.Active())
	}
	if err := manager.RotateKey(testOldVersion, randomTestKey(t)); RejectionCode(err) != CodeInvalidKey {
		t.Fatalf("conflicting re-registration: %v", err)
	}

	results := manager.RotateFiles(ctx, fixture.paths)
	for _, item := range results {
		if item.Err != nil {
			t.Fatalf("RotateFiles after RotateKey %s: %v", filepath.Base(item.Path), item.Err)
		}
	}
	for _, path := range fixture.paths {
		kid, _, inspectErr := InspectEnvelope(mustRead(t, path))
		if inspectErr != nil || kid != testNewVersion {
			t.Fatalf("after RotateKey %s kid=%q err=%v", filepath.Base(path), kid, inspectErr)
		}
	}
	if manager.metrics.Counter(EventKeyActivated) == 0 {
		t.Fatal("key_activated metric missing")
	}
	if manager.metrics.RejectionCount(CodeInvalidKey) != 1 {
		t.Fatal("conflicting key rejection not counted")
	}
	if observer.countType(EventKeyActivated) == 0 {
		t.Fatal("key activation event not observed")
	}

	// AAD passes through the Manager decrypt option.
	aad := []byte("logical-config-id")
	bound, err := SealEnvelope([]byte("aad-bound"), testNewVersion, fixture.newKey, aad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Decrypt(ctx, bound, WithAAD(aad)); err != nil {
		t.Fatalf("Decrypt with matching AAD: %v", err)
	}
	if _, err := manager.Decrypt(ctx, bound, WithAAD([]byte("other"))); RejectionCode(err) != CodeAuthenticationFailed {
		t.Fatalf("AAD mismatch code=%q err=%v", RejectionCode(err), err)
	}

	// StateStore.Delete is part of the bounded store API.
	if _, err := manager.state.Put(StateRecord{Path: "ephemeral", Status: StateDone}); err != nil {
		t.Fatal(err)
	}
	manager.state.Delete("ephemeral")
	if _, ok := manager.state.Get("ephemeral"); ok {
		t.Fatal("Delete should remove the record")
	}
}

func TestRawAESGCMCodecSealOpen(t *testing.T) {
	key := randomTestKey(t)
	codec, err := NewRawAESGCMCodec("legacy", key)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := codec.Seal([]byte("legacy codec round trip"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := codec.Open(blob)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plaintext, []byte("legacy codec round trip")) {
		t.Fatalf("plaintext=%q", plaintext)
	}
	decrypted, version, err := codec.DecryptLegacy(blob)
	if err != nil || version != "legacy" || !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("DecryptLegacy wrong: %s %q %v", decrypted, version, err)
	}
}

func TestFileLockerTimeoutIsObservable(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "nested", "rotation.lock")
	holder := NewFileLocker(lockPath, time.Second)
	unlock, err := holder.Lock(context.Background())
	if err != nil {
		t.Fatalf("holder lock: %v", err)
	}
	defer unlock()

	fixture := newMixedFixture(t, 1)
	observer := newRecordingObserver()
	manager, err := NewManager(
		WithKey(testOldVersion, fixture.oldKey),
		WithKey(testNewVersion, fixture.newKey),
		WithActiveVersion(testNewVersion),
		WithFileLock(lockPath, 150*time.Millisecond),
		WithObserver(observer),
	)
	if err != nil {
		t.Fatal(err)
	}

	results := manager.RotateFiles(context.Background(), fixture.paths[:1])
	if len(results) != 1 {
		t.Fatalf("results=%d", len(results))
	}
	if results[0].Err == nil || !IsRejection(results[0].Err) {
		t.Fatalf("expected typed lock rejection, got %v", results[0].Err)
	}
	if code := RejectionCode(results[0].Err); code != CodeLockTimeout {
		t.Fatalf("code=%q want %s", code, CodeLockTimeout)
	}
	if manager.metrics.Counter(EventLockTimeout) == 0 {
		t.Fatal("lock timeout not counted")
	}
	if observer.countType(EventLockTimeout) == 0 {
		t.Fatal("lock timeout event not observed")
	}

}

func TestContextCancellationBatches(t *testing.T) {
	fixture := newMixedFixture(t, 4)
	manager := fixture.manager()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := manager.Decrypt(ctx, mustRead(t, fixture.paths[0])); RejectionCode(err) != CodeCanceled {
		t.Fatalf("Decrypt canceled code=%q err=%v", RejectionCode(err), err)
	}
	results := manager.DecryptFiles(ctx, fixture.paths)
	for _, result := range results {
		if RejectionCode(result.Err) != CodeCanceled {
			t.Fatalf("DecryptFiles %s code=%q", result.Path, RejectionCode(result.Err))
		}
	}
	rotations := manager.RotateFiles(ctx, fixture.paths)
	for _, result := range rotations {
		if RejectionCode(result.Err) != CodeCanceled {
			t.Fatalf("RotateFiles %s code=%q", result.Path, RejectionCode(result.Err))
		}
	}
}

func TestBatchErrorUnwrapAndMessage(t *testing.T) {
	err := &BatchError{Failures: []FileResult{
		{Path: "a", Err: &Error{Code: CodeUnknownKeyVersion, KeyVersion: "v9"}},
		{Path: "b", Err: &Error{Code: CodeAuthenticationFailed}},
	}}
	if err.Error() != "keyrotate: 2 file(s) failed" {
		t.Fatalf("Error()=%q", err.Error())
	}
	var rejection *Error
	if !errors.As(err, &rejection) || rejection.Code != CodeUnknownKeyVersion {
		t.Fatalf("errors.As should reach first typed rejection: %+v", rejection)
	}
	if !IsRejection(err) {
		t.Fatal("BatchError should be detectable as rejection chain")
	}
}
