package keyrotate

import (
	"bytes"
	"testing"
)

func TestEnvelopeRoundTripKeySizes(t *testing.T) {
	for _, size := range []int{16, 24, 32} {
		key := make([]byte, size)
		for i := range key {
			key[i] = byte(i + size)
		}
		plaintext := []byte("config-service secret payload")
		blob, err := SealEnvelope(plaintext, "k1", key, nil)
		if err != nil {
			t.Fatalf("size %d seal: %v", size, err)
		}
		ring, err := NewKeyRing("k1", KeySpec{Version: "k1", Key: key})
		if err != nil {
			t.Fatalf("ring: %v", err)
		}
		got, kid, err := OpenEnvelope(blob, ring, nil)
		if err != nil {
			t.Fatalf("size %d open: %v", size, err)
		}
		if kid != "k1" || !bytes.Equal(got, plaintext) {
			t.Fatalf("size %d mismatch kid=%q plain=%q", size, kid, got)
		}
	}
}

func TestEnvelopeAADBinding(t *testing.T) {
	key := randomTestKey(t)
	plaintext := []byte("bound config")
	blob, err := SealEnvelope(plaintext, testNewVersion, key, []byte("/etc/config/app.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	ring, err := NewKeyRing(testNewVersion, KeySpec{Version: testNewVersion, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenEnvelope(blob, ring, []byte("/etc/config/app.yaml")); err != nil {
		t.Fatalf("correct AAD should decrypt: %v", err)
	}
	if _, _, err := OpenEnvelope(blob, ring, []byte("/other/path")); RejectionCode(err) != CodeAuthenticationFailed {
		t.Fatalf("wrong AAD should fail auth, got code=%q err=%v", RejectionCode(err), err)
	}
	if _, _, err := OpenEnvelope(blob, ring, nil); RejectionCode(err) != CodeAuthenticationFailed {
		t.Fatalf("missing AAD should fail auth, got %v", err)
	}
}

func TestKeyRingLifecycle(t *testing.T) {
	oldKey := randomTestKey(t)
	newKey := randomTestKey(t)
	ring, err := NewKeyRing(testOldVersion,
		KeySpec{Version: testOldVersion, Key: oldKey},
		KeySpec{Version: testNewVersion, Key: newKey},
	)
	if err != nil {
		t.Fatal(err)
	}
	if ring.Active() != testOldVersion {
		t.Fatalf("active = %q", ring.Active())
	}
	if err := ring.SetActive(testNewVersion); err != nil {
		t.Fatal(err)
	}
	if ring.Active() != testNewVersion {
		t.Fatalf("active after switch = %q", ring.Active())
	}
	if !ring.Has(testOldVersion) {
		t.Fatal("previous key must remain decryptable")
	}
	if err := ring.SetActive("missing"); RejectionCode(err) != CodeUnknownKeyVersion {
		t.Fatalf("activate missing: %v", err)
	}
	if err := ring.Add(KeySpec{Version: "bad version!", Key: oldKey}); RejectionCode(err) != CodeInvalidVersion {
		t.Fatalf("bad version: %v", err)
	}
	if err := ring.Add(KeySpec{Version: "short", Key: []byte("too-short")}); RejectionCode(err) != CodeInvalidKey {
		t.Fatalf("bad key: %v", err)
	}
	conflicting := append([]byte(nil), oldKey...)
	conflicting[0] ^= 0xff
	if err := ring.Add(KeySpec{Version: testOldVersion, Key: conflicting}); RejectionCode(err) != CodeInvalidKey {
		t.Fatalf("same version different key must be rejected: %v", err)
	}
	if err := ring.Add(KeySpec{Version: testOldVersion, Key: oldKey}); err != nil {
		t.Fatalf("identical re-registration should be idempotent: %v", err)
	}
	if _, err := NewKeyRing("nope", KeySpec{Version: testOldVersion, Key: oldKey}); RejectionCode(err) != CodeUnknownKeyVersion {
		t.Fatalf("constructor active validation: %v", err)
	}
}

func TestKeyRingRemoveRetirement(t *testing.T) {
	oldKey := randomTestKey(t)
	newKey := randomTestKey(t)
	ring, err := NewKeyRing(testNewVersion,
		KeySpec{Version: testOldVersion, Key: oldKey},
		KeySpec{Version: testNewVersion, Key: newKey},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.Remove(testNewVersion); RejectionCode(err) != CodeInvalidKey {
		t.Fatalf("removing active version must be refused: %v", err)
	}
	if err := ring.Remove(testOldVersion); err != nil {
		t.Fatalf("remove retired version: %v", err)
	}
	if ring.Has(testOldVersion) {
		t.Fatal("retired version should be gone")
	}
	if err := ring.Remove(testOldVersion); RejectionCode(err) != CodeUnknownKeyVersion {
		t.Fatalf("double remove: %v", err)
	}
	blob, err := SealEnvelope([]byte("old file"), testOldVersion, oldKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenEnvelope(blob, ring, nil); RejectionCode(err) != CodeUnknownKeyVersion {
		t.Fatalf("decrypt with retired key should reject observably: %v", err)
	}

	observer := newRecordingObserver()
	manager, err := NewManager(
		WithKey(testOldVersion, oldKey),
		WithKey(testNewVersion, newKey),
		WithActiveVersion(testNewVersion),
		WithObserver(observer),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.ForgetKey(testOldVersion); err != nil {
		t.Fatal(err)
	}
	if observer.countType(EventKeyRetired) != 1 {
		t.Fatalf("retire event missing: %v", observer.snapshot())
	}
}

func TestStateStoreHardCapLRU(t *testing.T) {
	store, err := NewStateStore(3)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		_, err := store.Put(StateRecord{Path: pathFor(i), Status: StateDone})
		if err != nil {
			t.Fatal(err)
		}
	}
	if store.Len() != 3 {
		t.Fatalf("Len=%d want 3", store.Len())
	}
	if store.Evictions() != 2 {
		t.Fatalf("Evictions=%d want 2", store.Evictions())
	}
	for i := 2; i < 5; i++ {
		if _, ok := store.Get(pathFor(i)); !ok {
			t.Errorf("path %d should survive LRU", i)
		}
	}
	for i := 0; i < 2; i++ {
		if _, ok := store.Get(pathFor(i)); ok {
			t.Errorf("path %d should have been evicted", i)
		}
	}
	// Updating an existing record must not grow the store or evict.
	if _, err := store.Put(StateRecord{Path: pathFor(4), Status: StateFailed, Attempts: 3}); err != nil {
		t.Fatal(err)
	}
	if store.Len() != 3 || store.Evictions() != 2 {
		t.Fatalf("update changed cap accounting: len=%d evictions=%d", store.Len(), store.Evictions())
	}
	longPath := string(make([]byte, MaxPathLength+1))
	if _, err := store.Put(StateRecord{Path: longPath}); RejectionCode(err) != CodeStateTooLarge {
		t.Fatalf("oversized path should be rejected, got %v", err)
	}
}

func pathFor(i int) string {
	return "configs/file-" + string(rune('a'+i)) + ".yaml"
}
