package keyrotate

import (
	"bytes"
	"context"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestAdversarialForgedKeyVersions(t *testing.T) {
	fixture := newMixedFixture(t, 1)
	observer := newRecordingObserver()
	manager := fixture.manager(WithObserver(observer))
	ctx := context.Background()

	forgedKids := []string{
		"v999",
		"",
		"../../../../etc/passwd",
		"v 2",
		"v\n2",
		"v\x002",
		string(bytes.Repeat([]byte("x"), MaxVersionLength+1)),
		"v/../v2",
	}
	for _, kid := range forgedKids {
		prefix, err := encodeHeader(envelopeHeader{
			Format: envelopeFormatName, Kid: kid, Alg: algAES256GCM,
		})
		if err != nil {
			t.Fatalf("encode forged header %q: %v", kid, err)
		}
		blob := append(append([]byte(nil), prefix...), make([]byte, gcmNonceSize+16)...)
		result, err := manager.Decrypt(ctx, blob)
		if result != nil {
			t.Fatalf("forged kid %q returned plaintext", kid)
		}
		code := RejectionCode(err)
		if code != CodeUnknownKeyVersion && code != CodeMissingMetadata {
			t.Fatalf("forged kid %q: unexpected code=%q err=%v", kid, code, err)
		}
	}

	if got := manager.Metrics().Counters[EventDecryptReject]; got != int64(len(forgedKids)) {
		t.Fatalf("reject events=%d want %d", got, len(forgedKids))
	}
	if len(observer.rejectionCodes()) != len(forgedKids) {
		t.Fatalf("observer saw %d rejections", len(observer.rejectionCodes()))
	}
}

func TestAdversarialMalformedFraming(t *testing.T) {
	fixture := newMixedFixture(t, 1)
	manager, err := NewManager(
		WithKey(testOldVersion, fixture.oldKey),
		WithKey(testNewVersion, fixture.newKey),
		WithActiveVersion(testNewVersion),
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	cases := []struct {
		name string
		blob []byte
		code Code
	}{
		{"empty", nil, CodeMalformedEnvelope},
		{"short", []byte("KR"), CodeMalformedEnvelope},
		{"bad format version", append([]byte("KR1\x09\x00\x00"), make([]byte, 32)...), CodeUnsupportedFormat},
		{"huge header length", []byte("KR1\x01\xff\xff"), CodeMalformedEnvelope},
		{"truncated header", []byte("KR1\x01\x00\x10{\"format\":"), CodeMalformedEnvelope},
		{"bad header json", append([]byte("KR1\x01\x00\x08not-json"), make([]byte, 28)...), CodeMalformedEnvelope},
		{"unknown format name", func() []byte {
			prefix, _ := encodeHeader(envelopeHeader{Format: "other/v9", Kid: "v1", Alg: algAES256GCM})
			return append(prefix, make([]byte, 28)...)
		}(), CodeUnsupportedFormat},
		{"unknown algorithm", func() []byte {
			prefix, _ := encodeHeader(envelopeHeader{Format: envelopeFormatName, Kid: "v1", Alg: "RSA-4096"})
			return append(prefix, make([]byte, 28)...)
		}(), CodeUnsupportedFormat},
		{"random garbage no magic", bytes.Repeat([]byte{0x7f, 0x00, 0x10}, 16), CodeMissingMetadata},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := manager.Decrypt(ctx, tc.blob)
			if code := RejectionCode(err); code != tc.code {
				t.Fatalf("code=%q want %q (err=%v)", code, tc.code, err)
			}
		})
	}
}

func TestAdversarialTamperedCiphertextAndHeader(t *testing.T) {
	fixture := newMixedFixture(t, 1)
	manager := fixture.manager()
	ctx := context.Background()

	valid, err := SealEnvelope([]byte("top secret"), testNewVersion, fixture.newKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), valid...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := manager.Decrypt(ctx, tampered); RejectionCode(err) != CodeAuthenticationFailed {
		t.Fatalf("tampered ciphertext code=%q err=%v", RejectionCode(err), err)
	}

	// Rewrite the declared kid v2 -> v1 (same length). The authenticated
	// header prefix changes, so GCM must reject even though v1 is registered.
	swapped := append([]byte(nil), valid...)
	kidOffset := bytes.Index(swapped, []byte(`"kid":"v2"`))
	if kidOffset < 0 {
		t.Fatal("kid field not found")
	}
	swapped[kidOffset+len(`"kid":"v`)] = '1'
	if _, err := manager.Decrypt(ctx, swapped); RejectionCode(err) != CodeAuthenticationFailed {
		t.Fatalf("swapped kid code=%q err=%v", RejectionCode(err), err)
	}

	// A ciphertext encrypted with the old key but claiming v2 fails auth.
	wrongKey, err := SealEnvelope([]byte("cross key"), testNewVersion, fixture.oldKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Decrypt(ctx, wrongKey); RejectionCode(err) != CodeAuthenticationFailed {
		t.Fatalf("wrong key code=%q err=%v", RejectionCode(err), err)
	}
}

func TestMissingMetadataLegacyAndNoDecoder(t *testing.T) {
	fixture := newMixedFixture(t, 1)
	ctx := context.Background()
	legacyBlob, err := sealRawAESGCM(fixture.oldKey, []byte("old format config"))
	if err != nil {
		t.Fatal(err)
	}

	withLegacy := fixture.manager()
	result, err := withLegacy.Decrypt(ctx, legacyBlob)
	if err != nil {
		t.Fatalf("legacy blob should decode via fallback: %v", err)
	}
	if !result.Legacy || !bytes.Equal(result.Plaintext, []byte("old format config")) {
		t.Fatalf("legacy result wrong: %+v", result)
	}

	noLegacy, err := NewManager(WithKey(testOldVersion, fixture.oldKey), WithActiveVersion(testOldVersion))
	if err != nil {
		t.Fatal(err)
	}
	garbage := []byte("unversioned legacy-ish bytes without envelope magic")
	if _, err := noLegacy.Decrypt(ctx, garbage); RejectionCode(err) != CodeMissingMetadata {
		t.Fatalf("without legacy decoder code=%q err=%v", RejectionCode(err), err)
	}

	// A structurally legacy blob that fails authentication is an observable
	// legacy_decrypt_failed, never a panic.
	corruptLegacy := append(append([]byte(nil), legacyBlob...), 0xff)
	if _, err := withLegacy.Decrypt(ctx, corruptLegacy); RejectionCode(err) != CodeLegacyDecrypt {
		t.Fatalf("corrupt legacy code=%q err=%v", RejectionCode(err), err)
	}
}

func TestMalformedRandomInputsNeverPanic(t *testing.T) {
	fixture := newMixedFixture(t, 4)
	manager := fixture.manager()
	ctx := context.Background()
	rng := rand.New(rand.NewSource(76704))
	for i := 0; i < 300; i++ {
		length := rng.Intn(512)
		blob := make([]byte, length)
		_, _ = rng.Read(blob)
		_, _ = manager.Decrypt(ctx, blob)
		_, _ = manager.RotateBlob(ctx, blob)
		path := filepath.Join(fixture.dir, "random.yaml")
		_ = os.WriteFile(path, blob, 0o644)
		_, _ = manager.RotateFile(ctx, path)
	}
}

func TestManagerStateCapIsHard(t *testing.T) {
	fixture := newOldOnlyFixture(t, 20)
	observer := newRecordingObserver()
	manager := fixture.manager(WithStateMaxEntries(4), WithObserver(observer))

	results := manager.RotateFiles(context.Background(), fixture.paths)
	for _, result := range results {
		if result.Err != nil {
			t.Fatalf("rotation under cap %s: %v", filepath.Base(result.Path), result.Err)
		}
	}
	if manager.StateLen() > 4 {
		t.Fatalf("state len=%d exceeds hard cap 4", manager.StateLen())
	}
	if manager.StateEvictions() < 16 {
		t.Fatalf("evictions=%d want at least 16", manager.StateEvictions())
	}
	if got := manager.Metrics().Counters[EventStateEvicted]; got != manager.StateEvictions() {
		t.Fatalf("eviction events=%d count=%d", got, manager.StateEvictions())
	}
	// Correctness is independent of evicted progress state: every file is v2.
	for _, path := range fixture.paths {
		kid, _, err := InspectEnvelope(mustRead(t, path))
		if err != nil || kid != testNewVersion {
			t.Fatalf("cap test %s kid=%q err=%v", filepath.Base(path), kid, err)
		}
	}
}

func TestStateFilePersistenceRoundTripAndCorruption(t *testing.T) {
	root := t.TempDir()
	statePath := filepath.Join(root, "state.json")
	store, err := NewStateStore(10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(StateRecord{Path: "/etc/a.yaml", FromVersion: "v1", ToVersion: "v2", Status: StateDone}); err != nil {
		t.Fatal(err)
	}
	if err := SaveStateFileAtomic(statePath, store); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadStateStore(mustOpen(t, statePath), 10)
	if err != nil {
		t.Fatal(err)
	}
	record, ok := loaded.Get("/etc/a.yaml")
	if !ok || record.ToVersion != "v2" || record.Status != StateDone {
		t.Fatalf("loaded record wrong: %+v ok=%v", record, ok)
	}

	// A corrupt journal must not prevent construction or decryption.
	corruptPath := filepath.Join(root, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	observer := newRecordingObserver()
	key := randomTestKey(t)
	manager, err := NewManager(
		WithKey(testOldVersion, key),
		WithActiveVersion(testOldVersion),
		WithStateFile(corruptPath),
		WithObserver(observer),
	)
	if err != nil {
		t.Fatalf("manager with corrupt state must construct: %v", err)
	}
	if manager.StateLen() != 0 {
		t.Fatal("corrupt state should start empty")
	}
	if observer.countType(EventStateFileCorrupt) != 1 {
		t.Fatalf("corrupt state event missing: %v", observer.snapshot())
	}
	blob, err := SealEnvelope([]byte("still works"), testOldVersion, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Decrypt(context.Background(), blob); err != nil {
		t.Fatalf("decrypt after corrupt journal: %v", err)
	}
}

func mustOpen(t *testing.T, path string) *os.File {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	t.Cleanup(func() { _ = file.Close() })
	return file
}
