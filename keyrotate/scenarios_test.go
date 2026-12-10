package keyrotate

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestScenarioSingleFileOldAndNew(t *testing.T) {
	fixture := newMixedFixture(t, 4)
	manager := fixture.manager()
	ctx := context.Background()

	oldPath := filepath.Join(fixture.dir, "config-001.yaml") // i=1 -> envelope v1
	newPath := filepath.Join(fixture.dir, "config-002.yaml") // i=2 -> envelope v2

	for _, path := range []string{oldPath, newPath} {
		result, err := manager.DecryptFile(ctx, path)
		if err != nil {
			t.Fatalf("single file %s decrypt: %v", filepath.Base(path), err)
		}
		if !bytes.Equal(result.Plaintext, fixture.content[path]) {
			t.Fatalf("single file %s plaintext mismatch", filepath.Base(path))
		}
	}

	legacyPath := filepath.Join(fixture.dir, "config-000.yaml") // i=0 -> legacy layout
	result, err := manager.DecryptFile(ctx, legacyPath)
	if err != nil {
		t.Fatalf("legacy single file decrypt: %v", err)
	}
	if !result.Legacy || result.KeyVersion != testOldVersion {
		t.Fatalf("legacy result flags wrong: legacy=%v version=%q", result.Legacy, result.KeyVersion)
	}
	if !bytes.Equal(result.Plaintext, fixture.content[legacyPath]) {
		t.Fatal("legacy plaintext mismatch")
	}
}

func TestScenarioMultipleFilesMixedVersions(t *testing.T) {
	const count = 32
	fixture := newMixedFixture(t, count)
	observer := newRecordingObserver()
	manager := fixture.manager(WithObserver(observer))
	ctx := context.Background()

	results := manager.DecryptFiles(ctx, fixture.paths)
	if len(results) != count {
		t.Fatalf("results=%d want %d", len(results), count)
	}
	for _, result := range results {
		if result.Err != nil {
			t.Fatalf("mixed file %s failed: %v", filepath.Base(result.Path), result.Err)
		}
		if !bytes.Equal(result.Plaintext, fixture.content[result.Path]) {
			t.Fatalf("content mismatch for %s", result.Path)
		}
	}
	if snapshot := manager.Metrics(); snapshot.Rejections[CodeUnknownKeyVersion] != 0 ||
		snapshot.Rejections[CodeAuthenticationFailed] != 0 ||
		snapshot.Counters[EventDecryptReject] != 0 {
		t.Fatalf("mixed healthy set produced rejections: %+v", snapshot)
	}

	report := manager.Coverage(ctx, fixture.paths)
	if !report.OK() {
		t.Fatalf("coverage should be OK with both keys: missing=%v unreadable=%d",
			report.MissingVersions, report.UnreadableCount)
	}
	if report.EnvelopedCount != count-2*((count+3)/4) {
		t.Fatalf("enveloped count=%d", report.EnvelopedCount)
	}
	if report.LegacyCount != count/2 {
		t.Fatalf("legacy count=%d want %d", report.LegacyCount, count/2)
	}
	if report.LegacyCount == 0 || report.EnvelopedCount == 0 {
		t.Fatalf("coverage should see both legacy and envelope files: %+v", report)
	}
}

func TestScenarioRotationInterruptedResume(t *testing.T) {
	fixture := newOldOnlyFixture(t, 24)
	ctx := context.Background()
	stateFile := fixture.stateFile()
	lockFile := fixture.lockFile()

	// Simulate a stale temp file left by a killed writer.
	staleTemp := filepath.Join(fixture.dir, ".cfg-000.yaml"+tempSuffix+"deadbeef")
	if err := os.WriteFile(staleTemp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	removed, err := CleanupStaleTempFiles(fixture.dir)
	if err != nil || removed != 1 {
		t.Fatalf("cleanup stale temp: removed=%d err=%v", removed, err)
	}
	if _, err := os.Stat(staleTemp); !os.IsNotExist(err) {
		t.Fatal("stale temp should be removed")
	}

	// First node process/manager rotates only the first 8 files then "dies".
	first := fixture.manager(WithStateFile(stateFile), WithFileLock(lockFile, 30*time.Second))
	subset := fixture.paths[:8]
	firstResults := first.RotateFiles(ctx, subset)
	for _, result := range firstResults {
		if result.Err != nil {
			t.Fatalf("partial rotation %s: %v", filepath.Base(result.Path), result.Err)
		}
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	// New node starts, loads the durable journal and resumes the whole set.
	resumed := fixture.manager(WithStateFile(stateFile), WithFileLock(lockFile, 30*time.Second))
	allResults := resumed.RotateFiles(ctx, fixture.paths)
	if len(allResults) != len(fixture.paths) {
		t.Fatalf("result count %d", len(allResults))
	}
	rotatedOrMigrated := 0
	for _, result := range allResults {
		if result.Err != nil {
			t.Fatalf("resume rotation %s: %v", filepath.Base(result.Path), result.Err)
		}
		if result.Status == RotateStatusRotated || result.Status == RotateStatusLegacy {
			rotatedOrMigrated++
		}
	}
	if rotatedOrMigrated == 0 {
		t.Fatal("resume should migrate the remaining files")
	}

	// Every file now carries the active v2 envelope and decrypts correctly.
	for _, path := range fixture.paths {
		kid, _, err := InspectEnvelope(mustRead(t, path))
		if err != nil || kid != testNewVersion {
			t.Fatalf("after resume %s kid=%q err=%v", filepath.Base(path), kid, err)
		}
		result, err := resumed.DecryptFile(ctx, path)
		if err != nil {
			t.Fatalf("decrypt after resume %s: %v", filepath.Base(path), err)
		}
		if !bytes.Equal(result.Plaintext, fixture.content[path]) {
			t.Fatalf("content changed for %s", path)
		}
	}

	// A third pass is fully idempotent: every file is already current.
	again := fixture.manager(WithStateFile(stateFile), WithFileLock(lockFile, 30*time.Second))
	thirdPass := again.RotateFiles(ctx, fixture.paths)
	for _, result := range thirdPass {
		if result.Status != RotateStatusCurrent {
			t.Fatalf("idempotent pass %s status=%s", filepath.Base(result.Path), result.Status)
		}
	}
	if again.StateLen() > 10000 {
		t.Fatalf("state len %d exceeds default cap", again.StateLen())
	}
}

func TestScenarioRollbackKeepsMixedSetDecryptable(t *testing.T) {
	fixture := newMixedFixture(t, 16)
	ctx := context.Background()
	stateFile := fixture.stateFile()

	// Forward rotation converges the whole set onto v2.
	forward := fixture.manager(WithStateFile(stateFile))
	results := forward.RotateFiles(ctx, fixture.paths)
	for _, result := range results {
		if result.Err != nil {
			t.Fatalf("forward rotation %s: %v", filepath.Base(result.Path), result.Err)
		}
	}
	for _, path := range fixture.paths {
		if kid, _, err := InspectEnvelope(mustRead(t, path)); err != nil || kid != testNewVersion {
			t.Fatalf("forward target %s kid=%q err=%v", filepath.Base(path), kid, err)
		}
	}

	// Rollback: the config service switches the active write key back to v1.
	// The aborted/new generation v2 stays in the decrypt ring.
	rollback := fixture.manager(WithActiveVersion(testOldVersion), WithStateFile(stateFile))
	if err := rollback.RollbackTo(testOldVersion); err != nil {
		t.Fatal(err)
	}
	decrypted := rollback.DecryptFiles(ctx, fixture.paths)
	for _, result := range decrypted {
		if result.Err != nil {
			t.Fatalf("after rollback switch %s: %v", filepath.Base(result.Path), result.Err)
		}
		if result.KeyVersion != testNewVersion {
			t.Fatalf("rollback node must still read v2 file, got version %q", result.KeyVersion)
		}
	}

	// Re-running rotation under the rolled-back active key converges back to v1.
	back := rollback.RotateFiles(ctx, fixture.paths)
	for _, result := range back {
		if result.Err != nil {
			t.Fatalf("rollback rotation %s: %v", filepath.Base(result.Path), result.Err)
		}
	}
	for _, path := range fixture.paths {
		if kid, _, err := InspectEnvelope(mustRead(t, path)); err != nil || kid != testOldVersion {
			t.Fatalf("post-rollback %s kid=%q err=%v", filepath.Base(path), kid, err)
		}
		result, err := rollback.DecryptFile(ctx, path)
		if err != nil {
			t.Fatalf("decrypt after rollback %s: %v", filepath.Base(path), err)
		}
		if !bytes.Equal(result.Plaintext, fixture.content[path]) {
			t.Fatalf("content mismatch after rollback for %s", path)
		}
	}

	// A node that completed rollback and only holds v1 reads the converged set.
	oldOnly, err := NewManager(WithKey(testOldVersion, fixture.oldKey), WithActiveVersion(testOldVersion))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range fixture.paths {
		if _, err := oldOnly.DecryptFile(ctx, path); err != nil {
			t.Fatalf("v1-only node should read rolled-back file %s: %v", filepath.Base(path), err)
		}
	}

	// But a still-v2 file on a lagging node without v2 is an observable
	// rejection, not a crash or a silent wrong result.
	v2Path := filepath.Join(fixture.root, "leftover-v2.yaml")
	v2Blob, err := SealEnvelope([]byte("still new"), testNewVersion, fixture.newKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, v2Path, v2Blob)
	observer := newRecordingObserver()
	lagging, err := NewManager(
		WithKey(testOldVersion, fixture.oldKey),
		WithActiveVersion(testOldVersion),
		WithObserver(observer),
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = lagging.DecryptFile(ctx, v2Path)
	if code := RejectionCode(err); code != CodeUnknownKeyVersion {
		t.Fatalf("lagging node should reject unknown v2, got code=%q err=%v", code, err)
	}
	if lagging.Metrics().Rejections[CodeUnknownKeyVersion] != 1 {
		t.Fatal("rejection not counted in metrics")
	}
	codes := observer.rejectionCodes()
	if len(codes) != 1 || codes[0] != CodeUnknownKeyVersion {
		t.Fatalf("observer rejection events = %v", codes)
	}
}

func TestDecryptAllReturnsBatchErrorWithPartialMap(t *testing.T) {
	fixture := newMixedFixture(t, 6)
	goodPaths := append([]string(nil), fixture.paths...)

	badForged := filepath.Join(fixture.dir, "bad-forged.yaml")
	forgedPrefix, err := encodeHeader(envelopeHeader{
		Format: envelopeFormatName, Kid: "v999", Alg: algAES256GCM,
	})
	if err != nil {
		t.Fatal(err)
	}
	forgedBlob := append(append([]byte(nil), forgedPrefix...), make([]byte, gcmNonceSize+16)...)
	writeTestFile(t, badForged, forgedBlob)
	badGarbage := filepath.Join(fixture.dir, "bad-garbage.yaml")
	writeTestFile(t, badGarbage, []byte("this is not an encrypted config at all"))

	manager := fixture.manager()
	paths := append(goodPaths, badForged, badGarbage)
	plaintexts, err := manager.DecryptAll(context.Background(), paths)
	if err == nil {
		t.Fatal("expected BatchError")
	}
	batch, ok := err.(*BatchError)
	if !ok {
		t.Fatalf("expected *BatchError, got %T: %v", err, err)
	}
	if len(batch.Failures) != 2 {
		t.Fatalf("failures=%d want 2", len(batch.Failures))
	}
	if len(plaintexts) != len(goodPaths) {
		t.Fatalf("partial map size=%d want %d", len(plaintexts), len(goodPaths))
	}
	for _, path := range goodPaths {
		if !bytes.Equal(plaintexts[path], fixture.content[path]) {
			t.Fatalf("partial success content wrong for %s", path)
		}
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}
