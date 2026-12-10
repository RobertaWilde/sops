package keyrotate

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

const (
	testOldVersion = "v1"
	testNewVersion = "v2"
)

type testFixture struct {
	t       *testing.T
	root    string
	dir     string
	oldKey  []byte
	newKey  []byte
	paths   []string
	content map[string][]byte
}

func randomTestKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// newMixedFixture creates n config files distributed across three historical
// layouts: legacy raw AES-GCM (no metadata), envelope sealed with v1 and
// envelope sealed with v2. Plaintext per path is remembered for assertions.
func newMixedFixture(t *testing.T, n int) *testFixture {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "configs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir configs: %v", err)
	}
	fixture := &testFixture{
		t:       t,
		root:    root,
		dir:     dir,
		oldKey:  randomTestKey(t),
		newKey:  randomTestKey(t),
		content: make(map[string][]byte),
	}
	for i := 0; i < n; i++ {
		path := filepath.Join(dir, fmt.Sprintf("config-%03d.yaml", i))
		plaintext := []byte(fmt.Sprintf("name: config-%03d\nreplicas: %d\n", i, i%5+1))
		fixture.content[path] = plaintext
		var blob []byte
		var err error
		switch i % 4 {
		case 0, 3:
			blob, err = sealRawAESGCM(fixture.oldKey, plaintext)
		case 1:
			blob, err = SealEnvelope(plaintext, testOldVersion, fixture.oldKey, nil)
		default:
			blob, err = SealEnvelope(plaintext, testNewVersion, fixture.newKey, nil)
		}
		if err != nil {
			t.Fatalf("seed file %d: %v", i, err)
		}
		writeTestFile(t, path, blob)
		fixture.paths = append(fixture.paths, path)
	}
	return fixture
}

// newOldOnlyFixture creates n files all protected by the old generation
// (envelope v1 and legacy layout), as found at the start of a rotation.
func newOldOnlyFixture(t *testing.T, n int) *testFixture {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "configs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir configs: %v", err)
	}
	fixture := &testFixture{
		t:       t,
		root:    root,
		dir:     dir,
		oldKey:  randomTestKey(t),
		newKey:  randomTestKey(t),
		content: make(map[string][]byte),
	}
	for i := 0; i < n; i++ {
		path := filepath.Join(dir, fmt.Sprintf("cfg-%03d.yaml", i))
		plaintext := []byte(fmt.Sprintf("key: value-%03d\n", i))
		fixture.content[path] = plaintext
		var blob []byte
		var err error
		if i%2 == 0 {
			blob, err = SealEnvelope(plaintext, testOldVersion, fixture.oldKey, nil)
		} else {
			blob, err = sealRawAESGCM(fixture.oldKey, plaintext)
		}
		if err != nil {
			t.Fatalf("seed old file %d: %v", i, err)
		}
		writeTestFile(t, path, blob)
		fixture.paths = append(fixture.paths, path)
	}
	return fixture
}

// manager builds a Manager holding both generations, with v2 active and the
// raw legacy decoder bound to v1. Extra options are applied after defaults.
func (f *testFixture) manager(extra ...Option) *Manager {
	f.t.Helper()
	base := []Option{
		WithKey(testOldVersion, f.oldKey),
		WithKey(testNewVersion, f.newKey),
		WithActiveVersion(testNewVersion),
		WithLegacyKey(testOldVersion, f.oldKey),
	}
	manager, err := NewManager(append(base, extra...)...)
	if err != nil {
		f.t.Fatalf("NewManager: %v", err)
	}
	f.t.Cleanup(func() { _ = manager.Close() })
	return manager
}

func (f *testFixture) stateFile() string {
	return filepath.Join(f.root, "rotation-state.json")
}

func (f *testFixture) lockFile() string {
	return filepath.Join(f.root, "locks", "rotation.lock")
}

// recordingObserver stores events for assertions. It is mutex-safe.
type recordingObserver struct {
	mu     chan struct{}
	events []Event
}

func newRecordingObserver() *recordingObserver {
	return &recordingObserver{mu: make(chan struct{}, 1)}
}

func (o *recordingObserver) Observe(event Event) {
	o.mu <- struct{}{}
	o.events = append(o.events, event)
	<-o.mu
}

func (o *recordingObserver) snapshot() []Event {
	o.mu <- struct{}{}
	defer func() { <-o.mu }()
	return append([]Event(nil), o.events...)
}

func (o *recordingObserver) countType(eventType string) int {
	var count int
	for _, event := range o.snapshot() {
		if event.Type == eventType {
			count++
		}
	}
	return count
}

func (o *recordingObserver) rejectionCodes() []Code {
	var codes []Code
	for _, event := range o.snapshot() {
		if event.Type == EventDecryptReject {
			codes = append(codes, event.Code)
		}
	}
	return codes
}
