package keyrotate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const multiProcessChildEnv = "KEYROTATE_TEST_CHILD_NODE"
const multiProcessRootEnv = "KEYROTATE_TEST_ROOT"

// TestMain dispatches re-executed test binaries into multi-node child mode.
func TestMain(m *testing.M) {
	if os.Getenv(multiProcessChildEnv) == "1" {
		os.Exit(runMultiProcessChild())
	}
	os.Exit(m.Run())
}

type nodeConfig struct {
	Active       string `json:"active"`
	OldVersion   string `json:"old_version"`
	NewVersion   string `json:"new_version"`
	OldKeyBase64 string `json:"old_key_base64"`
	NewKeyBase64 string `json:"new_key_base64"`
	ConfigDir    string `json:"config_dir"`
	StateFile    string `json:"state_file"`
	LockFile     string `json:"lock_file"`
}

func runMultiProcessChild() int {
	root := os.Getenv(multiProcessRootEnv)
	configBytes, err := os.ReadFile(filepath.Join(root, "node.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "child: read node config: %v\n", err)
		return 2
	}
	var cfg nodeConfig
	if err := json.Unmarshal(configBytes, &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "child: parse node config: %v\n", err)
		return 2
	}
	oldKey, err := base64.StdEncoding.DecodeString(cfg.OldKeyBase64)
	if err != nil {
		fmt.Fprintf(os.Stderr, "child: decode old key: %v\n", err)
		return 2
	}
	newKey, err := base64.StdEncoding.DecodeString(cfg.NewKeyBase64)
	if err != nil {
		fmt.Fprintf(os.Stderr, "child: decode new key: %v\n", err)
		return 2
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	manager, err := NewManager(
		WithKey(cfg.OldVersion, oldKey),
		WithKey(cfg.NewVersion, newKey),
		WithActiveVersion(cfg.Active),
		WithLegacyKey(cfg.OldVersion, oldKey),
		WithStateFile(cfg.StateFile),
		WithFileLock(cfg.LockFile, 60*time.Second),
		WithLogger(logger),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "child: new manager: %v\n", err)
		return 2
	}
	entries, err := os.ReadDir(cfg.ConfigDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "child: read config dir: %v\n", err)
		return 2
	}
	var paths []string
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yaml" {
			continue
		}
		paths = append(paths, filepath.Join(cfg.ConfigDir, entry.Name()))
	}
	results := manager.RotateFiles(context.Background(), paths)
	failed := 0
	for _, result := range results {
		if result.Err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "child: rotate %s failed: %v\n", result.Path, result.Err)
		}
	}
	if err := manager.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "child: close state: %v\n", err)
	}
	if failed > 0 {
		return 3
	}
	return 0
}

func TestMultiProcessConcurrentRotation(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "configs")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatal(err)
	}
	oldKey := randomTestKey(t)
	newKey := randomTestKey(t)
	const fileCount = 12
	plaintexts := make(map[string][]byte, fileCount)
	for i := 0; i < fileCount; i++ {
		path := filepath.Join(configDir, fmt.Sprintf("node-config-%02d.yaml", i))
		plaintext := []byte(fmt.Sprintf("node: %d\nrotation: true\n", i))
		plaintexts[path] = plaintext
		var blob []byte
		var err error
		switch i % 3 {
		case 0:
			blob, err = sealRawAESGCM(oldKey, plaintext)
		case 1:
			blob, err = SealEnvelope(plaintext, testOldVersion, oldKey, nil)
		default:
			blob, err = SealEnvelope(plaintext, testOldVersion, oldKey, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, path, blob)
	}

	cfg := nodeConfig{
		Active:       testNewVersion,
		OldVersion:   testOldVersion,
		NewVersion:   testNewVersion,
		OldKeyBase64: base64.StdEncoding.EncodeToString(oldKey),
		NewKeyBase64: base64.StdEncoding.EncodeToString(newKey),
		ConfigDir:    configDir,
		StateFile:    filepath.Join(root, "state.json"),
		LockFile:     filepath.Join(root, "locks", "rotation.lock"),
	}
	writeNodeConfig(t, root, cfg)

	t.Run("wave-forward-to-v2", func(t *testing.T) {
		spawnChildNodes(t, root, 4)
		verifyAllVersions(t, configDir, testNewVersion, oldKey, newKey, plaintexts)
	})

	t.Run("wave-rollback-to-v1", func(t *testing.T) {
		cfg.Active = testOldVersion
		writeNodeConfig(t, root, cfg)
		spawnChildNodes(t, root, 4)
		verifyAllVersions(t, configDir, testOldVersion, oldKey, newKey, plaintexts)
	})
}

func writeNodeConfig(t *testing.T, root string, cfg nodeConfig) {
	t.Helper()
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "node.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func spawnChildNodes(t *testing.T, root string, nodes int) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("locate test binary: %v", err)
	}
	if !filepath.IsAbs(executable) {
		executable, err = filepath.Abs(executable)
		if err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	errCh := make(chan error, nodes)
	for node := 0; node < nodes; node++ {
		wg.Add(1)
		go func(node int) {
			defer wg.Done()
			cmd := exec.Command(executable, "-test.run=^TestMultiProcessConcurrentRotation$")
			cmd.Env = append(os.Environ(),
				multiProcessChildEnv+"=1",
				multiProcessRootEnv+"="+root,
			)
			output, runErr := cmd.CombinedOutput()
			if runErr != nil {
				errCh <- fmt.Errorf("node %d exited: %w\n%s", node, runErr, string(output))
			}
		}(node)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func verifyAllVersions(t *testing.T, dir, wantVersion string, oldKey, newKey []byte, plaintexts map[string][]byte) {
	t.Helper()
	manager, err := NewManager(
		WithKey(testOldVersion, oldKey),
		WithKey(testNewVersion, newKey),
		WithActiveVersion(wantVersion),
	)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yaml" {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		blob, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		kid, _, err := InspectEnvelope(blob)
		if err != nil || kid != wantVersion {
			t.Fatalf("%s kid=%q err=%v want %s", entry.Name(), kid, err, wantVersion)
		}
		result, err := manager.Decrypt(context.Background(), blob)
		if err != nil {
			t.Fatalf("decrypt %s: %v", entry.Name(), err)
		}
		if !bytes.Equal(result.Plaintext, plaintexts[path]) {
			t.Fatalf("plaintext mismatch %s", entry.Name())
		}
	}
}
