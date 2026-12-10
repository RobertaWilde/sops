package keyrotate_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/getsops/sops/v3/keyrotate"
)

// ExampleManager_decryptAndRotate shows the complete config-service flow:
// a node holding the overlapping key set reads a v1 file during a v1->v2
// rotation, migrates it, and verifies the new envelope version.
func ExampleManager_decryptAndRotate() {
	dir, err := os.MkdirTemp("", "keyrotate-example-")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	oldKey := bytes.Repeat([]byte{0x01}, 32)
	newKey := bytes.Repeat([]byte{0x02}, 32)
	configPath := filepath.Join(dir, "app.yaml")
	plaintext := []byte("replicas: 3\n")

	initialBlob, err := keyrotate.SealEnvelope(plaintext, "v1", oldKey, nil)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(configPath, initialBlob, 0o644); err != nil {
		panic(err)
	}

	manager, err := keyrotate.NewManager(
		keyrotate.WithKey("v1", oldKey),
		keyrotate.WithKey("v2", newKey),
		keyrotate.WithActiveVersion("v2"),
		keyrotate.WithStateMaxEntries(1024),
	)
	if err != nil {
		panic(err)
	}
	defer func() { _ = manager.Close() }()

	result, err := manager.DecryptFile(context.Background(), configPath)
	if err != nil {
		panic(err)
	}
	fmt.Printf("before rotation: %s", result.Plaintext)

	results := manager.RotateFiles(context.Background(), []string{configPath})
	if results[0].Err != nil {
		panic(results[0].Err)
	}
	fmt.Printf("rotation status: %s\n", results[0].Status)

	rotatedBlob, err := os.ReadFile(configPath)
	if err != nil {
		panic(err)
	}
	kid, _, err := keyrotate.InspectEnvelope(rotatedBlob)
	if err != nil {
		panic(err)
	}
	fmt.Printf("after rotation key version: %s\n", kid)

	// Output:
	// before rotation: replicas: 3
	// rotation status: rotated
	// after rotation key version: v2
}
