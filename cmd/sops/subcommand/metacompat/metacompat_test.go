package metacompat_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metacompatcmd "github.com/getsops/sops/v3/cmd/sops/subcommand/metacompat"
	"github.com/getsops/sops/v3/metacompat"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestInspectDirectoryMarkdownTable(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "legacy.yaml", "sops:\n    version: 3.10.2\n    lastmodified: \"2026-01-01T00:00:00Z\"\n    mac: ENC[x]\n    age:\n        - recipient: age1\n          enc: ENC[k]\n")
	writeFile(t, dir, "new.yaml", "sops:\n    metadata_version: 2\n    version: 3.12.0\n    lastmodified: \"2026-01-01T00:00:00Z\"\n    mac: ENC[x]\n    mac_algorithm: HMAC-SHA256\n")
	writeFile(t, dir, "future.yaml", "sops:\n    metadata_version: 77\n    version: 9\n    lastmodified: \"2026-01-01T00:00:00Z\"\n    mac: ENC[x]\n")

	result, err := metacompatcmd.Inspect(metacompatcmd.Options{Paths: []string{dir}})
	require.NoError(t, err)
	require.Len(t, result.Batch.Reports, 3)

	output := result.Output
	assert.Contains(t, output, "文件 File")
	assert.Contains(t, output, "legacy.yaml")
	assert.Contains(t, output, "new.yaml")
	assert.Contains(t, output, "future.yaml")
	assert.Contains(t, output, "v77 (unknown)")

	// The unknown version produces a gate error surfaced to the CLI.
	require.Len(t, result.GateErrors, 1)
	var unknown *metacompat.UnknownVersionError
	assert.ErrorAs(t, result.GateErrors[0], &unknown)
}

func TestInspectJSONProjection(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, dir, "new.yaml", "sops:\n    metadata_version: 2\n    version: 3.12.0\n    lastmodified: \"2026-01-01T00:00:00Z\"\n    mac: ENC[x]\n")

	result, err := metacompatcmd.Inspect(metacompatcmd.Options{Paths: []string{path}, AsJSON: true})
	require.NoError(t, err)
	assert.Empty(t, result.GateErrors)

	var projected struct {
		Summary struct {
			Total int `json:"total"`
		} `json:"summary"`
		Files []struct {
			Path          string `json:"path"`
			Version       string `json:"metadata_version"`
			Known         bool   `json:"known"`
			Status        string `json:"compatibility_status"`
			FieldMapping  string `json:"field_mapping"`
			Compatibility string `json:"compatibility"`
		} `json:"files"`
	}
	require.NoError(t, json.Unmarshal([]byte(result.Output), &projected))
	assert.Equal(t, 1, projected.Summary.Total)
	require.Len(t, projected.Files, 1)
	assert.Equal(t, path, projected.Files[0].Path)
	assert.Equal(t, "v2", projected.Files[0].Version)
	assert.True(t, projected.Files[0].Known)
	assert.Equal(t, "v2-readable", projected.Files[0].Status)
}

func TestInspectDowngradePlanBlockingAndLossy(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, dir, "quorum.yaml", "sops:\n    metadata_version: 2\n    version: 3.12.0\n    lastmodified: \"2026-01-01T00:00:00Z\"\n    mac: ENC[x]\n"+
		"    key_groups:\n        - quorum: 2\n          age:\n              - recipient: age1\n                enc: ENC[k]\n")

	blocked, err := metacompatcmd.Inspect(metacompatcmd.Options{
		Paths:  []string{path},
		Target: metacompat.FormatV1,
	})
	require.NoError(t, err)
	assert.Len(t, blocked.GateErrors, 1)
	assert.Contains(t, blocked.Output, "BLOCKED downgrade")

	lossy, err := metacompatcmd.Inspect(metacompatcmd.Options{
		Paths:      []string{path},
		Target:     metacompat.FormatV1,
		AllowLossy: true,
	})
	require.NoError(t, err)
	assert.Empty(t, lossy.GateErrors)
	assert.Contains(t, lossy.Output, "OK downgrade to v1")
}

func TestInspectMissingPathReturnsError(t *testing.T) {
	_, err := metacompatcmd.Inspect(metacompatcmd.Options{Paths: []string{filepath.Join(t.TempDir(), "nope.yaml")}})
	require.Error(t, err)
}
