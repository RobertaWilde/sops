package metacompat_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getsops/sops/v3/metacompat"
)

func fullV1Meta() map[string]any {
	return map[string]any{
		"version":      "3.11.0",
		"lastmodified": "2026-12-06T01:00:00Z",
		"mac":          "ENC[AES256_GCM,data:mac]",
		"age": []any{
			map[string]any{"recipient": "age1abc", "enc": "ENC[age]"},
		},
	}
}

func TestBoundaryUnknownVersionIsExplicitAndRejected(t *testing.T) {
	doc := []byte("sops:\n    metadata_version: 99\n    lastmodified: 2026-12-06T01:00:00Z\n    mac: ENC[mac]\n")
	report, err := metacompat.AssessDocument("future.yaml", doc, metacompat.AssessOptions{})
	require.NoError(t, err)
	assert.Equal(t, metacompat.StatusUnknownVersion, report.Status)
	assert.False(t, report.ReadOK)

	gateErr := report.VersionGateError()
	require.Error(t, gateErr)
	var unknown *metacompat.UnknownVersionError
	require.True(t, errors.As(gateErr, &unknown))
	assert.True(t, errors.Is(gateErr, metacompat.ErrUnknownMetadataVersion))
	assert.Equal(t, 99, unknown.Declared)

	msg := gateErr.Error()
	assert.Contains(t, msg, "not supported")
	assert.Contains(t, msg, "v1")
	assert.Contains(t, msg, "Migration path")
	assert.Contains(t, msg, "future.yaml")

	require.Error(t, report.CheckRead())

	batch := &metacompat.BatchReport{Reports: []*metacompat.FileReport{report}}
	table := batch.MarkdownTable()
	assert.Contains(t, table, "future.yaml")
	assert.Contains(t, table, "v99 (unknown)")
	assert.Contains(t, batch.Markdown(), "UNKNOWN_METADATA_VERSION")
}

func TestBoundaryMalformedVersionMarker(t *testing.T) {
	meta := map[string]any{"metadata_version": "latest"}
	report, err := metacompat.AssessMetadataMap("weird.yaml", meta, metacompat.AssessOptions{})
	require.NoError(t, err)
	assert.Equal(t, metacompat.StatusUnknownVersion, report.Status)
	require.Error(t, report.VersionGateError())
	codes := findingCodes(report)
	assert.Contains(t, codes, metacompat.CodeMalformedVersion)
}

func TestBoundaryMissingRequiredFieldsReported(t *testing.T) {
	// A v2 marker but no lastmodified/mac/version: required fields are
	// missing and must be listed explicitly instead of failing opaquely.
	meta := map[string]any{"metadata_version": 2, "mac_algorithm": "HMAC-SHA256"}
	report, err := metacompat.AssessMetadataMap("incomplete.yaml", meta, metacompat.AssessOptions{})
	require.NoError(t, err)
	assert.Equal(t, metacompat.StatusMissingFields, report.Status)
	assert.True(t, report.HasErrors())

	codes := findingCodes(report)
	assert.Contains(t, codes, metacompat.CodeMissingField)
	messages := strings.Builder{}
	for _, f := range report.Findings {
		messages.WriteString(f.Message + "\n")
	}
	assert.Contains(t, messages.String(), "lastmodified")
	assert.Contains(t, messages.String(), "mac")

	// The version gate itself still passes for a known v2 marker; the
	// structural decoder remains the authority on timestamp parsing.
	assert.NoError(t, report.VersionGateError())
	require.Error(t, report.CheckRead())
}

func TestBoundaryMissingOptionalFieldAppliesDefaultNote(t *testing.T) {
	meta := fullV1Meta()
	meta["metadata_version"] = 2
	// mac_algorithm intentionally absent.
	report, err := metacompat.AssessMetadataMap("v2-no-macalg.yaml", meta, metacompat.AssessOptions{})
	require.NoError(t, err)
	assert.Equal(t, metacompat.StatusReadable, report.Status)
	assert.NoError(t, report.CheckRead())
	var foundDefault bool
	for _, f := range report.Findings {
		if f.Field == "mac_algorithm" && strings.Contains(f.Message, "HMAC-SHA256") {
			foundDefault = true
		}
	}
	assert.True(t, foundDefault, "missing optional v2 field should explain the default")
}

func TestLegacyV1FileIsReadableUnchanged(t *testing.T) {
	report, err := metacompat.AssessDocument("legacy.yaml", []byte(legacyYAML), metacompat.AssessOptions{})
	require.NoError(t, err)
	assert.Equal(t, metacompat.StatusLegacy, report.Status)
	assert.True(t, report.ReadOK)
	assert.NoError(t, report.CheckRead())
	assert.Contains(t, report.MappingSummary(), "all fields identity-mapped")
}

func TestV2RenamedFieldsAreMappedOnRead(t *testing.T) {
	report, err := metacompat.AssessDocument("new.yaml", []byte(v2YAML), metacompat.AssessOptions{})
	require.NoError(t, err)
	assert.Equal(t, metacompat.StatusReadable, report.Status)
	assert.NoError(t, report.CheckRead())
	summary := report.MappingSummary()
	assert.Contains(t, summary, "unencrypted_path_suffix")
	assert.Contains(t, summary, "unencrypted_suffix")
	codes := findingCodes(report)
	assert.Contains(t, codes, metacompat.CodeRenamedField)
}

func TestBoundaryRollbackWriteDowngradesV2ToV1(t *testing.T) {
	meta := map[string]any{
		"metadata_version":        2,
		"version":                 "3.12.0",
		"lastmodified":            "2026-12-06T01:00:00Z",
		"mac":                     "ENC[mac]",
		"unencrypted_path_suffix": ".plain",
		"encrypted_path_suffix":   ".enc",
		"mac_algorithm":           "HMAC-SHA256",
		"unencrypted_regex":       "^(password|token)$",
		"age":                     []any{map[string]any{"recipient": "age1abc", "enc": "ENC"}},
	}

	plan, err := metacompat.PlanWrite(meta, metacompat.FormatV1, metacompat.WriteOptions{ApplyDefaults: true})
	require.NoError(t, err)
	require.NotNil(t, plan)

	doc := plan.Document
	assert.Equal(t, ".plain", doc["unencrypted_suffix"], "v2 rename must map back to v1 wire name")
	assert.Equal(t, ".enc", doc["encrypted_suffix"])
	assert.Equal(t, "^(password|token)$", doc["unencrypted_regex"], "identity fields preserved")
	assert.Equal(t, "3.12.0", doc["version"])
	assert.NotContains(t, doc, "unencrypted_path_suffix")
	assert.NotContains(t, doc, "encrypted_path_suffix")
	assert.NotContains(t, doc, "metadata_version", "v1 output omits the marker")
	assert.NotContains(t, doc, "mac_algorithm", "v1 cannot carry the selector")

	var defaulted *metacompat.Finding
	for i := range plan.Dropped {
		if plan.Dropped[i].Code == metacompat.CodeDowngradeDefaulted && plan.Dropped[i].Field == "mac_algorithm" {
			defaulted = &plan.Dropped[i]
		}
	}
	require.NotNil(t, defaulted, "mac_algorithm downgrade must be explicitly explained")
	assert.Contains(t, defaulted.Message, "HMAC-SHA256")
	assert.NotEmpty(t, defaulted.Resolution)

	// The downgraded document is classified as legacy v1 on re-assessment.
	rereport, err := metacompat.AssessMetadataMap("downgraded.yaml", doc, metacompat.AssessOptions{})
	require.NoError(t, err)
	assert.Equal(t, metacompat.StatusLegacy, rereport.Status)
	assert.NoError(t, rereport.CheckRead())
	assert.Equal(t, ".plain", doc["unencrypted_suffix"])
}

func TestBoundaryRollbackWriteBlocksIncompatibleQuorum(t *testing.T) {
	meta := map[string]any{
		"metadata_version": 2,
		"key_groups": []any{
			map[string]any{
				"quorum": 3,
				"age":    []any{map[string]any{"recipient": "age1", "enc": "ENC1"}},
			},
		},
	}

	plan, err := metacompat.PlanWrite(meta, metacompat.FormatV1, metacompat.WriteOptions{})
	require.Error(t, err)
	require.NotNil(t, plan)

	var blocking *metacompat.BlockingFieldError
	require.True(t, errors.As(err, &blocking))
	assert.True(t, errors.Is(err, metacompat.ErrIncompatibleField))
	require.Len(t, plan.Blocking, 1)
	assert.Equal(t, "key_groups[].quorum", plan.Blocking[0].Field)
	assert.Contains(t, err.Error(), "quorum")
	assert.Contains(t, err.Error(), "resolution")

	// Original input must not be mutated by the failed gate.
	originalGroup := meta["key_groups"].([]any)[0].(map[string]any)
	assert.Equal(t, 3, originalGroup["quorum"])

	// Explicit lossy downgrade removes the extension and records it.
	lossy, err := metacompat.PlanWrite(meta, metacompat.FormatV1, metacompat.WriteOptions{AllowLossyDowngrade: true})
	require.NoError(t, err)
	group := lossy.Document["key_groups"].([]any)[0].(map[string]any)
	assert.NotContains(t, group, "quorum")
	assert.NotEmpty(t, lossy.Dropped)
	assert.Equal(t, 3, originalGroup["quorum"], "lossy plan must not mutate the source map")
}

func TestUpgradeWriteToV2AddsMarkerAndRenames(t *testing.T) {
	meta := fullV1Meta()
	plan, err := metacompat.PlanWrite(meta, metacompat.FormatV2, metacompat.WriteOptions{ApplyDefaults: true})
	require.NoError(t, err)
	assert.Equal(t, 2, plan.Document["metadata_version"])
	assert.Equal(t, "HMAC-SHA256", plan.Document["mac_algorithm"], "default applied for v2-native field")

	meta["unencrypted_suffix"] = ".secret"
	plan2, err := metacompat.PlanWrite(meta, metacompat.FormatV2, metacompat.WriteOptions{})
	require.NoError(t, err)
	assert.Equal(t, ".secret", plan2.Document["unencrypted_path_suffix"])
	assert.NotContains(t, plan2.Document, "unencrypted_suffix")
}

func TestBoundaryMixedVersionDirectory(t *testing.T) {
	dir := t.TempDir()
	files := map[string][]byte{
		"legacy.yaml": []byte(legacyYAML),
		"v2.yaml":     []byte(v2YAML),
		"unknown.yaml": []byte("sops:\n    metadata_version: 42\n" +
			"    version: 3.12.0\n    lastmodified: 2026-12-06T01:00:00Z\n    mac: ENC[x]\n"),
		"v2.json": []byte(`{"sops":{"metadata_version":2,"version":"3.12.0",` +
			`"lastmodified":"2026-12-06T01:00:00Z","mac":"ENC[x]"}}`),
		"mixed.env": []byte("DATA=ENC[secret]\n" +
			"sops_version=3.12.0\n" +
			"sops_lastmodified=2026-12-06T01:00:00Z\n" +
			"sops_metadata_version=2\n" +
			"sops_mac=ENC[x]\n"),
		"quorum.yaml": []byte("sops:\n    metadata_version: 2\n" +
			"    version: 3.12.0\n    lastmodified: 2026-12-06T01:00:00Z\n    mac: ENC[x]\n" +
			"    key_groups:\n        - quorum: 2\n          age:\n" +
			"              - recipient: age1x\n                enc: ENC\n"),
	}
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), content, 0o600))
	}

	batch, err := metacompat.InspectDirectory(dir, metacompat.DirectoryOptions{
		AssessOptions: metacompat.AssessOptions{Target: metacompat.FormatV1},
		Extensions:    []string{".yaml", ".json", ".env"},
	})
	require.NoError(t, err)
	require.Len(t, batch.Reports, len(files), "every SOPS file matching the extensions is inspected")

	summary := batch.Summarize()
	assert.Equal(t, len(files), summary.Total)
	assert.Equal(t, 1, summary.ByVersion[metacompat.FormatV1], "one legacy file")
	assert.Equal(t, 4, summary.ByVersion[metacompat.FormatV2], "four v2 files (yaml/json/env/quorum)")
	assert.Equal(t, 1, summary.ByVersion[metacompat.FormatUnknown], "one unknown version")
	assert.Equal(t, 1, summary.UnknownVersion)
	assert.GreaterOrEqual(t, summary.Blocking, 1)

	statusByPath := map[string]metacompat.CompatStatus{}
	for _, r := range batch.Reports {
		statusByPath[filepath.Base(r.Path)] = r.Status
	}
	assert.Equal(t, metacompat.StatusLegacy, statusByPath["legacy.yaml"])
	assert.Equal(t, metacompat.StatusDowngradable, statusByPath["v2.yaml"])
	assert.Equal(t, metacompat.StatusUnknownVersion, statusByPath["unknown.yaml"])
	assert.Equal(t, metacompat.StatusIncompatible, statusByPath["quorum.yaml"])
	assert.Equal(t, metacompat.StatusDowngradable, statusByPath["mixed.env"])

	errs := batch.Errors()
	var sawUnknown, sawBlocking bool
	for _, e := range errs {
		var u *metacompat.UnknownVersionError
		var b *metacompat.BlockingFieldError
		if errors.As(e, &u) {
			sawUnknown = true
		}
		if errors.As(e, &b) {
			sawBlocking = true
		}
	}
	assert.True(t, sawUnknown, "batch errors must include unknown version")
	assert.True(t, sawBlocking, "batch errors must include blocking incompatibility")

	md := batch.Markdown()
	assert.Contains(t, md, "文件 File")
	assert.Contains(t, md, "元数据版本 Metadata version")
	assert.Contains(t, md, "字段映射 Field mapping")
	assert.Contains(t, md, "兼容性 Compatibility")
	for name := range files {
		assert.Contains(t, md, name)
	}
	assert.Contains(t, md, "v42 (unknown)")
	assert.Contains(t, md, "per-group quorum")

	tableLines := strings.Split(strings.TrimSpace(batch.MarkdownTable()), "\n")
	assert.Len(t, tableLines, len(files)+2, "header + separator + one row per file")
}

func TestDirectoryWithNonSopsFileDoesNotCrash(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "real.yaml"), []byte(legacyYAML), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("just a plain text note\n"), 0o600))

	batch, err := metacompat.InspectDirectory(dir, metacompat.DirectoryOptions{})
	require.NoError(t, err)
	require.Len(t, batch.Reports, 2)

	var garbage *metacompat.FileReport
	for _, r := range batch.Reports {
		if filepath.Base(r.Path) == "notes.txt" {
			garbage = r
		}
	}
	require.NotNil(t, garbage)
	assert.Contains(t, findingCodes(garbage), "METADATA_PARSE_ERROR")
}

func TestScanDirectoryVersionsFast(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.yaml"), []byte(legacyYAML), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "b.yaml"), []byte(v2YAML), 0o600))
	scans, err := metacompat.ScanDirectoryVersions(dir, false)
	require.NoError(t, err)
	require.Len(t, scans, 2)
	versions := map[string]metacompat.FormatVersion{}
	for _, s := range scans {
		versions[filepath.Base(s.Path)] = s.Detection.Version
	}
	assert.Equal(t, metacompat.FormatV1, versions["a.yaml"])
	assert.Equal(t, metacompat.FormatV2, versions["b.yaml"])
}

func findingCodes(r *metacompat.FileReport) []string {
	codes := make([]string, 0, len(r.Findings))
	for _, f := range r.Findings {
		codes = append(codes, f.Code)
	}
	return codes
}
