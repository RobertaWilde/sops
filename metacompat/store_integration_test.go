package metacompat_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/metacompat"
	"github.com/getsops/sops/v3/stores/yaml"
)

// v2StoreDoc is a realistic format-v2 SOPS YAML file: it carries the marker,
// the renamed path-suffix field and the MAC selector, plus an age key group.
const v2StoreDoc = `example_secret: ENC[AES256_GCM,data:abcdef0123456789,tag:deadbeef,type:str]
plain_note: hello
sops:
    metadata_version: 2
    version: 3.12.0
    lastmodified: "2026-12-06T01:00:00Z"
    mac: ENC[AES256_GCM,data:macvalue,tag:tagvalue,type:str]
    mac_algorithm: HMAC-SHA256
    unencrypted_path_suffix: .plain
    age:
        - recipient: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9ay07
          enc: ENC[AES256_GCM,data:datakey]
`

const unknownVersionStoreDoc = `example_secret: ENC[AES256_GCM,data:abc,tag:def,type:str]
sops:
    metadata_version: 77
    version: 3.12.0
    lastmodified: "2026-12-06T01:00:00Z"
    mac: ENC[AES256_GCM,data:mac]
`

func newYAMLStore() *yaml.Store {
	return yaml.NewStore(&config.YAMLStoreConfig{})
}

func TestYAMLStoreReadsV2WithFieldMapping(t *testing.T) {
	store := newYAMLStore()
	tree, err := store.LoadEncryptedFile([]byte(v2StoreDoc))
	require.NoError(t, err)

	assert.Equal(t, 2, tree.Metadata.MetadataVersion)
	assert.Equal(t, "HMAC-SHA256", tree.Metadata.MACAlgorithm)
	assert.Equal(t, ".plain", tree.Metadata.UnencryptedSuffix, "v2 rename must map to canonical suffix")
	require.Len(t, tree.Metadata.KeyGroups, 1)
	require.Len(t, tree.Metadata.KeyGroups[0], 1)
	ageKey, ok := tree.Metadata.KeyGroups[0][0].(*age.MasterKey)
	require.True(t, ok, "age key must survive the mapping round trip")
	assert.Contains(t, ageKey.Recipient, "age1")
	assert.Equal(t, "ENC[AES256_GCM,data:datakey]", ageKey.EncryptedKey)
}

func TestYAMLStoreV2ReEmitKeepsNewFormat(t *testing.T) {
	store := newYAMLStore()
	tree, err := store.LoadEncryptedFile([]byte(v2StoreDoc))
	require.NoError(t, err)

	out, err := store.EmitEncryptedFile(tree)
	require.NoError(t, err)
	text := string(out)
	assert.Contains(t, text, "metadata_version: 2")
	assert.Contains(t, text, "mac_algorithm: HMAC-SHA256")
	assert.Contains(t, text, "unencrypted_path_suffix: .plain")
	assert.NotContains(t, text, "unencrypted_suffix:")

	d := metacompat.DetectVersion(out)
	assert.True(t, d.Known)
	assert.Equal(t, metacompat.FormatV2, d.Version)
}

func TestYAMLStoreDowngradeWriteAndReload(t *testing.T) {
	store := newYAMLStore()
	tree, err := store.LoadEncryptedFile([]byte(v2StoreDoc))
	require.NoError(t, err)

	// Explicit version rollback: persist the loaded v2 tree as legacy v1.
	tree.Metadata.MetadataVersion = 1
	out, err := store.EmitEncryptedFile(tree)
	require.NoError(t, err)
	text := string(out)

	assert.Contains(t, text, "unencrypted_suffix: .plain")
	assert.NotContains(t, text, "unencrypted_path_suffix")
	assert.NotContains(t, text, "metadata_version")
	assert.NotContains(t, text, "mac_algorithm")

	d := metacompat.DetectVersion(out)
	assert.False(t, d.Found, "downgraded file must look like a legacy file")
	assert.Equal(t, metacompat.FormatV1, d.Version)

	// The downgraded artifact is fully readable by the same pipeline and the
	// key material mapping is untouched.
	reloaded, err := store.LoadEncryptedFile(out)
	require.NoError(t, err)
	assert.Equal(t, 0, reloaded.Metadata.MetadataVersion)
	assert.Equal(t, ".plain", reloaded.Metadata.UnencryptedSuffix)
	require.Len(t, reloaded.Metadata.KeyGroups, 1)
	require.Len(t, reloaded.Metadata.KeyGroups[0], 1)
	_, ok := reloaded.Metadata.KeyGroups[0][0].(*age.MasterKey)
	assert.True(t, ok)

	// The emitted downgrade report explicitly accounts for the dropped field.
	report, err := metacompat.AssessDocument("downgraded.yaml", out, metacompat.AssessOptions{
		Target: metacompat.FormatV1,
	})
	require.NoError(t, err)
	assert.Equal(t, metacompat.StatusLegacy, report.Status)
	assert.True(t, strings.Contains(report.MappingSummary(), "unencrypted_suffix"))
}

func TestYAMLStoreRejectsUnknownVersionWithMigrationHint(t *testing.T) {
	store := newYAMLStore()
	_, err := store.LoadEncryptedFile([]byte(unknownVersionStoreDoc))
	require.Error(t, err)
	assert.True(t, errors.Is(err, metacompat.ErrUnknownMetadataVersion))
	assert.Contains(t, err.Error(), "77")
	assert.Contains(t, err.Error(), "Migration path")
}

func TestYAMLStoreLegacyFileEndToEnd(t *testing.T) {
	store := newYAMLStore()
	tree, err := store.LoadEncryptedFile([]byte(legacyYAML))
	require.NoError(t, err)
	assert.Equal(t, 0, tree.Metadata.MetadataVersion)

	out, err := store.EmitEncryptedFile(tree)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "metadata_version")
	assert.Equal(t, metacompat.FormatV1, metacompat.DetectVersion(out).Version)
}
