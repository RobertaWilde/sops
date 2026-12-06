package stores

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/metacompat"
)

func testAgeKeyGroup() []sops.KeyGroup {
	return []sops.KeyGroup{
		{&age.MasterKey{Recipient: "age1test", EncryptedKey: "ENC_DATA_KEY"}},
	}
}

func ageMetadataItems() []sops.TreeItem {
	return []sops.TreeItem{
		{
			Key: "age",
			Value: []interface{}{
				sops.TreeBranch{
					sops.TreeItem{Key: "recipient", Value: "age1test"},
					sops.TreeItem{Key: "enc", Value: "ENC_DATA_KEY"},
				},
			},
		},
	}
}

func metadataBranches(items ...sops.TreeItem) sops.TreeBranches {
	return sops.TreeBranches{
		sops.TreeBranch{
			sops.TreeItem{Key: SopsMetadataKey, Value: sops.TreeBranch(items)},
		},
	}
}

func metadataKeys(t *testing.T, branches sops.TreeBranches) map[string]interface{} {
	t.Helper()
	require.NotEmpty(t, branches)
	for _, item := range branches[0] {
		if key, ok := item.Key.(string); ok && key == SopsMetadataKey {
			tb, ok := item.Value.(sops.TreeBranch)
			require.True(t, ok, "sops metadata must be a TreeBranch")
			out := make(map[string]interface{}, len(tb))
			for _, mi := range tb {
				if k, ok := mi.Key.(string); ok {
					out[k] = mi.Value
				}
			}
			return out
		}
	}
	t.Fatalf("sops metadata key not found in serialized branches")
	return nil
}

func TestExtractMetadataRejectsUnknownFormatVersion(t *testing.T) {
	branches := metadataBranches(
		sops.TreeItem{Key: "metadata_version", Value: 99},
		sops.TreeItem{Key: "version", Value: "3.12.0"},
		sops.TreeItem{Key: "lastmodified", Value: time.Unix(0, 0).UTC().Format(time.RFC3339)},
		sops.TreeItem{Key: "mac", Value: "ENC_MAC"},
	)

	_, _, err := ExtractMetadata(branches, MetadataOpts{Flatten: MetadataFlattenNone})
	require.Error(t, err)
	assert.True(t, errors.Is(err, metacompat.ErrUnknownMetadataVersion),
		"error must wrap ErrUnknownMetadataVersion, got: %v", err)
	assert.Contains(t, err.Error(), "99")
	assert.Contains(t, err.Error(), "Migration path")
}

func TestExtractMetadataAcceptsLegacyUnmarkedFile(t *testing.T) {
	items := append([]sops.TreeItem{
		sops.TreeItem{Key: "version", Value: "3.11.0"},
		sops.TreeItem{Key: "lastmodified", Value: time.Unix(0, 0).UTC().Format(time.RFC3339)},
		sops.TreeItem{Key: "mac", Value: "ENC_MAC"},
		sops.TreeItem{Key: "unencrypted_suffix", Value: ".secret"},
	}, ageMetadataItems()...)
	branches := metadataBranches(items...)

	_, md, err := ExtractMetadata(branches, MetadataOpts{Flatten: MetadataFlattenNone})
	require.NoError(t, err)
	assert.Equal(t, 0, md.MetadataVersion, "unmarked legacy file keeps internal zero version")
	assert.Equal(t, ".secret", md.UnencryptedSuffix)
	require.Len(t, md.KeyGroups, 1)
	assert.IsType(t, &age.MasterKey{}, md.KeyGroups[0][0])
}

func TestV2MetadataAliasNormalizesOnReadAndRoundTrips(t *testing.T) {
	items := append([]sops.TreeItem{
		sops.TreeItem{Key: "metadata_version", Value: 2},
		sops.TreeItem{Key: "version", Value: "3.12.0"},
		sops.TreeItem{Key: "lastmodified", Value: time.Unix(0, 0).UTC().Format(time.RFC3339)},
		sops.TreeItem{Key: "mac", Value: "ENC_MAC"},
		sops.TreeItem{Key: "mac_algorithm", Value: "HMAC-SHA256"},
		sops.TreeItem{Key: "unencrypted_path_suffix", Value: ".plain"},
	}, ageMetadataItems()...)
	branches := metadataBranches(items...)

	_, md, err := ExtractMetadata(branches, MetadataOpts{Flatten: MetadataFlattenNone})
	require.NoError(t, err)
	assert.Equal(t, 2, md.MetadataVersion)
	assert.Equal(t, "HMAC-SHA256", md.MACAlgorithm)
	assert.Equal(t, ".plain", md.UnencryptedSuffix, "v2 wire alias must normalize to canonical field")
	assert.Empty(t, md.EncryptedSuffix)

	// Re-serializing a loaded v2 tree preserves the v2 wire schema.
	tree := sops.Tree{
		Branches: sops.TreeBranches{sops.TreeBranch{}},
		Metadata: md,
	}
	out, err := SerializeMetadata(tree, MetadataOpts{Flatten: MetadataFlattenNone})
	require.NoError(t, err)
	keys := metadataKeys(t, out)
	assert.Equal(t, 2, keys["metadata_version"])
	assert.Equal(t, "HMAC-SHA256", keys["mac_algorithm"])
	assert.Equal(t, ".plain", keys["unencrypted_path_suffix"])
	_, hasLegacySuffix := keys["unencrypted_suffix"]
	assert.False(t, hasLegacySuffix, "native v2 write must use the v2 renamed keys")
}

func TestDowngradeWriteProducesLegacyV1Metadata(t *testing.T) {
	md := sops.Metadata{
		LastModified:              time.Unix(0, 0).UTC(),
		Version:                   "3.12.0",
		MetadataVersion:           2,
		MACAlgorithm:              "HMAC-SHA256",
		MessageAuthenticationCode: "ENC_MAC",
		UnencryptedSuffix:         ".plain",
		KeyGroups:                 testAgeKeyGroup(),
	}
	tree := sops.Tree{
		Branches: sops.TreeBranches{sops.TreeBranch{}},
		Metadata: md,
	}
	// Explicit rollback request: write the loaded v2 tree as format v1.
	tree.Metadata.MetadataVersion = 1

	out, err := SerializeMetadata(tree, MetadataOpts{Flatten: MetadataFlattenNone})
	require.NoError(t, err)
	keys := metadataKeys(t, out)
	assert.NotContains(t, keys, "metadata_version", "v1 downgrade omits the marker")
	assert.NotContains(t, keys, "mac_algorithm", "v2-only selector is dropped with a default note")
	assert.NotContains(t, keys, "unencrypted_path_suffix")
	assert.Equal(t, ".plain", keys["unencrypted_suffix"])
	assert.Equal(t, "3.12.0", keys["version"])

	// The downgraded metadata must reload through the legacy read path.
	_, reloaded, err := ExtractMetadata(out, MetadataOpts{Flatten: MetadataFlattenNone})
	require.NoError(t, err)
	assert.Equal(t, 0, reloaded.MetadataVersion)
	assert.Equal(t, ".plain", reloaded.UnencryptedSuffix)
	assert.Equal(t, "ENC_MAC", reloaded.MessageAuthenticationCode)
}

func TestExplicitTargetV2UpgradesLegacyMetadata(t *testing.T) {
	tree := sops.Tree{
		Branches: sops.TreeBranches{sops.TreeBranch{}},
		Metadata: sops.Metadata{
			LastModified:              time.Unix(0, 0).UTC(),
			Version:                   "3.11.0",
			MessageAuthenticationCode: "ENC_MAC",
			UnencryptedSuffix:         ".secret",
			KeyGroups:                 testAgeKeyGroup(),
		},
	}

	out, err := SerializeMetadata(tree, MetadataOpts{
		Flatten:             MetadataFlattenNone,
		TargetFormatVersion: 2,
	})
	require.NoError(t, err)
	keys := metadataKeys(t, out)
	assert.Equal(t, 2, keys["metadata_version"])
	assert.Equal(t, "HMAC-SHA256", keys["mac_algorithm"], "table default applied on upgrade")
	assert.Equal(t, ".secret", keys["unencrypted_path_suffix"])

	_, reloaded, err := ExtractMetadata(out, MetadataOpts{Flatten: MetadataFlattenNone})
	require.NoError(t, err)
	assert.Equal(t, 2, reloaded.MetadataVersion)
	assert.Equal(t, ".secret", reloaded.UnencryptedSuffix)
}

func TestDefaultSerializeRemainsLegacyWireFormat(t *testing.T) {
	// A brand-new tree with no metadata version must keep emitting the exact
	// historical key set (no marker, no v2 fields), guarding byte-level
	// backward compatibility of the default write path.
	tree := sops.Tree{
		Branches: sops.TreeBranches{sops.TreeBranch{}},
		Metadata: sops.Metadata{
			LastModified:              time.Unix(0, 0).UTC(),
			Version:                   "3.11.0",
			MessageAuthenticationCode: "ENC_MAC",
		},
	}
	out, err := SerializeMetadata(tree, MetadataOpts{Flatten: MetadataFlattenNone})
	require.NoError(t, err)
	keys := metadataKeys(t, out)
	assert.NotContains(t, keys, "metadata_version")
	assert.NotContains(t, keys, "mac_algorithm")
	assert.NotContains(t, keys, "unencrypted_path_suffix")
}
