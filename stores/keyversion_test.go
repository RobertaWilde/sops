package stores

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/kms"
)

func TestKeyVersionRoundTrip(t *testing.T) {
	tree := sops.Tree{
		Branches: sops.TreeBranches{sops.TreeBranch{}},
		Metadata: sops.Metadata{
			LastModified: time.Unix(0, 0).UTC(),
			Version:      "3.0.0",
			KeyVersion:   "v42",
			KeyGroups: []sops.KeyGroup{
				{
					&kms.MasterKey{
						Arn:          "arn:aws:kms:us-east-1:000000000000:key/abc",
						CreationDate: time.Unix(0, 0).UTC(),
					},
				},
			},
		},
	}

	branches, err := SerializeMetadata(tree, MetadataOpts{})
	require.NoError(t, err)

	_, metadata, err := ExtractMetadata(branches, MetadataOpts{})
	require.NoError(t, err)
	assert.Equal(t, "v42", metadata.KeyVersion)
}

func TestLegacyFileWithoutKeyVersionStaysCompatible(t *testing.T) {
	// A legacy sops metadata block that contains no key_version entry must
	// still load and report an empty KeyVersion, proving old files remain
	// readable after the upgrade.
	branches := sops.TreeBranches{
		sops.TreeBranch{
			sops.TreeItem{
				Key: SopsMetadataKey,
				Value: sops.TreeBranch{
					sops.TreeItem{Key: "version", Value: "3.0.0"},
					sops.TreeItem{Key: "lastmodified", Value: time.Unix(0, 0).UTC().Format(time.RFC3339)},
					sops.TreeItem{Key: "mac", Value: "ENC_MAC"},
					sops.TreeItem{
						Key: "kms",
						Value: []interface{}{
							sops.TreeBranch{
								sops.TreeItem{Key: "arn", Value: "arn:aws:kms:us-east-1:000000000000:key/abc"},
								sops.TreeItem{Key: "created_at", Value: time.Unix(0, 0).UTC().Format(time.RFC3339)},
								sops.TreeItem{Key: "enc", Value: "ENC"},
							},
						},
					},
				},
			},
		},
	}

	_, metadata, err := ExtractMetadata(branches, MetadataOpts{})
	require.NoError(t, err)
	assert.Equal(t, "", metadata.KeyVersion)
	assert.Len(t, metadata.KeyGroups, 1)
}

func TestEmptyKeyVersionIsOmittedFromSerializedMetadata(t *testing.T) {
	tree := sops.Tree{
		Branches: sops.TreeBranches{sops.TreeBranch{}},
		Metadata: sops.Metadata{
			LastModified: time.Unix(0, 0).UTC(),
			Version:      "3.0.0",
			KeyGroups: []sops.KeyGroup{
				{
					&kms.MasterKey{
						Arn:          "arn:aws:kms:us-east-1:000000000000:key/abc",
						CreationDate: time.Unix(0, 0).UTC(),
					},
				},
			},
		},
	}

	branches, err := SerializeMetadata(tree, MetadataOpts{Flatten: MetadataFlattenFull})
	require.NoError(t, err)
	for _, item := range branches[0] {
		key, _ := item.Key.(string)
		assert.NotContains(t, key, "key_version", "empty key_version must be omitted to keep the format unchanged")
	}
}
