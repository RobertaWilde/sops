package metacompat_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getsops/sops/v3/metacompat"
)

func TestDefaultTableContainsEvolutionRows(t *testing.T) {
	table := metacompat.MustDefaultTable()

	required := []string{
		"metadata_version", "version", "lastmodified", "mac", "key_groups",
		"unencrypted_suffix", "encrypted_suffix", "mac_algorithm",
		"key_groups[].quorum",
	}
	for _, canonical := range required {
		_, ok := table.Field(canonical)
		assert.Truef(t, ok, "table must contain %q", canonical)
	}

	// The suffix fields are renamed between v1 and v2.
	us, ok := table.Field("unencrypted_suffix")
	require.True(t, ok)
	assert.Equal(t, "unencrypted_suffix", us.WireName(metacompat.FormatV1))
	assert.Equal(t, "unencrypted_path_suffix", us.WireName(metacompat.FormatV2))
	assert.Equal(t, metacompat.DowngradeMap, us.Downgrade)

	es, ok := table.Field("encrypted_suffix")
	require.True(t, ok)
	assert.Equal(t, "encrypted_suffix", es.WireName(metacompat.FormatV1))
	assert.Equal(t, "encrypted_path_suffix", es.WireName(metacompat.FormatV2))

	// mac_algorithm is a safe defaulted downgrade; quorum is blocking.
	ma, _ := table.Field("mac_algorithm")
	assert.Equal(t, metacompat.DowngradeDefault, ma.Downgrade)
	assert.Equal(t, "HMAC-SHA256", ma.Default)

	q, _ := table.Field("key_groups[].quorum")
	assert.Equal(t, metacompat.DowngradeBlock, q.Downgrade)
	assert.NotEmpty(t, q.Incompatible)
	assert.NotEmpty(t, q.Resolution)
}

func TestTableResolvesWireAliases(t *testing.T) {
	table := metacompat.MustDefaultTable()
	for _, wire := range []string{"unencrypted_path_suffix", "encrypted_path_suffix", "mac_algorithm", "metadata_version"} {
		f, ok := table.ResolveWireKey(wire)
		require.Truef(t, ok, "wire key %q must resolve", wire)
		assert.NotEmpty(t, f.Canonical)
	}
	_, ok := table.ResolveWireKey("totally_unknown_field")
	assert.False(t, ok)
}

func TestTableRejectsDuplicateCanonical(t *testing.T) {
	_, err := metacompat.NewSchemaTable([]metacompat.FieldMapping{
		{Canonical: "a", WireNames: map[metacompat.FormatVersion]string{metacompat.FormatV1: "a"}},
		{Canonical: "a", WireNames: map[metacompat.FormatVersion]string{metacompat.FormatV1: "a"}},
	})
	assert.Error(t, err)

	_, err = metacompat.NewSchemaTable([]metacompat.FieldMapping{{Canonical: ""}})
	assert.Error(t, err)
}

func TestMarkdownTableRendersAllVersions(t *testing.T) {
	md := metacompat.MustDefaultTable().MarkdownTable()
	assert.Contains(t, md, "| Canonical field | Wire key in v1 | Wire key in v2 | Since | Downgrade to v1 | Compatibility note |")
	assert.Contains(t, md, "`unencrypted_suffix`")
	assert.Contains(t, md, "`unencrypted_path_suffix`")
	assert.Contains(t, md, "`key_groups[].quorum`")
	assert.Contains(t, md, "block")
	// Every row is a well-formed table line.
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "| `") {
			assert.Equal(t, 7, strings.Count(line, "|"), "row must have 6 columns: %s", line)
		}
	}
}

func TestVersionStrings(t *testing.T) {
	assert.Equal(t, "v1", metacompat.FormatV1.String())
	assert.Equal(t, "v2", metacompat.FormatV2.String())
	assert.Equal(t, "unknown", metacompat.FormatUnknown.String())
	assert.Equal(t, "v42", metacompat.FormatVersion(42).String())
	assert.True(t, metacompat.FormatV1.Known())
	assert.True(t, metacompat.FormatV2.Known())
	assert.False(t, metacompat.FormatVersion(99).Known())
}
