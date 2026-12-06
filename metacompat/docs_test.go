package metacompat_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getsops/sops/v3/metacompat"
)

// TestCompatibilityDocCoversContract keeps docs/metadata-format-compatibility.md
// aligned with the structural contract: the four-column
// file/version/mapping/compatibility table, every mapped field and the
// performance/edge-case commitments.
func TestCompatibilityDocCoversContract(t *testing.T) {
	docPath := filepath.Join("..", "docs", "metadata-format-compatibility.md")
	content, err := os.ReadFile(docPath)
	require.NoError(t, err, "compatibility documentation must exist")
	doc := string(content)

	for _, heading := range []string{
		"文件 File",
		"元数据版本 Metadata version",
		"字段映射 Field mapping",
		"兼容性 Compatibility",
		"metadata-compat",
		"SOPS_METADATA_FORMAT_VERSION",
		"300ms",
		"10,000",
	} {
		assert.Truef(t, strings.Contains(doc, heading), "doc must mention %q", heading)
	}

	table := metacompat.MustDefaultTable().MarkdownTable()
	for _, f := range metacompat.MustDefaultTable().Fields() {
		assert.Containsf(t, doc, "`"+f.Canonical+"`", "doc table must list canonical field %q", f.Canonical)
	}
	// The rendered code table must itself contain the key evolution rows.
	assert.Contains(t, table, "unencrypted_path_suffix")
	assert.Contains(t, table, "mac_algorithm")
	assert.Contains(t, table, "key_groups[].quorum")
}
