package metacompat_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getsops/sops/v3/metacompat"
)

// perfPadding grows each fixture to a realistic few kilobytes so the budget
// is exercised against scanning whole documents, not just marker lines.
var perfPadding = "# " + strings.Repeat("encrypted-user-data-line ", 64) + "\n"

func perfDocuments(n int) [][]byte {
	docs := make([][]byte, n)
	jsonV2 := `{
  "data": "ENC[AES256_GCM,data:abcdef,tag:1234,type:str]",
  "sops": {
    "metadata_version": 2,
    "lastmodified": "2026-12-06T01:00:00Z",
    "mac": "ENC[AES256_GCM,data:mac]",
    "version": "3.12.0"
  }
}`
	flattenedV2 := "DATA=ENC[AES256_GCM,data:pw]\n" +
		"sops_version=3.12.0\n" +
		"sops_metadata_version=2\n" +
		"sops_mac=ENC[mac]\n"
	unknown := "sops:\n    metadata_version: 99\n    mac: ENC[mac]\n"
	for i := range docs {
		switch i % 5 {
		case 0:
			docs[i] = []byte(perfPadding + legacyYAML)
		case 1:
			docs[i] = []byte(perfPadding + v2YAML)
		case 2:
			docs[i] = []byte(perfPadding + unknown)
		case 3:
			docs[i] = []byte(perfPadding + jsonV2)
		default:
			docs[i] = []byte(perfPadding + flattenedV2)
		}
	}
	return docs
}

// TestBatchDetect10kFilesUnder300ms enforces the performance gate from the
// task contract: version determination for 10,000 files must complete within
// 300ms. The measured operation is DetectVersion/BatchDetect on in-memory
// document bytes, i.e. pure format judgment without filesystem or crypto cost.
func TestBatchDetect10kFilesUnder300ms(t *testing.T) {
	const fileCount = 10000
	docs := perfDocuments(fileCount)
	require.Len(t, docs, fileCount)

	// Warm up caches/allocators so the measurement reflects steady state.
	metacompat.BatchDetect(docs[:256])

	begin := time.Now()
	results := metacompat.BatchDetect(docs)
	elapsed := time.Since(begin)

	assert.Less(t, elapsed, 300*time.Millisecond,
		"version determination for 10k files must be <= 300ms, took %s (%.2f µs/file)",
		elapsed, float64(elapsed.Microseconds())/fileCount)

	var v1, v2, unknown int
	for _, d := range results {
		switch {
		case !d.Found || d.Version == metacompat.FormatV1:
			v1++
		case d.Known && d.Version == metacompat.FormatV2:
			v2++
		case !d.Known:
			unknown++
		}
	}
	assert.Equal(t, fileCount/5, v1, "legacy share is one fifth")
	assert.Equal(t, 3*fileCount/5, v2, "v2 share is three fifths (v2-yaml + json + flattened)")
	assert.Equal(t, fileCount/5, unknown, "unknown share is one fifth")

	t.Logf("BatchDetect %d documents in %s (%.2f ns/file)", fileCount, elapsed,
		float64(elapsed.Nanoseconds())/fileCount)
}

func BenchmarkBatchDetect10k(b *testing.B) {
	docs := perfDocuments(10000)
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		_ = metacompat.BatchDetect(docs)
	}
}

func BenchmarkDetectVersionSingle(b *testing.B) {
	doc := []byte(perfPadding + v2YAML)
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		_ = metacompat.DetectVersion(doc)
	}
}

// Ensure the perf fixture generator itself stays cheap and the count helper
// is stable if the mix ratio changes.
func TestPerfFixtureMix(t *testing.T) {
	docs := perfDocuments(10)
	require.Len(t, docs, 10)
	for i, doc := range docs {
		assert.NotEmpty(t, doc, fmt.Sprintf("fixture %d empty", i))
	}
}
