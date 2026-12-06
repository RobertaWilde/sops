package metacompat_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getsops/sops/v3/metacompat"
)

const legacyYAML = `example_key: ENC[AES256_GCM,data:abc,tag:def,type:str]
another:
  nested: value
sops:
    lastmodified: "2026-12-06T01:00:00Z"
    mac: ENC[AES256_GCM,data:mac]
    version: 3.11.0
    age:
        - recipient: age1abc
          enc: ENC[age]
`

const v2YAML = `example_key: ENC[AES256_GCM,data:abc,tag:def,type:str]
sops:
    metadata_version: 2
    lastmodified: "2026-12-06T01:00:00Z"
    mac: ENC[AES256_GCM,data:mac]
    version: 3.12.0
    mac_algorithm: HMAC-SHA256
    unencrypted_path_suffix: .plain
`

func TestDetectVersionLegacyWithoutMarker(t *testing.T) {
	d := metacompat.DetectVersion([]byte(legacyYAML))
	assert.False(t, d.Found)
	assert.Equal(t, metacompat.FormatV1, d.Version)
	assert.True(t, d.Known)
	assert.Equal(t, metacompat.MarkerAbsent, d.Source)
}

func TestDetectVersionV2NestedYAML(t *testing.T) {
	d := metacompat.DetectVersion([]byte(v2YAML))
	require.True(t, d.Found)
	assert.Equal(t, 2, d.Declared)
	assert.Equal(t, metacompat.FormatV2, d.Version)
	assert.True(t, d.Known)
	assert.Equal(t, metacompat.MarkerNestedYAML, d.Source)
	assert.Equal(t, "2", d.Raw)
}

func TestDetectVersionExplicitV1Marker(t *testing.T) {
	doc := "sops:\n    metadata_version: 1\n    mac: x\n"
	d := metacompat.DetectVersion([]byte(doc))
	require.True(t, d.Found)
	assert.Equal(t, metacompat.FormatV1, d.Version)
	assert.True(t, d.Known)
}

func TestDetectVersionQuotedMarker(t *testing.T) {
	doc := "sops:\n    metadata_version: \"2\"\n"
	d := metacompat.DetectVersion([]byte(doc))
	assert.True(t, d.Found)
	assert.Equal(t, metacompat.FormatV2, d.Version)
	assert.Equal(t, "2", d.Raw)
}

func TestDetectVersionIntegralFloatMarker(t *testing.T) {
	doc := "{\n  \"sops\": {\n    \"metadata_version\": 2.0\n  }\n}\n"
	d := metacompat.DetectVersion([]byte(doc))
	assert.True(t, d.Found)
	assert.Equal(t, 2, d.Declared)
	assert.Equal(t, metacompat.FormatV2, d.Version)
	assert.True(t, d.Known)
}

func TestDetectVersionUnknownNumeric(t *testing.T) {
	doc := "sops:\n    metadata_version: 99\n"
	d := metacompat.DetectVersion([]byte(doc))
	require.True(t, d.Found)
	assert.Equal(t, 99, d.Declared)
	assert.Equal(t, metacompat.FormatVersion(99), d.Version)
	assert.False(t, d.Known)
	assert.Equal(t, "v99", d.Version.String())
}

func TestDetectVersionMalformedMarker(t *testing.T) {
	doc := "sops:\n    metadata_version: latest\n"
	d := metacompat.DetectVersion([]byte(doc))
	require.True(t, d.Found)
	assert.Equal(t, "latest", d.Raw)
	assert.Equal(t, 0, d.Declared)
	assert.False(t, d.Known)
	assert.Equal(t, metacompat.FormatUnknown, d.Version)
}

func TestDetectVersionJSONPretty(t *testing.T) {
	doc := []byte(`{
  "example_key": "ENC[AES256_GCM,data:abc]",
  "sops": {
    "metadata_version": 2,
    "lastmodified": "2026-12-06T01:00:00Z",
    "mac": "ENC[mac]"
  }
}`)
	d := metacompat.DetectVersion(doc)
	require.True(t, d.Found)
	assert.Equal(t, metacompat.FormatV2, d.Version)
	assert.Equal(t, metacompat.MarkerNestedJSON, d.Source)
}

func TestDetectVersionJSONWithTrailingComma(t *testing.T) {
	doc := []byte("{\n  \"sops\": {\n    \"metadata_version\": 3,\n    \"mac\": \"x\"\n  }\n}\n")
	d := metacompat.DetectVersion(doc)
	require.True(t, d.Found)
	assert.Equal(t, 3, d.Declared)
	assert.False(t, d.Known)
}

func TestDetectVersionFlattenedDotenv(t *testing.T) {
	doc := []byte("DB_PASSWORD=ENC[AES256_GCM,data:pw]\n" +
		"sops_version=3.11.0\n" +
		"sops_metadata_version=2\n" +
		"sops_mac=ENC[mac]\n")
	d := metacompat.DetectVersion(doc)
	require.True(t, d.Found)
	assert.Equal(t, metacompat.FormatV2, d.Version)
	assert.Equal(t, metacompat.MarkerFlattened, d.Source)
}

func TestDetectVersionIniSection(t *testing.T) {
	doc := []byte("[database]\npassword = ENC[abc]\n\n[sops]\n" +
		"metadata_version = 2\nlastmodified = 2026-12-06T01:00:00Z\n")
	d := metacompat.DetectVersion(doc)
	require.True(t, d.Found)
	assert.Equal(t, metacompat.FormatV2, d.Version)
	assert.Equal(t, metacompat.MarkerIniSection, d.Source)
}

func TestDetectVersionDoesNotMistakeUserDataKey(t *testing.T) {
	// A column-0 user key named metadata_version carries an encrypted value
	// and must not be treated as the format marker.
	doc := []byte("metadata_version: ENC[AES256_GCM,data:userdata,tag:x,type:str]\n" +
		"actual: value\nsops:\n    version: 3.11.0\n    mac: ENC[mac]\n")
	d := metacompat.DetectVersion(doc)
	assert.False(t, d.Found, "user data key outside sops block must not match")
	assert.Equal(t, metacompat.FormatV1, d.Version)
}

func TestDetectVersionEmptyAndGarbage(t *testing.T) {
	assert.Equal(t, metacompat.FormatV1, metacompat.DetectVersion(nil).Version)
	assert.Equal(t, metacompat.FormatV1, metacompat.DetectVersion([]byte("just some text\n")).Version)
}

func TestBatchDetectOrderAndCount(t *testing.T) {
	docs := [][]byte{[]byte(legacyYAML), []byte(v2YAML), []byte("sops:\n  metadata_version: 7\n")}
	got := metacompat.BatchDetect(docs)
	require.Len(t, got, 3)
	assert.Equal(t, metacompat.FormatV1, got[0].Version)
	assert.Equal(t, metacompat.FormatV2, got[1].Version)
	assert.False(t, got[2].Known)
	assert.Equal(t, 7, got[2].Declared)
	assert.Equal(t, "v7", got[2].Version.String())
}
