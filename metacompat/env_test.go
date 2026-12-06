package metacompat_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getsops/sops/v3/metacompat"
)

func TestTargetFromEnv(t *testing.T) {
	t.Setenv(metacompat.EnvTargetVersionVar, "")
	v, ok, err := metacompat.TargetFromEnv()
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Equal(t, metacompat.FormatVersion(0), v)

	cases := map[string]metacompat.FormatVersion{
		"1":      metacompat.FormatV1,
		"v1":     metacompat.FormatV1,
		"legacy": metacompat.FormatV1,
		" 1 ":    metacompat.FormatV1,
		"2":      metacompat.FormatV2,
		"V2":     metacompat.FormatV2,
		"latest": metacompat.FormatV2,
	}
	for raw, want := range cases {
		t.Setenv(metacompat.EnvTargetVersionVar, raw)
		got, ok, err := metacompat.TargetFromEnv()
		require.NoError(t, err, "raw=%q", raw)
		assert.True(t, ok, "raw=%q", raw)
		assert.Equal(t, want, got, "raw=%q", raw)
	}

	for _, raw := range []string{"3", "99", "future", "vX"} {
		t.Setenv(metacompat.EnvTargetVersionVar, raw)
		_, ok, err := metacompat.TargetFromEnv()
		require.Error(t, err, "raw=%q", raw)
		assert.False(t, ok, "raw=%q", raw)
	}
}
