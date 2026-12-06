package metacompat

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// EnvTargetVersionVar is the environment variable that requests the metadata
// format version used when SOPS re-saves a loaded file. It provides a
// scriptable migration path:
//
//	SOPS_METADATA_FORMAT_VERSION=1 sops rotate file.yaml   # downgrade to v1
//	SOPS_METADATA_FORMAT_VERSION=2 sops rotate file.yaml   # upgrade to v2
//
// Unset means "preserve the file's native version; legacy files stay v1".
const EnvTargetVersionVar = "SOPS_METADATA_FORMAT_VERSION"

// TargetFromEnv parses EnvTargetVersionVar. It returns ok=false when the
// variable is unset or empty. Accepted values are "1", "v1", "legacy" for
// FormatV1 and "2", "v2", "latest" for FormatV2 (plus any known numeric
// version). An invalid value is reported as an error so migration scripts
// fail loudly instead of silently writing the wrong format.
func TargetFromEnv() (FormatVersion, bool, error) {
	raw := strings.TrimSpace(os.Getenv(EnvTargetVersionVar))
	if raw == "" {
		return 0, false, nil
	}
	switch strings.ToLower(raw) {
	case "1", "v1", "legacy":
		return FormatV1, true, nil
	case "2", "v2", "latest":
		return FormatV2, true, nil
	}
	normalized := strings.ToLower(strings.TrimPrefix(raw, "v"))
	if n, err := strconv.Atoi(normalized); err == nil {
		v := FormatVersion(n)
		if v.Known() {
			return v, true, nil
		}
		return FormatUnknown, false, fmt.Errorf("%s=%q declares unsupported metadata format v%d; supported: v1, v2",
			EnvTargetVersionVar, raw, n)
	}
	return FormatUnknown, false, fmt.Errorf("invalid %s=%q: want 1/v1/legacy or 2/v2/latest", EnvTargetVersionVar, raw)
}
