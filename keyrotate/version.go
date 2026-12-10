package keyrotate

import (
	"regexp"
	"strconv"
)

// Bounds for attacker-influenced metadata and state keys. These are hard
// limits: oversized or malformed values are rejected, never allocated into
// unbounded maps or sliced without checks.
const (
	MaxVersionLength = 64
	MaxPathLength    = 4096
	MaxHeaderLength  = 4096
)

var versionPattern = regexp.MustCompile(
	`^[A-Za-z0-9][A-Za-z0-9._:-]{0,` + strconv.Itoa(MaxVersionLength-1) + `}$`,
)

// ValidateVersion validates a key version identifier from configuration or
// from ciphertext metadata. The grammar forbids whitespace, control characters
// and path separators, so a forged version cannot inject paths or logs.
func ValidateVersion(version string) error {
	if version == "" || len(version) > MaxVersionLength || !versionPattern.MatchString(version) {
		return reject(CodeInvalidVersion,
			"key version %q must be 1-%d chars of [A-Za-z0-9._:-] and start alphanumeric",
			version, MaxVersionLength)
	}
	return nil
}

func validateKey(key []byte) error {
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return reject(CodeInvalidKey, "AES key must be 16, 24 or 32 bytes, got %d", len(key))
	}
	return nil
}
