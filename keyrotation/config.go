package keyrotation

import (
	"os"
	"strconv"
)

// EnvMaxFallbacks is the environment variable controlling the maximum
// number of fallback attempts during version-routed decryption.
const EnvMaxFallbacks = "SOPS_KEY_ROTATION_MAX_FALLBACKS"

// ConfigFromEnv builds a Config, reading the fallback budget from
// SOPS_KEY_ROTATION_MAX_FALLBACKS. Unset or invalid values fall back to
// DefaultMaxFallbacks, and the budget is clamped to a non-negative number.
func ConfigFromEnv() Config {
	config := Config{MaxFallbacks: DefaultMaxFallbacks}
	if raw, ok := os.LookupEnv(EnvMaxFallbacks); ok {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed >= 0 {
			config.MaxFallbacks = parsed
		}
	}
	return config
}

// NewDefaultRunner builds a Runner backed by the given registry using the
// environment-derived configuration and a fresh recorder.
func NewDefaultRunner(registry *Registry) *Runner {
	config := ConfigFromEnv()
	return NewRunner(NewRouter(registry, config), NewRecorder(), config)
}
