package metacompat

import (
	"errors"
	"fmt"
	"strings"
)

// ErrUnknownMetadataVersion is the sentinel wrapped by
// UnknownVersionError. Callers can use errors.Is to branch on unsupported
// metadata format versions.
var ErrUnknownMetadataVersion = errors.New("unknown SOPS metadata format version")

// ErrIncompatibleField is the sentinel wrapped by BlockingFieldError when a
// downgrade would lose semantics that the target format cannot represent.
var ErrIncompatibleField = errors.New("metadata field is incompatible with the target format version")

// UnknownVersionError is returned by the read gate when a file declares a
// metadata format version this build does not support. It carries the
// explicit migration guidance required by the compatibility contract.
type UnknownVersionError struct {
	Path      string
	Declared  int
	Raw       string
	Supported []FormatVersion
	Findings  []Finding
}

// Error implements error.
func (e *UnknownVersionError) Error() string {
	var b strings.Builder
	b.WriteString("cannot read SOPS metadata")
	if e.Path != "" {
		fmt.Fprintf(&b, " file %q", e.Path)
	}
	fmt.Fprintf(&b, ": metadata format version %q is not supported by this build", e.Raw)
	if e.Declared != 0 {
		fmt.Fprintf(&b, " (declared v%d)", e.Declared)
	}
	b.WriteString("; supported versions: ")
	versions := make([]string, 0, len(e.Supported))
	for _, v := range e.Supported {
		versions = append(versions, v.String())
	}
	b.WriteString(strings.Join(versions, ", "))
	b.WriteString(". Migration path: open the file with a SOPS build that supports the declared version and re-save it with ")
	b.WriteString("`sops --metadata-format-version 1` (or the metacompat downgrade planner) to produce a v1 file")
	b.WriteString(" readable by older tools; inspect the field mapping report for fields that cannot be downgraded")
	for _, f := range e.Findings {
		fmt.Fprintf(&b, "\n  - [%s] %s: %s", f.Code, f.Field, f.Message)
	}
	return b.String()
}

// Unwrap enables errors.Is(err, ErrUnknownMetadataVersion).
func (e *UnknownVersionError) Unwrap() error { return ErrUnknownMetadataVersion }

// BlockingFieldError is returned by the write gate when the target version
// cannot represent one or more fields and lossy downgrade was not allowed.
type BlockingFieldError struct {
	Path     string
	Target   FormatVersion
	Blocking []Finding
}

// Error implements error and lists every incompatible field with its
// explicit explanation and resolution.
func (e *BlockingFieldError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "refusing to write metadata format %s", e.Target)
	if e.Path != "" {
		fmt.Fprintf(&b, " for %q", e.Path)
	}
	fmt.Fprintf(&b, ": %d field(s) are incompatible and would change semantics", len(e.Blocking))
	for _, f := range e.Blocking {
		fmt.Fprintf(&b, "\n  - %s: %s", f.Field, f.Message)
		if f.Resolution != "" {
			fmt.Fprintf(&b, " (resolution: %s)", f.Resolution)
		}
	}
	b.WriteString("\nRe-run with AllowLossyDowngrade/Force to drop these extensions explicitly, " +
		"or keep the file at the newer metadata format.")
	return b.String()
}

// Unwrap enables errors.Is(err, ErrIncompatibleField).
func (e *BlockingFieldError) Unwrap() error { return ErrIncompatibleField }
