package metacompat

import (
	"fmt"
	"sort"
	"strings"
)

// Severity classifies a finding.
type Severity int

const (
	// SeverityInfo is an explanatory, non-blocking observation.
	SeverityInfo Severity = iota
	// SeverityWarning flags a field that was normalized or dropped.
	SeverityWarning
	// SeverityError flags a condition that blocks a gate decision.
	SeverityError
)

// String renders the severity.
func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "info"
	case SeverityWarning:
		return "warning"
	case SeverityError:
		return "error"
	default:
		return "unknown"
	}
}

// Finding is one explicit compatibility observation for a file.
type Finding struct {
	// Code is a stable machine-readable code.
	Code       string   `json:"code"`
	Severity   Severity `json:"severity"`
	Field      string   `json:"field"`
	Message    string   `json:"message"`
	Resolution string   `json:"resolution,omitempty"`
}

// CompatStatus is the per-file compatibility verdict.
type CompatStatus string

const (
	// StatusLegacy: no marker; classified as v1 and fully readable.
	StatusLegacy CompatStatus = "legacy-v1-readable"
	// StatusReadable: a known v2 document read natively.
	StatusReadable CompatStatus = "v2-readable"
	// StatusUnknownVersion: declared version is unknown/unsupported.
	StatusUnknownVersion CompatStatus = "unknown-version"
	// StatusMissingFields: expected fields are absent.
	StatusMissingFields CompatStatus = "missing-fields"
	// StatusDowngradable: v2 document with a clean v1 downgrade plan.
	StatusDowngradable CompatStatus = "downgradable-to-v1"
	// StatusIncompatible: a blocking field prevents the requested write.
	StatusIncompatible CompatStatus = "incompatible"
)

// FieldRow is one row of the per-file field-mapping breakdown.
type FieldRow struct {
	Canonical string
	WireKey   string
	Present   bool
	Mapping   string
	Compat    string
}

// FileReport is the structural row for one file in the compatibility table:
// it binds the file path, detected metadata version, field mappings and the
// compatibility verdict together.
type FileReport struct {
	// Path is the file path (empty for in-memory documents).
	Path string
	// Format is the detected physical layout (yaml/json/flattened).
	Format FormatHint
	// Detection is the fast version-detection result.
	Detection Detection
	// EffectiveVersion is the version used for mapping (Detection.Version
	// for known markers, FormatV1 when the marker is absent).
	EffectiveVersion FormatVersion
	// Rows is the field-by-field mapping breakdown.
	Rows []FieldRow
	// Findings are the explicit compatibility explanations.
	Findings []Finding
	// Status is the overall verdict.
	Status CompatStatus
	// ReadOK is false when the read gate rejects the document.
	ReadOK bool
	// WritePlan is the downgrade/upgrade plan computed for the requested
	// target version (nil when no write assessment was requested).
	WritePlan *WritePlan
}

// AddFinding appends a finding.
func (r *FileReport) AddFinding(f Finding) {
	r.Findings = append(r.Findings, f)
}

// HasErrors reports whether the report contains error-severity findings.
func (r *FileReport) HasErrors() bool {
	for _, f := range r.Findings {
		if f.Severity == SeverityError {
			return true
		}
	}
	return false
}

// VersionGateError implements the read-before-use judgment for the version
// dimension only: unknown declared versions are rejected with an explicit
// migration error. Missing-field problems are reported separately so the
// existing SOPS decoder remains the authority on structural validity.
func (r *FileReport) VersionGateError() error {
	if r.Detection.Found && !r.Detection.Known {
		return &UnknownVersionError{
			Path:      r.Path,
			Declared:  r.Detection.Declared,
			Raw:       r.Detection.Raw,
			Supported: KnownVersions(),
			Findings:  r.Findings,
		}
	}
	return nil
}

// CheckRead applies the full read gate: unknown versions and error-severity
// findings reject the read.
func (r *FileReport) CheckRead() error {
	if err := r.VersionGateError(); err != nil {
		return err
	}
	for _, f := range r.Findings {
		if f.Severity == SeverityError {
			return &CompatibilityGateError{Path: r.Path, Findings: []Finding{f}}
		}
	}
	return nil
}

// CompatibilityGateError is a generic gate rejection carrying findings.
type CompatibilityGateError struct {
	Path     string
	Findings []Finding
}

// Error implements error.
func (e *CompatibilityGateError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "metadata compatibility check failed for %q:", e.Path)
	for _, f := range e.Findings {
		fmt.Fprintf(&b, "\n  - [%s] %s: %s", f.Code, f.Field, f.Message)
	}
	return b.String()
}

// MappingSummary returns a compact human-readable field-mapping summary for
// the table cell, for example "unencrypted_path_suffix→unencrypted_suffix;
// +mac_algorithm; quorum:blocked".
func (r *FileReport) MappingSummary() string {
	var parts []string
	for _, row := range r.Rows {
		if !row.Present {
			continue
		}
		if row.Mapping != "" {
			parts = append(parts, row.Mapping)
		}
	}
	if len(parts) == 0 {
		return "all fields identity-mapped"
	}
	return strings.Join(parts, "; ")
}

// CompatibilitySummary returns the verdict plus the count/top issue.
func (r *FileReport) CompatibilitySummary() string {
	issues := 0
	blocking := 0
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityError:
			issues++
			if f.Code == CodeBlockingField {
				blocking++
			}
		case SeverityWarning:
			issues++
		}
	}
	switch r.Status {
	case StatusUnknownVersion:
		return fmt.Sprintf("REJECT unknown version %s; %d finding(s)", r.Detection.Version, len(r.Findings))
	case StatusIncompatible:
		return fmt.Sprintf("BLOCKED downgrade; %d incompatible field(s)", blocking)
	case StatusMissingFields:
		return fmt.Sprintf("readable with %d missing-field finding(s)", issues)
	case StatusDowngradable:
		return fmt.Sprintf("OK downgrade to v1; %d note(s)", issues)
	case StatusLegacy:
		return "OK legacy v1 readable"
	case StatusReadable:
		if issues == 0 {
			return "OK native v2 readable"
		}
		return fmt.Sprintf("OK v2 readable; %d note(s)", issues)
	default:
		return string(r.Status)
	}
}

// BatchReport is the aggregate table for a directory or a batch of files.
type BatchReport struct {
	Reports []*FileReport
}

// Summary is the aggregate counts of a batch.
type Summary struct {
	Total          int                   `json:"total"`
	ByVersion      map[FormatVersion]int `json:"by_version"`
	ByStatus       map[CompatStatus]int  `json:"by_status"`
	UnknownVersion int                   `json:"unknown_version"`
	Blocking       int                   `json:"blocking"`
	WithWarnings   int                   `json:"with_warnings"`
}

// Summarize computes deterministic aggregate counts.
func (b *BatchReport) Summarize() Summary {
	s := Summary{
		ByVersion: make(map[FormatVersion]int),
		ByStatus:  make(map[CompatStatus]int),
	}
	for _, r := range b.Reports {
		s.Total++
		s.ByVersion[r.EffectiveVersion]++
		s.ByStatus[r.Status]++
		if r.Status == StatusUnknownVersion {
			s.UnknownVersion++
		}
		for _, f := range r.Findings {
			if f.Severity == SeverityWarning {
				s.WithWarnings++
			}
			if f.Code == CodeBlockingField {
				s.Blocking++
			}
		}
	}
	return s
}

// Errors returns the gate errors for every rejected file.
func (b *BatchReport) Errors() []error {
	var errs []error
	for _, r := range b.Reports {
		if err := r.VersionGateError(); err != nil {
			errs = append(errs, err)
		}
		if r.WritePlan != nil && len(r.WritePlan.Blocking) > 0 && !r.WritePlan.AllowLossy {
			errs = append(errs, &BlockingFieldError{
				Path:     r.Path,
				Target:   r.WritePlan.Target,
				Blocking: r.WritePlan.Blocking,
			})
		}
	}
	return errs
}

// MarkdownTable renders the mandated structural table:
//
//	文件 (file) | 元数据版本 (metadata version) | 字段映射 (field mapping) | 兼容性 (compatibility)
func (b *BatchReport) MarkdownTable() string {
	var out strings.Builder
	out.WriteString("| 文件 File | 元数据版本 Metadata version | 字段映射 Field mapping | 兼容性 Compatibility |\n")
	out.WriteString("| --- | --- | --- | --- |\n")
	rows := make([]*FileReport, len(b.Reports))
	copy(rows, b.Reports)
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Path < rows[j].Path })
	for _, r := range rows {
		path := r.Path
		if path == "" {
			path = "<in-memory>"
		}
		version := r.Detection.Version.String()
		if r.Detection.Found && r.Detection.Declared != 0 && !r.Detection.Known {
			version = fmt.Sprintf("v%d (unknown)", r.Detection.Declared)
		} else if !r.Detection.Found {
			version = "v1 (no marker)"
		} else if r.Detection.Found && r.Detection.Declared == 1 {
			version = "v1 (marker)"
		}
		out.WriteString(fmt.Sprintf("| `%s` | %s | %s | %s |\n",
			escapeMarkdownCell(path), version,
			escapeMarkdownCell(r.MappingSummary()),
			escapeMarkdownCell(r.CompatibilitySummary())))
	}
	return out.String()
}

// Markdown renders the full human-readable report: summary, the four-column
// table and the explicit findings per file.
func (b *BatchReport) Markdown() string {
	s := b.Summarize()
	var out strings.Builder
	fmt.Fprintf(&out, "# SOPS metadata compatibility report\n\n")
	fmt.Fprintf(&out, "Files inspected: %d\n", s.Total)
	if len(s.ByVersion) > 0 {
		out.WriteString("Versions: ")
		parts := make([]string, 0, len(s.ByVersion))
		for _, vc := range SortedVersionCounts(s.ByVersion) {
			label := vc.Version.String()
			if vc.Version == FormatUnknown {
				label = "unknown"
			}
			parts = append(parts, fmt.Sprintf("%s=%d", label, vc.Count))
		}
		out.WriteString(strings.Join(parts, ", "))
		out.WriteString("\n")
	}
	fmt.Fprintf(&out, "Unknown versions: %d; blocking incompatibilities: %d; warnings/notes: %d\n\n",
		s.UnknownVersion, s.Blocking, s.WithWarnings)
	out.WriteString(b.MarkdownTable())

	// Detailed explicit explanations.
	out.WriteString("\n## Explicit field explanations\n\n")
	wrote := false
	for _, r := range b.Reports {
		if len(r.Findings) == 0 {
			continue
		}
		wrote = true
		fmt.Fprintf(&out, "### `%s`\n", r.Path)
		for _, f := range r.Findings {
			fmt.Fprintf(&out, "- **[%s] %s** `%s`: %s\n", f.Severity, f.Code, f.Field, f.Message)
			if f.Resolution != "" {
				fmt.Fprintf(&out, "  - Resolution: %s\n", f.Resolution)
			}
		}
		out.WriteString("\n")
	}
	if !wrote {
		out.WriteString("No compatibility findings.\n")
	}
	return out.String()
}

// Code constants for findings.
const (
	CodeUnknownVersion       = "UNKNOWN_METADATA_VERSION"
	CodeMalformedVersion     = "MALFORMED_VERSION_MARKER"
	CodeMissingField         = "MISSING_FIELD"
	CodeUnknownField         = "UNKNOWN_FIELD"
	CodeRenamedField         = "RENAMED_FIELD"
	CodeVersionMarker        = "VERSION_MARKER"
	CodeDowngradeDefaulted   = "DOWNGRADE_DEFAULTED_FIELD"
	CodeDowngradeDropped     = "DOWNGRADE_DROPPED_FIELD"
	CodeBlockingField        = "BLOCKING_INCOMPATIBLE_FIELD"
	CodeUpgradeApplied       = "UPGRADE_MAPPING_APPLIED"
	CodeMissingVersionMarker = "MISSING_VERSION_MARKER"
)
