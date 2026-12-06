// Package metacompat implements the `sops metadata-compat` inspection command.
// It turns the metacompat field-mapping table into a user-facing report over
// files and directories, giving operators an explicit migration path when a
// SOPS metadata format upgrade lands.
package metacompat

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/getsops/sops/v3/metacompat"
)

// Options configures a compatibility inspection run.
type Options struct {
	// Paths are files or directories to inspect.
	Paths []string
	// Recursive descends into directories.
	Recursive bool
	// AsJSON renders a machine-readable report instead of Markdown.
	AsJSON bool
	// Target, when non-zero, additionally computes a write plan against the
	// given metadata format version (1 = legacy downgrade, 2 = v2 upgrade).
	Target metacompat.FormatVersion
	// AllowLossy permits dropping blocking v2-only fields in the plan.
	AllowLossy bool
}

// Result is the outcome of an inspection.
type Result struct {
	Batch      *metacompat.BatchReport
	Output     string
	GateErrors []error
}

// fileJSON is the JSON projection of one file row.
type fileJSON struct {
	Path          string               `json:"path"`
	Version       string               `json:"metadata_version"`
	Declared      int                  `json:"declared,omitempty"`
	Known         bool                 `json:"known"`
	Status        string               `json:"compatibility_status"`
	FieldMapping  string               `json:"field_mapping"`
	Compatibility string               `json:"compatibility"`
	Findings      []metacompat.Finding `json:"findings"`
}

// reportJSON is the machine-readable report.
type reportJSON struct {
	Summary metacompat.Summary `json:"summary"`
	Files   []fileJSON         `json:"files"`
}

// Inspect expands paths (files and/or directories), runs the read-before-use
// compatibility judgment for each file and renders the report.
func Inspect(opts Options) (*Result, error) {
	assessOpts := metacompat.AssessOptions{
		Target:              opts.Target,
		AllowLossyDowngrade: opts.AllowLossy,
	}
	batch := &metacompat.BatchReport{}

	for _, path := range opts.Paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("cannot inspect %q: %w", path, err)
		}
		if info.IsDir() {
			dirBatch, err := metacompat.InspectDirectory(path, metacompat.DirectoryOptions{
				AssessOptions: assessOpts,
				Recursive:     opts.Recursive,
			})
			if err != nil {
				return nil, err
			}
			batch.Reports = append(batch.Reports, dirBatch.Reports...)
			continue
		}
		report, err := metacompat.AssessPath(path, assessOpts)
		if err != nil {
			return nil, err
		}
		batch.Reports = append(batch.Reports, report)
	}

	output, err := render(batch, opts.AsJSON)
	if err != nil {
		return nil, err
	}
	return &Result{Batch: batch, Output: output, GateErrors: batch.Errors()}, nil
}

func render(batch *metacompat.BatchReport, asJSON bool) (string, error) {
	if !asJSON {
		return batch.Markdown(), nil
	}
	projected := reportJSON{Summary: batch.Summarize(), Files: make([]fileJSON, 0, len(batch.Reports))}
	for _, r := range batch.Reports {
		version := r.Detection.Version.String()
		if r.Detection.Found && r.Detection.Declared != 0 && !r.Detection.Known {
			version = fmt.Sprintf("v%d", r.Detection.Declared)
		} else if !r.Detection.Found {
			version = "v1"
		}
		projected.Files = append(projected.Files, fileJSON{
			Path:          r.Path,
			Version:       version,
			Declared:      r.Detection.Declared,
			Known:         r.Detection.Known,
			Status:        string(r.Status),
			FieldMapping:  r.MappingSummary(),
			Compatibility: r.CompatibilitySummary(),
			Findings:      r.Findings,
		})
	}
	encoded, err := json.MarshalIndent(projected, "", "  ")
	if err != nil {
		return "", err
	}
	return string(encoded) + "\n", nil
}
