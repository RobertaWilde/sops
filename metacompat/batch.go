package metacompat

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// VersionScan pairs a file path with its fast version detection.
type VersionScan struct {
	Path      string
	Detection Detection
}

// InspectPaths assesses the given files and returns the aggregate
// file -> version -> mapping -> compatibility table.
func InspectPaths(paths []string, opts AssessOptions) (*BatchReport, error) {
	batch := &BatchReport{Reports: make([]*FileReport, 0, len(paths))}
	for _, path := range paths {
		report, err := AssessPath(path, opts)
		if err != nil {
			return batch, err
		}
		batch.Reports = append(batch.Reports, report)
	}
	return batch, nil
}

// DirectoryOptions configures a directory inspection.
type DirectoryOptions struct {
	AssessOptions
	// Recursive descends into subdirectories when true.
	Recursive bool
	// Extensions limits inspection to files with one of these extensions
	// (matched case-insensitively, e.g. ".yaml"). Empty means every regular
	// file is inspected.
	Extensions []string
	// SkipHidden skips files and directories whose base name starts with ".".
	SkipHidden bool
}

// InspectDirectory inspects every matching regular file in dir and returns
// the mixed-version compatibility table. It is the entry point for the
// mixed-version directory boundary.
func InspectDirectory(dir string, opts DirectoryOptions) (*BatchReport, error) {
	batch := &BatchReport{}
	extensions := normalizeExtensions(opts.Extensions)

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if opts.SkipHidden && d.Name() != "." && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			if !opts.Recursive && rel != "." {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if opts.SkipHidden && strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		if len(extensions) > 0 && !hasExtension(d.Name(), extensions) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("metacompat: read %s: %w", path, err)
		}
		report, err := AssessDocument(path, data, opts.AssessOptions)
		if err != nil {
			return err
		}
		batch.Reports = append(batch.Reports, report)
		return nil
	})
	if err != nil {
		return batch, err
	}
	return batch, nil
}

// ScanDirectoryVersions performs only the fast version detection over the
// files in dir. It is the disk-backed counterpart of BatchDetect and is
// suitable for large mixed-version directories where full mapping assessment
// is not needed.
func ScanDirectoryVersions(dir string, recursive bool) ([]VersionScan, error) {
	var scans []VersionScan
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if !recursive && rel != "." {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("metacompat: read %s: %w", path, err)
		}
		scans = append(scans, VersionScan{Path: path, Detection: DetectVersion(data)})
		return nil
	})
	return scans, err
}

func normalizeExtensions(exts []string) []string {
	if len(exts) == 0 {
		return nil
	}
	out := make([]string, 0, len(exts))
	for _, e := range exts {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		out = append(out, e)
	}
	return out
}

func hasExtension(name string, exts []string) bool {
	got := strings.ToLower(filepath.Ext(name))
	for _, e := range exts {
		if got == e {
			return true
		}
	}
	return false
}
