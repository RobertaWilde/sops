package keyrotate

import (
	"os"
	"path/filepath"
	"strings"
)

const tempSuffix = ".keyrotate-tmp-"

// writeFileAtomic writes data to a unique temp file in the same directory as
// path, fsyncs it and renames it into place. Readers therefore observe either
// the previous complete file or the new complete file, never a partial write.
// The permission bits of an existing target are preserved.
func writeFileAtomic(path string, data []byte, mode os.FileMode) (err error) {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	tmp, err := os.CreateTemp(dir, "."+base+tempSuffix+"*")
	if err != nil {
		return rejectWrap(CodeFileIO, err, "create temporary file for %s", path)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode.Perm()); err != nil {
		_ = tmp.Close()
		return rejectWrap(CodeFileIO, err, "set temporary file permissions")
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return rejectWrap(CodeFileIO, err, "write temporary file")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return rejectWrap(CodeFileIO, err, "fsync temporary file")
	}
	if err := tmp.Close(); err != nil {
		return rejectWrap(CodeFileIO, err, "close temporary file")
	}
	if err := os.Rename(tmpName, path); err != nil {
		return rejectWrap(CodeFileIO, err, "atomically replace %s", path)
	}
	committed = true
	syncDirectoryBestEffort(dir)
	return nil
}

func syncDirectoryBestEffort(dir string) {
	directory, err := os.Open(dir)
	if err != nil {
		return
	}
	defer func() { _ = directory.Close() }()
	_ = directory.Sync()
}

// CleanupStaleTempFiles removes leftover keyrotate temporary files in dir from
// interrupted rotations. It returns the number of removed files.
func CleanupStaleTempFiles(dir string) (int, error) {
	pattern := filepath.Join(dir, "*"+tempSuffix+"*")
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return 0, rejectWrap(CodeFileIO, err, "glob temporary files in %s", dir)
	}
	removed := 0
	for _, match := range matches {
		info, statErr := os.Stat(match)
		if statErr != nil || info.IsDir() {
			continue
		}
		if strings.Contains(filepath.Base(match), tempSuffix) {
			if err := os.Remove(match); err == nil {
				removed++
			}
		}
	}
	return removed, nil
}
