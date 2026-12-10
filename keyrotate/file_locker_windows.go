//go:build windows

package keyrotate

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// FileLocker coordinates rotation across processes on Windows via an atomic
// lock directory. The lock directory contains no heartbeat; process crashes
// leave the directory behind, and operators remove the stale lock path named
// by the error. The Linux/deployment path uses flock.
type FileLocker struct {
	path     string
	timeout  time.Duration
	interval time.Duration
}

// NewFileLocker creates a directory-lock-based locker at path.
func NewFileLocker(path string, timeout time.Duration) *FileLocker {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &FileLocker{path: path + ".d", timeout: timeout, interval: 50 * time.Millisecond}
}

// Lock implements Locker.
func (l *FileLocker) Lock(ctx context.Context) (UnlockFunc, error) {
	if err := os.MkdirAll(filepath.Dir(l.path), 0o755); err != nil {
		return nil, rejectWrap(CodeFileIO, err, "create lock directory")
	}
	deadline := time.Now().Add(l.timeout)
	for {
		err := os.Mkdir(l.path, 0o700)
		if err == nil {
			return func() { _ = os.RemoveAll(l.path) }, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, rejectWrap(CodeFileIO, err, "create lock directory %s", l.path)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !time.Now().Before(deadline) {
			return nil, reject(CodeLockTimeout, "timed out waiting for rotation lock %s", l.path)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(l.interval):
		}
	}
}
